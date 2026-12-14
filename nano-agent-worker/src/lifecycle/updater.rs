// SPDX-License-Identifier: AGPL-3.0-or-later

//! Canary-gated staged CLI binary updater (`nano-agent-worker update`).
//!
//! Workflow:
//! 1. Stage candidate binary into `<state_dir>/cli-staging/<tool>-<ver>` (`0755`).
//! 2. Run live `--probe` canary against the staged binary BEFORE touching production.
//! 3. On pass: promote into `<state_dir>/cli-versions/<tool>-<ver>`, atomically swap
//!    `<state_dir>/cli-current/<tool>` symlink via temp-symlink + rename, and clean staging.
//! 4. On fail: leave previous `<state_dir>/cli-current/<tool>` symlink completely untouched,
//!    remove `<state_dir>/cli-staging/<tool>-<ver>`, and return an error detailing the failure.

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::adapters::{AdapterConfig, AgentEngine};
use crate::lifecycle::probe::{run_engine_probe, ProbeOutcome};

/// Report emitted by [`stage_and_promote_cli_update`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateReport {
    pub engine: AgentEngine,
    pub version: String,
    pub promoted_binary: PathBuf,
    pub current_symlink: PathBuf,
    pub previous_target: Option<PathBuf>,
    pub probe: ProbeOutcome,
}

/// Stage candidate binary, run canary `--probe`, and atomically swap `cli-current/<tool>`
/// ONLY if the probe passes. Automatically rolls back and cleans staging on failure.
pub async fn stage_and_promote_cli_update(
    engine: AgentEngine,
    candidate_binary: &Path,
    version_override: Option<&str>,
    config: &AdapterConfig,
    probe_timeout: Duration,
) -> Result<UpdateReport> {
    if !candidate_binary.is_file() {
        anyhow::bail!(
            "candidate binary does not exist or is not a file: {}",
            candidate_binary.display()
        );
    }

    let bytes = std::fs::read(candidate_binary)
        .with_context(|| format!("read candidate binary {}", candidate_binary.display()))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let version = sanitize_version_tag(version_override, &digest[..12]);

    let staging_dir = config.state_dir.join("cli-staging");
    let versions_dir = config.state_dir.join("cli-versions");
    let current_dir = config.state_dir.join("cli-current");
    std::fs::create_dir_all(&staging_dir)?;
    std::fs::create_dir_all(&versions_dir)?;
    std::fs::create_dir_all(&current_dir)?;

    let staged_name = format!("{}-{version}", engine.id());
    let staged_path = staging_dir.join(&staged_name);

    // 1. Stage candidate binary with executable permissions
    std::fs::write(&staged_path, &bytes)
        .with_context(|| format!("write staged binary {}", staged_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged_path, std::fs::Permissions::from_mode(0o755))?;
    }

    // 2. Run canary `--probe` against staged binary BEFORE touching `cli-current/<tool>`
    let probe = run_engine_probe(engine, config, Some(staged_path.clone()), probe_timeout).await;

    if !probe.ok {
        // Automatic rollback & staging cleanup: preserve existing symlink untouched
        let _ = std::fs::remove_file(&staged_path);
        anyhow::bail!(
            "canary probe failed for staged {} {} (staging cleaned, previous binary preserved): {}",
            engine.id(),
            version,
            probe
                .error
                .unwrap_or_else(|| format!("auth_status={}", probe.auth_status))
        );
    }

    // 3. Promote staged binary into immutable versioned store & atomically swap symlink
    let promoted_path = versions_dir.join(&staged_name);
    if let Err(err) = std::fs::rename(&staged_path, &promoted_path) {
        // Fallback across filesystems: copy + remove staging
        std::fs::copy(&staged_path, &promoted_path).with_context(|| {
            let _ = std::fs::remove_file(&staged_path);
            format!(
                "promote staged binary {} -> {} (rename err: {err})",
                staged_path.display(),
                promoted_path.display()
            )
        })?;
        let _ = std::fs::remove_file(&staged_path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&promoted_path, std::fs::Permissions::from_mode(0o755));
    }

    let current_symlink = current_dir.join(engine.id());
    let previous_target = std::fs::read_link(&current_symlink).ok();

    atomic_symlink_swap(&promoted_path, &current_symlink)?;

    Ok(UpdateReport {
        engine,
        version,
        promoted_binary: promoted_path,
        current_symlink,
        previous_target,
        probe,
    })
}

fn sanitize_version_tag(explicit: Option<&str>, fallback_hash: &str) -> String {
    if let Some(raw) = explicit {
        let cleaned: String = raw
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    format!("sha-{fallback_hash}")
}

fn atomic_symlink_swap(target: &Path, link_path: &Path) -> Result<()> {
    let parent = link_path
        .parent()
        .context("symlink path has no parent directory")?;
    let name = link_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("cli");
    let tmp_link = parent.join(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        uuid::Uuid::now_v7()
    ));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, &tmp_link).with_context(|| {
            format!(
                "create temporary symlink {} -> {}",
                tmp_link.display(),
                target.display()
            )
        })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::copy(target, &tmp_link)?;
    }

    if let Err(err) = std::fs::rename(&tmp_link, link_path) {
        let _ = std::fs::remove_file(&tmp_link);
        return Err(err).with_context(|| {
            format!(
                "atomic rename {} -> {}",
                tmp_link.display(),
                link_path.display()
            )
        });
    }
    Ok(())
}
