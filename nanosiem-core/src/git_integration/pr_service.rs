// SPDX-License-Identifier: AGPL-3.0-or-later

//! Multi-file `GitPrService` with `strict` vs `auto` sync policy and
//! Anti-PR-Spam single rolling batched PR per domain (NAN-6442).

use chrono::Utc;
use serde_json::json;
use thiserror::Error;

use super::credentials::{GitCredentialError, GitCredentialProvider};
use super::github_client_v2::GitHubV2Error;
use super::models::{
    evaluate_sync_policy, ChangeEligibility, GitArtifactDomain, GitFileChange, GitIntegration,
    GitRollingPrState, GitSyncDirection, GitSyncMode, GitSyncRunStatus, GitSyncTrigger,
    SyncPolicyDecision,
};
use super::repository::{
    acquire_advisory_lock_with_timeout, advisory_lock_key, GitIntegrationRepoError,
    GitIntegrationRepository,
};
use super::security::{ensure_head_not_base, safe_repo_path, scan_outbound_secrets, GitSecurityError};

#[derive(Debug, Error)]
pub enum GitPrError {
    #[error("no enabled customer Git integration configured")]
    NoActiveIntegration,

    #[error("PR request must contain at least one file")]
    EmptyChangeSet,

    #[error("timed out waiting for rolling PR serialization lock for domain '{0}'")]
    LockTimeout(String),

    #[error(transparent)]
    Security(#[from] GitSecurityError),

    #[error(transparent)]
    Credential(#[from] GitCredentialError),

    #[error(transparent)]
    GitHub(#[from] GitHubV2Error),

    #[error(transparent)]
    Repository(#[from] GitIntegrationRepoError),
}

/// Request to push one or more validated SIEM artifact files to GitHub.
#[derive(Debug, Clone)]
pub struct GitPrPushRequest {
    pub domain: GitArtifactDomain,
    pub trigger: GitSyncTrigger,
    pub eligibility: ChangeEligibility,
    pub files: Vec<GitFileChange>,
    pub commit_message: String,
    pub change_summary_line: String,
    pub pr_title_override: Option<String>,
}

/// Result of executing [`GitPrService::push_changes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitPrPushOutcome {
    /// Change stayed runtime-only or below graduation threshold; zero GitHub calls made.
    Skipped { decision: SyncPolicyDecision },
    /// Commit landed on the domain's rolling PR (either created new or appended to existing open PR).
    PrSynced {
        decision: SyncPolicyDecision,
        apply_live: bool,
        pr_number: i64,
        pr_url: String,
        branch_name: String,
        commit_sha: String,
        appended_to_existing: bool,
    },
}

/// Multi-file PR service enforcing `strict` vs `auto`, hard safety boundaries,
/// and at-most-ONE open rolling PR per artifact domain (`nano/sync/<domain>`).
#[derive(Clone)]
pub struct GitPrService {
    repo: GitIntegrationRepository,
    creds: GitCredentialProvider,
}

impl GitPrService {
    pub fn new(repo: GitIntegrationRepository, creds: GitCredentialProvider) -> Self {
        Self { repo, creds }
    }

    pub fn repository(&self) -> &GitIntegrationRepository {
        &self.repo
    }

    pub fn credentials(&self) -> &GitCredentialProvider {
        &self.creds
    }

    /// Evaluate policy and push changes for the active integration (or return
    /// `Err(GitPrError::NoActiveIntegration)` if none is enabled).
    pub async fn push_for_active(
        &self,
        req: &GitPrPushRequest,
    ) -> Result<GitPrPushOutcome, GitPrError> {
        let integration = self
            .repo
            .find_active()
            .await?
            .ok_or(GitPrError::NoActiveIntegration)?;
        self.push_changes(&integration, req).await
    }

    /// Evaluate `strict` vs `auto` + Anti-PR-Spam controls and push changes
    /// to the domain's single rolling batched PR (`nano/sync/<domain>`).
    pub async fn push_changes(
        &self,
        integration: &GitIntegration,
        req: &GitPrPushRequest,
    ) -> Result<GitPrPushOutcome, GitPrError> {
        let decision = evaluate_sync_policy(integration.sync_mode, &req.eligibility);
        match &decision {
            SyncPolicyDecision::SkipRuntimeOnly { .. }
            | SyncPolicyDecision::SkipBelowThreshold { .. } => {
                return Ok(GitPrPushOutcome::Skipped { decision });
            }
            SyncPolicyDecision::RequireHumanPrReview { .. }
            | SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { .. } => {}
        }

        if req.files.is_empty() {
            return Err(GitPrError::EmptyChangeSet);
        }

        let head_branch = req.domain.rolling_branch_name();
        ensure_head_not_base(&head_branch, &integration.base_branch)?;
        scan_outbound_secrets("<commit_message>", &req.commit_message)?;
        scan_outbound_secrets("<change_summary>", &req.change_summary_line)?;
        for file in &req.files {
            safe_repo_path(&file.path)?;
            scan_outbound_secrets(&file.path, &file.content)?;
        }

        let apply_live = matches!(
            decision,
            SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true }
        );

        let run = self
            .repo
            .start_sync_run(
                integration.id,
                GitSyncDirection::Push,
                req.trigger,
                Some(req.domain),
            )
            .await?;

        let result = self
            .execute_rolling_pr_push(integration, req, &decision, apply_live, &head_branch)
            .await;

        match result {
            Ok(outcome) => {
                if let GitPrPushOutcome::PrSynced {
                    pr_number,
                    ref pr_url,
                    ref commit_sha,
                    appended_to_existing,
                    ..
                } = outcome
                {
                    let summary = json!({
                        "domain": req.domain.as_str(),
                        "branch": head_branch,
                        "sync_mode": integration.sync_mode.as_str(),
                        "apply_live": apply_live,
                        "appended_to_existing": appended_to_existing,
                        "files": req.files.iter().map(|f| f.path.as_str()).collect::<Vec<_>>(),
                    });
                    if let Err(err) = self
                        .repo
                        .finish_sync_run(
                            run.id,
                            GitSyncRunStatus::Succeeded,
                            Some(commit_sha),
                            Some(pr_number),
                            Some(pr_url),
                            req.files.len() as i32,
                            &summary,
                            None,
                        )
                        .await
                    {
                        tracing::warn!(
                            run_id = %run.id,
                            error = %err,
                            "Failed to mark Git push sync run succeeded"
                        );
                    }
                }
                Ok(outcome)
            }
            Err(err) => {
                let err_msg = err.to_string();
                let _ = self
                    .repo
                    .finish_sync_run(
                        run.id,
                        GitSyncRunStatus::Failed,
                        None,
                        None,
                        None,
                        0,
                        &json!({ "domain": req.domain.as_str() }),
                        Some(&err_msg),
                    )
                    .await;
                Err(err)
            }
        }
    }

    async fn execute_rolling_pr_push(
        &self,
        integration: &GitIntegration,
        req: &GitPrPushRequest,
        decision: &SyncPolicyDecision,
        apply_live: bool,
        head_branch: &str,
    ) -> Result<GitPrPushOutcome, GitPrError> {
        // Serialize rolling PR pushes per (integration_id, domain) using an
        // RAII session-level PG advisory lock acquired via non-blocking polling
        // (ZERO open DB transaction held across outbound GitHub HTTP calls, and
        // Drop detaches/closes the session on cancellation or panic!).
        let lock_key = advisory_lock_key("rolling_pr", integration.id, req.domain.as_str());
        let lock_guard = acquire_advisory_lock_with_timeout(
            self.repo.pool(),
            lock_key,
            std::time::Duration::from_secs(30),
        )
        .await
        .map_err(GitIntegrationRepoError::Database)?
        .ok_or_else(|| GitPrError::LockTimeout(req.domain.as_str().to_string()))?;

        let result = self
            .execute_rolling_pr_push_locked(integration, req, decision, apply_live, head_branch)
            .await;

        lock_guard.unlock().await;
        result
    }

    async fn execute_rolling_pr_push_locked(
        &self,
        integration: &GitIntegration,
        req: &GitPrPushRequest,
        decision: &SyncPolicyDecision,
        apply_live: bool,
        head_branch: &str,
    ) -> Result<GitPrPushOutcome, GitPrError> {
        let envelope = self.repo.get_decrypted_credentials(integration.id).await?;
        let token = self
            .creds
            .resolve_access_token(integration, envelope.as_ref())
            .await?;
        let client = self.creds.client();

        // Reconcile tracked rolling PR in DB against fresh remote GitHub state inside the lock.
        let mut active_remote_pr = None;
        if let Some(tracked) = self
            .repo
            .find_open_rolling_pr(integration.id, req.domain)
            .await?
        {
            match client
                .get_pr(&token, &integration.owner, &integration.repo, tracked.pr_number)
                .await?
            {
                Some(remote) if remote.state == "open" => {
                    active_remote_pr = Some(remote);
                }
                Some(remote) => {
                    let next_state = if remote.state == "merged" {
                        GitRollingPrState::Merged
                    } else {
                        GitRollingPrState::Closed
                    };
                    self.repo
                        .mark_rolling_pr_state(tracked.id, next_state)
                        .await?;
                }
                None => {
                    self.repo
                        .mark_rolling_pr_state(tracked.id, GitRollingPrState::Closed)
                        .await?;
                }
            }
        }

        // Also check GitHub directly for an open PR on `nano/sync/<domain>` (crash recovery).
        let mut reset_stale_branch = false;
        if active_remote_pr.is_none() {
            active_remote_pr = client
                .find_open_pr(
                    &token,
                    &integration.owner,
                    &integration.repo,
                    &integration.base_branch,
                    head_branch,
                )
                .await?;
            if active_remote_pr.is_none() {
                reset_stale_branch = true;
            }
        }

        // If no open rolling PR exists on `nano/sync/<domain>`, remove any leftover
        // post-merge branch so the new rolling PR cleanly forks from fresh `base_branch`.
        // `delete_branch_ref` treats 404/422 as already absent and surfaces real API errors.
        if reset_stale_branch {
            client
                .delete_branch_ref(
                    &token,
                    &integration.owner,
                    &integration.repo,
                    &integration.base_branch,
                    head_branch,
                )
                .await?;
        }

        // Commit all files atomically onto `nano/sync/<domain>` (re-reading latest branch SHA inside lock).
        let commit_sha = client
            .create_multi_file_commit(
                &token,
                &integration.owner,
                &integration.repo,
                &integration.base_branch,
                head_branch,
                &req.files,
                &req.commit_message,
            )
            .await?;

        let pr_title = req.pr_title_override.clone().unwrap_or_else(|| {
            default_rolling_pr_title(req.domain, integration.sync_mode, apply_live)
        });
        let bullet = format!(
            "- `{}` ({}, {}): {}",
            Utc::now().format("%Y-%m-%d %H:%M UTC"),
            req.trigger.as_str(),
            if apply_live {
                "applied live + synced"
            } else {
                "awaiting review"
            },
            req.change_summary_line
        );

        let (remote_pr, appended_to_existing) = match active_remote_pr {
            Some(existing) => {
                // Re-fetch PR body right before patching so manual edits or
                // recovered commits aren't clobbered.
                let fresh_body = client
                    .get_pr(&token, &integration.owner, &integration.repo, existing.number)
                    .await?
                    .map(|p| p.body)
                    .unwrap_or(existing.body);
                let updated_body = append_rolling_pr_bullet(&fresh_body, &bullet);
                let updated = client
                    .update_pr(
                        &token,
                        &integration.owner,
                        &integration.repo,
                        existing.number,
                        &pr_title,
                        &updated_body,
                    )
                    .await?;
                (updated, true)
            }
            None => {
                let initial_body = build_initial_rolling_pr_body(
                    req.domain,
                    integration.sync_mode,
                    decision,
                    &bullet,
                );
                let created = client
                    .create_pr(
                        &token,
                        &integration.owner,
                        &integration.repo,
                        &integration.base_branch,
                        head_branch,
                        &pr_title,
                        &initial_body,
                    )
                    .await?;
                (created, false)
            }
        };

        self.repo
            .upsert_open_rolling_pr(
                integration.id,
                req.domain,
                head_branch,
                remote_pr.number,
                &remote_pr.html_url,
                &commit_sha,
            )
            .await?;

        Ok(GitPrPushOutcome::PrSynced {
            decision: decision.clone(),
            apply_live,
            pr_number: remote_pr.number,
            pr_url: remote_pr.html_url,
            branch_name: head_branch.to_string(),
            commit_sha,
            appended_to_existing,
        })
    }
}

/// Deterministic PR title for a domain's single rolling batched PR.
pub fn default_rolling_pr_title(
    domain: GitArtifactDomain,
    sync_mode: GitSyncMode,
    apply_live: bool,
) -> String {
    let mode_tag = match (sync_mode, apply_live) {
        (GitSyncMode::Auto, true) => "sync-back",
        _ => "review",
    };
    format!("chore(nano/{}): rolling SIEM {mode_tag} updates", domain.as_str())
}

/// Build the initial markdown body for a newly opened rolling PR.
pub fn build_initial_rolling_pr_body(
    domain: GitArtifactDomain,
    sync_mode: GitSyncMode,
    decision: &SyncPolicyDecision,
    first_bullet: &str,
) -> String {
    let mut lines = vec![
        format!(
            "<!-- nano-rolling-pr: domain={} -->",
            domain.as_str()
        ),
        format!(
            "## nano SIEM Rolling Updates (`{}`)",
            domain.as_str()
        ),
        String::new(),
        format!(
            "Mode: `{}` · Anti-PR-Spam rolling branch `{}` (at most one open PR per domain).",
            sync_mode.as_str(),
            domain.rolling_branch_name()
        ),
    ];
    if let SyncPolicyDecision::RequireHumanPrReview { reasons, .. } = decision {
        if !reasons.is_empty() {
            lines.push(String::new());
            lines.push("### Review Gates".to_string());
            for reason in reasons {
                lines.push(format!("- {reason}"));
            }
        }
    }
    lines.push(String::new());
    lines.push("### Batched Changes".to_string());
    lines.push(first_bullet.to_string());
    lines.join("\n")
}

/// Append a new change entry to an existing rolling PR body without growing unbounded.
pub fn append_rolling_pr_bullet(existing_body: &str, bullet: &str) -> String {
    const MAX_BODY_CHARS: usize = 32_000;
    let combined = if existing_body.trim().is_empty() {
        format!("### Batched Changes\n{bullet}")
    } else {
        format!("{}\n{bullet}", existing_body.trim_end())
    };
    if combined.len() <= MAX_BODY_CHARS {
        combined
    } else {
        let mut truncated: String = combined.chars().take(MAX_BODY_CHARS - 64).collect();
        truncated.push_str("\n\n*(older entries truncated by nano SIEM)*");
        truncated
    }
}
