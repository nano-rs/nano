// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unified Customer Git Sync Engine orchestrating authenticated pull sync
//! across all Big 4 SIEM artifact adapters and multi-file PR pushes (NAN-6442).

pub mod parsers_etch_adapter;
pub mod playbooks_hunts_adapter;
pub mod rules_adapter;
pub mod soar_adapter;

#[cfg(test)]
mod tests;

use nanosiem_core::crypto::EncryptionService;
use nanosiem_core::git_integration::{
    advisory_lock_key, try_acquire_advisory_lock, GitCredentialProvider, GitIntegration,
    GitIntegrationRepository, GitPathOverrides, GitPrError, GitPrPushOutcome, GitPrPushRequest,
    GitPrService, GitSyncDirection, GitSyncRunStatus, GitSyncTrigger, NanoRepoManifest,
    MAX_BLOB_BYTES, MAX_SYNC_BLOBS, MAX_SYNC_TOTAL_BYTES,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use self::parsers_etch_adapter::{apply_git_parsers_and_etch, ParsersEtchSyncStats};
use self::playbooks_hunts_adapter::{apply_git_playbooks_and_hunts, PlaybooksHuntsSyncStats};
use self::rules_adapter::{apply_git_rules, RulesSyncStats};
use self::soar_adapter::{apply_git_soar_artifacts, SoarSyncStats};

/// Structured summary returned by an authenticated pull sync run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PullSyncReport {
    #[schema(value_type = String)]
    pub run_id: Uuid,
    pub commit_sha: String,
    pub status: GitSyncRunStatus,
    pub files_scanned: usize,
    pub rejected_unsafe_paths: Vec<String>,
    pub rules_created: usize,
    pub rules_updated: usize,
    pub rules_unchanged: usize,
    pub rules_rejected: usize,
    pub parsers_applied: usize,
    pub etch_recipes_applied: usize,
    pub playbooks_applied: usize,
    pub hunts_applied: usize,
    pub soar_packs_applied: usize,
    pub soar_packs_requiring_egress_review: usize,
    pub soar_flows_validated: usize,
    pub errors: Vec<String>,
    /// Internal signal that an already-active `forged_parsers` row was updated
    /// and ingest pipelines should be reconciled.
    #[serde(skip)]
    pub active_etch_updated: bool,
}

/// Orchestrates authenticated Git pull sync & PR pushes for a deployment.
#[derive(Clone)]
pub struct GitSyncEngine {
    pool: PgPool,
    repo: GitIntegrationRepository,
    creds: GitCredentialProvider,
    pr_service: GitPrService,
    tenant_id: String,
}

impl GitSyncEngine {
    pub fn new(pool: PgPool, crypto: EncryptionService, airgap: bool) -> Self {
        Self::with_credentials(pool, crypto, GitCredentialProvider::new(airgap))
    }

    pub fn with_credentials(
        pool: PgPool,
        crypto: EncryptionService,
        creds: GitCredentialProvider,
    ) -> Self {
        let repo = GitIntegrationRepository::with_crypto(pool.clone(), crypto);
        let pr_service = GitPrService::new(repo.clone(), creds.clone());
        let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
        Self {
            pool,
            repo,
            creds,
            pr_service,
            tenant_id,
        }
    }

    pub fn repository(&self) -> &GitIntegrationRepository {
        &self.repo
    }

    pub fn credentials(&self) -> &GitCredentialProvider {
        &self.creds
    }

    pub fn pr_service(&self) -> &GitPrService {
        &self.pr_service
    }

    /// Perform an authenticated pull sync directly from GitHub's API for `integration_id`.
    ///
    /// Security invariants:
    /// - Webhook payloads are NEVER trusted for file contents; webhooks only trigger
    ///   this authenticated GitHub API fetch against `base_branch`.
    /// - Acquires a non-blocking session-level PG advisory lock keyed by `integration.id`
    ///   on a dedicated checked-out pool connection (zero open DB tx held) so concurrent
    ///   webhook/poll/manual triggers coalesce cleanly instead of racing inserts.
    pub async fn pull_sync(
        &self,
        integration: &GitIntegration,
        trigger: GitSyncTrigger,
    ) -> Result<PullSyncReport, String> {
        let lock_key = advisory_lock_key("pull_sync", integration.id, "");
        let lock_guard = match try_acquire_advisory_lock(&self.pool, lock_key).await {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                tracing::info!(
                    integration_id = %integration.id,
                    trigger = trigger.as_str(),
                    "Skipping concurrent Git pull sync: another pull sync is already running"
                );
                return Ok(PullSyncReport {
                    run_id: Uuid::nil(),
                    commit_sha: integration.last_synced_sha.clone().unwrap_or_default(),
                    status: GitSyncRunStatus::Skipped,
                    ..Default::default()
                });
            }
            Err(e) => return Err(format!("failed to acquire pull sync advisory lock: {e}")),
        };

        let result = self.pull_sync_locked(integration, trigger).await;
        lock_guard.unlock().await;
        result
    }

    async fn pull_sync_locked(
        &self,
        integration: &GitIntegration,
        trigger: GitSyncTrigger,
    ) -> Result<PullSyncReport, String> {
        let run = self
            .repo
            .start_sync_run(integration.id, GitSyncDirection::Pull, trigger, None)
            .await
            .map_err(|e| format!("failed to start sync run: {e}"))?;

        let _ = self
            .repo
            .record_sync_status(integration.id, None, "running", None)
            .await;

        let res = self.execute_pull_sync(integration, run.id).await;

        match res {
            Ok(report) => {
                let total_changed = (report.rules_created
                    + report.rules_updated
                    + report.parsers_applied
                    + report.etch_recipes_applied
                    + report.playbooks_applied
                    + report.hunts_applied
                    + report.soar_packs_applied
                    + report.soar_flows_validated) as i32;
                let summary = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                let err_summary = (!report.errors.is_empty()).then(|| {
                    report.errors.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
                });
                let _ = self
                    .repo
                    .finish_sync_run(
                        run.id,
                        report.status,
                        Some(&report.commit_sha),
                        None,
                        None,
                        total_changed,
                        &summary,
                        err_summary.as_deref(),
                    )
                    .await;
                let _ = self
                    .repo
                    .record_sync_status(
                        integration.id,
                        Some(&report.commit_sha),
                        report.status.as_str(),
                        err_summary.as_deref(),
                    )
                    .await;
                Ok(report)
            }
            Err(err) => {
                let _ = self
                    .repo
                    .finish_sync_run(
                        run.id,
                        GitSyncRunStatus::Failed,
                        None,
                        None,
                        None,
                        0,
                        &json!({ "error": err }),
                        Some(&err),
                    )
                    .await;
                let _ = self
                    .repo
                    .record_sync_status(integration.id, None, "failed", Some(&err))
                    .await;
                Err(err)
            }
        }
    }

    async fn execute_pull_sync(
        &self,
        integration: &GitIntegration,
        run_id: Uuid,
    ) -> Result<PullSyncReport, String> {
        let envelope = self
            .repo
            .get_decrypted_credentials(integration.id)
            .await
            .map_err(|e| format!("failed to load credentials: {e}"))?;
        let token = self
            .creds
            .resolve_access_token(integration, envelope.as_ref())
            .await
            .map_err(|e| format!("failed to resolve GitHub access token: {e}"))?;
        let client = self.creds.client();

        let commit_sha = client
            .get_branch_sha(
                &token,
                &integration.owner,
                &integration.repo,
                &integration.base_branch,
            )
            .await
            .map_err(|e| format!("failed to resolve branch '{}': {e}", integration.base_branch))?
            .ok_or_else(|| {
                format!(
                    "branch '{}' not found in {}/{}",
                    integration.base_branch, integration.owner, integration.repo
                )
            })?;

        let tree = client
            .get_repo_tree(&token, &integration.owner, &integration.repo, &commit_sha)
            .await
            .map_err(|e| format!("failed to read repository tree: {e}"))?;

        let mut errors = Vec::new();

        // Check for optional root `nano.yaml` manifest and merge with DB overrides.
        let mut effective_paths = integration.manifest_path_overrides.clone();
        if let Some(manifest_entry) = tree.files.iter().find(|f| f.path == "nano.yaml") {
            if manifest_entry.size > MAX_BLOB_BYTES as u64 {
                errors.push(format!(
                    "nano.yaml: exceeds max file size of {MAX_BLOB_BYTES} bytes"
                ));
            } else {
                match client
                    .get_blob_utf8(
                        &token,
                        &integration.owner,
                        &integration.repo,
                        &manifest_entry.path,
                        &manifest_entry.sha,
                    )
                    .await
                {
                    Ok(yaml) => match NanoRepoManifest::parse_yaml(&yaml) {
                        Ok(parsed) => {
                            // DB-configured overrides take precedence over repo nano.yaml.
                            effective_paths =
                                parsed.paths.merged_with(&integration.manifest_path_overrides);
                        }
                        Err(e) => errors.push(e),
                    },
                    Err(e) => errors.push(format!("nano.yaml: {e}")),
                }
            }
        }

        // Partition tree files into Big 4 adapter buckets.
        let mut rule_blobs = Vec::new();
        let mut parser_blobs = Vec::new();
        let mut etch_blobs = Vec::new();
        let mut playbook_blobs = Vec::new();
        let mut hunt_blobs = Vec::new();
        let mut soar_pack_blobs = Vec::new();
        let mut soar_flow_blobs = Vec::new();

        for entry in &tree.files {
            match classify_artifact_path(&entry.path, &effective_paths) {
                Some(ArtifactBucket::Rule) => rule_blobs.push(entry),
                Some(ArtifactBucket::Parser) => parser_blobs.push(entry),
                Some(ArtifactBucket::Etch) => etch_blobs.push(entry),
                Some(ArtifactBucket::Playbook) => playbook_blobs.push(entry),
                Some(ArtifactBucket::Hunt) => hunt_blobs.push(entry),
                Some(ArtifactBucket::SoarPack) => soar_pack_blobs.push(entry),
                Some(ArtifactBucket::SoarFlow) => soar_flow_blobs.push(entry),
                None => {}
            }
        }

        let mut fetch_budget = BlobFetchBudget::default();
        let rule_files = fetch_blobs(
            client,
            &token,
            integration,
            &rule_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let parser_files = fetch_blobs(
            client,
            &token,
            integration,
            &parser_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let etch_files = fetch_blobs(
            client,
            &token,
            integration,
            &etch_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let playbook_files = fetch_blobs(
            client,
            &token,
            integration,
            &playbook_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let hunt_files = fetch_blobs(
            client,
            &token,
            integration,
            &hunt_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let soar_pack_files = fetch_blobs(
            client,
            &token,
            integration,
            &soar_pack_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;
        let soar_flow_files = fetch_blobs(
            client,
            &token,
            integration,
            &soar_flow_blobs,
            &mut fetch_budget,
            &mut errors,
        )
        .await;

        let rules_stats: RulesSyncStats =
            apply_git_rules(&self.pool, integration, &rule_files).await;
        let parsers_stats: ParsersEtchSyncStats =
            apply_git_parsers_and_etch(&self.pool, &self.tenant_id, &parser_files, &etch_files)
                .await;
        let pb_stats: PlaybooksHuntsSyncStats =
            apply_git_playbooks_and_hunts(&self.pool, &playbook_files, &hunt_files).await;
        let soar_stats: SoarSyncStats =
            apply_git_soar_artifacts(&self.pool, integration, &soar_pack_files, &soar_flow_files)
                .await;

        errors.extend(rules_stats.errors);
        errors.extend(parsers_stats.errors);
        errors.extend(pb_stats.errors);
        errors.extend(soar_stats.errors);
        errors.extend(soar_stats.egress_review_paths);

        let status = if errors.is_empty() {
            GitSyncRunStatus::Succeeded
        } else {
            GitSyncRunStatus::Partial
        };

        Ok(PullSyncReport {
            run_id,
            commit_sha,
            status,
            files_scanned: tree.files.len(),
            rejected_unsafe_paths: tree.rejected_paths,
            rules_created: rules_stats.created,
            rules_updated: rules_stats.updated,
            rules_unchanged: rules_stats.unchanged,
            rules_rejected: rules_stats.rejected,
            parsers_applied: parsers_stats.parsers_applied,
            etch_recipes_applied: parsers_stats.etch_recipes_applied,
            playbooks_applied: pb_stats.playbooks_applied,
            hunts_applied: pb_stats.hunts_applied,
            soar_packs_applied: soar_stats.packs_applied,
            soar_packs_requiring_egress_review: soar_stats.packs_requiring_egress_review,
            soar_flows_validated: soar_stats.flows_validated,
            errors,
            active_etch_updated: parsers_stats.active_etch_updated,
        })
    }

    /// Push a validated artifact change via `GitPrService` if an active integration exists.
    pub async fn push_if_connected(
        &self,
        req: &GitPrPushRequest,
    ) -> Result<Option<GitPrPushOutcome>, GitPrError> {
        match self.pr_service.push_for_active(req).await {
            Ok(outcome) => Ok(Some(outcome)),
            Err(GitPrError::NoActiveIntegration) => Ok(None),
            Err(err) => Err(err),
        }
    }
}

/// Enforces hard per-sync-run blob count (`MAX_SYNC_BLOBS`) and total byte
/// (`MAX_SYNC_TOTAL_BYTES`) ceilings to prevent repo-bomb OOM attacks.
#[derive(Debug, Default)]
pub struct BlobFetchBudget {
    pub blobs_fetched: usize,
    pub total_bytes: usize,
    pub cap_reported: bool,
}

impl BlobFetchBudget {
    pub fn check_pre_fetch(&mut self, path: &str, declared_size: u64) -> Result<(), String> {
        if declared_size > MAX_BLOB_BYTES as u64 {
            return Err(format!(
                "{path}: skipped because blob size ({declared_size} bytes) exceeds max {MAX_BLOB_BYTES} bytes"
            ));
        }
        if self.blobs_fetched >= MAX_SYNC_BLOBS {
            return Err(format!(
                "sync blob limit reached ({MAX_SYNC_BLOBS} files); remaining files skipped"
            ));
        }
        if self.total_bytes.saturating_add(declared_size as usize) > MAX_SYNC_TOTAL_BYTES {
            return Err(format!(
                "sync byte budget reached ({MAX_SYNC_TOTAL_BYTES} bytes); remaining files skipped"
            ));
        }
        Ok(())
    }

    pub fn record_fetched(&mut self, actual_bytes: usize) -> Result<(), String> {
        let next_bytes = self.total_bytes.saturating_add(actual_bytes);
        if next_bytes > MAX_SYNC_TOTAL_BYTES {
            return Err(format!(
                "sync byte budget exceeded ({MAX_SYNC_TOTAL_BYTES} bytes); remaining files skipped"
            ));
        }
        self.blobs_fetched += 1;
        self.total_bytes = next_bytes;
        Ok(())
    }
}

async fn fetch_blobs(
    client: &nanosiem_core::git_integration::GitHubClientV2,
    token: &str,
    integration: &GitIntegration,
    entries: &[&nanosiem_core::git_integration::RepoTreeFile],
    budget: &mut BlobFetchBudget,
    errors: &mut Vec<String>,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in entries {
        if let Err(msg) = budget.check_pre_fetch(&entry.path, entry.size) {
            if entry.size > MAX_BLOB_BYTES as u64 {
                errors.push(msg);
                continue;
            }
            if !budget.cap_reported {
                budget.cap_reported = true;
                errors.push(msg);
            }
            break;
        }
        match client
            .get_blob_utf8(
                token,
                &integration.owner,
                &integration.repo,
                &entry.path,
                &entry.sha,
            )
            .await
        {
            Ok(content) => match budget.record_fetched(content.len()) {
                Ok(()) => out.push((entry.path.clone(), content)),
                Err(msg) => {
                    if !budget.cap_reported {
                        budget.cap_reported = true;
                        errors.push(msg);
                    }
                    break;
                }
            },
            Err(e) => errors.push(format!("{}: failed to fetch blob: {e}", entry.path)),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactBucket {
    Rule,
    Parser,
    Etch,
    Playbook,
    Hunt,
    SoarPack,
    SoarFlow,
}

fn under_dir(path: &str, dir: &str) -> bool {
    let prefix = dir.trim_matches('/');
    !prefix.is_empty()
        && path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn has_ext(path: &str, exts: &[&str]) -> bool {
    let lower = path.to_ascii_lowercase();
    exts.iter().any(|ext| lower.ends_with(ext))
}

/// Classify a repository-relative path into its Big 4 SIEM artifact adapter bucket.
pub fn classify_artifact_path(path: &str, paths: &GitPathOverrides) -> Option<ArtifactBucket> {
    if under_dir(path, paths.rules_dir()) && has_ext(path, &[".yaml", ".yml", ".npl"]) {
        return Some(ArtifactBucket::Rule);
    }
    if under_dir(path, paths.parsers_dir()) && has_ext(path, &[".yaml", ".yml"]) {
        return Some(ArtifactBucket::Parser);
    }
    if under_dir(path, paths.etch_dir()) && has_ext(path, &[".yaml", ".yml"]) {
        return Some(ArtifactBucket::Etch);
    }
    if under_dir(path, paths.playbooks_dir()) && has_ext(path, &[".md"]) {
        return Some(ArtifactBucket::Playbook);
    }
    if under_dir(path, paths.hunts_dir()) && has_ext(path, &[".md"]) {
        return Some(ArtifactBucket::Hunt);
    }
    if under_dir(path, paths.soar_packs_dir()) && has_ext(path, &[".yaml", ".yml"]) {
        return Some(ArtifactBucket::SoarPack);
    }
    if under_dir(path, paths.soar_flows_dir()) && has_ext(path, &[".yaml", ".yml"]) {
        return Some(ArtifactBucket::SoarFlow);
    }
    None
}
