// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unified Customer Git / GitHub SIEM Integration (NAN-6442, v2.7.8 Phase 1).
//!
//! Strictly separate from first-party signed content channels
//! (`content_bundle` / `*_repositories` / `NAN-4947/4955`).

pub mod credentials;
pub mod github_client_v2;
pub mod models;
pub mod pr_service;
pub mod repository;
pub mod security;

#[cfg(test)]
mod tests;

pub use credentials::{
    build_github_app_manifest, mint_github_app_jwt, validate_github_app_rsa_pem,
    GitCredentialEnvelope, GitCredentialError, GitCredentialProvider, GitHubAppHookAttributes,
    GitHubAppManifest, GitHubAppPermissions, ENV_GITHUB_APP_BROKER_TOKEN,
    ENV_GITHUB_APP_BROKER_URL,
};
pub use github_client_v2::{
    GitHubClientV2, GitHubV2Error, GitRepoAccess, InstallationAccessToken,
    ManifestConversionResult, RemotePullRequest, RepoTreeFile, RepoTreeListing, GITHUB_API_BASE,
    MAX_BLOB_BYTES, MAX_LARGE_JSON_RESPONSE_BYTES, MAX_STANDARD_JSON_RESPONSE_BYTES,
    MAX_SYNC_BLOBS, MAX_SYNC_TOTAL_BYTES, MAX_TREE_ENTRIES,
};
pub use models::{
    evaluate_sync_policy, ChangeEligibility, GitArtifactDomain, GitAuthMode, GitFileChange,
    GitIntegration, GitPathOverrides, GitRollingPr, GitRollingPrState, GitSyncDirection,
    GitSyncMode, GitSyncRun, GitSyncRunStatus, GitSyncTrigger, NanoRepoManifest,
    NewGitIntegration, SafetyBoundaryKind, SyncPolicyDecision, UpdateGitIntegration,
};
pub use pr_service::{
    append_rolling_pr_bullet, build_initial_rolling_pr_body, default_rolling_pr_title, GitPrError,
    GitPrPushOutcome, GitPrPushRequest, GitPrService,
};
pub use repository::{
    acquire_advisory_lock_with_timeout, advisory_lock_key, try_acquire_advisory_lock,
    AdvisoryLockGuard, GitIntegrationRepoError, GitIntegrationRepository,
};
pub use security::{
    ensure_git_egress_allowed, ensure_head_not_base, generate_manifest_state_token,
    is_allowed_webhook_event, is_valid_github_app_slug, reject_symlink_mode, safe_repo_path,
    scan_outbound_secrets, sha256_hex, validate_gh_owner, validate_gh_repo, validate_git_ref,
    verify_github_webhook_signature, GitSecurityError, ALLOWED_WEBHOOK_EVENTS,
    MAX_WEBHOOK_BODY_BYTES,
};
