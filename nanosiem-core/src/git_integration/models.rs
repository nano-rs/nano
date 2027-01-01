// SPDX-License-Identifier: AGPL-3.0-or-later

//! Data models and policy engine for Unified Customer Git / GitHub SIEM
//! Integration (NAN-6442).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

/// Authentication mode for a customer Git integration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitAuthMode {
    /// Self-owned private GitHub App created via 1-click GitHub App Manifest conversion.
    GithubAppManifest,
    /// Official nano-managed GitHub App brokered via `NANO_GITHUB_APP_BROKER_URL`.
    GithubAppManaged,
    /// Fine-grained Personal Access Token fallback (zero inbound callback required).
    Pat,
}

impl GitAuthMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GithubAppManifest => "github_app_manifest",
            Self::GithubAppManaged => "github_app_managed",
            Self::Pat => "pat",
        }
    }
}

impl fmt::Display for GitAuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitAuthMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "github_app_manifest" => Ok(Self::GithubAppManifest),
            "github_app_managed" => Ok(Self::GithubAppManaged),
            "pat" => Ok(Self::Pat),
            other => Err(format!(
                "invalid auth_mode '{other}': expected github_app_manifest, github_app_managed, or pat"
            )),
        }
    }
}

/// Top-level Git sync & approval operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitSyncMode {
    /// Strict GitOps: every AI/operator change opens or updates a PR; nothing
    /// applies live until merged on GitHub.
    Strict,
    /// Autonomous + Rolling Sync-Back PR: non-breaking validated changes apply
    /// live AND append a sync-back commit to the single open rolling PR per
    /// domain. Hard safety boundaries still require human PR review.
    Auto,
}

impl GitSyncMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Auto => "auto",
        }
    }
}

impl Default for GitSyncMode {
    fn default() -> Self {
        Self::Strict
    }
}

impl fmt::Display for GitSyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitSyncMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "strict" => Ok(Self::Strict),
            "auto" => Ok(Self::Auto),
            other => Err(format!("invalid sync_mode '{other}': expected strict or auto")),
        }
    }
}

/// Artifact domains supported by rolling batched PRs (`git_rolling_prs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitArtifactDomain {
    Rules,
    Parsers,
    Etch,
    Playbooks,
    Hunts,
    Soar,
}

impl GitArtifactDomain {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Parsers => "parsers",
            Self::Etch => "etch",
            Self::Playbooks => "playbooks",
            Self::Hunts => "hunts",
            Self::Soar => "soar",
        }
    }

    /// Deterministic rolling branch name enforcing at most ONE open rolling PR
    /// per domain (Anti-PR-Spam control).
    pub fn rolling_branch_name(self) -> String {
        format!("nano/sync/{}", self.as_str())
    }

    pub const fn default_repo_dir(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::Parsers => "parsers",
            Self::Etch => "etch",
            Self::Playbooks => "playbooks",
            Self::Hunts => "hunts",
            Self::Soar => "soar",
        }
    }

    pub const ALL: &'static [Self] = &[
        Self::Rules,
        Self::Parsers,
        Self::Etch,
        Self::Playbooks,
        Self::Hunts,
        Self::Soar,
    ];
}

impl fmt::Display for GitArtifactDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GitArtifactDomain {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "rules" => Ok(Self::Rules),
            "parsers" => Ok(Self::Parsers),
            "etch" => Ok(Self::Etch),
            "playbooks" => Ok(Self::Playbooks),
            "hunts" => Ok(Self::Hunts),
            "soar" => Ok(Self::Soar),
            other => Err(format!("invalid domain '{other}'")),
        }
    }
}

/// Direction of a sync run recorded in `git_sync_runs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitSyncDirection {
    Pull,
    Push,
}

impl GitSyncDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pull => "pull",
            Self::Push => "push",
        }
    }
}

impl FromStr for GitSyncDirection {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pull" => Ok(Self::Pull),
            "push" => Ok(Self::Push),
            other => Err(format!("invalid direction '{other}'")),
        }
    }
}

/// Trigger that initiated a sync run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitSyncTrigger {
    Webhook,
    Poll,
    Manual,
    Tuner,
    Etch,
    HuntGraduate,
}

impl GitSyncTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webhook => "webhook",
            Self::Poll => "poll",
            Self::Manual => "manual",
            Self::Tuner => "tuner",
            Self::Etch => "etch",
            Self::HuntGraduate => "hunt_graduate",
        }
    }
}

impl FromStr for GitSyncTrigger {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "webhook" => Ok(Self::Webhook),
            "poll" => Ok(Self::Poll),
            "manual" => Ok(Self::Manual),
            "tuner" => Ok(Self::Tuner),
            "etch" => Ok(Self::Etch),
            "hunt_graduate" => Ok(Self::HuntGraduate),
            other => Err(format!("invalid trigger '{other}'")),
        }
    }
}

/// Status of a sync run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitSyncRunStatus {
    #[default]
    Running,
    Succeeded,
    Partial,
    Failed,
    Skipped,
}

impl GitSyncRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

impl FromStr for GitSyncRunStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "partial" => Ok(Self::Partial),
            "failed" => Ok(Self::Failed),
            "skipped" => Ok(Self::Skipped),
            other => Err(format!("invalid sync run status '{other}'")),
        }
    }
}

/// Lifecycle state of a tracked rolling PR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum GitRollingPrState {
    Open,
    Merged,
    Closed,
}

impl GitRollingPrState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Merged => "merged",
            Self::Closed => "closed",
        }
    }
}

impl FromStr for GitRollingPrState {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "open" => Ok(Self::Open),
            "merged" => Ok(Self::Merged),
            "closed" => Ok(Self::Closed),
            other => Err(format!("invalid rolling PR state '{other}'")),
        }
    }
}

/// Path overrides mapping logical artifact roots to repository-relative directories.
/// Accepts overrides either from `git_integrations.manifest_path_overrides` or
/// an optional root `nano.yaml` manifest in the repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitPathOverrides {
    #[serde(default)]
    pub rules: Option<String>,
    #[serde(default)]
    pub parsers: Option<String>,
    #[serde(default)]
    pub etch: Option<String>,
    #[serde(default)]
    pub playbooks: Option<String>,
    #[serde(default)]
    pub hunts: Option<String>,
    #[serde(default)]
    pub soar_flows: Option<String>,
    #[serde(default)]
    pub soar_packs: Option<String>,
}

impl GitPathOverrides {
    pub fn rules_dir(&self) -> &str {
        self.rules.as_deref().unwrap_or("rules")
    }

    pub fn parsers_dir(&self) -> &str {
        self.parsers.as_deref().unwrap_or("parsers")
    }

    pub fn etch_dir(&self) -> &str {
        self.etch.as_deref().unwrap_or("etch")
    }

    pub fn playbooks_dir(&self) -> &str {
        self.playbooks.as_deref().unwrap_or("playbooks")
    }

    pub fn hunts_dir(&self) -> &str {
        self.hunts.as_deref().unwrap_or("hunts")
    }

    pub fn soar_flows_dir(&self) -> &str {
        self.soar_flows.as_deref().unwrap_or("soar/flows")
    }

    pub fn soar_packs_dir(&self) -> &str {
        self.soar_packs.as_deref().unwrap_or("soar/packs")
    }

    /// Merge `other` on top of `self` (non-`None` entries in `other` win).
    pub fn merged_with(&self, other: &Self) -> Self {
        Self {
            rules: other.rules.clone().or_else(|| self.rules.clone()),
            parsers: other.parsers.clone().or_else(|| self.parsers.clone()),
            etch: other.etch.clone().or_else(|| self.etch.clone()),
            playbooks: other.playbooks.clone().or_else(|| self.playbooks.clone()),
            hunts: other.hunts.clone().or_else(|| self.hunts.clone()),
            soar_flows: other.soar_flows.clone().or_else(|| self.soar_flows.clone()),
            soar_packs: other.soar_packs.clone().or_else(|| self.soar_packs.clone()),
        }
    }

    /// Validate all configured path prefixes against `safe_repo_path`.
    pub fn validate(&self) -> Result<(), super::security::GitSecurityError> {
        for maybe_dir in [
            self.rules.as_deref(),
            self.parsers.as_deref(),
            self.etch.as_deref(),
            self.playbooks.as_deref(),
            self.hunts.as_deref(),
            self.soar_flows.as_deref(),
            self.soar_packs.as_deref(),
        ] {
            if let Some(dir) = maybe_dir {
                super::security::safe_repo_path(dir)?;
            }
        }
        Ok(())
    }
}

/// Optional root `nano.yaml` repository manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NanoRepoManifest {
    #[serde(default)]
    pub paths: GitPathOverrides,
    #[serde(default)]
    pub extra: BTreeMap<String, Value>,
}

impl NanoRepoManifest {
    pub fn parse_yaml(yaml: &str) -> Result<Self, String> {
        let parsed: Self = crate::yaml_budget::from_str(yaml)
            .map_err(|e| format!("invalid nano.yaml manifest: {e}"))?;
        parsed
            .paths
            .validate()
            .map_err(|e| format!("unsafe path override in nano.yaml: {e}"))?;
        Ok(parsed)
    }
}

/// Secret-free API view of a customer Git integration (`git_integrations`).
///
/// Encrypted credential envelopes (`encrypted_credentials`,
/// `encrypted_webhook_secret`) are NEVER present on this struct and NEVER
/// serialized in API responses.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitIntegration {
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
    pub owner: String,
    pub repo: String,
    pub base_branch: String,
    pub auth_mode: GitAuthMode,
    pub sync_mode: GitSyncMode,
    pub enabled: bool,
    pub auto_activate_new_rules: bool,
    pub manifest_path_overrides: GitPathOverrides,
    pub has_credentials: bool,
    pub has_webhook_secret: bool,
    pub github_app_id: Option<i64>,
    pub github_installation_id: Option<i64>,
    pub last_synced_sha: Option<String>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub last_sync_status: Option<String>,
    pub last_sync_error: Option<String>,
    #[schema(value_type = Option<String>)]
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl GitIntegration {
    pub fn repo_html_url(&self) -> String {
        format!("https://github.com/{}/{}", self.owner, self.repo)
    }
}

/// Parameters for creating a new `git_integrations` row.
#[derive(Debug, Clone)]
pub struct NewGitIntegration {
    pub name: String,
    pub owner: String,
    pub repo: String,
    pub base_branch: String,
    pub auth_mode: GitAuthMode,
    pub sync_mode: GitSyncMode,
    pub enabled: bool,
    pub auto_activate_new_rules: bool,
    pub manifest_path_overrides: GitPathOverrides,
    pub credentials: Option<super::credentials::GitCredentialEnvelope>,
    pub github_app_id: Option<i64>,
    pub github_installation_id: Option<i64>,
    pub webhook_secret: Option<String>,
}

/// Partial update parameters for a `git_integrations` row.
#[derive(Debug, Clone, Default)]
pub struct UpdateGitIntegration {
    pub name: Option<String>,
    pub owner: Option<String>,
    pub repo: Option<String>,
    pub base_branch: Option<String>,
    pub auth_mode: Option<GitAuthMode>,
    pub sync_mode: Option<GitSyncMode>,
    pub enabled: Option<bool>,
    pub auto_activate_new_rules: Option<bool>,
    pub manifest_path_overrides: Option<GitPathOverrides>,
    pub credentials: Option<super::credentials::GitCredentialEnvelope>,
    /// When true, replaces `encrypted_credentials` even if `credentials` is `None`
    /// (used when switching `auth_mode` so stale credentials from a previous mode
    /// can never persist).
    pub clear_credentials: bool,
    pub github_app_id: Option<Option<i64>>,
    pub github_installation_id: Option<Option<i64>>,
    pub webhook_secret: Option<String>,
}

/// A tracked rolling batched PR row (`git_rolling_prs`).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitRollingPr {
    #[schema(value_type = String)]
    pub id: Uuid,
    #[schema(value_type = String)]
    pub integration_id: Uuid,
    pub domain: GitArtifactDomain,
    pub branch_name: String,
    pub pr_number: i64,
    pub pr_url: String,
    pub head_sha: String,
    pub state: GitRollingPrState,
    pub change_count: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Audit record of one pull or push sync run (`git_sync_runs`).
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitSyncRun {
    #[schema(value_type = String)]
    pub id: Uuid,
    #[schema(value_type = String)]
    pub integration_id: Uuid,
    pub direction: GitSyncDirection,
    pub trigger: GitSyncTrigger,
    pub commit_sha: Option<String>,
    pub pr_number: Option<i64>,
    pub pr_url: Option<String>,
    pub domain: Option<GitArtifactDomain>,
    pub files_changed: i32,
    pub status: GitSyncRunStatus,
    pub summary_json: Value,
    pub error: Option<String>,
    pub started_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

/// Single file mutation inside a multi-file atomic Git commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitFileChange {
    pub path: String,
    pub content: String,
}

/// Hard safety boundaries that ALWAYS require human PR review, even when the
/// integration is configured in `sync_mode = auto`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SafetyBoundaryKind {
    /// `nano/etch` parser repair has breaking downstream `etch_impact`.
    BreakingEtchImpact,
    /// Detection rule is marked `auto_tuning_critical` or Tier-0.
    AutoTuningCriticalRule,
    /// Custom WASM collector or enrichment introduces new `allowed_domains`.
    NewWasmAllowedDomains,
    /// Custom SOAR ActionPack introduces new `egress_hosts`.
    NewSoarEgressHosts,
    /// Attempting to enable a threat hunt (hunts require explicit UI enablement).
    EnablingHunt,
}

impl SafetyBoundaryKind {
    pub const fn description(self) -> &'static str {
        match self {
            Self::BreakingEtchImpact => "breaking nano/etch downstream impact requires PR review",
            Self::AutoTuningCriticalRule => {
                "auto_tuning_critical / Tier-0 detection rule requires PR review"
            }
            Self::NewWasmAllowedDomains => {
                "new WASM allowed_domains egress surface requires PR review"
            }
            Self::NewSoarEgressHosts => {
                "new SOAR action pack egress_hosts surface requires PR review"
            }
            Self::EnablingHunt => "enabling a threat hunt is forbidden from Git and requires UI review",
        }
    }
}

/// Eligibility classification enforcing Anti-PR-Spam controls and hard safety boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeEligibility {
    /// Runtime-only state (baseline sketches, Tier-0/Decision AI deflections,
    /// ephemeral suppressions) MUST NEVER open GitHub PRs.
    RuntimeOnly { reason: String },
    /// Change did not cross the durable graduation threshold.
    BelowGraduationThreshold { reason: String },
    /// Durable, high-signal change eligible for Git sync.
    Eligible {
        safety_boundaries: Vec<SafetyBoundaryKind>,
    },
}

/// Action chosen by [`evaluate_sync_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncPolicyDecision {
    /// Stay strictly in Postgres / `nano/spool`; never open or update a PR.
    SkipRuntimeOnly { reason: String },
    /// Wait until graduation threshold is met.
    SkipBelowThreshold { reason: String },
    /// Open or update the rolling PR and DO NOT apply live until merged.
    RequireHumanPrReview {
        apply_live: bool,
        reasons: Vec<String>,
    },
    /// Apply live immediately AND append a sync-back commit to the single open
    /// rolling PR for this domain.
    ApplyLiveAndSyncBackRollingPr { apply_live: bool },
}

/// Evaluate `strict` vs `auto` sync policy with Anti-PR-Spam and hard safety boundaries.
pub fn evaluate_sync_policy(
    sync_mode: GitSyncMode,
    eligibility: &ChangeEligibility,
) -> SyncPolicyDecision {
    match eligibility {
        ChangeEligibility::RuntimeOnly { reason } => SyncPolicyDecision::SkipRuntimeOnly {
            reason: reason.clone(),
        },
        ChangeEligibility::BelowGraduationThreshold { reason } => {
            SyncPolicyDecision::SkipBelowThreshold {
                reason: reason.clone(),
            }
        }
        ChangeEligibility::Eligible { safety_boundaries } => {
            if !safety_boundaries.is_empty() {
                return SyncPolicyDecision::RequireHumanPrReview {
                    apply_live: false,
                    reasons: safety_boundaries
                        .iter()
                        .map(|b| b.description().to_string())
                        .collect(),
                };
            }
            match sync_mode {
                GitSyncMode::Strict => SyncPolicyDecision::RequireHumanPrReview {
                    apply_live: false,
                    reasons: vec!["integration sync_mode is strict".to_string()],
                },
                GitSyncMode::Auto => {
                    SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true }
                }
            }
        }
    }
}
