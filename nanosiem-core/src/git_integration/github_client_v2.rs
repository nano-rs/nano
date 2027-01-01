// SPDX-License-Identifier: AGPL-3.0-or-later

//! Hardened GitHub REST & Git Data API v2 client for customer SIEM repositories (NAN-6442).
//!
//! Security invariants inherited from `detection_code_target::github_write`:
//! - Fixed pinned host `https://api.github.com` (fail-closed on arbitrary hosts).
//! - `reqwest::redirect::Policy::none()` — never follow 302 redirects with auth headers.
//! - Air-gap guard (`ensure_git_egress_allowed`), `egress_proxy::require_env_proxy`,
//!   and `SsrfValidator::validate_with_dns` on EVERY outbound request.
//! - `safe_repo_path` + `reject_symlink_mode` on every tree entry and write path.
//! - `ensure_head_not_base` (NEVER direct push to `base_branch`).
//! - Deterministic outbound secret scanner (`scan_outbound_secrets`) BEFORE any
//!   commit/PR network I/O.

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;

use super::models::GitFileChange;
use super::security::{
    ensure_git_egress_allowed, ensure_head_not_base, reject_symlink_mode, safe_repo_path,
    scan_outbound_secrets, validate_gh_owner, validate_gh_repo, validate_git_ref, GitSecurityError,
};
use crate::inputlookup::{SsrfConfig, SsrfValidator};

/// Pinned GitHub REST API origin (fail-closed on arbitrary hosts).
pub const GITHUB_API_BASE: &str = "https://api.github.com";
const GITHUB_API_VERSION: &str = "2022-11-28";

/// Hard upper bounds on pulled trees, individual files, and HTTP responses (DoS / OOM protection).
pub const MAX_TREE_ENTRIES: usize = 2_000;
pub const MAX_BLOB_BYTES: usize = 2 * 1024 * 1024;
/// Maximum HTTP response bytes for large GitHub API payloads (recursive trees & base64 blobs).
pub const MAX_LARGE_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP response bytes for standard GitHub API JSON responses (PRs, refs, metadata).
pub const MAX_STANDARD_JSON_RESPONSE_BYTES: usize = 512 * 1024;
/// Maximum total decoded bytes fetched across all blobs in a single pull sync run (32 MiB).
pub const MAX_SYNC_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of blobs fetched in a single pull sync run.
pub const MAX_SYNC_BLOBS: usize = 500;

const GITHUB_ACCEPT_JSON: &str = "application/vnd.github+json";
const GITHUB_ACCEPT_RAW: &str = "application/vnd.github.raw";

#[derive(Debug, Error)]
pub enum GitHubV2Error {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("GitHub API error ({status}): {message}")]
    Api { status: u16, message: String },

    #[error("egress endpoint blocked: {0}")]
    BlockedEndpoint(String),

    #[error("invalid GitHub URL: {0}")]
    InvalidUrl(String),

    #[error("repository file '{path}' exceeds max size of {max_bytes} bytes")]
    FileTooLarge { path: String, max_bytes: usize },

    #[error("HTTP response exceeded hard cap of {max_bytes} bytes")]
    ResponseTooLarge { max_bytes: usize },

    #[error("repository file '{path}' is not valid UTF-8")]
    InvalidUtf8 { path: String },

    #[error(transparent)]
    Security(#[from] GitSecurityError),
}

/// Stream a `reqwest::Response` into memory up to `max_bytes`, failing closed
/// with `GitHubV2Error::ResponseTooLarge` before allocating unbounded memory.
pub(crate) async fn read_capped_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, GitHubV2Error> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(GitHubV2Error::ResponseTooLarge { max_bytes });
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(GitHubV2Error::ResponseTooLarge { max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Connectivity probe result returned by `check_access`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitRepoAccess {
    pub can_read: bool,
    pub can_write: bool,
    pub default_branch: Option<String>,
    pub private: bool,
}

/// Result of `POST /app-manifests/{code}/conversions`.
#[derive(Clone, Deserialize)]
pub struct ManifestConversionResult {
    pub id: i64,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    pub pem: String,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub html_url: Option<String>,
}

impl std::fmt::Debug for ManifestConversionResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestConversionResult")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .field("name", &self.name)
            .field("pem", &"[redacted]")
            .field("webhook_secret", &"[redacted]")
            .field("html_url", &self.html_url)
            .finish()
    }
}

/// Result of `POST /app/installations/{installation_id}/access_tokens`.
#[derive(Clone)]
pub struct InstallationAccessToken {
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for InstallationAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallationAccessToken")
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// One validated file entry returned by `get_repo_tree`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoTreeFile {
    pub path: String,
    pub sha: String,
    pub size: u64,
}

/// Result of `get_repo_tree` including any rejected/skipped unsafe entries.
#[derive(Debug, Clone, Default)]
pub struct RepoTreeListing {
    pub files: Vec<RepoTreeFile>,
    pub rejected_paths: Vec<String>,
    pub truncated: bool,
}

/// Remote Pull Request metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemotePullRequest {
    pub number: i64,
    pub html_url: String,
    pub state: String,
    pub head_sha: String,
    pub body: String,
}

#[derive(Debug, Deserialize)]
struct InstallationTokenResponse {
    token: String,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
struct RepoPermissions {
    #[serde(default)]
    pull: bool,
    #[serde(default)]
    push: bool,
}

#[derive(Debug, Deserialize)]
struct RepoResponse {
    #[serde(default)]
    permissions: Option<RepoPermissions>,
    #[serde(default)]
    default_branch: Option<String>,
    #[serde(default)]
    private: bool,
}

#[derive(Debug, Deserialize)]
struct RefObject {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct RefResponse {
    object: RefObject,
}

#[derive(Debug, Deserialize)]
struct GitCommitObject {
    sha: String,
    tree: RefObject,
}

#[derive(Debug, Deserialize)]
struct TreeEntryRaw {
    path: String,
    mode: String,
    #[serde(rename = "type")]
    kind: String,
    sha: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct TreeResponse {
    #[serde(default)]
    tree: Vec<TreeEntryRaw>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Debug, Deserialize)]
struct BlobResponse {
    content: String,
    encoding: String,
    #[serde(default)]
    size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct CreatedShaResponse {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct PullHead {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct PullResponse {
    number: i64,
    html_url: String,
    #[serde(default = "default_open")]
    state: String,
    #[serde(default)]
    merged_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    head: PullHead,
}

fn default_open() -> String {
    "open".to_string()
}

/// Hardened GitHub REST & Git Data API v2 client.
#[derive(Clone)]
pub struct GitHubClientV2 {
    http: reqwest::Client,
    api_base: String,
    airgap: bool,
    #[cfg(test)]
    skip_ssrf_for_mock: bool,
}

impl GitHubClientV2 {
    pub fn new(airgap: bool) -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("nano-siem")
            // Defense-in-depth: never follow 302 redirects carrying bearer tokens.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Failed to construct GitHubClientV2 HTTP client");
        Self {
            http,
            api_base: GITHUB_API_BASE.to_string(),
            airgap,
            #[cfg(test)]
            skip_ssrf_for_mock: false,
        }
    }

    /// Test-only constructor pointing at a local `wiremock` server.
    #[cfg(test)]
    pub(crate) fn for_mock_server(base_url: impl Into<String>, airgap: bool) -> Self {
        let mut client = Self::new(airgap);
        client.api_base = base_url.into().trim_end_matches('/').to_string();
        client.skip_ssrf_for_mock = true;
        client
    }

    /// Verify pinned `https://api.github.com` host (in production), air-gap mode,
    /// `NANO_EGRESS_PROXY_REQUIRED`, and DNS-resolving SSRF checks before egress.
    async fn validate_egress(&self) -> Result<(), GitHubV2Error> {
        ensure_git_egress_allowed(self.airgap || crate::ai_provider::airgap_mode_enabled())?;

        #[cfg(not(test))]
        if self.api_base != GITHUB_API_BASE {
            return Err(GitHubV2Error::BlockedEndpoint(format!(
                "arbitrary GitHub API host '{}' is rejected (pinned to {GITHUB_API_BASE})",
                self.api_base
            )));
        }
        #[cfg(test)]
        if !self.skip_ssrf_for_mock && self.api_base != GITHUB_API_BASE {
            return Err(GitHubV2Error::BlockedEndpoint(format!(
                "arbitrary GitHub API host '{}' is rejected (pinned to {GITHUB_API_BASE})",
                self.api_base
            )));
        }

        crate::egress_proxy::require_env_proxy(&self.api_base)
            .map_err(|e| GitHubV2Error::BlockedEndpoint(e.to_string()))?;

        #[cfg(test)]
        let run_ssrf = !self.skip_ssrf_for_mock;
        #[cfg(not(test))]
        let run_ssrf = true;
        if run_ssrf {
            SsrfValidator::new(SsrfConfig::default())
                .validate_with_dns(&self.api_base)
                .await
                .map_err(|e| GitHubV2Error::BlockedEndpoint(e.to_string()))?;
        }
        Ok(())
    }

    fn with_headers(
        &self,
        rb: reqwest::RequestBuilder,
        bearer: Option<&str>,
        accept: &str,
    ) -> Result<reqwest::RequestBuilder, GitHubV2Error> {
        ensure_git_egress_allowed(self.airgap || crate::ai_provider::airgap_mode_enabled())?;
        crate::egress_proxy::require_env_proxy(&self.api_base)
            .map_err(|e| GitHubV2Error::BlockedEndpoint(e.to_string()))?;
        let rb = rb
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
        Ok(match bearer {
            Some(tok) => rb.header("Authorization", format!("Bearer {tok}")),
            None => rb,
        })
    }

    async fn parse_json_capped<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<T, GitHubV2Error> {
        let status = resp.status();
        let bytes = read_capped_body(resp, max_bytes).await?;
        let text = String::from_utf8_lossy(&bytes);
        if !status.is_success() {
            let message = serde_json::from_str::<serde_json::Value>(&text)
                .ok()
                .and_then(|v| v.get("message").and_then(|m| m.as_str()).map(String::from))
                .unwrap_or_else(|| text.chars().take(300).collect());
            return Err(GitHubV2Error::Api {
                status: status.as_u16(),
                message,
            });
        }
        serde_json::from_str::<T>(&text).map_err(|e| GitHubV2Error::Api {
            status: status.as_u16(),
            message: format!("failed to parse GitHub API JSON: {e}"),
        })
    }

    async fn parse_json<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
    ) -> Result<T, GitHubV2Error> {
        Self::parse_json_capped(resp, MAX_STANDARD_JSON_RESPONSE_BYTES).await
    }

    /// Exchange a one-time GitHub App Manifest `code` via
    /// `POST /app-manifests/{code}/conversions`.
    ///
    /// Never echoes the one-time `code` in error messages or transport logs.
    pub async fn exchange_manifest_code(
        &self,
        code: &str,
    ) -> Result<ManifestConversionResult, GitHubV2Error> {
        let trimmed = code.trim();
        if trimmed.is_empty()
            || trimmed.len() > 128
            || !trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        {
            return Err(GitHubV2Error::InvalidUrl(
                "invalid GitHub App manifest conversion code".to_string(),
            ));
        }
        self.validate_egress().await?;
        let url = format!("{}/app-manifests/{trimmed}/conversions", self.api_base);
        let resp = self
            .with_headers(self.http.post(&url), None, GITHUB_ACCEPT_JSON)?
            .send()
            .await
            .map_err(|e| GitHubV2Error::Api {
                status: e.status().map(|s| s.as_u16()).unwrap_or(502),
                message: "GitHub App manifest conversion transport failed".to_string(),
            })?;
        Self::parse_json(resp).await.map_err(|e| match e {
            GitHubV2Error::Api { status, message } => GitHubV2Error::Api {
                status,
                message: message.replace(trimmed, "[redacted]"),
            },
            GitHubV2Error::Http(err) => GitHubV2Error::Api {
                status: err.status().map(|s| s.as_u16()).unwrap_or(502),
                message: "GitHub App manifest conversion response read failed".to_string(),
            },
            other => other,
        })
    }

    /// Mint a 1h installation access token using an RS256 GitHub App JWT.
    pub async fn mint_installation_token(
        &self,
        app_jwt: &str,
        installation_id: i64,
    ) -> Result<InstallationAccessToken, GitHubV2Error> {
        if installation_id <= 0 {
            return Err(GitHubV2Error::InvalidUrl(
                "installation_id must be positive".to_string(),
            ));
        }
        self.validate_egress().await?;
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api_base
        );
        let resp = self
            .with_headers(self.http.post(&url), Some(app_jwt), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let parsed: InstallationTokenResponse = Self::parse_json(resp).await?;
        let expires_at = parsed
            .expires_at
            .unwrap_or_else(|| Utc::now() + Duration::minutes(55));
        Ok(InstallationAccessToken {
            token: parsed.token,
            expires_at,
        })
    }

    /// Probe repository read/write access and default branch.
    pub async fn check_access(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
    ) -> Result<GitRepoAccess, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        self.validate_egress().await?;
        let url = format!("{}/repos/{owner}/{repo}", self.api_base);
        let resp = self
            .with_headers(self.http.get(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let info: RepoResponse = Self::parse_json(resp).await?;
        let (can_read, can_write) = match info.permissions {
            Some(p) => (p.pull, p.push),
            None => (true, false),
        };
        Ok(GitRepoAccess {
            can_read,
            can_write,
            default_branch: info.default_branch,
            private: info.private,
        })
    }

    /// Resolve the tip commit SHA of a branch, or `None` if the branch does not exist.
    pub async fn get_branch_sha(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Option<String>, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        validate_git_ref(branch)?;
        self.validate_egress().await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/git/ref/heads/{branch}",
            self.api_base
        );
        let resp = self
            .with_headers(self.http.get(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let parsed: RefResponse = Self::parse_json(resp).await?;
        Ok(Some(parsed.object.sha))
    }

    /// Fetch the recursive repository tree at `commit_sha`, filtering out symlinks,
    /// gitlinks, and unsafe paths (dot-prefixed segments, `..`, etc.).
    pub async fn get_repo_tree(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        commit_sha: &str,
    ) -> Result<RepoTreeListing, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        validate_git_sha(commit_sha)?;
        self.validate_egress().await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/git/trees/{commit_sha}?recursive=1",
            self.api_base
        );
        let resp = self
            .with_headers(self.http.get(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let raw: TreeResponse =
            Self::parse_json_capped(resp, MAX_LARGE_JSON_RESPONSE_BYTES).await?;

        let mut listing = RepoTreeListing {
            files: Vec::new(),
            rejected_paths: Vec::new(),
            truncated: raw.truncated,
        };

        for entry in raw.tree.into_iter().take(MAX_TREE_ENTRIES) {
            if reject_symlink_mode(&entry.path, &entry.mode).is_err() {
                listing.rejected_paths.push(entry.path);
                continue;
            }
            if entry.kind != "blob" {
                continue;
            }
            if safe_repo_path(&entry.path).is_err() {
                listing.rejected_paths.push(entry.path);
                continue;
            }
            listing.files.push(RepoTreeFile {
                path: entry.path,
                sha: entry.sha,
                size: entry.size.unwrap_or(0),
            });
        }
        Ok(listing)
    }

    /// Fetch a Git blob as UTF-8 text, enforcing `MAX_BLOB_BYTES` and streaming response cap.
    pub async fn get_blob_utf8(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        path: &str,
        blob_sha: &str,
    ) -> Result<String, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        safe_repo_path(path)?;
        validate_git_sha(blob_sha)?;
        self.validate_egress().await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/git/blobs/{blob_sha}",
            self.api_base
        );
        let resp = self
            .with_headers(self.http.get(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let blob: BlobResponse =
            Self::parse_json_capped(resp, MAX_LARGE_JSON_RESPONSE_BYTES).await?;
        if blob.size.unwrap_or(0) as usize > MAX_BLOB_BYTES {
            return Err(GitHubV2Error::FileTooLarge {
                path: path.to_string(),
                max_bytes: MAX_BLOB_BYTES,
            });
        }
        let bytes = if blob.encoding == "base64" {
            let cleaned: String = blob
                .content
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .map_err(|_| GitHubV2Error::InvalidUtf8 {
                    path: path.to_string(),
                })?
        } else {
            blob.content.into_bytes()
        };
        if bytes.len() > MAX_BLOB_BYTES {
            return Err(GitHubV2Error::FileTooLarge {
                path: path.to_string(),
                max_bytes: MAX_BLOB_BYTES,
            });
        }
        String::from_utf8(bytes).map_err(|_| GitHubV2Error::InvalidUtf8 {
            path: path.to_string(),
        })
    }

    /// Fetch a single raw file at `git_ref`, returning `None` on 404.
    pub async fn get_file_at_ref(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
    ) -> Result<Option<String>, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        safe_repo_path(path)?;
        validate_git_ref(git_ref)?;
        self.validate_egress().await?;
        let url = reqwest::Url::parse_with_params(
            &format!("{}/repos/{owner}/{repo}/contents/{path}", self.api_base),
            &[("ref", git_ref)],
        )
        .map_err(|e| GitHubV2Error::InvalidUrl(e.to_string()))?;
        let resp = self
            .with_headers(self.http.get(url), Some(token), GITHUB_ACCEPT_RAW)?
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let status = resp.status();
        let bytes = read_capped_body(resp, MAX_BLOB_BYTES)
            .await
            .map_err(|err| match err {
                GitHubV2Error::ResponseTooLarge { max_bytes } => GitHubV2Error::FileTooLarge {
                    path: path.to_string(),
                    max_bytes,
                },
                other => other,
            })?;
        if !status.is_success() {
            let text = String::from_utf8_lossy(&bytes);
            return Err(GitHubV2Error::Api {
                status: status.as_u16(),
                message: text.chars().take(300).collect(),
            });
        }
        let text = String::from_utf8(bytes).map_err(|_| GitHubV2Error::InvalidUtf8 {
            path: path.to_string(),
        })?;
        Ok(Some(text))
    }

    /// Atomically commit one or more files onto `head_branch` (creating
    /// `head_branch` from `base_branch` if absent) using the GitHub Git Data API.
    ///
    /// Security checks execute BEFORE any outbound HTTP request:
    /// 1. `head_branch != base_branch` (never direct push to `main`).
    /// 2. Every file path passes `safe_repo_path`.
    /// 3. Every file payload and the commit message pass `scan_outbound_secrets`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_multi_file_commit(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        files: &[GitFileChange],
        commit_message: &str,
    ) -> Result<String, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        ensure_head_not_base(head_branch, base_branch)?;
        if files.is_empty() {
            return Err(GitHubV2Error::InvalidUrl(
                "multi-file commit requires at least one file".to_string(),
            ));
        }

        // Fail closed BEFORE any network I/O.
        scan_outbound_secrets("<commit_message>", commit_message)?;
        for file in files {
            safe_repo_path(&file.path)?;
            scan_outbound_secrets(&file.path, &file.content)?;
        }

        self.validate_egress().await?;

        // 1. Resolve parent commit SHA on `head_branch`, creating branch from `base_branch` if needed.
        let (parent_sha, branch_created) =
            match self.get_branch_sha(token, owner, repo, head_branch).await? {
                Some(sha) => (sha, false),
                None => {
                    let base_sha = self
                        .get_branch_sha(token, owner, repo, base_branch)
                        .await?
                        .ok_or_else(|| GitHubV2Error::Api {
                            status: StatusCode::NOT_FOUND.as_u16(),
                            message: format!("base branch '{base_branch}' not found"),
                        })?;
                    self.create_branch_ref(token, owner, repo, head_branch, &base_sha)
                        .await?;
                    (base_sha, true)
                }
            };

        // 2. Fetch parent commit to obtain its base tree SHA.
        let commit_url = format!(
            "{}/repos/{owner}/{repo}/git/commits/{parent_sha}",
            self.api_base
        );
        let commit_resp = self
            .with_headers(self.http.get(&commit_url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let parent_commit: GitCommitObject = Self::parse_json(commit_resp).await?;

        // 3. Create Git blobs for each changed file.
        let mut tree_entries = Vec::with_capacity(files.len());
        let blobs_url = format!("{}/repos/{owner}/{repo}/git/blobs", self.api_base);
        for file in files {
            let encoded = base64::engine::general_purpose::STANDARD.encode(file.content.as_bytes());
            let resp = self
                .with_headers(self.http.post(&blobs_url), Some(token), GITHUB_ACCEPT_JSON)?
                .json(&json!({
                    "content": encoded,
                    "encoding": "base64",
                }))
                .send()
                .await?;
            let blob: CreatedShaResponse = Self::parse_json(resp).await?;
            tree_entries.push(json!({
                "path": file.path,
                "mode": "100644",
                "type": "blob",
                "sha": blob.sha,
            }));
        }

        // 4. Create new tree layered on parent's tree.
        let trees_url = format!("{}/repos/{owner}/{repo}/git/trees", self.api_base);
        let tree_resp = self
            .with_headers(self.http.post(&trees_url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "base_tree": parent_commit.tree.sha,
                "tree": tree_entries,
            }))
            .send()
            .await?;
        let new_tree: CreatedShaResponse = Self::parse_json(tree_resp).await?;

        // 5. Create commit object.
        let commits_url = format!("{}/repos/{owner}/{repo}/git/commits", self.api_base);
        let new_commit_resp = self
            .with_headers(self.http.post(&commits_url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "message": commit_message,
                "tree": new_tree.sha,
                "parents": [parent_commit.sha],
            }))
            .send()
            .await?;
        let new_commit: CreatedShaResponse = Self::parse_json(new_commit_resp).await?;

        // 6. Fast-forward `refs/heads/{head_branch}` (`force: false` — never force-push).
        let ref_url = format!(
            "{}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
            self.api_base
        );
        let patch_resp = self
            .with_headers(self.http.patch(&ref_url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "sha": new_commit.sha,
                "force": false,
            }))
            .send()
            .await?;
        let _: RefResponse = Self::parse_json(patch_resp).await?;

        tracing::info!(
            owner,
            repo,
            head_branch,
            branch_created,
            commit_sha = %new_commit.sha,
            files = files.len(),
            "Created multi-file GitHub commit"
        );
        Ok(new_commit.sha)
    }

    /// Delete a stale non-base rolling PR branch (never deletes `base_branch`).
    pub async fn delete_branch_ref(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
    ) -> Result<(), GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        ensure_head_not_base(head_branch, base_branch)?;
        self.validate_egress().await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/git/refs/heads/{head_branch}",
            self.api_base
        );
        let resp = self
            .with_headers(self.http.delete(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND || resp.status() == StatusCode::UNPROCESSABLE_ENTITY {
            return Ok(());
        }
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let bytes = read_capped_body(resp, 64 * 1024).await.unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            return Err(GitHubV2Error::Api {
                status,
                message: text.chars().take(300).collect(),
            });
        }
        Ok(())
    }

    async fn create_branch_ref(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        head_branch: &str,
        base_sha: &str,
    ) -> Result<(), GitHubV2Error> {
        let url = format!("{}/repos/{owner}/{repo}/git/refs", self.api_base);
        let resp = self
            .with_headers(self.http.post(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "ref": format!("refs/heads/{head_branch}"),
                "sha": base_sha,
            }))
            .send()
            .await?;
        if resp.status() == StatusCode::UNPROCESSABLE_ENTITY {
            // Concurrent creation: verify branch exists and continue.
            if self
                .get_branch_sha(token, owner, repo, head_branch)
                .await?
                .is_some()
            {
                return Ok(());
            }
        }
        let _: RefResponse = Self::parse_json(resp).await?;
        Ok(())
    }

    /// Find an open PR for `head_branch -> base_branch`.
    pub async fn find_open_pr(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
    ) -> Result<Option<RemotePullRequest>, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        validate_git_ref(base_branch)?;
        validate_git_ref(head_branch)?;
        self.validate_egress().await?;
        let head = format!("{owner}:{head_branch}");
        let url = reqwest::Url::parse_with_params(
            &format!("{}/repos/{owner}/{repo}/pulls", self.api_base),
            &[
                ("state", "open"),
                ("base", base_branch),
                ("head", head.as_str()),
                ("per_page", "1"),
            ],
        )
        .map_err(|e| GitHubV2Error::InvalidUrl(e.to_string()))?;
        let resp = self
            .with_headers(self.http.get(url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        let pulls: Vec<PullResponse> = Self::parse_json(resp).await?;
        match pulls.into_iter().next() {
            Some(pull) => Ok(Some(map_pull(pull)?)),
            None => Ok(None),
        }
    }

    /// Fetch a PR by number to check whether a tracked rolling PR is still open, merged, or closed.
    pub async fn get_pr(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        pr_number: i64,
    ) -> Result<Option<RemotePullRequest>, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        self.validate_egress().await?;
        let url = format!("{}/repos/{owner}/{repo}/pulls/{pr_number}", self.api_base);
        let resp = self
            .with_headers(self.http.get(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .send()
            .await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let pull: PullResponse = Self::parse_json(resp).await?;
        Ok(Some(map_pull(pull)?))
    }

    /// Open a new Pull Request after scanning title & body for secrets and
    /// verifying `head_branch != base_branch`.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_pr(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<RemotePullRequest, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        ensure_head_not_base(head_branch, base_branch)?;
        scan_outbound_secrets("<pr_title>", title)?;
        scan_outbound_secrets("<pr_body>", body)?;
        self.validate_egress().await?;

        let url = format!("{}/repos/{owner}/{repo}/pulls", self.api_base);
        let resp = self
            .with_headers(self.http.post(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "title": title,
                "head": head_branch,
                "base": base_branch,
                "body": body,
            }))
            .send()
            .await?;
        if resp.status() == StatusCode::UNPROCESSABLE_ENTITY {
            if let Some(existing) = self
                .find_open_pr(token, owner, repo, base_branch, head_branch)
                .await?
            {
                return Ok(existing);
            }
        }
        let pull: PullResponse = Self::parse_json(resp).await?;
        map_pull(pull)
    }

    /// Update an existing rolling Pull Request's title & body after scanning for secrets.
    pub async fn update_pr(
        &self,
        token: &str,
        owner: &str,
        repo: &str,
        pr_number: i64,
        title: &str,
        body: &str,
    ) -> Result<RemotePullRequest, GitHubV2Error> {
        validate_gh_owner(owner)?;
        validate_gh_repo(repo)?;
        scan_outbound_secrets("<pr_title>", title)?;
        scan_outbound_secrets("<pr_body>", body)?;
        self.validate_egress().await?;

        let url = format!("{}/repos/{owner}/{repo}/pulls/{pr_number}", self.api_base);
        let resp = self
            .with_headers(self.http.patch(&url), Some(token), GITHUB_ACCEPT_JSON)?
            .json(&json!({
                "title": title,
                "body": body,
            }))
            .send()
            .await?;
        let pull: PullResponse = Self::parse_json(resp).await?;
        map_pull(pull)
    }
}

fn validate_git_sha(sha: &str) -> Result<(), GitHubV2Error> {
    let trimmed = sha.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(GitHubV2Error::InvalidUrl(format!(
            "invalid git object SHA '{sha}'"
        )));
    }
    Ok(())
}

fn map_pull(pull: PullResponse) -> Result<RemotePullRequest, GitHubV2Error> {
    let parsed_url = reqwest::Url::parse(&pull.html_url)
        .map_err(|_| GitHubV2Error::InvalidUrl("pull request html_url is not a valid URL".to_string()))?;
    if parsed_url.scheme() != "https" || parsed_url.host_str() != Some("github.com") {
        return Err(GitHubV2Error::InvalidUrl(
            "pull request html_url must target https://github.com/".to_string(),
        ));
    }
    let state = if pull.merged_at.is_some() {
        "merged".to_string()
    } else {
        pull.state
    };
    Ok(RemotePullRequest {
        number: pull.number,
        html_url: pull.html_url,
        state,
        head_sha: pull.head.sha,
        body: pull.body.unwrap_or_default(),
    })
}
