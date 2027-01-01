// SPDX-License-Identifier: AGPL-3.0-or-later

//! REST API + Inbound Webhook handlers for Unified Customer Git Integration (NAN-6442).
//!
//! Endpoints:
//! - `GET    /api/git/integrations`
//! - `POST   /api/git/integrations`
//! - `GET    /api/git/integrations/{id}`
//! - `PUT    /api/git/integrations/{id}`
//! - `DELETE /api/git/integrations/{id}`
//! - `POST   /api/git/integrations/{id}/test`
//! - `POST   /api/git/integrations/{id}/sync`
//! - `GET    /api/git/integrations/{id}/runs`
//! - `GET    /api/git/integrations/github-app/manifest`
//! - `POST   /api/git/integrations/github-app/callback`
//! - `POST   /api/webhooks/github` (self-authenticated via HMAC-SHA256, <= 1 MiB)

use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use chrono::{Duration, Utc};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, GIT_INTEGRATION_APP_REGISTERED,
    GIT_INTEGRATION_CREATED, GIT_INTEGRATION_DELETED, GIT_INTEGRATION_SYNCED,
    GIT_INTEGRATION_TESTED, GIT_INTEGRATION_UPDATED, GIT_INTEGRATION_WEBHOOK_RECEIVED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::git_integration::{
    build_github_app_manifest, generate_manifest_state_token, is_allowed_webhook_event,
    is_valid_github_app_slug, sha256_hex, validate_gh_owner, validate_gh_repo, validate_git_ref,
    validate_github_app_rsa_pem, verify_github_webhook_signature, GitAuthMode,
    GitCredentialEnvelope, GitHubAppManifest, GitHubClientV2, GitIntegration,
    GitIntegrationRepoError, GitIntegrationRepository, GitPathOverrides, GitRollingPr,
    GitSyncMode, GitSyncRun, GitSyncTrigger, NewGitIntegration, UpdateGitIntegration,
    MAX_WEBHOOK_BODY_BYTES,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::AuditExt;
use crate::git_sync::{GitSyncEngine, PullSyncReport};
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

// =============================================================================
// DTOs
// =============================================================================

#[derive(Debug, Serialize, ToSchema)]
pub struct ListGitIntegrationsResponse {
    pub integrations: Vec<GitIntegration>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GitIntegrationDetailResponse {
    pub integration: GitIntegration,
    pub rolling_prs: Vec<GitRollingPr>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateGitIntegrationRequest {
    pub name: String,
    pub owner: String,
    pub repo: String,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    pub auth_mode: GitAuthMode,
    #[serde(default)]
    pub sync_mode: GitSyncMode,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub auto_activate_new_rules: bool,
    #[serde(default)]
    pub manifest_path_overrides: GitPathOverrides,
    /// Write-only fine-grained PAT (used when `auth_mode == pat`). Never returned.
    #[serde(default)]
    pub pat_token: Option<String>,
    /// Optional GitHub App numeric ID.
    #[serde(default)]
    pub github_app_id: Option<i64>,
    /// Optional GitHub App installation ID.
    #[serde(default)]
    pub github_installation_id: Option<i64>,
    /// Optional write-only GitHub App PEM private key (never returned).
    #[serde(default)]
    pub github_app_private_key_pem: Option<String>,
    /// Optional write-only managed App broker token (never returned).
    #[serde(default)]
    pub managed_broker_token: Option<String>,
    /// Optional write-only webhook HMAC-SHA256 secret (never returned).
    #[serde(default)]
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateGitIntegrationRequest {
    pub name: Option<String>,
    pub owner: Option<String>,
    pub repo: Option<String>,
    pub base_branch: Option<String>,
    pub auth_mode: Option<GitAuthMode>,
    pub sync_mode: Option<GitSyncMode>,
    pub enabled: Option<bool>,
    pub auto_activate_new_rules: Option<bool>,
    pub manifest_path_overrides: Option<GitPathOverrides>,
    /// Optional replacement fine-grained PAT (write-only).
    pub pat_token: Option<String>,
    pub github_app_id: Option<i64>,
    pub github_installation_id: Option<i64>,
    /// Optional replacement GitHub App PEM private key (write-only).
    pub github_app_private_key_pem: Option<String>,
    /// Optional replacement managed App broker token (write-only).
    pub managed_broker_token: Option<String>,
    /// Optional replacement webhook secret (write-only).
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TestGitIntegrationResponse {
    pub success: bool,
    pub can_read: bool,
    pub can_write: bool,
    pub default_branch: Option<String>,
    pub private: bool,
    pub error_code: Option<String>,
    pub message: String,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListGitSyncRunsQuery {
    /// Maximum runs to return (default 50, max 200).
    pub limit: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ListGitSyncRunsResponse {
    pub runs: Vec<GitSyncRun>,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct GitHubAppManifestQuery {
    /// Optional App display name (defaults to `nano-siem-gitops`).
    pub name: Option<String>,
    /// External HTTPS base URL of this nano deployment (e.g. `https://siem.example.com`).
    pub public_base_url: String,
    /// Set true when GitHub can reach `/api/webhooks/github`; false for NAT/poll-only installs.
    pub enable_webhooks: Option<bool>,
    /// Optional GitHub organization slug to register the App under (instead of personal account).
    pub org: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GitHubAppManifestResponse {
    pub manifest: GitHubAppManifest,
    pub register_url: String,
    pub state: String,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct GitHubAppCallbackRequest {
    /// One-time manifest conversion code returned by GitHub.
    pub code: String,
    /// Single-use CSRF state token returned by `GET /api/git/integrations/github-app/manifest`.
    pub state: String,
    pub name: String,
    pub owner: String,
    pub repo: String,
    #[serde(default = "default_main_branch")]
    pub base_branch: String,
    #[serde(default)]
    pub sync_mode: GitSyncMode,
    #[serde(default)]
    pub auto_activate_new_rules: bool,
    #[serde(default)]
    pub manifest_path_overrides: GitPathOverrides,
    #[serde(default)]
    pub github_installation_id: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GitHubAppCallbackResponse {
    pub integration: GitIntegration,
    pub app_slug: Option<String>,
    pub app_html_url: Option<String>,
    pub install_url: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct GitHubWebhookResponse {
    pub accepted: bool,
    pub duplicate: bool,
    pub ignored: bool,
    pub event: String,
    pub delivery_id: String,
    pub message: String,
}

fn default_main_branch() -> String {
    "main".to_string()
}

fn default_true() -> bool {
    true
}

fn git_repo(state: &AppState) -> GitIntegrationRepository {
    GitIntegrationRepository::with_crypto(
        state.pool.clone(),
        (*state.encryption_service).clone(),
    )
}

fn git_engine(state: &AppState) -> GitSyncEngine {
    GitSyncEngine::with_credentials(
        state.pool.clone(),
        (*state.encryption_service).clone(),
        (*state.git_credentials).clone(),
    )
}

fn map_repo_err(e: GitIntegrationRepoError) -> ApiError {
    match e {
        GitIntegrationRepoError::NotFound(id) => {
            ApiError::NotFound(format!("Git integration not found: {id}"))
        }
        GitIntegrationRepoError::DuplicateName(name) => {
            ApiError::Conflict(format!("A Git integration named '{name}' already exists"))
        }
        GitIntegrationRepoError::ActiveIntegrationAlreadyExists => ApiError::Conflict(
            "An enabled Git integration already exists for this deployment; disable or delete it first"
                .to_string(),
        ),
        GitIntegrationRepoError::Encryption(msg) => {
            ApiError::InternalError(format!("Encryption error: {msg}"))
        }
        GitIntegrationRepoError::CorruptData(msg) => {
            ApiError::InternalError(format!("Stored Git integration data error: {msg}"))
        }
        GitIntegrationRepoError::Database(err) => {
            ApiError::InternalError(format!("Database error: {err}"))
        }
    }
}

fn validate_repo_fields(
    owner: &str,
    repo: &str,
    base_branch: &str,
    overrides: &GitPathOverrides,
) -> Result<(), ApiError> {
    validate_gh_owner(owner).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    validate_gh_repo(repo).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    validate_git_ref(base_branch).map_err(|e| ApiError::BadRequest(e.to_string()))?;
    overrides
        .validate()
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    Ok(())
}

fn validate_positive_optional_id(field: &str, value: Option<i64>) -> Result<(), ApiError> {
    if let Some(id) = value {
        if id <= 0 {
            return Err(ApiError::BadRequest(format!(
                "{field} must be a positive integer"
            )));
        }
    }
    Ok(())
}

fn validate_integration_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(ApiError::BadRequest(
            "name must be 1..=128 characters".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

fn build_credentials_envelope(
    auth_mode: GitAuthMode,
    pat_token: Option<&str>,
    github_app_id: Option<i64>,
    github_app_private_key_pem: Option<&str>,
    github_installation_id: Option<i64>,
    managed_broker_token: Option<&str>,
) -> Result<Option<GitCredentialEnvelope>, ApiError> {
    validate_positive_optional_id("github_app_id", github_app_id)?;
    validate_positive_optional_id("github_installation_id", github_installation_id)?;
    match auth_mode {
        GitAuthMode::Pat => Ok(pat_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| GitCredentialEnvelope::Pat {
                token: t.to_string(),
            })),
        GitAuthMode::GithubAppManifest => {
            if let Some(pem) = github_app_private_key_pem
                .map(str::trim)
                .filter(|p| !p.is_empty())
            {
                let app_id = github_app_id.ok_or_else(|| {
                    ApiError::BadRequest(
                        "github_app_id is required when setting github_app_private_key_pem"
                            .to_string(),
                    )
                })?;
                // Validate RSA PEM private key at save time so malformed keys fail fast with 400.
                validate_github_app_rsa_pem(pem).map_err(|_| {
                    ApiError::BadRequest(
                        "github_app_private_key_pem is not a valid RSA PEM private key".to_string(),
                    )
                })?;
                Ok(Some(GitCredentialEnvelope::GithubAppManifest {
                    app_id,
                    client_id: None,
                    app_slug: None,
                    private_key_pem: pem.to_string(),
                }))
            } else {
                Ok(None)
            }
        }
        GitAuthMode::GithubAppManaged => {
            if let Some(install_id) = github_installation_id {
                Ok(Some(GitCredentialEnvelope::GithubAppManaged {
                    installation_id: install_id,
                    broker_token: managed_broker_token
                        .map(str::trim)
                        .filter(|t| !t.is_empty())
                        .map(ToString::to_string),
                }))
            } else {
                Ok(None)
            }
        }
    }
}

// =============================================================================
// CRUD + Operational Handlers
// =============================================================================

/// List configured customer Git integrations (secret-free).
#[utoipa::path(
    get,
    path = "/api/git/integrations",
    tag = "git_integrations",
    responses(
        (status = 200, description = "Git integrations retrieved", body = ListGitIntegrationsResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_git_integrations(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListGitIntegrationsResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let integrations = git_repo(&state).list().await.map_err(map_repo_err)?;
    Ok(Json(ListGitIntegrationsResponse { integrations }))
}

/// Create a customer Git integration.
#[utoipa::path(
    post,
    path = "/api/git/integrations",
    tag = "git_integrations",
    request_body = CreateGitIntegrationRequest,
    responses(
        (status = 200, description = "Git integration created", body = GitIntegration),
        (status = 400, description = "Invalid parameters"),
        (status = 403, description = "Forbidden"),
        (status = 409, description = "Duplicate name or active integration already exists"),
    ),
    security(("api_key" = []))
)]
pub async fn create_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<CreateGitIntegrationRequest>,
) -> Result<Json<GitIntegration>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let name = validate_integration_name(&req.name)?;
    validate_positive_optional_id("github_app_id", req.github_app_id)?;
    validate_positive_optional_id("github_installation_id", req.github_installation_id)?;
    validate_repo_fields(
        req.owner.trim(),
        req.repo.trim(),
        req.base_branch.trim(),
        &req.manifest_path_overrides,
    )?;

    let credentials = build_credentials_envelope(
        req.auth_mode,
        req.pat_token.as_deref(),
        req.github_app_id,
        req.github_app_private_key_pem.as_deref(),
        req.github_installation_id,
        req.managed_broker_token.as_deref(),
    )?;

    let created = git_repo(&state)
        .create(
            &NewGitIntegration {
                name: name.to_string(),
                owner: req.owner.trim().to_string(),
                repo: req.repo.trim().to_string(),
                base_branch: req.base_branch.trim().to_string(),
                auth_mode: req.auth_mode,
                sync_mode: req.sync_mode,
                enabled: req.enabled,
                auto_activate_new_rules: req.auto_activate_new_rules,
                manifest_path_overrides: req.manifest_path_overrides,
                credentials,
                github_app_id: req.github_app_id,
                github_installation_id: req.github_installation_id,
                webhook_secret: req.webhook_secret.map(|s| s.trim().to_string()),
            },
            Some(auth.user_id()),
        )
        .await
        .map_err(map_repo_err)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("git_integration", Some(created.id), Some(created.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "owner": created.owner,
                "repo": created.repo,
                "auth_mode": created.auth_mode.as_str(),
                "sync_mode": created.sync_mode.as_str(),
            }))
            .build(),
    );
    Ok(Json(created))
}

/// Get a single Git integration and its tracked rolling PRs.
#[utoipa::path(
    get,
    path = "/api/git/integrations/{id}",
    tag = "git_integrations",
    params(("id" = String, Path, description = "Git integration ID")),
    responses(
        (status = 200, description = "Git integration retrieved", body = GitIntegrationDetailResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<GitIntegrationDetailResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let repo = git_repo(&state);
    let integration = repo.get(id).await.map_err(map_repo_err)?;
    let rolling_prs = repo.list_rolling_prs(id).await.map_err(map_repo_err)?;
    Ok(Json(GitIntegrationDetailResponse {
        integration,
        rolling_prs,
    }))
}

/// Update a customer Git integration's settings or rotate write-only credentials.
#[utoipa::path(
    put,
    path = "/api/git/integrations/{id}",
    tag = "git_integrations",
    params(("id" = String, Path, description = "Git integration ID")),
    request_body = UpdateGitIntegrationRequest,
    responses(
        (status = 200, description = "Git integration updated", body = GitIntegration),
        (status = 400, description = "Invalid parameters"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Conflict"),
    ),
    security(("api_key" = []))
)]
pub async fn update_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateGitIntegrationRequest>,
) -> Result<Json<GitIntegration>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let repo = git_repo(&state);
    let existing = repo.get(id).await.map_err(map_repo_err)?;

    let validated_name = match req.name.as_deref() {
        Some(raw) => Some(validate_integration_name(raw)?),
        None => None,
    };
    validate_positive_optional_id("github_app_id", req.github_app_id)?;
    validate_positive_optional_id("github_installation_id", req.github_installation_id)?;

    let effective_owner = req.owner.as_deref().unwrap_or(&existing.owner).trim();
    let effective_repo = req.repo.as_deref().unwrap_or(&existing.repo).trim();
    let effective_branch = req
        .base_branch
        .as_deref()
        .unwrap_or(&existing.base_branch)
        .trim();
    let effective_overrides = req
        .manifest_path_overrides
        .as_ref()
        .unwrap_or(&existing.manifest_path_overrides);
    validate_repo_fields(
        effective_owner,
        effective_repo,
        effective_branch,
        effective_overrides,
    )?;

    let effective_auth_mode = req.auth_mode.unwrap_or(existing.auth_mode);
    let auth_mode_changed = effective_auth_mode != existing.auth_mode;
    let effective_app_id = req.github_app_id.or(existing.github_app_id);
    let effective_install_id = req
        .github_installation_id
        .or(existing.github_installation_id);
    let credentials = build_credentials_envelope(
        effective_auth_mode,
        req.pat_token.as_deref(),
        effective_app_id,
        req.github_app_private_key_pem.as_deref(),
        if req.managed_broker_token.is_some()
            || (auth_mode_changed && effective_auth_mode == GitAuthMode::GithubAppManaged)
        {
            effective_install_id
        } else {
            None
        },
        req.managed_broker_token.as_deref(),
    )?;

    // When switching auth_mode, require replacement credentials for PAT/App Manifest
    // and clear stale encrypted credentials from the prior mode.
    if auth_mode_changed {
        match effective_auth_mode {
            GitAuthMode::Pat if credentials.is_none() => {
                return Err(ApiError::BadRequest(
                    "switching auth_mode to pat requires providing a new pat_token".to_string(),
                ));
            }
            GitAuthMode::GithubAppManifest if credentials.is_none() => {
                return Err(ApiError::BadRequest(
                    "switching auth_mode to github_app_manifest requires github_app_id and github_app_private_key_pem"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }

    let updated = repo
        .update(
            id,
            &UpdateGitIntegration {
                name: validated_name,
                owner: req.owner.map(|s| s.trim().to_string()),
                repo: req.repo.map(|s| s.trim().to_string()),
                base_branch: req.base_branch.map(|s| s.trim().to_string()),
                auth_mode: req.auth_mode,
                sync_mode: req.sync_mode,
                enabled: req.enabled,
                auto_activate_new_rules: req.auto_activate_new_rules,
                manifest_path_overrides: req.manifest_path_overrides,
                credentials,
                clear_credentials: auth_mode_changed,
                github_app_id: if auth_mode_changed
                    && effective_auth_mode != GitAuthMode::GithubAppManifest
                    && req.github_app_id.is_none()
                {
                    Some(None)
                } else {
                    req.github_app_id.map(Some)
                },
                github_installation_id: req.github_installation_id.map(Some),
                webhook_secret: req.webhook_secret.map(|s| s.trim().to_string()),
            },
        )
        .await
        .map_err(map_repo_err)?;

    // Evict any cached 1h installation tokens for this integration immediately.
    state.git_credentials.invalidate(id);

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("git_integration", Some(updated.id), Some(updated.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "sync_mode": updated.sync_mode.as_str(),
                "enabled": updated.enabled,
            }))
            .build(),
    );
    Ok(Json(updated))
}

/// Delete a customer Git integration.
#[utoipa::path(
    delete,
    path = "/api/git/integrations/{id}",
    tag = "git_integrations",
    params(("id" = String, Path, description = "Git integration ID")),
    responses(
        (status = 204, description = "Git integration deleted"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    git_repo(&state).delete(id).await.map_err(map_repo_err)?;
    state.git_credentials.invalidate(id);

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("git_integration", Some(id), None)
            .client_context(&client)
            .build(),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Test connectivity & repository read/write permissions for a Git integration.
#[utoipa::path(
    post,
    path = "/api/git/integrations/{id}/test",
    tag = "git_integrations",
    params(("id" = String, Path, description = "Git integration ID")),
    responses(
        (status = 200, description = "Connectivity test result", body = TestGitIntegrationResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Air-gap mode active"),
        (status = 429, description = "Too many connection-test requests"),
    ),
    security(("api_key" = []))
)]
pub async fn test_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<TestGitIntegrationResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let airgap = state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled();
    crate::handlers::system::git_egress_allowed(airgap)?;

    let repo = git_repo(&state);
    let integration = repo.get(id).await.map_err(map_repo_err)?;
    let envelope = repo
        .get_decrypted_credentials(id)
        .await
        .map_err(map_repo_err)?;

    let creds = state.git_credentials.as_ref();
    let token = match creds
        .resolve_access_token(&integration, envelope.as_ref())
        .await
    {
        Ok(tok) => tok,
        Err(err) => {
            tracing::warn!(integration_id = %id, error = %err, "Git integration credential resolution failed");
            return Ok(Json(TestGitIntegrationResponse {
                success: false,
                can_read: false,
                can_write: false,
                default_branch: None,
                private: false,
                error_code: Some("credentials_unavailable".to_string()),
                message: err.to_string(),
            }));
        }
    };

    let response = match creds
        .client()
        .check_access(&token, &integration.owner, &integration.repo)
        .await
    {
        Ok(access) => {
            let success = access.can_read && access.can_write;
            TestGitIntegrationResponse {
                success,
                can_read: access.can_read,
                can_write: access.can_write,
                default_branch: access.default_branch,
                private: access.private,
                error_code: (!success).then(|| {
                    if access.can_read {
                        "write_access_missing".to_string()
                    } else {
                        "read_access_missing".to_string()
                    }
                }),
                message: if success {
                    "Connected — credentials can read the repository and open pull requests."
                        .to_string()
                } else if access.can_read {
                    "Connected read-only — grant Contents: write and Pull requests: write to enable PR sync."
                        .to_string()
                } else {
                    "Credentials cannot access this repository.".to_string()
                },
            }
        }
        Err(err) => {
            tracing::warn!(integration_id = %id, error = %err, "Git integration connectivity test failed");
            TestGitIntegrationResponse {
                success: false,
                can_read: false,
                can_write: false,
                default_branch: None,
                private: false,
                error_code: Some("github_api_error".to_string()),
                message: "GitHub connectivity test failed.".to_string(),
            }
        }
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_TESTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "git_integration",
                Some(integration.id),
                Some(integration.name.clone()),
            )
            .client_context(&client)
            .success(response.success)
            .details(serde_json::json!({
                "can_read": response.can_read,
                "can_write": response.can_write,
                "error_code": response.error_code,
            }))
            .build(),
    );
    Ok(Json(response))
}

/// Trigger an immediate authenticated pull sync from GitHub.
#[utoipa::path(
    post,
    path = "/api/git/integrations/{id}/sync",
    tag = "git_integrations",
    params(("id" = String, Path, description = "Git integration ID")),
    responses(
        (status = 200, description = "Pull sync completed", body = PullSyncReport),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Air-gap mode active"),
        (status = 429, description = "Too many sync requests"),
    ),
    security(("api_key" = []))
)]
pub async fn sync_git_integration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<PullSyncReport>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let airgap = state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled();
    crate::handlers::system::git_egress_allowed(airgap)?;

    let engine = git_engine(&state);
    let integration = engine.repository().get(id).await.map_err(map_repo_err)?;
    let report = engine
        .pull_sync(&integration, GitSyncTrigger::Manual)
        .await
        .map_err(ApiError::ServiceUnavailable)?;

    if report.active_etch_updated {
        crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
            &state.pool,
            &state.log_source_service,
            "git_sync_manual_etch_update",
        )
        .await;
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_SYNCED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "git_integration",
                Some(integration.id),
                Some(integration.name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "commit_sha": report.commit_sha,
                "rules_created": report.rules_created,
                "rules_updated": report.rules_updated,
                "parsers_applied": report.parsers_applied,
                "etch_recipes_applied": report.etch_recipes_applied,
                "playbooks_applied": report.playbooks_applied,
                "hunts_applied": report.hunts_applied,
                "soar_packs_applied": report.soar_packs_applied,
                "errors": report.errors.len(),
            }))
            .build(),
    );
    Ok(Json(report))
}

/// List recent pull/push sync run audit records for a Git integration.
#[utoipa::path(
    get,
    path = "/api/git/integrations/{id}/runs",
    tag = "git_integrations",
    params(
        ("id" = String, Path, description = "Git integration ID"),
        ListGitSyncRunsQuery,
    ),
    responses(
        (status = 200, description = "Sync runs retrieved", body = ListGitSyncRunsResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn list_git_sync_runs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
    Query(query): Query<ListGitSyncRunsQuery>,
) -> Result<Json<ListGitSyncRunsResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let repo = git_repo(&state);
    // Verify integration exists first (returns 404 cleanly).
    let _ = repo.get(id).await.map_err(map_repo_err)?;
    let runs = repo
        .list_sync_runs(id, query.limit.unwrap_or(50))
        .await
        .map_err(map_repo_err)?;
    Ok(Json(ListGitSyncRunsResponse { runs }))
}

// =============================================================================
// 1-Click GitHub App Manifest Flow
// =============================================================================

/// Generate a 1-click GitHub App Manifest JSON document for self-hosted installs.
#[utoipa::path(
    get,
    path = "/api/git/integrations/github-app/manifest",
    tag = "git_integrations",
    params(GitHubAppManifestQuery),
    responses(
        (status = 200, description = "GitHub App manifest built", body = GitHubAppManifestResponse),
        (status = 400, description = "Invalid base URL or org"),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_github_app_manifest(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<GitHubAppManifestQuery>,
) -> Result<Json<GitHubAppManifestResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;

    let parsed_url = reqwest::Url::parse(query.public_base_url.trim())
        .map_err(|e| ApiError::BadRequest(format!("invalid public_base_url: {e}")))?;
    if !matches!(parsed_url.scheme(), "https" | "http") {
        return Err(ApiError::BadRequest(
            "public_base_url must use https:// (or http:// for local dev tunnels)".to_string(),
        ));
    }

    let register_url = match query.org.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
        Some(org) => {
            validate_gh_owner(org).map_err(|e| ApiError::BadRequest(e.to_string()))?;
            format!("https://github.com/organizations/{org}/settings/apps/new")
        }
        None => "https://github.com/settings/apps/new".to_string(),
    };

    let manifest = build_github_app_manifest(
        query.name.as_deref().unwrap_or("nano-siem-gitops"),
        query.public_base_url.trim(),
        query.enable_webhooks.unwrap_or(true),
    );
    let state_token = generate_manifest_state_token()
        .map_err(|e| ApiError::InternalError(format!("failed to generate manifest CSRF state: {e}")))?;
    let state_hash = sha256_hex(state_token.as_bytes());
    let expires_at = Utc::now() + Duration::minutes(15);
    git_repo(&state)
        .store_manifest_state(&state_hash, auth.user_id(), expires_at)
        .await
        .map_err(map_repo_err)?;

    Ok(Json(GitHubAppManifestResponse {
        manifest,
        register_url,
        state: state_token,
    }))
}

/// Complete the 1-click GitHub App Manifest flow by exchanging GitHub's one-time
/// `code` via `POST /app-manifests/{code}/conversions` and storing the encrypted
/// private key + webhook secret.
#[utoipa::path(
    post,
    path = "/api/git/integrations/github-app/callback",
    tag = "git_integrations",
    request_body = GitHubAppCallbackRequest,
    responses(
        (status = 200, description = "GitHub App registered and stored", body = GitHubAppCallbackResponse),
        (status = 400, description = "Invalid parameters or CSRF state"),
        (status = 403, description = "Forbidden"),
        (status = 409, description = "Air-gap active or duplicate/active integration exists"),
        (status = 502, description = "GitHub App manifest conversion failed"),
    ),
    security(("api_key" = []))
)]
pub async fn github_app_manifest_callback(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<GitHubAppCallbackRequest>,
) -> Result<Json<GitHubAppCallbackResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let airgap = state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled();
    crate::handlers::system::git_egress_allowed(airgap)?;

    let name = validate_integration_name(&req.name)?;
    validate_positive_optional_id("github_installation_id", req.github_installation_id)?;
    validate_repo_fields(
        req.owner.trim(),
        req.repo.trim(),
        req.base_branch.trim(),
        &req.manifest_path_overrides,
    )?;

    let trimmed_state = req.state.trim();
    if trimmed_state.is_empty() || trimmed_state.len() > 256 {
        return Err(ApiError::BadRequest(
            "missing or invalid GitHub App manifest CSRF state".to_string(),
        ));
    }

    // Atomically consume single-use, user-bound, unexpired CSRF state BEFORE
    // making any outbound GitHub manifest conversion call.
    let repo = git_repo(&state);
    let state_hash = sha256_hex(trimmed_state.as_bytes());
    let consumed = repo
        .consume_manifest_state(&state_hash, auth.user_id())
        .await
        .map_err(map_repo_err)?;
    if !consumed {
        return Err(ApiError::BadRequest(
            "invalid, expired, or already-used GitHub App manifest CSRF state".to_string(),
        ));
    }

    let gh = GitHubClientV2::new(airgap);
    let converted = gh
        .exchange_manifest_code(&req.code)
        .await
        .map_err(|e| {
            ApiError::ServiceUnavailable(format!("GitHub App manifest conversion failed: {e}"))
        })?;

    if let Some(ref slug) = converted.slug {
        if !is_valid_github_app_slug(slug) {
            return Err(ApiError::ServiceUnavailable(
                "GitHub App manifest conversion returned an invalid app slug".to_string(),
            ));
        }
    }
    let validated_html_url = converted.html_url.filter(|u| {
        reqwest::Url::parse(u)
            .ok()
            .is_some_and(|p| p.scheme() == "https" && p.host_str() == Some("github.com"))
    });

    let envelope = GitCredentialEnvelope::GithubAppManifest {
        app_id: converted.id,
        client_id: converted.client_id.clone(),
        app_slug: converted.slug.clone(),
        private_key_pem: converted.pem,
    };

    let integration = repo
        .create(
            &NewGitIntegration {
                name,
                owner: req.owner.trim().to_string(),
                repo: req.repo.trim().to_string(),
                base_branch: req.base_branch.trim().to_string(),
                auth_mode: GitAuthMode::GithubAppManifest,
                sync_mode: req.sync_mode,
                enabled: true,
                auto_activate_new_rules: req.auto_activate_new_rules,
                manifest_path_overrides: req.manifest_path_overrides,
                credentials: Some(envelope),
                github_app_id: Some(converted.id),
                github_installation_id: req.github_installation_id,
                webhook_secret: converted.webhook_secret,
            },
            Some(auth.user_id()),
        )
        .await
        .map_err(map_repo_err)?;

    let install_url = converted
        .slug
        .as_deref()
        .map(|slug| format!("https://github.com/apps/{slug}/installations/new"));

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_APP_REGISTERED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "git_integration",
                Some(integration.id),
                Some(integration.name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "github_app_id": converted.id,
                "app_slug": converted.slug,
                "owner": integration.owner,
                "repo": integration.repo,
            }))
            .build(),
    );

    Ok(Json(GitHubAppCallbackResponse {
        integration,
        app_slug: converted.slug,
        app_html_url: validated_html_url,
        install_url,
    }))
}

// =============================================================================
// Self-Authenticated Inbound GitHub Webhook (`POST /api/webhooks/github`)
// =============================================================================

/// Receive GitHub webhook deliveries (`push`, `pull_request`, `installation`).
///
/// Security invariants:
/// - Body hard-capped at `<= 1 MiB` (`DefaultBodyLimit::max(MAX_WEBHOOK_BODY_BYTES)` + handler check).
/// - Constant-time HMAC-SHA256 verification of `X-Hub-Signature-256` against the
///   encrypted webhook secret (returns `401 Unauthorized` on tamper or missing sig).
/// - `X-GitHub-Delivery` replay protection via `git_webhook_deliveries` PK insert.
/// - Strict event allowlist (`push`, `pull_request`, `installation`).
/// - NEVER trusts payload contents — triggers an authenticated pull sync directly
///   from GitHub's API.
#[utoipa::path(
    post,
    path = "/api/webhooks/github",
    tag = "git_integrations",
    request_body(content = serde_json::Value, content_type = "application/json"),
    responses(
        (status = 200, description = "Webhook processed or deduplicated", body = GitHubWebhookResponse),
        (status = 400, description = "Missing delivery ID or event header"),
        (status = 401, description = "Invalid or missing X-Hub-Signature-256"),
        (status = 409, description = "Air-gap mode active"),
        (status = 413, description = "Payload exceeds 1 MiB cap"),
    )
)]
pub async fn receive_github_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<GitHubWebhookResponse>, ApiError> {
    if body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "webhook body exceeds {} bytes",
            MAX_WEBHOOK_BODY_BYTES
        )));
    }
    let airgap = state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled();
    crate::handlers::system::git_egress_allowed(airgap)?;

    let delivery_id = headers
        .get("x-github-delivery")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .ok_or_else(|| ApiError::BadRequest("missing or invalid X-GitHub-Delivery".to_string()))?
        .to_string();

    let event = headers
        .get("x-github-event")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .ok_or_else(|| ApiError::BadRequest("missing X-GitHub-Event".to_string()))?
        .to_string();

    // Uniform unauthorized error across every webhook auth failure branch (no state oracle).
    let unauth = || ApiError::Unauthorized("invalid webhook signature".to_string());

    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(unauth)?;

    let repo = git_repo(&state);
    let integration = repo
        .find_active()
        .await
        .map_err(map_repo_err)?
        .ok_or_else(unauth)?;

    let secret = repo
        .get_decrypted_webhook_secret(integration.id)
        .await
        .map_err(map_repo_err)?
        .ok_or_else(unauth)?;

    // Constant-time HMAC-SHA256 verification BEFORE touching dedup table or parsing JSON.
    verify_github_webhook_signature(&secret, &body, signature).map_err(|_| unauth())?;

    // Replay protection: atomic PK insert into `git_webhook_deliveries`.
    let is_fresh = repo
        .record_webhook_delivery(&delivery_id, Some(integration.id), &event)
        .await
        .map_err(map_repo_err)?;
    if !is_fresh {
        return Ok(Json(GitHubWebhookResponse {
            accepted: false,
            duplicate: true,
            ignored: false,
            event,
            delivery_id,
            message: "Duplicate webhook delivery ignored.".to_string(),
        }));
    }

    if !is_allowed_webhook_event(&event) {
        return Ok(Json(GitHubWebhookResponse {
            accepted: false,
            duplicate: false,
            ignored: true,
            event,
            delivery_id,
            message: "Event type is outside the allowlist and was ignored.".to_string(),
        }));
    }

    let payload_val = serde_json::from_slice::<serde_json::Value>(&body).ok();
    let action = payload_val
        .as_ref()
        .map(|v| evaluate_webhook_event_action(&event, v, &integration))
        .unwrap_or_default();

    // For `installation` events (`action == "created"` matching this integration's owner/repo),
    // bind `github_installation_id` if unset so the 1-click Manifest flow completes automatically.
    if let Some(inst_id) = action.bind_installation_id {
        if integration.github_installation_id.is_none() {
            let _ = repo
                .update(
                    integration.id,
                    &UpdateGitIntegration {
                        github_installation_id: Some(Some(inst_id)),
                        ..Default::default()
                    },
                )
                .await;
            state.git_credentials.invalidate(integration.id);
        }
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, GIT_INTEGRATION_WEBHOOK_RECEIVED)
            .resource(
                "git_integration",
                Some(integration.id),
                Some(integration.name.clone()),
            )
            .details(serde_json::json!({
                "delivery_id": delivery_id,
                "event": event,
            }))
            .build(),
    );

    let should_pull = action.trigger_pull_sync;
    if should_pull {
        let engine = git_engine(&state);
        let pool_clone = state.pool.clone();
        let log_source_service = state.log_source_service.clone();
        let integration_clone = integration.clone();
        state
            .spawn_tracked(async move {
                match engine
                    .pull_sync(&integration_clone, GitSyncTrigger::Webhook)
                    .await
                {
                    Ok(report) => {
                        if report.active_etch_updated {
                            crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_best_effort(
                                &pool_clone,
                                &log_source_service,
                                "git_sync_webhook_etch_update",
                            )
                            .await;
                        }
                        tracing::info!(
                            integration_id = %integration_clone.id,
                            commit_sha = %report.commit_sha,
                            rules_created = report.rules_created,
                            rules_updated = report.rules_updated,
                            "Webhook-triggered authenticated Git pull sync finished"
                        );
                    }
                    Err(err) => tracing::warn!(
                        integration_id = %integration_clone.id,
                        error = %err,
                        "Webhook-triggered authenticated Git pull sync failed"
                    ),
                }
            })
            .await;
    }

    Ok(Json(GitHubWebhookResponse {
        accepted: true,
        duplicate: false,
        ignored: false,
        event,
        delivery_id,
        message: if should_pull {
            "Webhook verified; authenticated pull sync scheduled.".to_string()
        } else {
            "Webhook verified.".to_string()
        },
    }))
}

/// Pure fail-closed classification of a verified inbound GitHub webhook payload.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct WebhookEventAction {
    pub bind_installation_id: Option<i64>,
    pub trigger_pull_sync: bool,
}

/// Evaluate a signature-verified GitHub webhook payload fail-closed against `integration`.
///
/// - `installation`: requires `action == "created"`, positive `installation.id`, and either
///   `installation.account.login` matching `integration.owner` (case-insensitive) OR
///   `repositories[].full_name` matching `{owner}/{repo}` (case-insensitive).
/// - `push`: requires `repository.full_name` matching `{owner}/{repo}` (case-insensitive)
///   AND `ref == refs/heads/{base_branch}` (never defaults true when fields are missing!).
/// - `pull_request`: requires `repository.full_name` matching `{owner}/{repo}` (case-insensitive),
///   `action == "closed"`, `pull_request.merged == true`, AND `pull_request.base.ref == base_branch`.
pub fn evaluate_webhook_event_action(
    event: &str,
    payload: &serde_json::Value,
    integration: &GitIntegration,
) -> WebhookEventAction {
    let expected_full_name = format!("{}/{}", integration.owner, integration.repo);
    let expected_ref = format!("refs/heads/{}", integration.base_branch);

    match event {
        "installation" => {
            let is_created = payload
                .get("action")
                .and_then(serde_json::Value::as_str)
                == Some("created");
            if !is_created {
                return WebhookEventAction::default();
            }
            let inst_id = payload
                .get("installation")
                .and_then(|i| i.get("id"))
                .and_then(serde_json::Value::as_i64)
                .filter(|&id| id > 0);
            let owner_matches = payload
                .get("installation")
                .and_then(|i| i.get("account"))
                .and_then(|a| a.get("login"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|login| login.eq_ignore_ascii_case(&integration.owner));
            let repo_matches = payload
                .get("repositories")
                .and_then(serde_json::Value::as_array)
                .is_some_and(|repos| {
                    repos.iter().any(|r| {
                        r.get("full_name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|fnm| fnm.eq_ignore_ascii_case(&expected_full_name))
                    })
                });
            if owner_matches || repo_matches {
                WebhookEventAction {
                    bind_installation_id: inst_id,
                    trigger_pull_sync: false,
                }
            } else {
                WebhookEventAction::default()
            }
        }
        "push" => {
            let repo_matches = payload
                .get("repository")
                .and_then(|r| r.get("full_name"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|fnm| fnm.eq_ignore_ascii_case(&expected_full_name));
            let ref_matches = payload
                .get("ref")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|r| r == expected_ref);
            WebhookEventAction {
                bind_installation_id: None,
                trigger_pull_sync: repo_matches && ref_matches,
            }
        }
        "pull_request" => {
            let repo_matches = payload
                .get("repository")
                .and_then(|r| r.get("full_name"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|fnm| fnm.eq_ignore_ascii_case(&expected_full_name));
            let closed = payload
                .get("action")
                .and_then(serde_json::Value::as_str)
                == Some("closed");
            let merged = payload
                .get("pull_request")
                .and_then(|p| p.get("merged"))
                .and_then(serde_json::Value::as_bool)
                == Some(true);
            let base_matches = payload
                .get("pull_request")
                .and_then(|p| p.get("base"))
                .and_then(|b| b.get("ref"))
                .and_then(serde_json::Value::as_str)
                .is_some_and(|b| b == integration.base_branch);
            WebhookEventAction {
                bind_installation_id: None,
                trigger_pull_sync: repo_matches && closed && merged && base_matches,
            }
        }
        _ => WebhookEventAction::default(),
    }
}

/// OpenAPI documentation for Unified Customer Git Integration endpoints.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_git_integrations,
        create_git_integration,
        get_git_integration,
        update_git_integration,
        delete_git_integration,
        test_git_integration,
        sync_git_integration,
        list_git_sync_runs,
        get_github_app_manifest,
        github_app_manifest_callback,
        receive_github_webhook,
    ),
    components(schemas(
        GitIntegration,
        GitAuthMode,
        GitSyncMode,
        GitPathOverrides,
        GitRollingPr,
        GitSyncRun,
        GitHubAppManifest,
        nanosiem_core::git_integration::GitHubAppHookAttributes,
        nanosiem_core::git_integration::GitHubAppPermissions,
        nanosiem_core::git_integration::GitArtifactDomain,
        nanosiem_core::git_integration::GitRollingPrState,
        nanosiem_core::git_integration::GitSyncDirection,
        nanosiem_core::git_integration::GitSyncTrigger,
        nanosiem_core::git_integration::GitSyncRunStatus,
        PullSyncReport,
        ListGitIntegrationsResponse,
        GitIntegrationDetailResponse,
        CreateGitIntegrationRequest,
        UpdateGitIntegrationRequest,
        TestGitIntegrationResponse,
        ListGitSyncRunsResponse,
        GitHubAppManifestResponse,
        GitHubAppCallbackRequest,
        GitHubAppCallbackResponse,
        GitHubWebhookResponse,
    ))
)]
pub struct GitIntegrationsApiDoc;
