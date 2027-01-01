// SPDX-License-Identifier: AGPL-3.0-or-later

//! Credential provider for Unified Customer Git Integration (NAN-6442).
//!
//! Supports three authentication modes behind one abstraction:
//! 1. **GitHub App Manifest (`github_app_manifest`)** — 1-click self-owned private
//!    GitHub App for Self-Hosted / Sovereign installs. Mints RS256 App JWTs and
//!    exchanges them for 1h rotating installation tokens.
//! 2. **Managed GitHub App (`github_app_managed`)** — Official `nano-siem` App
//!    brokered through `NANO_GITHUB_APP_BROKER_URL` (Cloud / managed enclaves).
//! 3. **Fine-Grained PAT (`pat`)** — Zero-callback fallback reusing AES-256-GCM
//!    encrypted storage.

use chrono::{DateTime, Duration, Utc};
use dashmap::DashMap;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use thiserror::Error;
use uuid::Uuid;

use super::github_client_v2::{read_capped_body, GitHubClientV2, GitHubV2Error};
use super::models::{GitAuthMode, GitIntegration};
use super::security::{ensure_git_egress_allowed, GitSecurityError};
use crate::inputlookup::{pin_resolved_addrs, ProxyPolicy, SsrfConfig, SsrfValidator};

/// Hard response cap for managed GitHub App token broker replies (64 KiB).
const MAX_BROKER_RESPONSE_BYTES: usize = 64 * 1024;

/// Environment variable naming the optional managed GitHub App token broker URL.
pub const ENV_GITHUB_APP_BROKER_URL: &str = "NANO_GITHUB_APP_BROKER_URL";
/// Optional static bearer token for authenticating enclave requests to the broker.
pub const ENV_GITHUB_APP_BROKER_TOKEN: &str = "NANO_GITHUB_APP_BROKER_TOKEN";

/// Refresh cached installation tokens 5 minutes before expiry.
const TOKEN_REFRESH_SKEW_SECS: i64 = 300;

#[derive(Debug, Error)]
pub enum GitCredentialError {
    #[error("credentials are not configured for this Git integration")]
    NotConfigured,

    #[error("GitHub App installation_id is not set; install the GitHub App on your repository first")]
    MissingInstallationId,

    #[error("failed to sign GitHub App RS256 JWT: {0}")]
    JwtSigning(String),

    #[error("managed GitHub App broker is not configured (set {ENV_GITHUB_APP_BROKER_URL})")]
    BrokerNotConfigured,

    #[error("managed GitHub App broker request blocked: {0}")]
    BrokerBlocked(String),

    #[error("managed GitHub App broker error: {0}")]
    BrokerFailed(String),

    #[error("credential envelope auth mode mismatch: expected {expected}, found {actual}")]
    ModeMismatch {
        expected: &'static str,
        actual: &'static str,
    },

    #[error(transparent)]
    Security(#[from] GitSecurityError),

    #[error(transparent)]
    GitHub(#[from] GitHubV2Error),
}

/// Encrypted credential payload serialized as JSON and stored inside
/// `git_integrations.encrypted_credentials` (AES-256-GCM via `EncryptionService`).
///
/// Custom [`fmt::Debug`] guarantees secret fields NEVER reach logs or errors.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum GitCredentialEnvelope {
    Pat {
        token: String,
    },
    GithubAppManifest {
        app_id: i64,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        app_slug: Option<String>,
        private_key_pem: String,
    },
    GithubAppManaged {
        installation_id: i64,
        #[serde(default)]
        broker_token: Option<String>,
    },
}

impl fmt::Debug for GitCredentialEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pat { .. } => f.write_str("GitCredentialEnvelope::Pat([redacted])"),
            Self::GithubAppManifest {
                app_id, app_slug, ..
            } => f
                .debug_struct("GitCredentialEnvelope::GithubAppManifest")
                .field("app_id", app_id)
                .field("app_slug", app_slug)
                .field("private_key_pem", &"[redacted]")
                .finish(),
            Self::GithubAppManaged {
                installation_id, ..
            } => f
                .debug_struct("GitCredentialEnvelope::GithubAppManaged")
                .field("installation_id", installation_id)
                .field("broker_token", &"[redacted]")
                .finish(),
        }
    }
}

impl GitCredentialEnvelope {
    pub const fn mode_label(&self) -> &'static str {
        match self {
            Self::Pat { .. } => "pat",
            Self::GithubAppManifest { .. } => "github_app_manifest",
            Self::GithubAppManaged { .. } => "github_app_managed",
        }
    }
}

/// GitHub App Manifest JSON payload (1-click private App registration).
///
/// Deliberately requests ONLY minimal repository permissions (`contents: write`,
/// `pull_requests: write`, `metadata: read`) and NEVER requests `workflows: write`.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitHubAppManifest {
    pub name: String,
    pub url: String,
    pub hook_attributes: GitHubAppHookAttributes,
    pub redirect_url: String,
    pub public: bool,
    pub default_permissions: GitHubAppPermissions,
    pub default_events: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitHubAppHookAttributes {
    pub url: String,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct GitHubAppPermissions {
    pub contents: String,
    pub pull_requests: String,
    pub metadata: String,
}

/// Build the 1-click GitHub App Manifest JSON for self-hosted / sovereign installs.
///
/// `public_base_url` is the external HTTPS origin of this nano deployment (e.g.
/// `https://siem.example.com`). When `enable_webhooks` is false (NAT / poll-only),
/// `hook_attributes.active` is set to `false` so GitHub does not attempt inbound delivery.
pub fn build_github_app_manifest(
    app_name: &str,
    public_base_url: &str,
    enable_webhooks: bool,
) -> GitHubAppManifest {
    let trimmed = public_base_url.trim().trim_end_matches('/');
    let clean_name = if app_name.trim().is_empty() {
        "nano-siem-gitops".to_string()
    } else {
        app_name.trim().chars().take(34).collect()
    };
    GitHubAppManifest {
        name: clean_name,
        url: trimmed.to_string(),
        hook_attributes: GitHubAppHookAttributes {
            url: format!("{trimmed}/api/webhooks/github"),
            active: enable_webhooks,
        },
        redirect_url: format!("{trimmed}/settings/git?github_app_callback=1"),
        public: false,
        default_permissions: GitHubAppPermissions {
            contents: "write".to_string(),
            pull_requests: "write".to_string(),
            metadata: "read".to_string(),
        },
        default_events: vec!["push".to_string(), "pull_request".to_string()],
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct GitHubAppJwtClaims {
    /// Issued at (60s in the past to tolerate clock drift).
    iat: i64,
    /// Expiration (max 10 minutes per GitHub App spec; we use 9 minutes = 540s).
    exp: i64,
    /// GitHub App numeric ID as string.
    iss: String,
}

/// Validate that `private_key_pem` can be parsed as an RSA PEM private key for RS256 JWT signing.
pub fn validate_github_app_rsa_pem(private_key_pem: &str) -> Result<(), GitCredentialError> {
    EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map(|_| ())
        .map_err(|e| GitCredentialError::JwtSigning(format!("invalid RSA PEM key: {e}")))
}

/// Mint a short-lived RS256 GitHub App JWT (`iat = now - 60`, `exp = now + 540`).
pub fn mint_github_app_jwt(
    app_id: i64,
    private_key_pem: &str,
    now_secs: i64,
) -> Result<String, GitCredentialError> {
    if app_id <= 0 {
        return Err(GitCredentialError::JwtSigning(
            "github_app_id must be positive".to_string(),
        ));
    }
    let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map_err(|e| GitCredentialError::JwtSigning(format!("invalid RSA PEM key: {e}")))?;
    let claims = GitHubAppJwtClaims {
        iat: now_secs - 60,
        exp: now_secs + 540,
        iss: app_id.to_string(),
    };
    let header = Header::new(Algorithm::RS256);
    encode(&header, &claims, &key)
        .map_err(|e| GitCredentialError::JwtSigning(format!("JWT encode failed: {e}")))
}

#[derive(Clone)]
struct CachedToken {
    token: String,
    expires_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct BrokerTokenResponse {
    token: String,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
}

/// Cache key isolating installation tokens by integration, auth mode, and installation ID.
type TokenCacheKey = (Uuid, GitAuthMode, Option<i64>);

/// Resolves bearer access tokens for any configured [`GitIntegration`] auth mode,
/// with in-memory caching of 1h rotating GitHub App installation tokens.
#[derive(Clone)]
pub struct GitCredentialProvider {
    client: GitHubClientV2,
    broker_http: reqwest::Client,
    broker_url: Option<String>,
    broker_token: Option<String>,
    airgap: bool,
    cache: Arc<DashMap<TokenCacheKey, CachedToken>>,
    #[cfg(test)]
    skip_broker_ssrf: bool,
}

impl GitCredentialProvider {
    pub fn new(airgap: bool) -> Self {
        Self::with_client(
            GitHubClientV2::new(airgap),
            std::env::var(ENV_GITHUB_APP_BROKER_URL)
                .ok()
                .filter(|v| !v.trim().is_empty()),
            std::env::var(ENV_GITHUB_APP_BROKER_TOKEN)
                .ok()
                .filter(|v| !v.trim().is_empty()),
            airgap,
        )
    }

    pub fn with_client(
        client: GitHubClientV2,
        broker_url: Option<String>,
        broker_token: Option<String>,
        airgap: bool,
    ) -> Self {
        let broker_http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .user_agent("nano-siem")
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("Failed to create Git credential broker HTTP client");
        Self {
            client,
            broker_http,
            broker_url,
            broker_token,
            airgap,
            cache: Arc::new(DashMap::new()),
            #[cfg(test)]
            skip_broker_ssrf: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_broker(
        client: GitHubClientV2,
        broker_url: Option<String>,
        broker_token: Option<String>,
        airgap: bool,
    ) -> Self {
        let mut this = Self::with_client(client, broker_url, broker_token, airgap);
        this.skip_broker_ssrf = true;
        this
    }

    pub fn client(&self) -> &GitHubClientV2 {
        &self.client
    }

    /// Evict all cached installation tokens for `integration_id` (e.g. after credential rotation or deletion).
    pub fn invalidate(&self, integration_id: Uuid) {
        self.cache.retain(|(id, _, _), _| *id != integration_id);
    }

    /// Resolve a ready-to-use GitHub bearer access token for `integration`.
    pub async fn resolve_access_token(
        &self,
        integration: &GitIntegration,
        envelope: Option<&GitCredentialEnvelope>,
    ) -> Result<String, GitCredentialError> {
        ensure_git_egress_allowed(self.airgap || crate::ai_provider::airgap_mode_enabled())?;

        match integration.auth_mode {
            GitAuthMode::Pat => {
                let Some(env) = envelope else {
                    return Err(GitCredentialError::NotConfigured);
                };
                match env {
                    GitCredentialEnvelope::Pat { token } if !token.trim().is_empty() => {
                        Ok(token.clone())
                    }
                    GitCredentialEnvelope::Pat { .. } => Err(GitCredentialError::NotConfigured),
                    other => Err(GitCredentialError::ModeMismatch {
                        expected: "pat",
                        actual: other.mode_label(),
                    }),
                }
            }
            GitAuthMode::GithubAppManifest => {
                let Some(env) = envelope else {
                    return Err(GitCredentialError::NotConfigured);
                };
                let (app_id, private_key_pem) = match env {
                    GitCredentialEnvelope::GithubAppManifest {
                        app_id,
                        private_key_pem,
                        ..
                    } => (*app_id, private_key_pem.as_str()),
                    other => {
                        return Err(GitCredentialError::ModeMismatch {
                            expected: "github_app_manifest",
                            actual: other.mode_label(),
                        });
                    }
                };
                let installation_id = integration
                    .github_installation_id
                    .ok_or(GitCredentialError::MissingInstallationId)?;

                let cache_key: TokenCacheKey =
                    (integration.id, integration.auth_mode, Some(installation_id));
                if let Some(token) = self.cached_token(cache_key) {
                    return Ok(token);
                }

                let app_jwt = mint_github_app_jwt(app_id, private_key_pem, Utc::now().timestamp())?;
                let minted = self
                    .client
                    .mint_installation_token(&app_jwt, installation_id)
                    .await?;
                self.cache.insert(
                    cache_key,
                    CachedToken {
                        token: minted.token.clone(),
                        expires_at: minted.expires_at,
                    },
                );
                Ok(minted.token)
            }
            GitAuthMode::GithubAppManaged => {
                let installation_id = integration
                    .github_installation_id
                    .or_else(|| match envelope {
                        Some(GitCredentialEnvelope::GithubAppManaged {
                            installation_id, ..
                        }) => Some(*installation_id),
                        _ => None,
                    })
                    .ok_or(GitCredentialError::MissingInstallationId)?;

                let cache_key: TokenCacheKey =
                    (integration.id, integration.auth_mode, Some(installation_id));
                if let Some(token) = self.cached_token(cache_key) {
                    return Ok(token);
                }

                let broker_token = match envelope {
                    Some(GitCredentialEnvelope::GithubAppManaged { broker_token, .. }) => {
                        broker_token.clone().or_else(|| self.broker_token.clone())
                    }
                    _ => self.broker_token.clone(),
                };

                let minted = self
                    .request_broker_token(
                        installation_id,
                        &integration.owner,
                        &integration.repo,
                        broker_token.as_deref(),
                    )
                    .await?;
                let expires_at = minted
                    .expires_at
                    .unwrap_or_else(|| Utc::now() + Duration::minutes(50));
                self.cache.insert(
                    cache_key,
                    CachedToken {
                        token: minted.token.clone(),
                        expires_at,
                    },
                );
                Ok(minted.token)
            }
        }
    }

    fn cached_token(&self, key: TokenCacheKey) -> Option<String> {
        let refresh_cutoff = Utc::now() + Duration::seconds(TOKEN_REFRESH_SKEW_SECS);
        let token = self.cache.get(&key).and_then(|entry| {
            if entry.expires_at > refresh_cutoff {
                Some(entry.token.clone())
            } else {
                None
            }
        });
        if token.is_none() {
            // Evict expired entry so stale tokens never linger in memory.
            self.cache
                .remove_if(&key, |_, entry| entry.expires_at <= refresh_cutoff);
        }
        token
    }

    async fn request_broker_token(
        &self,
        installation_id: i64,
        owner: &str,
        repo: &str,
        broker_token: Option<&str>,
    ) -> Result<BrokerTokenResponse, GitCredentialError> {
        let base_url = self
            .broker_url
            .as_deref()
            .ok_or(GitCredentialError::BrokerNotConfigured)?;
        let endpoint = format!(
            "{}/v1/github-app/installations/{installation_id}/token",
            base_url.trim_end_matches('/')
        );

        let parsed = reqwest::Url::parse(&endpoint)
            .map_err(|e| GitCredentialError::BrokerBlocked(format!("invalid broker URL: {e}")))?;
        #[cfg(not(test))]
        let require_https = true;
        #[cfg(test)]
        let require_https = !self.skip_broker_ssrf;
        if require_https && parsed.scheme() != "https" {
            return Err(GitCredentialError::BrokerBlocked(
                "NANO_GITHUB_APP_BROKER_URL must use https://".to_string(),
            ));
        }

        #[cfg(test)]
        let do_ssrf = !self.skip_broker_ssrf;
        #[cfg(not(test))]
        let do_ssrf = true;
        let http_client = if do_ssrf {
            // Validate & resolve DNS once, then pin the reqwest client to the
            // exact validated IP addresses via `pin_resolved_addrs` so DNS
            // cannot rebind between SSRF check and TCP connect.
            let (validated_url, addrs) = SsrfValidator::new(SsrfConfig::default())
                .validate_and_resolve(&endpoint)
                .await
                .map_err(|e| GitCredentialError::BrokerBlocked(e.to_string()))?;
            let builder = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(20))
                .user_agent("nano-siem")
                .redirect(reqwest::redirect::Policy::none());
            // Operator-configured broker URL honors `HTTPS_PROXY` via `ProxyPolicy::Environment`
            // (matching `GitHubClientV2` egress proxy parity) while keeping DNS pinning when direct.
            pin_resolved_addrs(builder, &validated_url, &addrs, ProxyPolicy::Environment)
                .map_err(|e| GitCredentialError::BrokerBlocked(e.to_string()))?
                .build()
                .map_err(|e| GitCredentialError::BrokerFailed(e.to_string()))?
        } else {
            crate::egress_proxy::require_env_proxy(&endpoint)
                .map_err(|e| GitCredentialError::BrokerBlocked(e.to_string()))?;
            self.broker_http.clone()
        };

        let mut req = http_client.post(&endpoint).json(&serde_json::json!({
            "owner": owner,
            "repo": repo,
        }));
        if let Some(tok) = broker_token.filter(|t| !t.trim().is_empty()) {
            req = req.header("Authorization", format!("Bearer {tok}"));
        }

        let resp = req
            .send()
            .await
            .map_err(|e| GitCredentialError::BrokerFailed(e.to_string()))?;
        let status = resp.status();
        let bytes = read_capped_body(resp, MAX_BROKER_RESPONSE_BYTES)
            .await
            .map_err(|e| GitCredentialError::BrokerFailed(e.to_string()))?;
        let text = String::from_utf8_lossy(&bytes);
        if !status.is_success() {
            return Err(GitCredentialError::BrokerFailed(format!(
                "broker returned HTTP {}: {}",
                status.as_u16(),
                text.chars().take(200).collect::<String>()
            )));
        }
        serde_json::from_str::<BrokerTokenResponse>(&text)
            .map_err(|e| GitCredentialError::BrokerFailed(format!("invalid broker JSON: {e}")))
    }
}
