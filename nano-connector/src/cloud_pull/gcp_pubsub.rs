// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust GCP OAuth2 (RS256 service-account JWT + GCE metadata server) and
//! native GCP Pub/Sub pull driver replacing Vector's `gcp_pubsub` source.
//!
//! Durability guarantee: `POST ...:acknowledge` is called with ONLY the `ackIds`
//! of messages whose HEC batches received HTTP `200 OK` from `nanostore`. On
//! `429`/`503` backpressure, un-ingested messages are NEVER acknowledged so
//! Pub/Sub redelivers them after `ackDeadlineSeconds`.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{rand, signature};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::sync::{Mutex, RwLock, watch};
use url::Url;

use nanosiem_core::credentials::gcp_credentials::{check_oauth_token_uri, check_pubsub_endpoint};

use crate::cloud_pull::aws_sigv4::{build_validated_http_client, is_loopback_url};
use crate::cloud_pull::router::{CloudPullHecEmitter, CloudPullRouter, EmitError, PulledEvent};
use crate::cloud_pull::{
    AbortOnDrop, BatchProgressRecorder, POINT_FORWARD_GRACE_MS, backoff_with_jitter,
    run_or_cancel, sanitize_reqwest_error, sleep_or_cancel,
};
use crate::service::feed::Secret;

const DEFAULT_GCP_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_GCP_PUBSUB_ENDPOINT: &str = "https://pubsub.googleapis.com";
const DEFAULT_GCE_METADATA_BASE: &str = "http://metadata.google.internal";
const GCP_PUBSUB_SCOPE: &str = "https://www.googleapis.com/auth/pubsub";

/// Refresh cached OAuth2 access tokens 5 minutes before expiration.
pub const GCP_TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

const DEFAULT_MAX_MESSAGES: u32 = 100;
const MIN_ACK_DEADLINE_SECS: u64 = 10;
const MAX_ACK_DEADLINE_SECS: u64 = 600;
const DEFAULT_ACK_DEADLINE_SECS: u64 = 600;
const BACKOFF_BASE: Duration = Duration::from_millis(500);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

fn gcp_poison_max_attempts() -> u32 {
    std::env::var("NANO_CLOUD_PULL_POISON_MAX_ATTEMPTS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(1, 100))
        .unwrap_or(nanosiem_core::system_health::DEFAULT_POISON_MAX_ATTEMPTS)
}

fn gcp_auth_status(err: &GcpError) -> Option<u16> {
    match err {
        GcpError::Emit(EmitError::Auth { status }) => Some(*status),
        GcpError::OAuthHttp { status, .. } | GcpError::PubSubHttp { status, .. }
            if nanosiem_core::system_health::is_auth_status_code(*status) =>
        {
            Some(*status)
        }
        // Google OAuth2 returns HTTP 400 with `invalid_grant` / `invalid_client` /
        // `unauthorized_client` when a service account key or refresh token is
        // revoked or expired; never classify transient 5xx/429/transport errors as auth.
        GcpError::OAuthHttp { status: 400, detail } => {
            let lower = detail.to_ascii_lowercase();
            if lower.contains("invalid_grant")
                || lower.contains("invalid_client")
                || lower.contains("unauthorized_client")
            {
                Some(401)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Errors returned by GCP OAuth2 or Pub/Sub pull operations.
#[derive(Debug, thiserror::Error)]
pub enum GcpError {
    #[error("invalid GCP Pub/Sub configuration: {0}")]
    Config(String),
    #[error("endpoint failed SSRF safety check: {0}")]
    SsrfBlocked(String),
    /// The configured endpoint or token address is not Google's.
    #[error("endpoint disallowed: {0}")]
    EndpointRefused(String),
    #[error("GCP private key or JWT signing failed: {0}")]
    Signing(String),
    #[error("GCP OAuth2 token exchange failed (HTTP {status}): {detail}")]
    OAuthHttp { status: u16, detail: String },
    #[error("GCP Pub/Sub API failed (HTTP {status}): {detail}")]
    PubSubHttp { status: u16, detail: String },
    #[error("GCP Pub/Sub throttled (HTTP {status})")]
    Throttled {
        status: u16,
        retry_after: Option<Duration>,
    },
    #[error("GCP transport error: {0}")]
    Transport(String),
    #[error("failed to parse GCP response: {0}")]
    Parse(String),
    #[error("HEC emit error: {0}")]
    Emit(#[from] EmitError),
}

/// Normalize a Pub/Sub subscription name by stripping any
/// `projects/<proj>/subscriptions/` prefix (matches
/// `nanosiem_core::source_configs::service::normalize_pubsub_subscription`).
pub fn normalize_pubsub_subscription(raw: &str) -> &str {
    raw.rsplit_once("/subscriptions/")
        .map(|(_, name)| name)
        .unwrap_or(raw)
        .trim_matches('/')
}

/// Parsed GCP service-account JSON (`credentials_json`).
/// `Debug` strictly redacts `private_key`.
#[derive(Clone, Deserialize)]
pub struct GcpServiceAccount {
    pub client_email: String,
    private_key: String,
    #[serde(default)]
    pub token_uri: Option<String>,
    #[serde(default)]
    pub private_key_id: Option<String>,
}

impl fmt::Debug for GcpServiceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpServiceAccount")
            .field("client_email", &self.client_email)
            .field("private_key", &"<redacted>")
            .field("token_uri", &self.token_uri)
            .field("private_key_id", &self.private_key_id)
            .finish()
    }
}

impl GcpServiceAccount {
    /// Parse a GCP service-account JSON string.
    pub fn from_json_str(json_str: &str) -> Result<Self, GcpError> {
        let sa: Self = serde_json::from_str(json_str)
            .map_err(|e| GcpError::Config(format!("invalid GCP service-account JSON: {e}")))?;
        if sa.client_email.trim().is_empty() {
            return Err(GcpError::Config(
                "GCP service-account JSON missing client_email".into(),
            ));
        }
        if sa.private_key.trim().is_empty() {
            return Err(GcpError::Config(
                "GCP service-account JSON missing private_key".into(),
            ));
        }
        Ok(sa)
    }

    pub fn token_uri(&self) -> &str {
        self.token_uri
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GCP_TOKEN_URI)
    }
}

/// Parsed GCP `authorized_user` Application Default Credentials JSON
/// (`gcloud auth application-default login`). `Debug` redacts all secrets.
#[derive(Clone)]
pub struct GcpAuthorizedUser {
    pub client_id: String,
    client_secret: Secret,
    refresh_token: Secret,
    pub token_uri: Option<String>,
}

impl fmt::Debug for GcpAuthorizedUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpAuthorizedUser")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .field("token_uri", &self.token_uri)
            .finish()
    }
}

#[derive(Deserialize)]
struct RawAuthorizedUser {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    token_uri: Option<String>,
}

impl GcpAuthorizedUser {
    /// Parse a GCP `authorized_user` JSON string.
    pub fn from_json_str(json_str: &str) -> Result<Self, GcpError> {
        let raw: RawAuthorizedUser = serde_json::from_str(json_str)
            .map_err(|e| GcpError::Config(format!("invalid GCP authorized_user JSON: {e}")))?;
        if raw.client_id.trim().is_empty() {
            return Err(GcpError::Config(
                "GCP authorized_user JSON missing client_id".into(),
            ));
        }
        if raw.client_secret.trim().is_empty() {
            return Err(GcpError::Config(
                "GCP authorized_user JSON missing client_secret".into(),
            ));
        }
        if raw.refresh_token.trim().is_empty() {
            return Err(GcpError::Config(
                "GCP authorized_user JSON missing refresh_token".into(),
            ));
        }
        Ok(Self {
            client_id: raw.client_id.trim().to_string(),
            client_secret: Secret::new(raw.client_secret.trim().to_string()),
            refresh_token: Secret::new(raw.refresh_token.trim().to_string()),
            token_uri: raw
                .token_uri
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        })
    }

    pub fn token_uri(&self) -> &str {
        self.token_uri
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GCP_TOKEN_URI)
    }
}

/// Decode a PEM RSA private key (PKCS#8 `BEGIN PRIVATE KEY` or PKCS#1
/// `BEGIN RSA PRIVATE KEY`) into an `aws_lc_rs::signature::RsaKeyPair`.
pub fn decode_rsa_private_key_pem(pem: &str) -> Result<signature::RsaKeyPair, GcpError> {
    let normalized = pem.replace("\\n", "\n");
    let is_pkcs1 = normalized.contains("BEGIN RSA PRIVATE KEY");

    let b64: String = normalized
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .collect::<String>()
        .split_whitespace()
        .collect();
    if b64.is_empty() {
        return Err(GcpError::Signing("empty RSA PEM private key".into()));
    }
    let der = STANDARD
        .decode(b64)
        .map_err(|e| GcpError::Signing(format!("invalid base64 in PEM private key: {e}")))?;

    if !is_pkcs1 {
        if let Ok(kp) = signature::RsaKeyPair::from_pkcs8(&der) {
            return Ok(kp);
        }
    }

    // Wrap PKCS#1 RSAPrivateKey DER inside PKCS#8 PrivateKeyInfo DER.
    let pkcs8 = wrap_pkcs1_in_pkcs8(&der);
    signature::RsaKeyPair::from_pkcs8(&pkcs8)
        .map_err(|e| GcpError::Signing(format!("RSA private key rejected: {e}")))
}

/// Wrap raw PKCS#1 `RSAPrivateKey` DER bytes into a PKCS#8 `PrivateKeyInfo` DER
/// envelope (`SEQUENCE { INTEGER 0, AlgorithmIdentifier(rsaEncryption, NULL), OCTET STRING(pkcs1) }`).
fn wrap_pkcs1_in_pkcs8(pkcs1_der: &[u8]) -> Vec<u8> {
    // INTEGER 0
    const VERSION: &[u8] = &[0x02, 0x01, 0x00];
    // SEQUENCE { OID 1.2.840.113549.1.1.1 (rsaEncryption), NULL }
    const RSA_ALG_ID: &[u8] = &[
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];

    let mut octet_string = Vec::with_capacity(pkcs1_der.len() + 6);
    octet_string.push(0x04); // OCTET STRING tag
    push_der_length(&mut octet_string, pkcs1_der.len());
    octet_string.extend_from_slice(pkcs1_der);

    let seq_content_len = VERSION.len() + RSA_ALG_ID.len() + octet_string.len();
    let mut pkcs8 = Vec::with_capacity(seq_content_len + 6);
    pkcs8.push(0x30); // SEQUENCE tag
    push_der_length(&mut pkcs8, seq_content_len);
    pkcs8.extend_from_slice(VERSION);
    pkcs8.extend_from_slice(RSA_ALG_ID);
    pkcs8.extend_from_slice(&octet_string);
    pkcs8
}

fn push_der_length(buf: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xff {
        buf.push(0x81);
        buf.push(len as u8);
    } else if len <= 0xffff {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push((len & 0xff) as u8);
    } else if len <= 0xff_ffff {
        buf.push(0x83);
        buf.push((len >> 16) as u8);
        buf.push(((len >> 8) & 0xff) as u8);
        buf.push((len & 0xff) as u8);
    } else {
        buf.push(0x84);
        buf.push((len >> 24) as u8);
        buf.push(((len >> 16) & 0xff) as u8);
        buf.push(((len >> 8) & 0xff) as u8);
        buf.push((len & 0xff) as u8);
    }
}

/// Sign an RFC 7523 RS256 JWT assertion for GCP OAuth2 token exchange.
pub fn sign_gcp_jwt(
    sa: &GcpServiceAccount,
    scope: &str,
    now: DateTime<Utc>,
) -> Result<String, GcpError> {
    let key = decode_rsa_private_key_pem(&sa.private_key)?;
    let iat = now.timestamp();
    let exp = iat + 3600;

    let mut header = json!({
        "alg": "RS256",
        "typ": "JWT",
    });
    if let Some(ref kid) = sa.private_key_id {
        if !kid.trim().is_empty() {
            header["kid"] = Value::String(kid.trim().to_string());
        }
    }

    let claims = json!({
        "iss": sa.client_email.trim(),
        "scope": scope,
        "aud": sa.token_uri(),
        "iat": iat,
        "exp": exp,
    });

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
        URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes()),
    );

    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &rand::SystemRandom::new(),
        signing_input.as_bytes(),
        &mut sig,
    )
    .map_err(|e| GcpError::Signing(format!("RS256 signing failed: {e}")))?;

    Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig)))
}

#[derive(Clone)]
struct CachedGcpToken {
    token: Secret,
    expires_at: DateTime<Utc>,
}

impl CachedGcpToken {
    fn is_expiring_within(&self, now: DateTime<Utc>, margin: Duration) -> bool {
        let margin_chrono = ChronoDuration::from_std(margin)
            .unwrap_or_else(|_| ChronoDuration::seconds(300));
        now + margin_chrono >= self.expires_at
    }
}

#[derive(Clone)]
enum GcpAuthMode {
    ServiceAccount(Arc<GcpServiceAccount>),
    AuthorizedUser(Arc<GcpAuthorizedUser>),
    GceMetadata { base_url: String },
}

/// Async GCP OAuth2 access-token provider (Service Account RS256 JWT,
/// `authorized_user` OAuth2 refresh-token exchange, or GCE metadata server)
/// with thread-safe caching and 5-minute pre-expiry refresh.
#[derive(Clone)]
pub struct GcpTokenProvider {
    mode: GcpAuthMode,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<CachedGcpToken>>>,
    refresh_lock: Arc<Mutex<()>>,
    allow_loopback_for_tests: bool,
}

impl fmt::Debug for GcpTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.mode {
            GcpAuthMode::ServiceAccount(sa) => f
                .debug_struct("GcpTokenProvider")
                .field("mode", &"service_account")
                .field("client_email", &sa.client_email)
                .finish(),
            GcpAuthMode::AuthorizedUser(au) => f
                .debug_struct("GcpTokenProvider")
                .field("mode", &"authorized_user")
                .field("client_id", &au.client_id)
                .finish(),
            GcpAuthMode::GceMetadata { base_url } => f
                .debug_struct("GcpTokenProvider")
                .field("mode", &"gce_metadata")
                .field("base_url", base_url)
                .finish(),
        }
    }
}

impl GcpTokenProvider {
    /// Production constructor from optional `credentials_json` (when `None` or
    /// empty, falls back to GCE metadata server). Always enforces SSRF checks
    /// (`allow_loopback_for_tests = false`).
    pub fn from_credentials_json(credentials_json: Option<&str>) -> Result<Self, GcpError> {
        Self::build(credentials_json, None, false)
    }

    /// Test constructor permitting loopback `token_uri` or mock GCE metadata URL.
    pub fn for_tests(
        credentials_json: Option<&str>,
        metadata_base_url: Option<String>,
    ) -> Result<Self, GcpError> {
        Self::build(credentials_json, metadata_base_url, true)
    }

    fn build(
        credentials_json: Option<&str>,
        metadata_base_url: Option<String>,
        allow_loopback_for_tests: bool,
    ) -> Result<Self, GcpError> {
        let mode = match credentials_json.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                    GcpError::Config(format!("invalid GCP credentials JSON: {e}"))
                })?;
                let cred_type = parsed
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::trim);
                match cred_type {
                    None | Some("service_account") => {
                        let sa = GcpServiceAccount::from_json_str(raw)?;
                        validate_token_uri(sa.token_uri(), allow_loopback_for_tests)?;
                        GcpAuthMode::ServiceAccount(Arc::new(sa))
                    }
                    Some("authorized_user") => {
                        let au = GcpAuthorizedUser::from_json_str(raw)?;
                        validate_token_uri(au.token_uri(), allow_loopback_for_tests)?;
                        GcpAuthMode::AuthorizedUser(Arc::new(au))
                    }
                    Some("external_account") => {
                        return Err(GcpError::Config(
                            "unsupported GCP credentials type 'external_account' (Workload Identity Federation) in native gcp_pubsub pull; use 'service_account', 'authorized_user', or GCE/GKE ambient metadata credentials"
                                .into(),
                        ));
                    }
                    Some("impersonated_service_account") => {
                        return Err(GcpError::Config(
                            "unsupported GCP credentials type 'impersonated_service_account' in native gcp_pubsub pull; use 'service_account', 'authorized_user', or GCE/GKE ambient metadata credentials"
                                .into(),
                        ));
                    }
                    Some(other) => {
                        let shown: String = other.chars().take(64).collect();
                        return Err(GcpError::Config(format!(
                            "unsupported GCP credentials type '{shown}'; expected 'service_account' or 'authorized_user'"
                        )));
                    }
                }
            }
            None => {
                // Wave 6C (C3): the GCE/GKE metadata identity is the platform's, not the
                // source owner's; only with the operator's opt-in (tests use a mock server).
                if !allow_loopback_for_tests && !crate::cloud_pull::aws_sigv4::ambient_iam_env_opt_in() {
                    return Err(GcpError::Config(
                        "GCE/GKE metadata (ambient) credentials are disabled: supply service account credentials JSON, or have an operator set NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true"
                            .into(),
                    ));
                }
                GcpAuthMode::GceMetadata {
                    base_url: metadata_base_url
                        .unwrap_or_else(|| DEFAULT_GCE_METADATA_BASE.to_string()),
                }
            }
        };

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-gcp/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                GcpError::Config(format!(
                    "failed to build GCP auth HTTP client: {}",
                    sanitize_reqwest_error(&e)
                ))
            })?;

        Ok(Self {
            mode,
            http,
            cache: Arc::new(RwLock::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
            allow_loopback_for_tests,
        })
    }

    /// Obtain a valid bearer access token, refreshing automatically 5 minutes
    /// before expiry.
    pub async fn access_token(&self) -> Result<Secret, GcpError> {
        let now = Utc::now();
        {
            let guard = self.cache.read().await;
            if let Some(ref cached) = *guard {
                if !cached.is_expiring_within(now, GCP_TOKEN_REFRESH_MARGIN) {
                    return Ok(cached.token.clone());
                }
            }
        }

        let _refresh = self.refresh_lock.lock().await;
        let now = Utc::now();
        {
            let guard = self.cache.read().await;
            if let Some(ref cached) = *guard {
                if !cached.is_expiring_within(now, GCP_TOKEN_REFRESH_MARGIN) {
                    return Ok(cached.token.clone());
                }
            }
        }

        let fresh = self.fetch_fresh_token().await?;
        let tok = fresh.token.clone();
        {
            let mut guard = self.cache.write().await;
            *guard = Some(fresh);
        }
        Ok(tok)
    }

    /// Drop cached token (e.g. after receiving HTTP 401 from Pub/Sub).
    pub async fn invalidate(&self) {
        let mut guard = self.cache.write().await;
        *guard = None;
    }

    async fn fetch_fresh_token(&self) -> Result<CachedGcpToken, GcpError> {
        match &self.mode {
            GcpAuthMode::ServiceAccount(sa) => {
                let token_uri = sa.token_uri();
                let (http, validated) = build_validated_http_client(
                    token_uri,
                    self.allow_loopback_for_tests,
                    &self.http,
                    Duration::from_secs(10),
                    Duration::from_secs(30),
                    concat!("nano-connector-gcp/", env!("CARGO_PKG_VERSION")),
                )
                .await
                .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

                let assertion = sign_gcp_jwt(sa, GCP_PUBSUB_SCOPE, Utc::now())?;
                let body = {
                    let mut form = url::form_urlencoded::Serializer::new(String::new());
                    form.append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                        .append_pair("assertion", &assertion);
                    form.finish()
                };

                let resp = http
                    .post(validated)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(body)
                    .send()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                let status = resp.status().as_u16();
                let text = resp
                    .text()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                if !(200..300).contains(&status) {
                    let detail = extract_gcp_error_message(&text)
                        .unwrap_or_else(|| "OAuth2 token exchange failed".to_string());
                    return Err(GcpError::OAuthHttp { status, detail });
                }

                parse_oauth_token_response(&text)
            }
            GcpAuthMode::AuthorizedUser(au) => {
                let token_uri = au.token_uri();
                let (http, validated) = build_validated_http_client(
                    token_uri,
                    self.allow_loopback_for_tests,
                    &self.http,
                    Duration::from_secs(10),
                    Duration::from_secs(30),
                    concat!("nano-connector-gcp/", env!("CARGO_PKG_VERSION")),
                )
                .await
                .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

                let body = {
                    let mut form = url::form_urlencoded::Serializer::new(String::new());
                    form.append_pair("grant_type", "refresh_token")
                        .append_pair("client_id", &au.client_id)
                        .append_pair("client_secret", au.client_secret.expose())
                        .append_pair("refresh_token", au.refresh_token.expose());
                    form.finish()
                };

                let resp = http
                    .post(validated)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(body)
                    .send()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                let status = resp.status().as_u16();
                let text = resp
                    .text()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                if !(200..300).contains(&status) {
                    let detail = extract_gcp_error_message(&text)
                        .unwrap_or_else(|| "OAuth2 refresh_token exchange failed".to_string());
                    return Err(GcpError::OAuthHttp { status, detail });
                }

                parse_oauth_token_response(&text)
            }
            GcpAuthMode::GceMetadata { base_url } => {
                let url = format!(
                    "{}/computeMetadata/v1/instance/service-accounts/default/token",
                    base_url.trim_end_matches('/')
                );
                let resp = self
                    .http
                    .get(&url)
                    .header("Metadata-Flavor", "Google")
                    .send()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                let status = resp.status().as_u16();
                let text = resp
                    .text()
                    .await
                    .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

                if !(200..300).contains(&status) {
                    return Err(GcpError::OAuthHttp {
                        status,
                        detail: format!("GCE metadata token fetch failed (HTTP {status})"),
                    });
                }

                parse_oauth_token_response(&text)
            }
        }
    }
}

#[derive(Deserialize)]
struct OAuthTokenJson {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: i64,
}

fn default_expires_in() -> i64 {
    3600
}

fn parse_oauth_token_response(body: &str) -> Result<CachedGcpToken, GcpError> {
    let parsed: OAuthTokenJson = serde_json::from_str(body)
        .map_err(|e| GcpError::Parse(format!("invalid OAuth2 token response JSON: {e}")))?;
    if parsed.access_token.trim().is_empty() {
        return Err(GcpError::Parse(
            "OAuth2 token response carried empty access_token".into(),
        ));
    }
    let ttl_secs = parsed.expires_in.clamp(60, 86_400);
    Ok(CachedGcpToken {
        token: Secret::new(parsed.access_token),
        expires_at: Utc::now() + ChronoDuration::seconds(ttl_secs),
    })
}

fn extract_gcp_error_message(body: &str) -> Option<String> {
    let v: Value = serde_json::from_str(body).ok()?;
    if let Some(msg) = v.pointer("/error/message").and_then(Value::as_str) {
        return Some(msg.chars().take(200).collect());
    }
    if let Some(desc) = v.get("error_description").and_then(Value::as_str) {
        return Some(desc.chars().take(200).collect());
    }
    if let Some(err) = v.get("error").and_then(Value::as_str) {
        return Some(err.chars().take(200).collect());
    }
    None
}

// ============================================================================
// GcpPubSubDriver (`config_type = "gcp_pubsub"`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct GcpPubSubConfig {
    pub source_name: String,
    pub project: String,
    pub subscription: String,
    pub ack_deadline_secs: u64,
    pub endpoint: String,
    pub max_messages: u32,
    pub empty_poll_delay_ms: u64,
    pub include_backlog: bool,
    pub point_forward_cutoff_ms: Option<i64>,
    pub tenant_id: Option<String>,
    /// Strictly `false` in all production constructors.
    pub allow_loopback_for_tests: bool,
}

impl GcpPubSubConfig {
    /// Production constructor reading `source_configurations.connection_config`.
    pub fn from_connection_config(
        source_name: impl Into<String>,
        conn: &Value,
        tenant_id: Option<String>,
    ) -> Result<Self, GcpError> {
        let project = conn
            .get("project")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| GcpError::Config("gcp_pubsub connection_config.project is required".into()))?
            .to_string();

        let sub_raw = conn
            .get("subscription")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                GcpError::Config("gcp_pubsub connection_config.subscription is required".into())
            })?;
        let subscription = normalize_pubsub_subscription(sub_raw).to_string();
        if subscription.is_empty() {
            return Err(GcpError::Config(
                "gcp_pubsub connection_config.subscription normalized to empty".into(),
            ));
        }

        let ack_deadline_secs = conn
            .get("ack_deadline_secs")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_ACK_DEADLINE_SECS)
            .clamp(MIN_ACK_DEADLINE_SECS, MAX_ACK_DEADLINE_SECS);
        let endpoint = conn
            .get("endpoint")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GCP_PUBSUB_ENDPOINT)
            .to_string();
        let include_backlog = conn
            .get("include_backlog")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        Ok(Self {
            source_name: source_name.into(),
            project,
            subscription,
            ack_deadline_secs,
            endpoint,
            max_messages: DEFAULT_MAX_MESSAGES,
            empty_poll_delay_ms: 500,
            include_backlog,
            point_forward_cutoff_ms: None,
            tenant_id,
            allow_loopback_for_tests: false,
        })
    }

    /// Anchor point-forward backlog cutoff to `source_created_at - 5 minutes`
    /// unless `include_backlog == true`.
    pub fn with_point_forward_from_created_at(mut self, source_created_at: DateTime<Utc>) -> Self {
        self.point_forward_cutoff_ms = if self.include_backlog {
            None
        } else {
            Some(
                source_created_at
                    .timestamp_millis()
                    .saturating_sub(POINT_FORWARD_GRACE_MS),
            )
        };
        self
    }

    pub fn with_point_forward_cutoff_ms(mut self, cutoff_ms: Option<i64>) -> Self {
        self.point_forward_cutoff_ms = cutoff_ms;
        self
    }

    pub fn with_loopback_for_tests(mut self) -> Self {
        self.allow_loopback_for_tests = true;
        self
    }
}

/// Outcome of a single GCP Pub/Sub pull-emit-ack cycle.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PubSubPollOutcome {
    pub messages_received: usize,
    pub messages_acked: usize,
    pub messages_skipped: usize,
    pub events_emitted: usize,
    pub backpressured: bool,
    pub retry_after: Option<Duration>,
}

#[derive(Deserialize)]
struct PullResponse {
    #[serde(rename = "receivedMessages", default)]
    received_messages: Vec<ReceivedMessage>,
}

#[derive(Deserialize)]
struct ReceivedMessage {
    #[serde(rename = "ackId")]
    ack_id: String,
    #[serde(default)]
    message: Option<PubSubMessage>,
}

#[derive(Deserialize)]
struct PubSubMessage {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    attributes: HashMap<String, String>,
    #[serde(rename = "messageId", default)]
    message_id: Option<String>,
    #[serde(rename = "publishTime", default)]
    publish_time: Option<String>,
}

/// [`check_pubsub_endpoint`], or loopback in tests.
pub(super) fn validate_pubsub_endpoint(endpoint: &str, allow_loopback: bool) -> Result<Url, GcpError> {
    if allow_loopback {
        if let Some(url) = Url::parse(endpoint.trim()).ok().filter(is_loopback_url) {
            return Ok(url);
        }
    }
    check_pubsub_endpoint(endpoint).map_err(GcpError::EndpointRefused)
}

/// [`check_oauth_token_uri`], or loopback in tests.
fn validate_token_uri(token_uri: &str, allow_loopback: bool) -> Result<(), GcpError> {
    if allow_loopback && Url::parse(token_uri).is_ok_and(|url| is_loopback_url(&url)) {
        return Ok(());
    }
    check_oauth_token_uri(token_uri)
        .map_err(|e| GcpError::EndpointRefused(format!("the Google credentials' {e}")))
}

/// Native pull driver for `config_type = "gcp_pubsub"`.
pub struct GcpPubSubDriver {
    cfg: GcpPubSubConfig,
    http: reqwest::Client,
    token_provider: GcpTokenProvider,
    router: Arc<CloudPullRouter>,
    emitter: Arc<CloudPullHecEmitter>,
    pull_url: Url,
    ack_url: Url,
    modify_ack_url: Url,
    progress: Option<Arc<dyn BatchProgressRecorder>>,
    poison_tracker: nanosiem_core::system_health::PoisonPillTracker,
    circuit_key_override: Option<String>,
    credential_fingerprint: Option<String>,
    health_pool: Option<sqlx::PgPool>,
}

impl GcpPubSubDriver {
    pub fn new(
        cfg: GcpPubSubConfig,
        token_provider: GcpTokenProvider,
        router: CloudPullRouter,
        emitter: CloudPullHecEmitter,
    ) -> Result<Self, GcpError> {
        let base = validate_pubsub_endpoint(&cfg.endpoint, cfg.allow_loopback_for_tests)?;

        let project = cfg.project.trim();
        let sub = normalize_pubsub_subscription(&cfg.subscription);
        if !is_safe_gcp_resource_segment(project) {
            return Err(GcpError::Config(format!(
                "invalid GCP project identifier `{project}`"
            )));
        }
        if !is_safe_gcp_resource_segment(sub) {
            return Err(GcpError::Config(format!(
                "invalid GCP Pub/Sub subscription identifier `{sub}`"
            )));
        }

        let base_str = base.as_str().trim_end_matches('/');
        let pull_url = Url::parse(&format!(
            "{base_str}/v1/projects/{project}/subscriptions/{sub}:pull"
        ))
        .map_err(|e| GcpError::Config(format!("invalid Pub/Sub pull URL: {e}")))?;

        let ack_url = Url::parse(&format!(
            "{base_str}/v1/projects/{project}/subscriptions/{sub}:acknowledge"
        ))
        .map_err(|e| GcpError::Config(format!("invalid Pub/Sub acknowledge URL: {e}")))?;

        let modify_ack_url = Url::parse(&format!(
            "{base_str}/v1/projects/{project}/subscriptions/{sub}:modifyAckDeadline"
        ))
        .map_err(|e| GcpError::Config(format!("invalid Pub/Sub modifyAckDeadline URL: {e}")))?;

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                GcpError::Config(format!(
                    "failed to build Pub/Sub HTTP client: {}",
                    sanitize_reqwest_error(&e)
                ))
            })?;

        Ok(Self {
            cfg,
            http,
            token_provider,
            router: Arc::new(router),
            emitter: Arc::new(emitter),
            pull_url,
            ack_url,
            modify_ack_url,
            progress: None,
            poison_tracker: nanosiem_core::system_health::PoisonPillTracker::new(
                "cloud_pull:gcp_pubsub",
                gcp_poison_max_attempts(),
            ),
            circuit_key_override: None,
            credential_fingerprint: None,
            health_pool: None,
        })
    }

    /// Override the deterministic poison-message dead-letter cap (default 5).
    pub fn with_poison_max_attempts(mut self, max_attempts: u32) -> Self {
        self.poison_tracker = nanosiem_core::system_health::PoisonPillTracker::new(
            "cloud_pull:gcp_pubsub",
            max_attempts,
        );
        self
    }

    /// Wire shared circuit key, credential fingerprint, and PG health pool so
    /// 401/403 circuit transitions publish/resolve durably across processes.
    pub fn with_auth_circuit_context(
        mut self,
        source_id: uuid::Uuid,
        credential_fingerprint: String,
        health_pool: sqlx::PgPool,
    ) -> Self {
        self.circuit_key_override = Some(format!("cloud_pull:{source_id}"));
        self.credential_fingerprint = Some(credential_fingerprint);
        self.health_pool = Some(health_pool);
        self
    }

    /// Attach a progress recorder invoked after every durably emitted HEC batch.
    pub fn with_progress_recorder(mut self, recorder: Arc<dyn BatchProgressRecorder>) -> Self {
        self.progress = Some(recorder);
        self
    }

    /// Execute one `:pull` -> `:modifyAckDeadline` -> base64 decode -> route -> HEC emit -> `:acknowledge` cycle.
    ///
    /// Acknowledges ONLY the `ackIds` of messages whose HEC batch returned `200 OK`
    /// (plus backlog messages skipped by the point-forward cutoff).
    pub async fn poll_once(&self) -> Result<PubSubPollOutcome, GcpError> {
        let (_tx, mut rx) = watch::channel(false);
        self.poll_once_cancellable(&mut rx).await
    }

    /// Cancellable variant of [`Self::poll_once`] that aborts in-flight HTTP calls
    /// and `:modifyAckDeadline` heartbeats immediately when `cancel` fires.
    pub async fn poll_once_cancellable(
        &self,
        cancel: &mut watch::Receiver<bool>,
    ) -> Result<PubSubPollOutcome, GcpError> {
        let Some(received_res) = run_or_cancel(self.pull_messages(), cancel).await else {
            return Ok(PubSubPollOutcome::default());
        };
        let received = received_res?;
        let mut outcome = PubSubPollOutcome {
            messages_received: received.len(),
            ..Default::default()
        };
        if received.is_empty() {
            return Ok(outcome);
        }

        let effective_deadline = self
            .cfg
            .ack_deadline_secs
            .clamp(MIN_ACK_DEADLINE_SECS, MAX_ACK_DEADLINE_SECS);
        let sub_name = normalize_pubsub_subscription(&self.cfg.subscription).to_string();
        let mut ack_ids = Vec::with_capacity(received.len());
        let mut skipped_ack_ids = Vec::new();
        let mut events = Vec::with_capacity(received.len());

        for item in received {
            let msg = item.message.unwrap_or(PubSubMessage {
                data: None,
                attributes: HashMap::new(),
                message_id: None,
                publish_time: None,
            });

            // Point-forward backlog guard: skip & ack messages strictly older than cutoff.
            if let (Some(cutoff), Some(pub_str)) = (
                self.cfg.point_forward_cutoff_ms,
                msg.publish_time.as_deref(),
            ) {
                if let Ok(pub_dt) = DateTime::parse_from_rfc3339(pub_str.trim()) {
                    if pub_dt.timestamp_millis() < cutoff {
                        metrics::counter!(
                            "nano_cloud_pull_backlog_skipped_total",
                            "driver" => "gcp_pubsub"
                        )
                        .increment(1);
                        skipped_ack_ids.push(item.ack_id);
                        continue;
                    }
                }
            }

            let payload = match decode_pubsub_data(msg.data.as_deref()) {
                Ok(p) => {
                    if let Some(ref mid) = msg.message_id {
                        self.poison_tracker.record_success(mid);
                    }
                    p
                }
                Err(err) => {
                    let key = msg.message_id.as_deref().unwrap_or(&item.ack_id);
                    match self.poison_tracker.record_failure(key, Utc::now()) {
                        nanosiem_core::system_health::PoisonVerdict::DeadLetter {
                            attempts,
                            max_attempts,
                        } => {
                            tracing::error!(
                                source = %self.cfg.source_name,
                                message_id = %key,
                                attempts,
                                max_attempts,
                                error = %err,
                                "gcp_pubsub poison message hit dead-letter cap; acknowledging to stop infinite retry loop"
                            );
                            metrics::counter!(
                                "nano_cloud_pull_dead_letter_events_total",
                                "driver" => "gcp_pubsub",
                                "reason" => "poison_pill"
                            )
                            .increment(1);
                            skipped_ack_ids.push(item.ack_id);
                        }
                        nanosiem_core::system_health::PoisonVerdict::Retry {
                            attempts,
                            max_attempts,
                        } => {
                            tracing::warn!(
                                source = %self.cfg.source_name,
                                message_id = %key,
                                attempts,
                                max_attempts,
                                error = %err,
                                "gcp_pubsub message decode failed; leaving unacknowledged for bounded retry without blocking batch"
                            );
                        }
                    }
                    continue;
                }
            };
            ack_ids.push(item.ack_id);
            let mut ev = PulledEvent::new(payload);
            ev.tenant_id = self.cfg.tenant_id.clone();

            let mut attrs_obj = Map::with_capacity(msg.attributes.len());
            for (k, v) in msg.attributes {
                attrs_obj.insert(k, Value::String(v));
            }
            ev.fields
                .insert("attributes".into(), Value::Object(attrs_obj));
            ev.fields
                .insert("subscription".into(), Value::String(sub_name.clone()));
            ev.fields
                .insert("project".into(), Value::String(self.cfg.project.clone()));
            if let Some(mid) = msg.message_id {
                ev.fields.insert("message_id".into(), Value::String(mid));
            }
            if let Some(pt) = msg.publish_time {
                ev.fields.insert("publish_time".into(), Value::String(pt));
            }

            self.router.route(&mut ev);
            events.push(ev);
        }

        // Acknowledge skipped point-forward backlog messages immediately.
        if !skipped_ack_ids.is_empty() {
            let Some(ack_res) = run_or_cancel(self.acknowledge(&skipped_ack_ids), cancel).await
            else {
                return Ok(outcome);
            };
            ack_res?;
            outcome.messages_skipped = skipped_ack_ids.len();
            outcome.messages_acked += skipped_ack_ids.len();
        }

        if events.is_empty() {
            return Ok(outcome);
        }

        // Pull P0-5: immediately extend ack deadline for pulled messages when
        // `ack_deadline_secs > 10` AND maintain a background heartbeat at
        // `ack_deadline_secs / 2` (min 5s) while emitting so real 10s GCP
        // subscriptions never prematurely redeliver in-flight batches.
        if effective_deadline > MIN_ACK_DEADLINE_SECS {
            let Some(ext_res) =
                run_or_cancel(self.modify_ack_deadline(&ack_ids, effective_deadline), cancel).await
            else {
                return Ok(outcome);
            };
            if let Err(err) = ext_res {
                tracing::warn!(
                    source = %self.cfg.source_name,
                    error = %err,
                    ack_deadline_secs = effective_deadline,
                    "failed initial Pub/Sub :modifyAckDeadline extension; continuing with emit"
                );
            }
        }

        let _heartbeat = AbortOnDrop(self.spawn_ack_deadline_heartbeat(
            ack_ids.clone(),
            effective_deadline,
            cancel.clone(),
        ));

        // Emit batches and collect ONLY the ackIds for messages that succeeded.
        // Keep `_heartbeat` alive through `:acknowledge` (dropped on return).
        let Some(emit_res) = run_or_cancel(self.emitter.emit_partial(&events), cancel).await else {
            return Ok(outcome);
        };

        match emit_res {
            Ok(count) => {
                outcome.events_emitted = count;
                if count > 0 {
                    if let Some(ref p) = self.progress {
                        p.record_events(count).await;
                    }
                    let acked = &ack_ids[..count.min(ack_ids.len())];
                    self.acknowledge(acked).await?;
                    outcome.messages_acked += acked.len();
                }
                Ok(outcome)
            }
            Err((succeeded_prefix, emit_err)) => {
                // Acknowledge any prefix batches that already durably landed (200 OK),
                // leaving every failed/backpressured message unacknowledged!
                if succeeded_prefix > 0 {
                    if let Some(ref p) = self.progress {
                        p.record_events(succeeded_prefix).await;
                    }
                    let acked = &ack_ids[..succeeded_prefix.min(ack_ids.len())];
                    if let Err(ack_err) = self.acknowledge(acked).await {
                        tracing::warn!(
                            source = %self.cfg.source_name,
                            error = %ack_err,
                            "failed to ack partial Pub/Sub prefix after downstream error"
                        );
                    } else {
                        outcome.messages_acked += acked.len();
                    }
                    outcome.events_emitted = succeeded_prefix;
                }

                match emit_err {
                    EmitError::Backpressure { retry_after, .. } => {
                        outcome.backpressured = true;
                        outcome.retry_after = retry_after;
                        Ok(outcome)
                    }
                    other => Err(GcpError::Emit(other)),
                }
            }
        }
    }

    fn spawn_ack_deadline_heartbeat(
        &self,
        ack_ids: Vec<String>,
        ack_deadline_secs: u64,
        mut cancel: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let interval = Duration::from_secs((ack_deadline_secs / 2).max(5));
        let http = self.http.clone();
        let token_provider = self.token_provider.clone();
        let modify_ack_url = self.modify_ack_url.clone();
        let allow_loopback = self.cfg.allow_loopback_for_tests;
        let source_name = self.cfg.source_name.clone();

        tokio::spawn(async move {
            loop {
                if sleep_or_cancel(interval, &mut cancel).await {
                    break;
                }
                if let Err(err) = post_modify_ack_deadline(
                    &http,
                    &token_provider,
                    &modify_ack_url,
                    allow_loopback,
                    &ack_ids,
                    ack_deadline_secs,
                )
                .await
                {
                    tracing::warn!(
                        source = %source_name,
                        error = %err,
                        "failed to extend Pub/Sub ack deadline in heartbeat"
                    );
                    break;
                }
            }
        })
    }

    /// Run continuously until `cancel` transitions to `true`.
    pub async fn run(&self, mut cancel: watch::Receiver<bool>) -> Result<(), GcpError> {
        let mut backoff_attempt = 0u32;
        let circuits = nanosiem_core::system_health::global_auth_circuit_registry();
        let circuit_key = self
            .circuit_key_override
            .clone()
            .unwrap_or_else(|| format!("cloud_pull:gcp_pubsub:{}", self.cfg.source_name));
        let display_name = format!("GCP Pub/Sub ({})", self.cfg.source_name);
        let cred_fp = self.credential_fingerprint.as_deref();
        let health_pool = self
            .health_pool
            .clone()
            .or_else(nanosiem_core::system_health::global_health_pool);
        while !*cancel.borrow() {
            match self.poll_once_cancellable(&mut cancel).await {
                Ok(outcome) if outcome.backpressured => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(
                        backoff_attempt,
                        BACKOFF_BASE,
                        BACKOFF_MAX,
                        outcome.retry_after,
                    );
                    tracing::warn!(
                        source = %self.cfg.source_name,
                        wait_ms = wait.as_millis() as u64,
                        "gcp_pubsub backpressured by nano/spool; backing off without acknowledging"
                    );
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Ok(outcome) => {
                    let closed = circuits.record_success(&circuit_key, Utc::now(), cred_fp);
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::resolve_auth_circuit_if_closed(
                            pool,
                            &circuit_key,
                            closed,
                        )
                        .await;
                    }
                    backoff_attempt = 0;
                    if outcome.messages_received == 0 {
                        let idle = Duration::from_millis(self.cfg.empty_poll_delay_ms.max(50));
                        if sleep_or_cancel(idle, &mut cancel).await {
                            break;
                        }
                    }
                }
                Err(GcpError::Throttled { retry_after, .. }) => {
                    circuits.record_non_auth_error(&circuit_key, Utc::now());
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait =
                        backoff_with_jitter(backoff_attempt, BACKOFF_BASE, BACKOFF_MAX, retry_after);
                    tracing::warn!(source = %self.cfg.source_name, wait_ms = wait.as_millis() as u64, "gcp_pubsub throttled; backing off");
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Err(e) if gcp_auth_status(&e).is_some() => {
                    let status = gcp_auth_status(&e).unwrap_or(401);
                    let outcome = circuits.record_auth_failure(
                        &circuit_key,
                        &display_name,
                        status,
                        &e.to_string(),
                        Utc::now(),
                        cred_fp,
                    );
                    if let Some(ref pool) = health_pool {
                        nanosiem_core::system_health::publish_auth_circuit_if_opened(
                            pool,
                            circuits,
                            &circuit_key,
                            &outcome,
                            "cloud_pull_gcp_pubsub",
                        )
                        .await;
                    }
                    let wait = match outcome {
                        nanosiem_core::system_health::AuthFailureOutcome::CircuitOpened { .. } => {
                            circuits.config().cooldown
                        }
                        _ => {
                            tracing::error!(source = %self.cfg.source_name, status, "gcp_pubsub auth failed; backing off");
                            backoff_attempt = backoff_attempt.saturating_add(1);
                            backoff_with_jitter(
                                backoff_attempt,
                                Duration::from_secs(5),
                                Duration::from_secs(300),
                                None,
                            )
                        }
                    };
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
                Err(e) => {
                    circuits.record_non_auth_error(&circuit_key, Utc::now());
                    backoff_attempt = backoff_attempt.saturating_add(1);
                    let wait = backoff_with_jitter(backoff_attempt, BACKOFF_BASE, BACKOFF_MAX, None);
                    tracing::warn!(source = %self.cfg.source_name, error = %e, wait_ms = wait.as_millis() as u64, "gcp_pubsub poll error; retrying");
                    if sleep_or_cancel(wait, &mut cancel).await {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn pull_messages(&self) -> Result<Vec<ReceivedMessage>, GcpError> {
        let (http, validated_url) = build_validated_http_client(
            self.pull_url.as_str(),
            self.cfg.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(60),
            concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")),
        )
        .await
        .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

        let body = json!({
            "maxMessages": self.cfg.max_messages.clamp(1, 1000)
        })
        .to_string();

        // Retry once on 401 after invalidating the cached OAuth2 access token.
        for attempt in 0..2 {
            let token = self.token_provider.access_token().await?;
            let resp = http
                .post(validated_url.clone())
                .header("Authorization", format!("Bearer {}", token.expose()))
                .header("Content-Type", "application/json")
                .body(body.clone())
                .send()
                .await
                .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            let text = resp
                .text()
                .await
                .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            if status == 401 && attempt == 0 {
                self.token_provider.invalidate().await;
                continue;
            }
            if (200..300).contains(&status) {
                if text.trim().is_empty() {
                    return Ok(Vec::new());
                }
                let parsed: PullResponse = serde_json::from_str(&text)
                    .map_err(|e| GcpError::Parse(format!("invalid Pub/Sub :pull JSON: {e}")))?;
                return Ok(parsed.received_messages);
            }
            if status == 429 || status == 503 {
                return Err(GcpError::Throttled {
                    status,
                    retry_after,
                });
            }
            return Err(GcpError::PubSubHttp {
                status,
                detail: extract_gcp_error_message(&text)
                    .unwrap_or_else(|| format!("Pub/Sub :pull HTTP {status}")),
            });
        }

        Err(GcpError::PubSubHttp {
            status: 401,
            detail: "Pub/Sub authentication failed after token refresh".into(),
        })
    }

    async fn modify_ack_deadline(
        &self,
        ack_ids: &[String],
        ack_deadline_secs: u64,
    ) -> Result<(), GcpError> {
        post_modify_ack_deadline(
            &self.http,
            &self.token_provider,
            &self.modify_ack_url,
            self.cfg.allow_loopback_for_tests,
            ack_ids,
            ack_deadline_secs,
        )
        .await
    }

    async fn acknowledge(&self, ack_ids: &[String]) -> Result<(), GcpError> {
        if ack_ids.is_empty() {
            return Ok(());
        }
        let (http, validated_url) = build_validated_http_client(
            self.ack_url.as_str(),
            self.cfg.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(60),
            concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")),
        )
        .await
        .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

        let body = json!({ "ackIds": ack_ids }).to_string();

        for attempt in 0..2 {
            let token = self.token_provider.access_token().await?;
            let resp = http
                .post(validated_url.clone())
                .header("Authorization", format!("Bearer {}", token.expose()))
                .header("Content-Type", "application/json")
                .body(body.clone())
                .send()
                .await
                .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

            let status = resp.status().as_u16();
            if status == 401 && attempt == 0 {
                self.token_provider.invalidate().await;
                continue;
            }
            if (200..300).contains(&status) {
                return Ok(());
            }
            let text = resp.text().await.unwrap_or_default();
            return Err(GcpError::PubSubHttp {
                status,
                detail: extract_gcp_error_message(&text)
                    .unwrap_or_else(|| format!("Pub/Sub :acknowledge HTTP {status}")),
            });
        }
        Err(GcpError::PubSubHttp {
            status: 401,
            detail: "Pub/Sub acknowledge failed after token refresh".into(),
        })
    }
}

async fn post_modify_ack_deadline(
    fallback_http: &reqwest::Client,
    token_provider: &GcpTokenProvider,
    modify_ack_url: &Url,
    allow_loopback_for_tests: bool,
    ack_ids: &[String],
    ack_deadline_secs: u64,
) -> Result<(), GcpError> {
    if ack_ids.is_empty() {
        return Ok(());
    }
    let (http, validated_url) = build_validated_http_client(
        modify_ack_url.as_str(),
        allow_loopback_for_tests,
        fallback_http,
        Duration::from_secs(10),
        Duration::from_secs(30),
        concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")),
    )
    .await
    .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

    let deadline = ack_deadline_secs.clamp(MIN_ACK_DEADLINE_SECS, MAX_ACK_DEADLINE_SECS);
    let body = json!({
        "ackIds": ack_ids,
        "ackDeadlineSeconds": deadline
    })
    .to_string();

    for attempt in 0..2 {
        let token = token_provider.access_token().await?;
        let resp = http
            .post(validated_url.clone())
            .header("Authorization", format!("Bearer {}", token.expose()))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        let status = resp.status().as_u16();
        if status == 401 && attempt == 0 {
            token_provider.invalidate().await;
            continue;
        }
        if (200..300).contains(&status) {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        return Err(GcpError::PubSubHttp {
            status,
            detail: extract_gcp_error_message(&text)
                .unwrap_or_else(|| format!("Pub/Sub :modifyAckDeadline HTTP {status}")),
        });
    }
    Err(GcpError::PubSubHttp {
        status: 401,
        detail: "Pub/Sub modifyAckDeadline failed after token refresh".into(),
    })
}

fn is_safe_gcp_resource_segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+'))
}

fn decode_pubsub_data(raw: Option<&str>) -> Result<String, GcpError> {
    let Some(encoded) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(String::new());
    };
    let bytes = STANDARD
        .decode(encoded)
        .or_else(|_| URL_SAFE.decode(encoded))
        .or_else(|_| URL_SAFE_NO_PAD.decode(encoded))
        .map_err(|e| GcpError::Parse(format!("invalid base64 in Pub/Sub message.data: {e}")))?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Result of a non-destructive GCP Pub/Sub peek.
#[derive(Debug, Clone)]
pub(crate) struct PubSubPeekResult {
    pub messages_inspected: usize,
    pub samples: Vec<String>,
}

/// Non-destructively pull up to `max_samples` (1..=10) messages from a GCP
/// Pub/Sub subscription and immediately release every pulled message via
/// `:modifyAckDeadline` (`ackDeadlineSeconds = 0`). NEVER calls `:acknowledge`.
pub(crate) async fn peek_pubsub_messages(
    cfg: &GcpPubSubConfig,
    token_provider: &GcpTokenProvider,
    max_samples: usize,
) -> Result<PubSubPeekResult, GcpError> {
    let base = validate_pubsub_endpoint(&cfg.endpoint, cfg.allow_loopback_for_tests)?;

    let project = cfg.project.trim();
    let sub = normalize_pubsub_subscription(&cfg.subscription);
    if !is_safe_gcp_resource_segment(project) {
        return Err(GcpError::Config(format!(
            "invalid GCP project identifier `{project}`"
        )));
    }
    if !is_safe_gcp_resource_segment(sub) {
        return Err(GcpError::Config(format!(
            "invalid GCP Pub/Sub subscription identifier `{sub}`"
        )));
    }

    let base_str = base.as_str().trim_end_matches('/');
    let pull_url = Url::parse(&format!(
        "{base_str}/v1/projects/{project}/subscriptions/{sub}:pull"
    ))
    .map_err(|e| GcpError::Config(format!("invalid Pub/Sub pull URL: {e}")))?;

    let modify_ack_url = Url::parse(&format!(
        "{base_str}/v1/projects/{project}/subscriptions/{sub}:modifyAckDeadline"
    ))
    .map_err(|e| GcpError::Config(format!("invalid Pub/Sub modifyAckDeadline URL: {e}")))?;

    let fallback_http = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| {
            GcpError::Config(format!(
                "failed to build Pub/Sub HTTP client: {}",
                sanitize_reqwest_error(&e)
            ))
        })?;

    let (http, validated_pull_url) = build_validated_http_client(
        pull_url.as_str(),
        cfg.allow_loopback_for_tests,
        &fallback_http,
        Duration::from_secs(8),
        Duration::from_secs(12),
        concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")),
    )
    .await
    .map_err(|e| GcpError::SsrfBlocked(e.to_string()))?;

    let pull_limit = max_samples.clamp(1, 10) as u32;
    let body = json!({
        "maxMessages": pull_limit,
        "returnImmediately": true
    })
    .to_string();

    let mut received: Option<Vec<ReceivedMessage>> = None;
    for attempt in 0..2 {
        let token = token_provider.access_token().await?;
        let resp = http
            .post(validated_pull_url.clone())
            .header("Authorization", format!("Bearer {}", token.expose()))
            .header("Content-Type", "application/json")
            .body(body.clone())
            .send()
            .await
            .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        let status = resp.status().as_u16();
        let text = resp
            .text()
            .await
            .map_err(|e| GcpError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        if status == 401 && attempt == 0 {
            token_provider.invalidate().await;
            continue;
        }
        if (200..300).contains(&status) {
            if text.trim().is_empty() {
                received = Some(Vec::new());
            } else {
                let parsed: PullResponse = serde_json::from_str(&text)
                    .map_err(|e| GcpError::Parse(format!("invalid Pub/Sub :pull JSON: {e}")))?;
                received = Some(parsed.received_messages);
            }
            break;
        }
        return Err(GcpError::PubSubHttp {
            status,
            detail: extract_gcp_error_message(&text)
                .unwrap_or_else(|| format!("Pub/Sub :pull HTTP {status}")),
        });
    }

    let received = received.ok_or_else(|| GcpError::PubSubHttp {
        status: 401,
        detail: "Pub/Sub authentication failed after token refresh".into(),
    })?;

    let messages_inspected = received.len();
    if received.is_empty() {
        return Ok(PubSubPeekResult {
            messages_inspected: 0,
            samples: Vec::new(),
        });
    }

    let mut ack_ids = Vec::with_capacity(received.len());
    let mut samples = Vec::with_capacity(received.len());
    for item in received {
        if !item.ack_id.is_empty() {
            ack_ids.push(item.ack_id);
        }
        if let Some(msg) = item.message {
            if let Ok(decoded) = decode_pubsub_data(msg.data.as_deref()) {
                let trimmed = decoded.trim();
                if !trimmed.is_empty() {
                    samples.push(trimmed.to_string());
                }
            }
        }
    }

    // Immediately nack every peeked message (`ackDeadlineSeconds = 0`) so Pub/Sub
    // makes them available again immediately without waiting for the subscription's
    // default ack deadline. Best-effort: never fail the test if nack fails, because
    // messages were NEVER acknowledged and will still redeliver automatically.
    if !ack_ids.is_empty() {
        if let Ok((nack_http, validated_nack_url)) = build_validated_http_client(
            modify_ack_url.as_str(),
            cfg.allow_loopback_for_tests,
            &fallback_http,
            Duration::from_secs(5),
            Duration::from_secs(5),
            concat!("nano-connector-pubsub/", env!("CARGO_PKG_VERSION")),
        )
        .await
        {
            if let Ok(token) = token_provider.access_token().await {
                let nack_body = json!({
                    "ackIds": ack_ids,
                    "ackDeadlineSeconds": 0
                })
                .to_string();
                let _ = nack_http
                    .post(validated_nack_url)
                    .header("Authorization", format!("Bearer {}", token.expose()))
                    .header("Content-Type", "application/json")
                    .body(nack_body)
                    .send()
                    .await;
            }
        }
    }

    Ok(PubSubPeekResult {
        messages_inspected,
        samples,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::encoding::AsDer;
    use aws_lc_rs::rsa;
    use aws_lc_rs::signature::KeyPair as _;

    #[test]
    fn normalize_pubsub_subscription_strips_full_resource_path() {
        assert_eq!(
            normalize_pubsub_subscription("projects/my-proj/subscriptions/audit-sub"),
            "audit-sub"
        );
        assert_eq!(normalize_pubsub_subscription("audit-sub"), "audit-sub");
        assert_eq!(normalize_pubsub_subscription("/audit-sub/"), "audit-sub");
    }

    #[test]
    fn decode_rsa_pkcs8_and_pkcs1_and_sign_jwt() {
        // Generate an ephemeral 2048-bit RSA keypair using aws-lc-rs for testing.
        let kp = signature::RsaKeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        let pkcs8_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(pkcs8_der.as_ref())
        );

        let sa = GcpServiceAccount::from_json_str(
            &json!({
                "client_email": "puller@demo-proj.iam.gserviceaccount.com",
                "private_key": pkcs8_pem,
                "token_uri": "https://oauth2.googleapis.com/token",
                "private_key_id": "key-123"
            })
            .to_string(),
        )
        .unwrap();

        // Debug must redact private_key
        let dbg = format!("{sa:?}");
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));

        let jwt = sign_gcp_jwt(&sa, GCP_PUBSUB_SCOPE, Utc::now()).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);

        // Verify the RS256 signature using aws_lc_rs public key!
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let pub_key = signature::UnparsedPublicKey::new(
            &signature::RSA_PKCS1_2048_8192_SHA256,
            kp.public_key().as_ref(),
        );
        pub_key
            .verify(signing_input.as_bytes(), &sig_bytes)
            .expect("RS256 JWT signature must verify");
    }

    #[test]
    fn pkcs1_der_wrapping_produces_valid_pkcs8() {
        let kp = signature::RsaKeyPair::generate(rsa::KeySize::Rsa2048).unwrap();
        let pkcs8_der = kp.as_der().unwrap();
        // Extract inner PKCS#1 OCTET STRING payload from PKCS#8 DER:
        // PKCS#8 header for 2048-bit RSA is SEQUENCE(len) + 02 01 00 + algId(15B) + 04(len) + pkcs1
        let bytes = pkcs8_der.as_ref();
        // Locate the RSA OID followed by NULL + OCTET STRING tag 0x04
        const RSA_ALG_ID: &[u8] = &[
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
            0x00,
        ];
        let pos = bytes
            .windows(RSA_ALG_ID.len())
            .position(|w| w == RSA_ALG_ID)
            .expect("RSA AlgorithmIdentifier in PKCS#8")
            + RSA_ALG_ID.len();
        assert_eq!(bytes[pos], 0x04, "expected OCTET STRING tag");
        let len_byte = bytes[pos + 1];
        let pkcs1_start = if len_byte < 0x80 {
            pos + 2
        } else {
            pos + 2 + usize::from(len_byte & 0x7f)
        };
        let pkcs1_der = &bytes[pkcs1_start..];
        let pkcs1_pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            STANDARD.encode(pkcs1_der)
        );

        let decoded = decode_rsa_private_key_pem(&pkcs1_pem).expect("PKCS#1 PEM must decode");
        assert_eq!(decoded.public_modulus_len(), kp.public_modulus_len());
    }

    #[test]
    fn gcp_token_provider_supports_authorized_user_and_rejects_external_account_explicitly() {
        let au_json = json!({
            "type": "authorized_user",
            "client_id": "12345.apps.googleusercontent.com",
            "client_secret": "super-secret-client-secret",
            "refresh_token": "1//super-secret-refresh-token"
        })
        .to_string();
        let tp = GcpTokenProvider::from_credentials_json(Some(&au_json)).unwrap();
        let dbg = format!("{tp:?}");
        assert!(dbg.contains("authorized_user"));
        assert!(!dbg.contains("super-secret-client-secret"));
        assert!(!dbg.contains("super-secret-refresh-token"));

        let wif_json = json!({
            "type": "external_account",
            "audience": "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/p/providers/k",
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "token_url": "https://sts.googleapis.com/v1/token"
        })
        .to_string();
        let err = GcpTokenProvider::from_credentials_json(Some(&wif_json)).unwrap_err();
        assert!(
            err.to_string().contains("external_account"),
            "expected explicit external_account error, got: {err}"
        );

        let imp_json = json!({
            "type": "impersonated_service_account",
            "service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/a@b.iam.gserviceaccount.com:generateAccessToken"
        })
        .to_string();
        let err2 = GcpTokenProvider::from_credentials_json(Some(&imp_json)).unwrap_err();
        assert!(
            err2.to_string().contains("impersonated_service_account"),
            "expected explicit impersonated_service_account error, got: {err2}"
        );
    }

    #[tokio::test]
    async fn pubsub_poison_base64_message_does_not_block_siblings_and_dead_letters_at_cap() {
        use http_body_util::{BodyExt, Full};
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        struct MockPubSub {
            messages: Mutex<Vec<(String, String, String)>>, // (ack_id, message_id, raw_data)
            acked: Mutex<Vec<String>>,
            hec_events: Mutex<Vec<Value>>,
        }

        let state = Arc::new(MockPubSub {
            messages: Mutex::new(vec![
                (
                    "ack-good".into(),
                    "msg-good".into(),
                    STANDARD.encode(r#"{"ok":true}"#),
                ),
                (
                    "ack-poison".into(),
                    "msg-poison".into(),
                    "!!!not-valid-base64!!!".into(),
                ),
            ]),
            acked: Mutex::new(Vec::new()),
            hec_events: Mutex::new(Vec::new()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = state.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = st_srv.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let _ = http1::Builder::new()
                        .serve_connection(
                            io,
                            service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                let st = st.clone();
                                async move {
                                    let path = req.uri().path().to_string();
                                    let body_bytes =
                                        req.into_body().collect().await.unwrap().to_bytes();

                                    if path.contains("computeMetadata") {
                                        let tok = json!({
                                            "access_token": "test-gcp-token",
                                            "expires_in": 3600
                                        })
                                        .to_string();
                                        return Ok::<_, std::convert::Infallible>(
                                            hyper::Response::builder()
                                                .status(200)
                                                .body(Full::new(bytes::Bytes::from(tok)))
                                                .unwrap(),
                                        );
                                    }

                                    if path.ends_with(":pull") {
                                        let msgs = st.messages.lock().unwrap().clone();
                                        let received: Vec<Value> = msgs
                                            .into_iter()
                                            .map(|(ack_id, msg_id, data)| {
                                                json!({
                                                    "ackId": ack_id,
                                                    "message": {
                                                        "messageId": msg_id,
                                                        "data": data
                                                    }
                                                })
                                            })
                                            .collect();
                                        let payload =
                                            json!({ "receivedMessages": received }).to_string();
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from(payload)))
                                            .unwrap());
                                    }

                                    if path.ends_with(":acknowledge") {
                                        let v: Value =
                                            serde_json::from_slice(&body_bytes).unwrap_or_default();
                                        if let Some(arr) =
                                            v.get("ackIds").and_then(Value::as_array)
                                        {
                                            let mut acked = st.acked.lock().unwrap();
                                            let mut msgs = st.messages.lock().unwrap();
                                            for id in arr.iter().filter_map(Value::as_str) {
                                                acked.push(id.to_string());
                                                msgs.retain(|(a, _, _)| a != id);
                                            }
                                        }
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(b"{}")))
                                            .unwrap());
                                    }

                                    if path.ends_with(":modifyAckDeadline") {
                                        return Ok(hyper::Response::builder()
                                            .status(200)
                                            .body(Full::new(bytes::Bytes::from_static(b"{}")))
                                            .unwrap());
                                    }

                                    // HEC ingest endpoint
                                    let text = String::from_utf8_lossy(&body_bytes);
                                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                                        if let Ok(v) = serde_json::from_str::<Value>(line) {
                                            st.hec_events.lock().unwrap().push(v);
                                        }
                                    }
                                    Ok(hyper::Response::builder()
                                        .status(200)
                                        .body(Full::new(bytes::Bytes::from_static(
                                            b"{\"text\":\"Success\",\"code\":0}",
                                        )))
                                        .unwrap())
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let base = format!("http://{addr}");
        let cfg = GcpPubSubConfig::from_connection_config(
            "pubsub-poison-test",
            &json!({
                "project": "demo-proj",
                "subscription": "demo-sub",
                "endpoint": base,
                "include_backlog": true
            }),
            None,
        )
        .unwrap()
        .with_loopback_for_tests();
        let tp = GcpTokenProvider::for_tests(None, Some(base.clone())).unwrap();
        let emitter = CloudPullHecEmitter::new(crate::cloud_pull::CloudPullHecConfig::new(
            &base,
            crate::service::feed::Secret::new("tok"),
            "gcp_pubsub",
        ))
        .unwrap();
        let driver = GcpPubSubDriver::new(
            cfg,
            tp,
            CloudPullRouter::with_default(Some("gcp_pubsub_test".into())),
            emitter,
        )
        .unwrap()
        .with_poison_max_attempts(3);

        // Poll 1: valid sibling emits and acks; poison message fails attempt 1/3 and stays unacked.
        let o1 = driver.poll_once().await.unwrap();
        assert_eq!(o1.events_emitted, 1);
        assert_eq!(o1.messages_acked, 1);
        assert_eq!(state.hec_events.lock().unwrap().len(), 1);
        assert_eq!(state.acked.lock().unwrap().as_slice(), &["ack-good"]);
        assert_eq!(state.messages.lock().unwrap().len(), 1);

        // Poll 2: poison message fails attempt 2/3, still unacked.
        let o2 = driver.poll_once().await.unwrap();
        assert_eq!(o2.events_emitted, 0);
        assert_eq!(o2.messages_acked, 0);

        // Poll 3: poison message hits dead-letter cap (3/3) and is acked/quarantined cleanly.
        let o3 = driver.poll_once().await.unwrap();
        assert_eq!(o3.events_emitted, 0);
        assert_eq!(o3.messages_acked, 1);
        assert_eq!(
            state.acked.lock().unwrap().as_slice(),
            &["ack-good", "ack-poison"]
        );
        assert!(state.messages.lock().unwrap().is_empty());

        srv.abort();
    }

    /// The rule itself is tested in `nanosiem_core`; here, that the driver, the
    /// preview and the token exchange all use it.
    #[tokio::test]
    async fn pubsub_endpoint_and_token_uri_must_belong_to_google() {
        let refused = |e: &GcpError| matches!(e, GcpError::EndpointRefused(_));
        for bad in [
            "https://attacker.example",
            // A Google host that is not Pub/Sub must not get the token either.
            "https://storage.googleapis.com",
            "https://pubsub.googleapis.com/proxy",
            "https://pubsub.googleapis.com?to=x",
            "http://127.0.0.1:8085",
        ] {
            assert!(refused(&validate_pubsub_endpoint(bad, false).unwrap_err()), "{bad}");
            let conn = json!({"project": "demo", "subscription": "sub", "endpoint": bad});
            let cfg = GcpPubSubConfig::from_connection_config("t", &conn, None).unwrap();
            let tp = GcpTokenProvider::for_tests(None, None).unwrap();
            assert!(refused(&peek_pubsub_messages(&cfg, &tp, 1).await.unwrap_err()), "{bad}");
        }
        // Tests may use a loopback emulator, and nothing else.
        assert!(validate_pubsub_endpoint("http://127.0.0.1:8085", true).is_ok());
        assert!(validate_pubsub_endpoint("https://attacker.example", true).is_err());

        for (uri, ok) in [
            ("https://oauth2.googleapis.com/token", true),
            ("https://attacker.example/token", false),
            ("https://storage.googleapis.com/upload", false),
            ("https://oauth2.googleapis.com/token?x=1", false),
            ("https://oauth2.googleapis.com:8443/token", false),
        ] {
            let creds = json!({
                "type": "authorized_user",
                "client_id": "c",
                "client_secret": "s",
                "refresh_token": "r",
                "token_uri": uri
            })
            .to_string();
            let built = GcpTokenProvider::from_credentials_json(Some(&creds));
            assert_eq!(built.is_ok(), ok, "{uri}");
            assert!(built.err().is_none_or(|e| refused(&e)), "{uri}");
        }
    }
}
