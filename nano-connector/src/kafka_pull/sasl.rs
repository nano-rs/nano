// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust Kafka SASL authenticators (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`,
//! and `OAUTHBEARER` with Azure Entra ID client-credentials & IMDS token provider).
//!
//! Cryptographic primitives come exclusively from `aws-lc-rs` (PBKDF2-HMAC,
//! HMAC-SHA256/512, SHA-256/512, CSPRNG, constant-time verification). Zero
//! `unsafe`, zero secret logging in `Debug` or error displays.

use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::{constant_time, digest, hmac, pbkdf2, rand as lc_rand};
use aws_lc_rs::rand::SecureRandom;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use nanosiem_core::inputlookup::{ProxyPolicy, SsrfValidator};
use serde::Deserialize;
use tokio::sync::Mutex;

/// Maximum SCRAM iteration count accepted from a broker (protects against CPU DoS).
pub const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

/// Default Azure Entra / IMDS token early-refresh margin.
pub const DEFAULT_TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Public Azure Entra ID authority (`*.servicebus.windows.net`).
pub const ENTRA_AUTHORITY_PUBLIC: &str = "https://login.microsoftonline.com";
/// Azure US Government Entra ID authority (`*.servicebus.usgovcloudapi.net`).
pub const ENTRA_AUTHORITY_USGOV: &str = "https://login.microsoftonline.us";
/// Azure China (21Vianet) Entra ID authority (`*.servicebus.chinacloudapi.cn`).
pub const ENTRA_AUTHORITY_CHINA: &str = "https://login.chinacloudapi.cn";

const ALLOWED_ENTRA_AUTHORITY_HOSTS: &[&str] = &[
    "login.microsoftonline.com",
    "login.microsoftonline.us",
    "login.chinacloudapi.cn",
];

const DEFAULT_IMDS_ENDPOINT: &str = "http://169.254.169.254";
const IMDS_API_VERSION: &str = "2018-02-01";

/// Derive the Azure Entra ID authority URL from an Event Hubs namespace host
/// across public and sovereign clouds (Pull P1-4).
pub fn entra_authority_for_namespace(namespace_host: &str) -> &'static str {
    let host = namespace_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.ends_with(".servicebus.usgovcloudapi.net") || host == "servicebus.usgovcloudapi.net" {
        ENTRA_AUTHORITY_USGOV
    } else if host.ends_with(".servicebus.chinacloudapi.cn") || host == "servicebus.chinacloudapi.cn"
    {
        ENTRA_AUTHORITY_CHINA
    } else {
        ENTRA_AUTHORITY_PUBLIC
    }
}

/// Validate that an Entra authority URL uses `https://`, passes SSRF URL
/// checks, and targets an official Microsoft Entra authority host.
pub fn validate_entra_authority_url(authority_base: &str) -> Result<url::Url, SaslError> {
    let parsed = SsrfValidator::default_secure()
        .validate_url(authority_base)
        .map_err(|e| SaslError::InvalidConfig(format!("disallowed Entra authority URL: {e}")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SaslError::InvalidConfig(
            "Entra authority URL must not contain userinfo".into(),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .ok_or_else(|| SaslError::InvalidConfig("Entra authority URL has no host".into()))?;
    if !ALLOWED_ENTRA_AUTHORITY_HOSTS.contains(&host.as_str()) {
        return Err(SaslError::InvalidConfig(format!(
            "Entra authority host `{host}` is not in allowlist ({})",
            ALLOWED_ENTRA_AUTHORITY_HOSTS.join(", ")
        )));
    }
    Ok(parsed)
}

/// Errors produced during SASL negotiation or OAuth token acquisition.
/// Never carries raw passwords, connection strings, client secrets, or tokens.
#[derive(Debug, thiserror::Error)]
pub enum SaslError {
    #[error("unsupported SASL mechanism: {0}")]
    UnsupportedMechanism(String),
    #[error("invalid SASL configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid SCRAM protocol message: {0}")]
    InvalidScramMessage(String),
    #[error("SCRAM server signature verification failed")]
    ServerSignatureMismatch,
    #[error("SASL authentication rejected by broker: {0}")]
    AuthenticationFailed(String),
    #[error("OAuth bearer token acquisition failed: {0}")]
    TokenAcquisition(String),
    #[error("cryptographic RNG failure")]
    RngFailed,
}

/// Supported Kafka SASL mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaslMechanism {
    Plain,
    ScramSha256,
    ScramSha512,
    OAuthBearer,
}

impl SaslMechanism {
    /// Wire mechanism name sent in `SaslHandshake` (API key 17).
    pub const fn as_kafka_name(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha512 => "SCRAM-SHA-512",
            Self::OAuthBearer => "OAUTHBEARER",
        }
    }

    /// Parse a case-insensitive mechanism name (e.g. from `cloud_credentials`).
    pub fn from_name(raw: &str) -> Result<Self, SaslError> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "PLAIN" => Ok(Self::Plain),
            "SCRAM-SHA-256" => Ok(Self::ScramSha256),
            "SCRAM-SHA-512" => Ok(Self::ScramSha512),
            "OAUTHBEARER" => Ok(Self::OAuthBearer),
            other => Err(SaslError::UnsupportedMechanism(other.to_string())),
        }
    }
}

/// Bearer token returned by a [`BearerTokenProvider`].
/// Custom `Debug` always redacts `access_token`.
#[derive(Clone)]
pub struct BearerToken {
    access_token: String,
    expires_at: Instant,
}

impl BearerToken {
    pub fn new(access_token: String, expires_at: Instant) -> Self {
        Self {
            access_token,
            expires_at,
        }
    }

    pub fn expose(&self) -> &str {
        &self.access_token
    }

    pub fn expires_at(&self) -> Instant {
        self.expires_at
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerToken")
            .field("access_token", &"[REDACTED]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Async provider for Kafka `OAUTHBEARER` tokens.
#[async_trait::async_trait]
pub trait BearerTokenProvider: Send + Sync {
    async fn fetch_token(&self) -> Result<BearerToken, SaslError>;

    /// Evict any cached token after a broker rejects `OAUTHBEARER`
    /// authentication so the next [`Self::fetch_token`] immediately acquires a
    /// fresh token (Pull P2-3).
    async fn invalidate(&self) {}
}

/// Static bearer token provider (useful for pre-minted tokens or unit tests).
pub struct StaticBearerTokenProvider {
    token: String,
}

impl StaticBearerTokenProvider {
    pub fn new(token: String) -> Self {
        Self { token }
    }
}

impl fmt::Debug for StaticBearerTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticBearerTokenProvider")
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[async_trait::async_trait]
impl BearerTokenProvider for StaticBearerTokenProvider {
    async fn fetch_token(&self) -> Result<BearerToken, SaslError> {
        Ok(BearerToken::new(
            self.token.clone(),
            Instant::now() + Duration::from_secs(3600),
        ))
    }
}

/// SASL configuration for a Kafka or Azure Event Hubs broker connection.
/// Custom `Debug` redacts all passwords, connection strings, and token providers.
#[derive(Clone)]
pub enum SaslConfig {
    None,
    Plain {
        username: String,
        password: String,
    },
    ScramSha256 {
        username: String,
        password: String,
    },
    ScramSha512 {
        username: String,
        password: String,
    },
    OAuthBearer {
        provider: Arc<dyn BearerTokenProvider>,
        extensions: Vec<(String, String)>,
    },
}

impl SaslConfig {
    pub fn mechanism(&self) -> Option<SaslMechanism> {
        match self {
            Self::None => None,
            Self::Plain { .. } => Some(SaslMechanism::Plain),
            Self::ScramSha256 { .. } => Some(SaslMechanism::ScramSha256),
            Self::ScramSha512 { .. } => Some(SaslMechanism::ScramSha512),
            Self::OAuthBearer { .. } => Some(SaslMechanism::OAuthBearer),
        }
    }
}

impl fmt::Debug for SaslConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "SaslConfig::None"),
            Self::Plain { username, .. } => f
                .debug_struct("SaslConfig::Plain")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::ScramSha256 { username, .. } => f
                .debug_struct("SaslConfig::ScramSha256")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::ScramSha512 { username, .. } => f
                .debug_struct("SaslConfig::ScramSha512")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::OAuthBearer { extensions, .. } => f
                .debug_struct("SaslConfig::OAuthBearer")
                .field("provider", &"[REDACTED]")
                .field("extension_keys", &extensions.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>())
                .finish(),
        }
    }
}

// ============================================================================
// SASL PLAIN (RFC 4616)
// ============================================================================

/// Build RFC 4616 SASL PLAIN payload: `\0{username}\0{password}`.
///
/// Works for standard Kafka SASL PLAIN as well as Azure Event Hubs `:9093`,
/// where `username = "$ConnectionString"` and `password = "<SAS connection string>"`.
pub fn encode_plain_payload(username: &str, password: &str) -> Result<Vec<u8>, SaslError> {
    if username.as_bytes().contains(&0) || password.as_bytes().contains(&0) {
        return Err(SaslError::InvalidConfig(
            "SASL PLAIN credentials must not contain NUL bytes".into(),
        ));
    }
    let mut buf = Vec::with_capacity(2 + username.len() + password.len());
    buf.push(0);
    buf.extend_from_slice(username.as_bytes());
    buf.push(0);
    buf.extend_from_slice(password.as_bytes());
    Ok(buf)
}

// ============================================================================
// SASL OAUTHBEARER (RFC 7628 / KIP-255 / Azure Event Hubs Entra ID)
// ============================================================================

/// Build RFC 7628 / KIP-255 OAUTHBEARER client initial response:
/// `n,,\x01auth=Bearer {token}\x01[k=v\x01]*\x01`
pub fn encode_oauthbearer_payload(
    token: &str,
    extensions: &[(String, String)],
) -> Result<Vec<u8>, SaslError> {
    if token.is_empty()
        || token
            .bytes()
            .any(|b| b == 0 || b == 0x01 || b == b'\r' || b == b'\n')
    {
        return Err(SaslError::InvalidConfig(
            "OAUTHBEARER access token is empty or contains disallowed control bytes".into(),
        ));
    }
    let mut out = Vec::with_capacity(32 + token.len());
    out.extend_from_slice(b"n,,\x01auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.push(0x01);
    for (k, v) in extensions {
        if k.is_empty()
            || k.bytes().any(|b| !b.is_ascii_alphabetic())
            || v.bytes().any(|b| b == 0 || b == 0x01 || b == b'\r' || b == b'\n')
        {
            return Err(SaslError::InvalidConfig(
                "OAUTHBEARER extension key/value contains invalid characters".into(),
            ));
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0x01);
    }
    out.push(0x01);
    Ok(out)
}

// ============================================================================
// SCRAM-SHA-256 & SCRAM-SHA-512 (RFC 5802 / RFC 7677)
// ============================================================================

/// Cryptographic hash variant for SCRAM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScramVariant {
    Sha256,
    Sha512,
}

impl ScramVariant {
    pub const fn mechanism(self) -> SaslMechanism {
        match self {
            Self::Sha256 => SaslMechanism::ScramSha256,
            Self::Sha512 => SaslMechanism::ScramSha512,
        }
    }

    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }

    fn pbkdf2_alg(self) -> pbkdf2::Algorithm {
        match self {
            Self::Sha256 => pbkdf2::PBKDF2_HMAC_SHA256,
            Self::Sha512 => pbkdf2::PBKDF2_HMAC_SHA512,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Sha256 => hmac::HMAC_SHA256,
            Self::Sha512 => hmac::HMAC_SHA512,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha256 => &digest::SHA256,
            Self::Sha512 => &digest::SHA512,
        }
    }

    /// Derive RFC 5802 `SaltedPassword = Hi(password, salt, iterations)`.
    pub fn derive_salted_password(
        self,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
    ) -> Result<Vec<u8>, SaslError> {
        let iter = NonZeroU32::new(iterations).ok_or_else(|| {
            SaslError::InvalidScramMessage("iteration count must be >= 1".into())
        })?;
        if iterations > MAX_SCRAM_ITERATIONS {
            return Err(SaslError::InvalidScramMessage(format!(
                "iteration count {iterations} exceeds maximum {MAX_SCRAM_ITERATIONS}"
            )));
        }
        let mut out = vec![0u8; self.digest_len()];
        pbkdf2::derive(self.pbkdf2_alg(), iter, salt, password, &mut out);
        Ok(out)
    }

    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let k = hmac::Key::new(self.hmac_alg(), key);
        hmac::sign(&k, data).as_ref().to_vec()
    }

    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        digest::digest(self.digest_alg(), data).as_ref().to_vec()
    }
}

/// Escape `,` -> `=2C` and `=` -> `=3D` per RFC 5802 §5.1 (`saslname`).
fn escape_scram_username(username: &str) -> Result<String, SaslError> {
    if username.is_empty() || username.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(SaslError::InvalidConfig(
            "SCRAM username is empty or contains disallowed control bytes".into(),
        ));
    }
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            ',' => out.push_str("=2C"),
            '=' => out.push_str("=3D"),
            other => out.push(other),
        }
    }
    Ok(out)
}

fn generate_scram_nonce() -> Result<String, SaslError> {
    let mut raw = [0u8; 24];
    lc_rand::SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| SaslError::RngFailed)?;
    Ok(BASE64.encode(raw))
}

/// Stateful RFC 5802 SCRAM client handshake machine.
pub struct ScramClient {
    variant: ScramVariant,
    password: String,
    client_nonce: String,
    client_first_bare: String,
    expected_server_signature: Option<Vec<u8>>,
}

impl fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramClient")
            .field("variant", &self.variant)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl ScramClient {
    /// Start a new SCRAM client handshake with a cryptographically random nonce.
    pub fn new(variant: ScramVariant, username: &str, password: &str) -> Result<Self, SaslError> {
        let nonce = generate_scram_nonce()?;
        Self::with_nonce(variant, username, password, nonce)
    }

    /// Start a SCRAM client handshake with an explicit client nonce (for deterministic testing).
    pub fn with_nonce(
        variant: ScramVariant,
        username: &str,
        password: &str,
        client_nonce: String,
    ) -> Result<Self, SaslError> {
        if client_nonce.is_empty()
            || client_nonce
                .bytes()
                .any(|b| b == b',' || !(0x21..=0x7E).contains(&b))
        {
            return Err(SaslError::InvalidConfig(
                "SCRAM client nonce must be non-empty printable ASCII without commas".into(),
            ));
        }
        let escaped_user = escape_scram_username(username)?;
        let client_first_bare = format!("n={escaped_user},r={client_nonce}");
        Ok(Self {
            variant,
            password: password.to_string(),
            client_nonce,
            client_first_bare,
            expected_server_signature: None,
        })
    }

    /// Produce the RFC 5802 `client-first-message`: `n,,n=<user>,r=<c-nonce>`.
    pub fn client_first_message(&self) -> Vec<u8> {
        format!("n,,{}", self.client_first_bare).into_bytes()
    }

    /// Consume `server-first-message` and produce `client-final-message`.
    pub fn process_server_first(&mut self, server_first_bytes: &[u8]) -> Result<Vec<u8>, SaslError> {
        let server_first = std::str::from_utf8(server_first_bytes)
            .map_err(|_| SaslError::InvalidScramMessage("server-first is not valid UTF-8".into()))?;

        let mut server_nonce: Option<&str> = None;
        let mut salt_b64: Option<&str> = None;
        let mut iterations: Option<u32> = None;

        for attr in server_first.split(',') {
            let Some((k, v)) = attr.split_once('=') else {
                return Err(SaslError::InvalidScramMessage(
                    "malformed attribute in server-first".into(),
                ));
            };
            match k {
                "m" => {
                    return Err(SaslError::InvalidScramMessage(
                        "unsupported mandatory SCRAM extension".into(),
                    ));
                }
                "r" => {
                    if server_nonce.replace(v).is_some() {
                        return Err(SaslError::InvalidScramMessage(
                            "duplicate r= in server-first".into(),
                        ));
                    }
                }
                "s" => {
                    if salt_b64.replace(v).is_some() {
                        return Err(SaslError::InvalidScramMessage(
                            "duplicate s= in server-first".into(),
                        ));
                    }
                }
                "i" => {
                    let parsed = v.parse::<u32>().map_err(|_| {
                        SaslError::InvalidScramMessage("invalid SCRAM iteration count".into())
                    })?;
                    if iterations.replace(parsed).is_some() {
                        return Err(SaslError::InvalidScramMessage(
                            "duplicate i= in server-first".into(),
                        ));
                    }
                }
                _ => {
                    // RFC 5802 §5.1: unknown optional extensions are ignored.
                }
            }
        }

        let server_nonce = server_nonce
            .ok_or_else(|| SaslError::InvalidScramMessage("missing r= in server-first".into()))?;
        if !server_nonce.starts_with(&self.client_nonce)
            || server_nonce.len() <= self.client_nonce.len()
        {
            return Err(SaslError::InvalidScramMessage(
                "server nonce does not extend client nonce".into(),
            ));
        }

        let salt_b64 = salt_b64
            .ok_or_else(|| SaslError::InvalidScramMessage("missing s= in server-first".into()))?;
        let salt = BASE64
            .decode(salt_b64)
            .map_err(|_| SaslError::InvalidScramMessage("invalid base64 salt".into()))?;

        let iterations = iterations
            .ok_or_else(|| SaslError::InvalidScramMessage("missing i= in server-first".into()))?;

        let salted_password =
            self.variant
                .derive_salted_password(self.password.as_bytes(), &salt, iterations)?;
        let client_key = self.variant.hmac(&salted_password, b"Client Key");
        let stored_key = self.variant.hash(&client_key);

        // `c=biws` is base64("n,,") — no channel binding, no authzid.
        let client_final_without_proof = format!("c=biws,r={server_nonce}");
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, server_first, client_final_without_proof
        );

        let client_signature = self.variant.hmac(&stored_key, auth_message.as_bytes());
        let client_proof: Vec<u8> = client_key
            .iter()
            .zip(client_signature.iter())
            .map(|(a, b)| a ^ b)
            .collect();

        let server_key = self.variant.hmac(&salted_password, b"Server Key");
        let expected_server_sig = self.variant.hmac(&server_key, auth_message.as_bytes());
        self.expected_server_signature = Some(expected_server_sig);

        Ok(format!(
            "{client_final_without_proof},p={}",
            BASE64.encode(&client_proof)
        )
        .into_bytes())
    }

    /// Verify `server-final-message` (`v=<base64_server_sig>`) in constant time.
    pub fn verify_server_final(&self, server_final_bytes: &[u8]) -> Result<(), SaslError> {
        let expected = self.expected_server_signature.as_ref().ok_or_else(|| {
            SaslError::InvalidScramMessage("verify_server_final called before server-first".into())
        })?;
        let server_final = std::str::from_utf8(server_final_bytes)
            .map_err(|_| SaslError::InvalidScramMessage("server-final is not valid UTF-8".into()))?;

        let mut verifier_b64: Option<&str> = None;
        for attr in server_final.split(',') {
            let Some((k, v)) = attr.split_once('=') else {
                return Err(SaslError::InvalidScramMessage(
                    "malformed attribute in server-final".into(),
                ));
            };
            match k {
                "e" => {
                    let safe_code: String = v
                        .chars()
                        .filter(|c| c.is_ascii_graphic() || *c == ' ')
                        .take(128)
                        .collect();
                    return Err(SaslError::AuthenticationFailed(format!(
                        "SCRAM error: {safe_code}"
                    )));
                }
                "v" => verifier_b64 = Some(v),
                _ => {}
            }
        }

        let verifier_b64 = verifier_b64
            .ok_or_else(|| SaslError::InvalidScramMessage("missing v= in server-final".into()))?;
        let actual = BASE64
            .decode(verifier_b64)
            .map_err(|_| SaslError::InvalidScramMessage("invalid base64 verifier".into()))?;

        constant_time::verify_slices_are_equal(expected, &actual)
            .map_err(|_| SaslError::ServerSignatureMismatch)
    }
}

// ============================================================================
// Azure Entra ID & Azure IMDS OAuth2 Token Provider (for Event Hubs OAUTHBEARER)
// ============================================================================

#[derive(Clone)]
enum AzureEntraAuthMode {
    ClientCredentials {
        tenant_id: String,
        client_id: String,
        client_secret: String,
        authority_base: String,
        enforce_ssrf: bool,
    },
    ManagedIdentity {
        client_id: Option<String>,
        imds_base: String,
    },
}

struct CachedToken {
    token: BearerToken,
    refresh_at: Instant,
}

/// Fetches and caches Azure Entra ID access tokens for Event Hubs Kafka (`OAUTHBEARER`).
///
/// Supports:
/// 1. Service principal `client_credentials` grant against
///    `https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token`
///    with scope `https://{namespace}/.default`.
/// 2. Azure IMDS managed identity against
///    `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://{namespace}/`
///    with header `Metadata: true`.
pub struct AzureEntraTokenProvider {
    namespace_host: String,
    mode: AzureEntraAuthMode,
    client: reqwest::Client,
    refresh_margin: Duration,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for AzureEntraTokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode_label = match &self.mode {
            AzureEntraAuthMode::ClientCredentials { tenant_id, .. } => {
                format!("ClientCredentials(tenant_id={tenant_id}, client_secret=[REDACTED])")
            }
            AzureEntraAuthMode::ManagedIdentity { client_id, .. } => {
                format!(
                    "ManagedIdentity(user_assigned={})",
                    client_id.is_some()
                )
            }
        };
        f.debug_struct("AzureEntraTokenProvider")
            .field("namespace_host", &self.namespace_host)
            .field("mode", &mode_label)
            .field("refresh_margin", &self.refresh_margin)
            .finish()
    }
}

#[derive(Deserialize)]
struct AzureTokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: Option<ExpiresInField>,
}

/// Azure Entra returns `expires_in` as an integer (`3599`), while Azure IMDS
/// returns it as a string (`"3599"`). Accept both cleanly.
#[derive(Deserialize)]
#[serde(untagged)]
enum ExpiresInField {
    Number(u64),
    Text(String),
}

impl ExpiresInField {
    fn as_secs(&self) -> Option<u64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(s) => s.trim().parse::<u64>().ok(),
        }
    }
}

fn validate_path_segment(value: &str, name: &str) -> Result<(), SaslError> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SaslError::InvalidConfig(format!(
            "{name} contains disallowed characters"
        )));
    }
    Ok(())
}

impl AzureEntraTokenProvider {
    /// Construct an Entra service principal (`client_credentials`) token provider.
    ///
    /// Automatically derives the sovereign Entra authority from `namespace_host`
    /// (`*.servicebus.usgovcloudapi.net` -> `login.microsoftonline.us`,
    /// `*.servicebus.chinacloudapi.cn` -> `login.chinacloudapi.cn`, default ->
    /// `login.microsoftonline.com`) and enforces `.no_proxy()` + SSRF/allowlist
    /// validation with DNS-pinned connections (Pull P0-6 & P1-4).
    pub fn client_credentials(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        namespace_host: impl Into<String>,
    ) -> Result<Self, SaslError> {
        let namespace_host = namespace_host.into();
        let authority = entra_authority_for_namespace(&namespace_host);
        Self::client_credentials_inner(
            tenant_id,
            client_id,
            client_secret,
            namespace_host,
            authority,
            true,
        )
    }

    /// Construct a `client_credentials` provider targeting a custom authority base URL
    /// (for local mock HTTP test servers; bypasses the production Entra authority
    /// allowlist/SSRF check while still disabling proxies and redirects).
    pub fn client_credentials_with_authority(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        namespace_host: impl Into<String>,
        authority_base: impl Into<String>,
    ) -> Result<Self, SaslError> {
        Self::client_credentials_inner(
            tenant_id,
            client_id,
            client_secret,
            namespace_host,
            authority_base,
            false,
        )
    }

    fn client_credentials_inner(
        tenant_id: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        namespace_host: impl Into<String>,
        authority_base: impl Into<String>,
        enforce_ssrf: bool,
    ) -> Result<Self, SaslError> {
        let tenant_id = tenant_id.into().trim().to_string();
        let client_id = client_id.into().trim().to_string();
        let client_secret = client_secret.into();
        let namespace_host = namespace_host.into().trim().to_ascii_lowercase();
        let authority_base = authority_base.into().trim_end_matches('/').to_string();

        validate_path_segment(&tenant_id, "azure_tenant_id")?;
        if client_id.is_empty() || client_secret.is_empty() {
            return Err(SaslError::InvalidConfig(
                "azure_client_id and azure_client_secret must be non-empty".into(),
            ));
        }
        if namespace_host.is_empty() || namespace_host.contains('/') || namespace_host.contains(' ') {
            return Err(SaslError::InvalidConfig(
                "invalid Event Hubs namespace host".into(),
            ));
        }
        if enforce_ssrf {
            validate_entra_authority_url(&authority_base)?;
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| SaslError::TokenAcquisition(format!("HTTP client init failed: {e}")))?;

        Ok(Self {
            namespace_host,
            mode: AzureEntraAuthMode::ClientCredentials {
                tenant_id,
                client_id,
                client_secret,
                authority_base,
                enforce_ssrf,
            },
            client,
            refresh_margin: DEFAULT_TOKEN_REFRESH_MARGIN,
            cache: Mutex::new(None),
        })
    }

    /// Return the configured Entra authority base URL when using service principal
    /// `client_credentials` auth.
    pub fn authority_base(&self) -> Option<&str> {
        match &self.mode {
            AzureEntraAuthMode::ClientCredentials { authority_base, .. } => {
                Some(authority_base.as_str())
            }
            AzureEntraAuthMode::ManagedIdentity { .. } => None,
        }
    }

    /// Construct an Azure IMDS managed identity token provider.
    pub fn managed_identity(
        namespace_host: impl Into<String>,
        client_id: Option<String>,
    ) -> Result<Self, SaslError> {
        // Wave 6C (C3): the VM's managed identity is the platform's; only with the operator's
        // opt-in. (Tests target a mock IMDS through `managed_identity_with_endpoint`.)
        if !crate::cloud_pull::aws_sigv4::ambient_iam_env_opt_in() {
            return Err(SaslError::InvalidConfig(
                "Azure managed identity (ambient) credentials are disabled: supply azure_tenant_id, azure_client_id and azure_client_secret, or have an operator set NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true"
                    .into(),
            ));
        }
        Self::managed_identity_with_endpoint(namespace_host, client_id, DEFAULT_IMDS_ENDPOINT)
    }

    /// Construct an Azure IMDS provider targeting a custom endpoint (for tests).
    pub fn managed_identity_with_endpoint(
        namespace_host: impl Into<String>,
        client_id: Option<String>,
        imds_base: impl Into<String>,
    ) -> Result<Self, SaslError> {
        let namespace_host = namespace_host.into().trim().to_ascii_lowercase();
        if namespace_host.is_empty() || namespace_host.contains('/') || namespace_host.contains(' ') {
            return Err(SaslError::InvalidConfig(
                "invalid Event Hubs namespace host".into(),
            ));
        }
        let imds_base = imds_base.into().trim_end_matches('/').to_string();

        // IMDS (169.254.169.254) is link-local and MUST bypass any outbound HTTP proxy.
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| SaslError::TokenAcquisition(format!("IMDS client init failed: {e}")))?;

        Ok(Self {
            namespace_host,
            mode: AzureEntraAuthMode::ManagedIdentity {
                client_id: client_id.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
                imds_base,
            },
            client,
            refresh_margin: DEFAULT_TOKEN_REFRESH_MARGIN,
            cache: Mutex::new(None),
        })
    }

    /// Override the early-refresh margin before token expiry.
    pub fn with_refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }

    async fn request_fresh_token(&self) -> Result<(BearerToken, Instant), SaslError> {
        let resp = match &self.mode {
            AzureEntraAuthMode::ClientCredentials {
                tenant_id,
                client_id,
                client_secret,
                authority_base,
                enforce_ssrf,
            } => {
                let url = format!("{authority_base}/{tenant_id}/oauth2/v2.0/token");
                let scope = format!("https://{}/.default", self.namespace_host);
                let form_body = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("grant_type", "client_credentials")
                    .append_pair("client_id", client_id)
                    .append_pair("client_secret", client_secret)
                    .append_pair("scope", &scope)
                    .finish();
                let req_client = if *enforce_ssrf {
                    validate_entra_authority_url(authority_base)?;
                    let builder = reqwest::Client::builder()
                        .connect_timeout(Duration::from_secs(10))
                        .timeout(Duration::from_secs(15))
                        .redirect(reqwest::redirect::Policy::none())
                        .user_agent(concat!("nano-connector/", env!("CARGO_PKG_VERSION")));
                    let (pinned, _) = SsrfValidator::default_secure()
                        .build_pinned_client(&url, builder, ProxyPolicy::Direct)
                        .await
                        .map_err(|e| {
                            SaslError::TokenAcquisition(format!(
                                "Entra ID endpoint SSRF/DNS validation failed: {e}"
                            ))
                        })?;
                    pinned
                } else {
                    self.client.clone()
                };
                req_client
                    .post(&url)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .body(form_body)
                    .send()
                    .await
                    .map_err(|_| {
                        SaslError::TokenAcquisition(
                            "Entra ID token endpoint request failed".into(),
                        )
                    })?
            }
            AzureEntraAuthMode::ManagedIdentity {
                client_id,
                imds_base,
            } => {
                let url = {
                    let resource = format!("https://{}/", self.namespace_host);
                    let mut qs = url::form_urlencoded::Serializer::new(String::new());
                    qs.append_pair("api-version", IMDS_API_VERSION);
                    qs.append_pair("resource", &resource);
                    if let Some(cid) = client_id {
                        qs.append_pair("client_id", cid);
                    }
                    format!("{imds_base}/metadata/identity/oauth2/token?{}", qs.finish())
                };
                self.client
                    .get(&url)
                    .header("Metadata", "true")
                    .send()
                    .await
                    .map_err(|_| {
                        SaslError::TokenAcquisition("Azure IMDS token request failed".into())
                    })?
            }
        };

        let status = resp.status();
        if !status.is_success() {
            // Never log raw response body (may echo claims or diagnostics).
            return Err(SaslError::TokenAcquisition(format!(
                "token endpoint returned HTTP {}",
                status.as_u16()
            )));
        }

        let parsed: AzureTokenResponse = resp.json().await.map_err(|_| {
            SaslError::TokenAcquisition("token endpoint returned invalid JSON payload".into())
        })?;
        if parsed.access_token.trim().is_empty() {
            return Err(SaslError::TokenAcquisition(
                "token endpoint returned empty access_token".into(),
            ));
        }

        let ttl_secs = parsed
            .expires_in
            .as_ref()
            .and_then(ExpiresInField::as_secs)
            .unwrap_or(300)
            .max(1);
        let ttl = Duration::from_secs(ttl_secs);
        let now = Instant::now();
        let expires_at = now + ttl;
        let effective_margin = if ttl <= self.refresh_margin {
            ttl / 4
        } else {
            self.refresh_margin
        };
        let refresh_at = now + ttl.saturating_sub(effective_margin);
        Ok((BearerToken::new(parsed.access_token, expires_at), refresh_at))
    }
}

#[async_trait::async_trait]
impl BearerTokenProvider for AzureEntraTokenProvider {
    async fn fetch_token(&self) -> Result<BearerToken, SaslError> {
        let mut guard = self.cache.lock().await;
        if let Some(cached) = guard.as_ref() {
            if Instant::now() < cached.refresh_at {
                return Ok(cached.token.clone());
            }
        }
        let (token, refresh_at) = self.request_fresh_token().await?;
        *guard = Some(CachedToken {
            token: token.clone(),
            refresh_at,
        });
        Ok(token)
    }

    async fn invalidate(&self) {
        let mut guard = self.cache.lock().await;
        *guard = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_payload_matches_rfc4616_and_event_hubs_format() {
        let payload = encode_plain_payload(
            "$ConnectionString",
            "Endpoint=sb://demo.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=abc=",
        )
        .unwrap();
        assert_eq!(
            payload,
            b"\0$ConnectionString\0Endpoint=sb://demo.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=abc="
        );
        assert!(encode_plain_payload("u\0x", "p").is_err());
        assert!(encode_plain_payload("u", "p\0x").is_err());
    }

    #[test]
    fn scram_sha256_matches_rfc7677_test_vector() {
        // Official RFC 7677 §3 SCRAM-SHA-256 test vector.
        let mut client = ScramClient::with_nonce(
            ScramVariant::Sha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO".into(),
        )
        .unwrap();

        let client_first = client.client_first_message();
        assert_eq!(client_first, b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");

        let server_first = b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            String::from_utf8(client_final).unwrap(),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );

        let server_final = b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
        client.verify_server_final(server_final).unwrap();

        // Tampered server signature must fail verification.
        let bad_server_final = b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(matches!(
            client.verify_server_final(bad_server_final),
            Err(SaslError::ServerSignatureMismatch)
        ));
    }

    #[test]
    fn scram_sha512_round_trip_and_guards() {
        let mut client = ScramClient::with_nonce(
            ScramVariant::Sha512,
            "alice,bob=1",
            "s3cr3t-p@ss",
            "clientNonce512".into(),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(client.client_first_message()).unwrap(),
            "n,,n=alice=2Cbob=3D1,r=clientNonce512"
        );

        let salt = b"0123456789abcdef";
        let iterations = 4096;
        let server_nonce = "clientNonce512ServerPart";
        let server_first = format!("r={server_nonce},s={},i={iterations}", BASE64.encode(salt));
        let client_final = client.process_server_first(server_first.as_bytes()).unwrap();
        let client_final_str = String::from_utf8(client_final).unwrap();
        assert!(client_final_str.starts_with(&format!("c=biws,r={server_nonce},p=")));

        // Compute server-side verification independently.
        let salted = ScramVariant::Sha512
            .derive_salted_password(b"s3cr3t-p@ss", salt, iterations)
            .unwrap();
        let server_key = ScramVariant::Sha512.hmac(&salted, b"Server Key");
        let auth_msg = format!(
            "n=alice=2Cbob=3D1,r=clientNonce512,{server_first},c=biws,r={server_nonce}"
        );
        let server_sig = ScramVariant::Sha512.hmac(&server_key, auth_msg.as_bytes());
        let server_final = format!("v={}", BASE64.encode(&server_sig));
        client.verify_server_final(server_final.as_bytes()).unwrap();

        // Nonce prefix mismatch must be rejected.
        let mut c2 = ScramClient::with_nonce(
            ScramVariant::Sha512,
            "u",
            "p",
            "nonceA".into(),
        )
        .unwrap();
        assert!(c2
            .process_server_first(format!("r=nonceB,s={},i=4096", BASE64.encode(salt)).as_bytes())
            .is_err());

        // Excessive iteration count rejected (CPU DoS protection).
        let mut c3 = ScramClient::with_nonce(
            ScramVariant::Sha256,
            "u",
            "p",
            "nonceA".into(),
        )
        .unwrap();
        assert!(c3
            .process_server_first(
                format!("r=nonceAextra,s={},i=99999999", BASE64.encode(salt)).as_bytes()
            )
            .is_err());
    }

    #[test]
    fn oauthbearer_encoding_and_secret_redaction() {
        let payload = encode_oauthbearer_payload("eyJhbGciOiJSUzI1NiJ9.payload.sig", &[]).unwrap();
        assert_eq!(payload, b"n,,\x01auth=Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig\x01\x01");
        assert!(encode_oauthbearer_payload("bad\x01token", &[]).is_err());

        let cfg = SaslConfig::Plain {
            username: "$ConnectionString".into(),
            password: "SharedAccessKey=SUPER_SECRET_KEY".into(),
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("SUPER_SECRET_KEY"));
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn entra_authority_derives_sovereign_clouds_and_validates_allowlist() {
        assert_eq!(
            entra_authority_for_namespace("acme.servicebus.windows.net"),
            ENTRA_AUTHORITY_PUBLIC
        );
        assert_eq!(
            entra_authority_for_namespace("dod-logs.servicebus.usgovcloudapi.net"),
            ENTRA_AUTHORITY_USGOV
        );
        assert_eq!(
            entra_authority_for_namespace("SHANGHAI.SERVICEBUS.CHINACLOUDAPI.CN."),
            ENTRA_AUTHORITY_CHINA
        );
        assert_eq!(
            entra_authority_for_namespace("custom.internal.local"),
            ENTRA_AUTHORITY_PUBLIC
        );

        let gov = AzureEntraTokenProvider::client_credentials(
            "tenant-gov",
            "cid",
            "csec",
            "agency.servicebus.usgovcloudapi.net",
        )
        .unwrap();
        assert_eq!(gov.authority_base(), Some(ENTRA_AUTHORITY_USGOV));

        let cn = AzureEntraTokenProvider::client_credentials(
            "tenant-cn",
            "cid",
            "csec",
            "corp.servicebus.chinacloudapi.cn",
        )
        .unwrap();
        assert_eq!(cn.authority_base(), Some(ENTRA_AUTHORITY_CHINA));

        let pub_p = AzureEntraTokenProvider::client_credentials(
            "tenant-pub",
            "cid",
            "csec",
            "corp.servicebus.windows.net",
        )
        .unwrap();
        assert_eq!(pub_p.authority_base(), Some(ENTRA_AUTHORITY_PUBLIC));

        // SSRF / allowlist validation on authority URLs.
        assert!(validate_entra_authority_url(ENTRA_AUTHORITY_PUBLIC).is_ok());
        assert!(validate_entra_authority_url(ENTRA_AUTHORITY_USGOV).is_ok());
        assert!(validate_entra_authority_url(ENTRA_AUTHORITY_CHINA).is_ok());
        assert!(validate_entra_authority_url("http://login.microsoftonline.com").is_err());
        assert!(validate_entra_authority_url("https://login.microsoftonline.com.evil.com").is_err());
        assert!(validate_entra_authority_url("https://169.254.169.254").is_err());
        assert!(validate_entra_authority_url("https://127.0.0.1:8443").is_err());
        assert!(validate_entra_authority_url("https://attacker.example").is_err());
    }
}
