// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust AWS Signature Version 4 request signer and credentials provider
//! (`aws-lc-rs` SHA-256 + HMAC-SHA256, `roxmltree` STS XML parser).
//!
//! Supports all four authentication postures from
//! `nanosiem_core::source_configs::service::aws_auth_table`:
//! 1. Static keys (`access_key_id` + `secret_access_key` + optional `session_token`)
//! 2. Static keys chaining into STS `AssumeRole` (`assume_role_arn` + optional `external_id`)
//! 3. Ambient identity (env vars -> EKS IRSA `AssumeRoleWithWebIdentity` ->
//!    ECS container credentials -> EC2 IMDSv2 `169.254.169.254`)
//! 4. Ambient identity chaining into STS `AssumeRole` (`assume_role_arn` + optional `external_id`)
//!
//! Temporary credentials are cached in an `Arc<tokio::sync::RwLock<_>>` and
//! automatically refreshed 5 minutes before expiration. Secrets are NEVER logged
//! or formatted into error strings.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use nanosiem_core::inputlookup::{ProxyPolicy, SsrfValidator};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::cloud_pull::sanitize_reqwest_error;
use crate::service::feed::Secret;

/// Refresh temporary STS / ECS / IMDS credentials 5 minutes before expiration.
pub const CREDENTIAL_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

const DEFAULT_IMDS_BASE_URL: &str = "http://169.254.169.254";
const DEFAULT_ECS_BASE_URL: &str = "http://169.254.170.2";
const IMDS_TOKEN_TTL_SECS: &str = "21600";

/// RFC 3986 unreserved characters are left unescaped; everything else is `%XX` uppercase.
const AWS_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Errors raised by AWS authentication, STS exchange, or endpoint validation.
#[derive(Debug, thiserror::Error)]
pub enum AwsAuthError {
    #[error("invalid AWS configuration: {0}")]
    Config(String),
    #[error("endpoint failed SSRF safety check: {0}")]
    SsrfBlocked(String),
    #[error("failed to resolve AWS credentials: {0}")]
    CredentialsUnavailable(String),
    #[error("STS request failed (HTTP {status}): {detail}")]
    StsHttp { status: u16, detail: String },
    #[error("STS transport error: {0}")]
    Transport(String),
    #[error("failed to parse STS/metadata response: {0}")]
    Parse(String),
}

/// AWS credentials (static or temporary). `Debug` strictly redacts secrets.
#[derive(Clone)]
pub struct AwsCredentials {
    access_key_id: String,
    secret_access_key: Secret,
    session_token: Option<Secret>,
    expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl AwsCredentials {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: Secret,
        session_token: Option<Secret>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Self {
        Self {
            access_key_id: access_key_id.into(),
            secret_access_key,
            session_token,
            expires_at,
        }
    }

    pub fn access_key_id(&self) -> &str {
        &self.access_key_id
    }

    pub fn secret_access_key(&self) -> &str {
        self.secret_access_key.expose()
    }

    pub fn session_token(&self) -> Option<&str> {
        self.session_token.as_ref().map(Secret::expose)
    }

    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.expires_at
    }

    /// Returns `true` if the credentials have an expiration timestamp and are
    /// within `margin` of expiring (or already expired) at `now`.
    pub fn is_expiring_within(&self, now: DateTime<Utc>, margin: Duration) -> bool {
        let Some(exp) = self.expires_at else {
            return false;
        };
        let margin_chrono = ChronoDuration::from_std(margin)
            .unwrap_or_else(|_| ChronoDuration::seconds(300));
        now + margin_chrono >= exp
    }
}

/// Signing behavior toggles for SigV4.
#[derive(Debug, Clone, Copy)]
pub struct SignOptions {
    /// Include `x-amz-content-sha256` in signed headers (required for S3, standard for SQS/STS).
    pub include_content_sha256: bool,
    /// Double-encode path segments (false for S3, true for most other AWS services).
    pub double_encode_path: bool,
}

impl SignOptions {
    pub fn for_service(service: &str) -> Self {
        match service {
            "s3" => Self {
                include_content_sha256: true,
                double_encode_path: false,
            },
            _ => Self {
                include_content_sha256: true,
                double_encode_path: true,
            },
        }
    }
}

/// Compute lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

/// RFC 3986 percent-encoding as required by AWS SigV4 (unreserved chars only).
pub fn aws_uri_encode(input: &str) -> String {
    utf8_percent_encode(input, AWS_ENCODE_SET).to_string()
}

/// Canonical URI path encoding per AWS SigV4 spec.
fn canonical_uri_path(raw_path: &str, double_encode: bool) -> String {
    if raw_path.is_empty() || raw_path == "/" {
        return "/".to_string();
    }
    let mut out = String::with_capacity(raw_path.len() + 8);
    let mut first = true;
    for seg in raw_path.split('/') {
        if !first {
            out.push('/');
        }
        first = false;
        if double_encode {
            // `url::Url::path()` is already single-encoded; encode `%` again if present.
            out.push_str(&aws_uri_encode(seg));
        } else {
            // Decode first so pre-encoded segments aren't double-encoded (S3 requirement).
            let decoded = percent_decode_str(seg).decode_utf8_lossy();
            out.push_str(&aws_uri_encode(&decoded));
        }
    }
    if !out.starts_with('/') {
        out.insert(0, '/');
    }
    out
}

/// Canonical query string sorted lexicographically by `(encoded_key, encoded_value)`.
///
/// Parses raw `url.query()` strictly per RFC 3986 (percent-decoding `%XX` only)
/// rather than `application/x-www-form-urlencoded`, so literal `+` in query
/// parameters (e.g. S3 continuation tokens) encodes as `%2B` instead of `%20`.
fn canonical_query_string(url: &Url) -> String {
    let Some(raw_query) = url.query() else {
        return String::new();
    };
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let (raw_k, raw_v) = match part.split_once('=') {
                Some((k, v)) => (k, v),
                None => (part, ""),
            };
            let decoded_k = percent_decode_str(raw_k).decode_utf8_lossy();
            let decoded_v = percent_decode_str(raw_v).decode_utf8_lossy();
            (aws_uri_encode(&decoded_k), aws_uri_encode(&decoded_v))
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Canonical `Host` header value (omits default ports 80/443, keeps non-default ports).
fn canonical_host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

fn normalize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for ch in value.trim().chars() {
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

/// Sign an AWS HTTP request (`GET` / `POST` for `sqs`, `s3`, `sts`, etc.) using
/// AWS Signature Version 4 (`AWS4-HMAC-SHA256`).
///
/// Returns headers to attach to the outbound request (`x-amz-date`,
/// `x-amz-content-sha256`, optional `x-amz-security-token`, and `Authorization`).
pub fn sign_aws_request(
    method: &str,
    url: &Url,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    region: &str,
    service: &str,
    creds: &AwsCredentials,
    now: DateTime<Utc>,
) -> Vec<(String, String)> {
    sign_aws_request_with_options(
        method,
        url,
        extra_headers,
        payload,
        region,
        service,
        creds,
        now,
        SignOptions::for_service(service),
    )
}

/// Lower-level SigV4 signer allowing explicit [`SignOptions`] (e.g., AWS test vectors).
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_request_with_options(
    method: &str,
    url: &Url,
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    region: &str,
    service: &str,
    creds: &AwsCredentials,
    now: DateTime<Utc>,
    options: SignOptions,
) -> Vec<(String, String)> {
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let payload_hash = sha256_hex(payload);

    let mut header_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in extra_headers {
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() || key == "authorization" {
            continue;
        }
        header_map
            .entry(key)
            .or_default()
            .push(normalize_header_value(v));
    }

    // Authoritative SigV4 headers overwrite any caller-supplied duplicates.
    header_map.insert("host".to_string(), vec![canonical_host_header(url)]);
    header_map.insert("x-amz-date".to_string(), vec![amz_date.clone()]);
    if options.include_content_sha256 {
        header_map.insert(
            "x-amz-content-sha256".to_string(),
            vec![payload_hash.clone()],
        );
    }
    if let Some(tok) = creds.session_token() {
        header_map.insert("x-amz-security-token".to_string(), vec![tok.to_string()]);
    }

    let mut canonical_headers = String::new();
    let mut signed_headers = Vec::with_capacity(header_map.len());
    for (k, vals) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(&vals.join(","));
        canonical_headers.push('\n');
        signed_headers.push(k.as_str());
    }
    let signed_headers_str = signed_headers.join(";");

    let canonical_uri = canonical_uri_path(url.path(), options.double_encode_path);
    let canonical_query = canonical_query_string(url);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers_str,
        payload_hash
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let mut signing_secret = Vec::with_capacity(4 + creds.secret_access_key().len());
    signing_secret.extend_from_slice(b"AWS4");
    signing_secret.extend_from_slice(creds.secret_access_key().as_bytes());

    let k_date = hmac_sha256(&signing_secret, date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        creds.access_key_id(),
        credential_scope,
        signed_headers_str,
        signature
    );

    let mut out = Vec::with_capacity(4);
    out.push(("x-amz-date".to_string(), amz_date));
    if options.include_content_sha256 {
        out.push(("x-amz-content-sha256".to_string(), payload_hash));
    }
    if let Some(tok) = creds.session_token() {
        out.push(("x-amz-security-token".to_string(), tok.to_string()));
    }
    out.push(("Authorization".to_string(), authorization));
    out
}

/// Sanitize a source configuration name into an AWS STS `RoleSessionName`
/// matching `nanosiem-parsers/src/source_configs/service.rs::role_session_name`
/// (`nano-` prefix, max 64 chars, allowed `[A-Za-z0-9_+=,.@-]`).
pub fn role_session_name(source_name: &str) -> String {
    const PREFIX: &str = "nano-";
    const MAX: usize = 64;

    let cleaned: String = source_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '=' | ',' | '.' | '@' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();

    let mut out = String::with_capacity(MAX);
    out.push_str(PREFIX);
    out.push_str(cleaned.trim_matches('-'));
    out.truncate(MAX);
    out
}

/// Return the AWS DNS domain suffix for `region`:
/// - AWS China (`cn-*`, e.g. `cn-north-1`, `cn-northwest-1`) -> `"amazonaws.com.cn"`
/// - Standard commercial & GovCloud (`us-gov-*`) -> `"amazonaws.com"`
pub fn aws_partition_suffix(region: &str) -> &'static str {
    if region.trim().to_ascii_lowercase().starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    }
}

/// Validate an AWS region identifier (e.g. `us-east-1`, `us-gov-west-1`, `cn-north-1`) to
/// prevent host-injection into `https://sts.{region}.amazonaws.com[.cn]` or S3 URLs.
pub(crate) fn validate_aws_region(region: &str) -> Result<&str, AwsAuthError> {
    let r = region.trim();
    let valid = !r.is_empty()
        && r.len() <= 64
        && !r.starts_with('-')
        && !r.ends_with('-')
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(AwsAuthError::Config(format!(
            "invalid AWS region identifier `{r}`"
        )));
    }
    Ok(r)
}

/// Validate a custom endpoint or queue URL against `SsrfValidator::default_secure()`.
///
/// In production (`allow_loopback_for_tests == false`), plain HTTP, loopback,
/// RFC 1918 private IPs, link-local, and cloud metadata endpoints (`169.254.169.254`)
/// are strictly blocked.
///
/// When `allow_loopback_for_tests == true` (NEVER set by production constructors),
/// ONLY loopback addresses (`127.0.0.1`, `::1`, `localhost`) over `http`/`https`
/// are permitted in addition to standard safe HTTPS URLs; metadata and non-loopback
/// private networks remain blocked.
pub fn validate_aws_endpoint(
    raw_url: &str,
    allow_loopback_for_tests: bool,
) -> Result<Url, AwsAuthError> {
    let trimmed = raw_url.trim();
    if !allow_loopback_for_tests {
        return SsrfValidator::default_secure()
            .validate_url(trimmed)
            .map_err(|e| AwsAuthError::SsrfBlocked(e.to_string()));
    }

    let url = Url::parse(trimmed).map_err(|e| AwsAuthError::Config(format!("invalid URL: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(AwsAuthError::SsrfBlocked(format!(
            "unsupported URL scheme `{}`",
            url.scheme()
        )));
    }
    let is_loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    if is_loopback {
        return Ok(url);
    }

    SsrfValidator::default_secure()
        .validate_url(trimmed)
        .map_err(|e| AwsAuthError::SsrfBlocked(e.to_string()))
}

pub(crate) fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Async SSRF validation including DNS rebinding check for non-loopback targets.
#[allow(dead_code)]
pub(crate) async fn validate_endpoint_with_dns(
    raw_url: &str,
    allow_loopback_for_tests: bool,
) -> Result<Url, AwsAuthError> {
    let url = validate_aws_endpoint(raw_url, allow_loopback_for_tests)?;
    if allow_loopback_for_tests && is_loopback_url(&url) {
        return Ok(url);
    }
    SsrfValidator::default_secure()
        .validate_with_dns(url.as_str())
        .await
        .map_err(|e| AwsAuthError::SsrfBlocked(e.to_string()))
}

/// SSRF-validate `raw_url` and build an outbound `reqwest::Client` pinned to
/// the validated resolved IP addresses via `SsrfValidator::build_pinned_client`,
/// closing the DNS-rebinding TOCTOU window between DNS validation and connect.
///
/// When `allow_loopback_for_tests == true` and `raw_url` targets loopback
/// (`127.0.0.1`, `::1`, `localhost`), reuses `fallback_client` so local mock
/// servers work over plain `http://127.0.0.1:...` without DNS pinning errors.
/// Non-loopback URLs ALWAYS go through `SsrfValidator::default_secure().build_pinned_client`.
pub(crate) async fn build_validated_http_client(
    raw_url: &str,
    allow_loopback_for_tests: bool,
    fallback_client: &reqwest::Client,
    connect_timeout: Duration,
    request_timeout: Duration,
    user_agent: &'static str,
) -> Result<(reqwest::Client, Url), AwsAuthError> {
    let url = validate_aws_endpoint(raw_url, allow_loopback_for_tests)?;
    if allow_loopback_for_tests && is_loopback_url(&url) {
        return Ok((fallback_client.clone(), url));
    }
    let builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(user_agent);
    SsrfValidator::default_secure()
        .build_pinned_client(url.as_str(), builder, ProxyPolicy::Direct)
        .await
        .map_err(|e| AwsAuthError::SsrfBlocked(e.to_string()))
}

/// Environment variable explicitly enabling the host's ambient cloud identity: AWS (env vars /
/// EKS IRSA / ECS task role / EC2 IMDSv2), GCP (GCE/GKE metadata server) and Azure (managed
/// identity), for `test-pull` probes AND runtime pull sources (Wave 6C, C3).
/// Defaults to `false` to prevent ambient IAM SSRF & exfiltration (C2/C3).
pub const AMBIENT_IAM_OPT_IN_ENV: &str = "NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM";

/// Returns `true` only when the operator explicitly set `NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM`
/// to a truthy value (`1`, `true`, `yes`, `on`).
pub fn ambient_iam_env_opt_in() -> bool {
    std::env::var(AMBIENT_IAM_OPT_IN_ENV)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Configuration for [`AwsCredentialsProvider`].
#[derive(Clone)]
pub struct AwsAuthConfig {
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<Secret>,
    pub session_token: Option<Secret>,
    pub assume_role_arn: Option<String>,
    pub external_id: Option<String>,
    pub role_session_name: String,
    pub region: String,
    /// Optional STS endpoint override (defaults to `https://sts.{region}.amazonaws.com`).
    pub sts_endpoint: Option<String>,
    /// Explicitly allow loopback endpoints for unit/integration tests ONLY.
    /// Production constructors ALWAYS set this to `false`.
    pub allow_loopback_for_tests: bool,
    /// Whether falling back to the host's ambient AWS identity (env vars / IRSA / ECS / IMDSv2)
    /// is permitted when static `access_key_id` + `secret_access_key` are absent.
    pub allow_ambient_credentials: bool,
    /// Optional IMDSv2 base URL override (defaults to `http://169.254.169.254`).
    pub imds_base_url: Option<String>,
    /// Optional ECS metadata base URL override (defaults to `http://169.254.170.2`).
    pub ecs_base_url: Option<String>,
}

impl fmt::Debug for AwsAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsAuthConfig")
            .field("access_key_id", &self.access_key_id)
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("assume_role_arn", &self.assume_role_arn)
            .field("external_id", &self.external_id.as_ref().map(|_| "<set>"))
            .field("role_session_name", &self.role_session_name)
            .field("region", &self.region)
            .field("sts_endpoint", &self.sts_endpoint)
            .field("allow_loopback_for_tests", &self.allow_loopback_for_tests)
            .field("allow_ambient_credentials", &self.allow_ambient_credentials)
            .finish()
    }
}

impl AwsAuthConfig {
    /// Production constructor from decrypted `cloud_credentials` JSON matching
    /// `nanosiem_core::source_configs::service::aws_auth_table`.
    ///
    /// Always sets `allow_loopback_for_tests = false`.
    pub fn from_source_creds(
        creds: Option<&serde_json::Value>,
        region: impl Into<String>,
        source_name: &str,
    ) -> Self {
        let field = |k: &str| {
            creds
                .and_then(|c| c.get(k))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };

        let access_key = field("access_key_id");
        let secret_key = field("secret_access_key").map(Secret::new);
        let session_token = field("session_token").map(Secret::new);

        // Mirror `aws_auth_table`: a half-filled static key pair is treated as absent.
        let (access_key_id, secret_access_key, session_token) = match (access_key, secret_key) {
            (Some(ak), Some(sk)) => (Some(ak), Some(sk), session_token),
            _ => (None, None, None),
        };

        Self {
            access_key_id,
            secret_access_key,
            session_token,
            assume_role_arn: field("assume_role_arn"),
            external_id: field("external_id"),
            role_session_name: role_session_name(source_name),
            region: region.into(),
            sts_endpoint: None,
            allow_loopback_for_tests: false,
            // R1/R2 C3 (Wave 6C): a runtime source without keys used the host's ambient IAM
            // identity (env / IRSA / ECS / IMDS) unconditionally, so anyone who can create a
            // source could read whatever the platform's role can. Now the operator must opt in
            // with NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM, the same switch test-pull uses.
            allow_ambient_credentials: ambient_iam_env_opt_in(),
            imds_base_url: None,
            ecs_base_url: None,
        }
    }

    /// Production constructor for static credentials without role assumption.
    /// Always sets `allow_loopback_for_tests = false`.
    pub fn static_keys(
        access_key_id: impl Into<String>,
        secret_access_key: Secret,
        session_token: Option<Secret>,
        region: impl Into<String>,
        source_name: &str,
    ) -> Self {
        Self {
            access_key_id: Some(access_key_id.into()),
            secret_access_key: Some(secret_access_key),
            session_token,
            assume_role_arn: None,
            external_id: None,
            role_session_name: role_session_name(source_name),
            region: region.into(),
            sts_endpoint: None,
            allow_loopback_for_tests: false,
            allow_ambient_credentials: false,
            imds_base_url: None,
            ecs_base_url: None,
        }
    }

    /// Returns `true` iff both static `access_key_id` and `secret_access_key` are explicitly set.
    pub fn has_explicit_static_credentials(&self) -> bool {
        self.access_key_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && self
                .secret_access_key
                .as_ref()
                .is_some_and(|s| !s.expose().trim().is_empty())
    }

    /// Returns `true` when credential resolution will fall back to the host's ambient AWS IAM
    /// identity (env vars / EKS IRSA / ECS task role / EC2 IMDSv2) instead of explicit static keys.
    pub fn uses_ambient_identity(&self) -> bool {
        !self.has_explicit_static_credentials()
    }

    /// Explicitly control whether ambient host IAM credential resolution is allowed.
    pub fn with_ambient_credentials_allowed(mut self, allowed: bool) -> Self {
        self.allow_ambient_credentials = allowed;
        self
    }

    /// Enable loopback endpoints exclusively for test harnesses.
    pub fn with_loopback_for_tests(mut self, sts_endpoint: Option<String>) -> Self {
        self.allow_loopback_for_tests = true;
        if let Some(ep) = sts_endpoint {
            self.sts_endpoint = Some(ep);
        }
        self
    }

    fn effective_sts_url(&self) -> Result<Url, AwsAuthError> {
        let raw = match self.sts_endpoint.as_deref() {
            Some(ep) if !ep.trim().is_empty() => ep.trim().to_string(),
            _ => format!(
                "https://sts.{}.{}/",
                self.region,
                aws_partition_suffix(&self.region)
            ),
        };
        validate_aws_endpoint(&raw, self.allow_loopback_for_tests)
    }
}

/// Async AWS credentials provider with thread-safe caching and automatic
/// pre-expiry refresh (5 minutes before expiration).
#[derive(Clone)]
pub struct AwsCredentialsProvider {
    config: Arc<AwsAuthConfig>,
    http: reqwest::Client,
    cache: Arc<RwLock<Option<AwsCredentials>>>,
    refresh_lock: Arc<Mutex<()>>,
}

impl fmt::Debug for AwsCredentialsProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentialsProvider")
            .field("config", &self.config)
            .finish()
    }
}

impl AwsCredentialsProvider {
    /// Create a new credentials provider, validating region and any configured STS endpoint.
    pub fn new(config: AwsAuthConfig) -> Result<Self, AwsAuthError> {
        let _ = validate_aws_region(&config.region)?;
        // Validate STS endpoint up-front so misconfigured/SSRF URLs fail fast.
        if config.sts_endpoint.is_some() || config.assume_role_arn.is_some() {
            let _ = config.effective_sts_url()?;
        }

        let http = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("nano-connector-aws/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                AwsAuthError::Config(format!(
                    "failed to build AWS auth HTTP client: {}",
                    sanitize_reqwest_error(&e)
                ))
            })?;

        Ok(Self {
            config: Arc::new(config),
            http,
            cache: Arc::new(RwLock::new(None)),
            refresh_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Return valid AWS credentials, refreshing cached temporary credentials
    /// whenever they are absent or within [`CREDENTIAL_REFRESH_MARGIN`] of expiry.
    pub async fn credentials(&self) -> Result<AwsCredentials, AwsAuthError> {
        let now = Utc::now();

        // Fast path: static keys without role assumption never expire or hit STS.
        if self.config.assume_role_arn.is_none() {
            if let (Some(ak), Some(sk)) = (
                &self.config.access_key_id,
                &self.config.secret_access_key,
            ) {
                return Ok(AwsCredentials::new(
                    ak.clone(),
                    sk.clone(),
                    self.config.session_token.clone(),
                    None,
                ));
            }
        }

        // Fast path: check read-locked cache.
        {
            let guard = self.cache.read().await;
            if let Some(ref cached) = *guard {
                if !cached.is_expiring_within(now, CREDENTIAL_REFRESH_MARGIN) {
                    return Ok(cached.clone());
                }
            }
        }

        // Slow path: serialize refreshes to prevent STS/IMDS stampedes.
        let _refresh_guard = self.refresh_lock.lock().await;
        let now = Utc::now();
        {
            let guard = self.cache.read().await;
            if let Some(ref cached) = *guard {
                if !cached.is_expiring_within(now, CREDENTIAL_REFRESH_MARGIN) {
                    return Ok(cached.clone());
                }
            }
        }

        let fresh = self.resolve_fresh().await?;
        {
            let mut guard = self.cache.write().await;
            *guard = Some(fresh.clone());
        }
        Ok(fresh)
    }

    /// Clear cached credentials (e.g. after an unexpected 401/403 rotation).
    pub async fn invalidate(&self) {
        let mut guard = self.cache.write().await;
        *guard = None;
    }

    async fn resolve_fresh(&self) -> Result<AwsCredentials, AwsAuthError> {
        let base_creds = match (
            &self.config.access_key_id,
            &self.config.secret_access_key,
        ) {
            (Some(ak), Some(sk)) => AwsCredentials::new(
                ak.clone(),
                sk.clone(),
                self.config.session_token.clone(),
                None,
            ),
            _ => {
                if !self.config.allow_ambient_credentials {
                    return Err(AwsAuthError::CredentialsUnavailable(
                        "host ambient AWS IAM credentials are disabled (supply explicit access_key_id and secret_access_key, or set NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true)".to_string(),
                    ));
                }
                self.resolve_ambient().await?
            }
        };

        if let Some(ref role_arn) = self.config.assume_role_arn {
            self.sts_assume_role(&base_creds, role_arn).await
        } else {
            Ok(base_creds)
        }
    }

    /// Posture 3 base: env vars -> EKS IRSA -> ECS task role -> EC2 IMDSv2.
    async fn resolve_ambient(&self) -> Result<AwsCredentials, AwsAuthError> {
        // 1. Standard environment variables.
        if let (Ok(ak), Ok(sk)) = (
            std::env::var("AWS_ACCESS_KEY_ID"),
            std::env::var("AWS_SECRET_ACCESS_KEY"),
        ) {
            let ak = ak.trim().to_string();
            let sk = sk.trim().to_string();
            if !ak.is_empty() && !sk.is_empty() {
                let st = std::env::var("AWS_SESSION_TOKEN")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(Secret::new);
                return Ok(AwsCredentials::new(ak, Secret::new(sk), st, None));
            }
        }

        // 2. EKS IRSA (Web Identity Token File + Role ARN).
        if let (Ok(token_file), Ok(role_arn)) = (
            std::env::var("AWS_WEB_IDENTITY_TOKEN_FILE"),
            std::env::var("AWS_ROLE_ARN"),
        ) {
            let token_file = token_file.trim();
            let role_arn = role_arn.trim();
            if !token_file.is_empty() && !role_arn.is_empty() {
                let web_token = tokio::fs::read_to_string(token_file)
                    .await
                    .map_err(|e| {
                        AwsAuthError::CredentialsUnavailable(format!(
                            "failed to read AWS_WEB_IDENTITY_TOKEN_FILE: {e}"
                        ))
                    })?;
                let session = std::env::var("AWS_ROLE_SESSION_NAME")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| self.config.role_session_name.clone());
                return self
                    .sts_assume_role_with_web_identity(role_arn, &session, web_token.trim())
                    .await;
            }
        }

        // 3. ECS container credentials.
        if let Ok(rel_uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            let rel_uri = rel_uri.trim();
            if !rel_uri.is_empty() {
                let base = self
                    .config
                    .ecs_base_url
                    .as_deref()
                    .unwrap_or(DEFAULT_ECS_BASE_URL)
                    .trim_end_matches('/');
                let path = if rel_uri.starts_with('/') {
                    rel_uri.to_string()
                } else {
                    format!("/{rel_uri}")
                };
                return self.fetch_ecs_credentials(&format!("{base}{path}")).await;
            }
        }
        if let Ok(full_uri) = std::env::var("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            let full_uri = full_uri.trim();
            if !full_uri.is_empty() {
                validate_ecs_full_uri(full_uri)?;
                return self.fetch_ecs_credentials(full_uri).await;
            }
        }

        // 4. EC2 IMDSv2 fallback.
        self.fetch_imdsv2_credentials().await
    }

    async fn sts_assume_role(
        &self,
        base_creds: &AwsCredentials,
        role_arn: &str,
    ) -> Result<AwsCredentials, AwsAuthError> {
        let sts_url = self.config.effective_sts_url()?;
        let (http, validated_url) = build_validated_http_client(
            sts_url.as_str(),
            self.config.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(30),
            concat!("nano-connector-aws/", env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("Action", "AssumeRole")
                .append_pair("Version", "2011-06-15")
                .append_pair("RoleArn", role_arn)
                .append_pair("RoleSessionName", &self.config.role_session_name);
            if let Some(ref ext_id) = self.config.external_id {
                if !ext_id.trim().is_empty() {
                    form.append_pair("ExternalId", ext_id.trim());
                }
            }
            form.finish()
        };
        let content_type = "application/x-www-form-urlencoded; charset=utf-8";

        let sig_headers = sign_aws_request(
            "POST",
            &validated_url,
            &[("content-type", content_type)],
            body.as_bytes(),
            &self.config.region,
            "sts",
            base_creds,
            Utc::now(),
        );

        let mut req = http
            .post(validated_url)
            .header("Content-Type", content_type);
        for (k, v) in sig_headers {
            req = req.header(k, v);
        }

        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        let status = resp.status().as_u16();
        let xml = resp
            .text()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        if !(200..300).contains(&status) {
            return Err(AwsAuthError::StsHttp {
                status,
                detail: parse_aws_xml_error(&xml).unwrap_or_else(|| "AssumeRole failed".into()),
            });
        }

        parse_sts_credentials_xml(&xml)
    }

    async fn sts_assume_role_with_web_identity(
        &self,
        role_arn: &str,
        role_session_name: &str,
        web_identity_token: &str,
    ) -> Result<AwsCredentials, AwsAuthError> {
        let sts_url = self.config.effective_sts_url()?;
        let (http, validated_url) = build_validated_http_client(
            sts_url.as_str(),
            self.config.allow_loopback_for_tests,
            &self.http,
            Duration::from_secs(10),
            Duration::from_secs(30),
            concat!("nano-connector-aws/", env!("CARGO_PKG_VERSION")),
        )
        .await?;

        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("Action", "AssumeRoleWithWebIdentity")
                .append_pair("Version", "2011-06-15")
                .append_pair("RoleArn", role_arn)
                .append_pair("RoleSessionName", role_session_name)
                .append_pair("WebIdentityToken", web_identity_token);
            form.finish()
        };

        let resp = http
            .post(validated_url)
            .header(
                "Content-Type",
                "application/x-www-form-urlencoded; charset=utf-8",
            )
            .body(body)
            .send()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        let status = resp.status().as_u16();
        let xml = resp
            .text()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;

        if !(200..300).contains(&status) {
            return Err(AwsAuthError::StsHttp {
                status,
                detail: parse_aws_xml_error(&xml)
                    .unwrap_or_else(|| "AssumeRoleWithWebIdentity failed".into()),
            });
        }

        parse_sts_credentials_xml(&xml)
    }

    async fn fetch_ecs_credentials(&self, uri: &str) -> Result<AwsCredentials, AwsAuthError> {
        let http = if uri.trim_start().starts_with("https://") {
            let (pinned, _) = build_validated_http_client(
                uri,
                self.config.allow_loopback_for_tests,
                &self.http,
                Duration::from_secs(10),
                Duration::from_secs(30),
                concat!("nano-connector-aws/", env!("CARGO_PKG_VERSION")),
            )
            .await?;
            pinned
        } else {
            self.http.clone()
        };
        let mut req = http.get(uri);
        if let Ok(tok_file) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            let tok_file = tok_file.trim();
            if !tok_file.is_empty() {
                let tok = tokio::fs::read_to_string(tok_file).await.map_err(|e| {
                    AwsAuthError::CredentialsUnavailable(format!(
                        "failed to read ECS authorization token file: {e}"
                    ))
                })?;
                req = req.header("Authorization", tok.trim());
            }
        } else if let Ok(tok) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN") {
            let tok = tok.trim();
            if !tok.is_empty() {
                req = req.header("Authorization", tok);
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(AwsAuthError::CredentialsUnavailable(format!(
                "ECS container credentials endpoint returned HTTP {status}"
            )));
        }
        let payload: MetadataCredsJson = resp
            .json()
            .await
            .map_err(|e| AwsAuthError::Parse(format!("invalid ECS credentials JSON: {e}")))?;
        payload.into_credentials()
    }

    async fn fetch_imdsv2_credentials(&self) -> Result<AwsCredentials, AwsAuthError> {
        let base = self
            .config
            .imds_base_url
            .as_deref()
            .unwrap_or(DEFAULT_IMDS_BASE_URL)
            .trim_end_matches('/');

        // 1. Acquire IMDSv2 session token.
        let token_resp = self
            .http
            .put(format!("{base}/latest/api/token"))
            .header("X-aws-ec2-metadata-token-ttl-seconds", IMDS_TOKEN_TTL_SECS)
            .send()
            .await
            .map_err(|e| {
                AwsAuthError::CredentialsUnavailable(format!(
                    "IMDSv2 token request failed ({})",
                    sanitize_reqwest_error(&e)
                ))
            })?;
        if !token_resp.status().is_success() {
            return Err(AwsAuthError::CredentialsUnavailable(format!(
                "IMDSv2 token request returned HTTP {}",
                token_resp.status().as_u16()
            )));
        }
        let imds_token = token_resp
            .text()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;
        let imds_token = imds_token.trim();
        if imds_token.is_empty() {
            return Err(AwsAuthError::CredentialsUnavailable(
                "IMDSv2 returned empty session token".into(),
            ));
        }

        // 2. Discover instance profile role name.
        let role_resp = self
            .http
            .get(format!("{base}/latest/meta-data/iam/security-credentials/"))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|e| {
                AwsAuthError::CredentialsUnavailable(format!(
                    "IMDSv2 role lookup failed ({})",
                    sanitize_reqwest_error(&e)
                ))
            })?;
        if !role_resp.status().is_success() {
            return Err(AwsAuthError::CredentialsUnavailable(format!(
                "IMDSv2 role lookup returned HTTP {}",
                role_resp.status().as_u16()
            )));
        }
        let role_body = role_resp
            .text()
            .await
            .map_err(|e| AwsAuthError::Transport(sanitize_reqwest_error(&e).to_string()))?;
        let role_name = role_body
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .ok_or_else(|| {
                AwsAuthError::CredentialsUnavailable(
                    "IMDSv2 returned no IAM instance profile role".into(),
                )
            })?;

        // 3. Fetch role credentials JSON.
        let creds_resp = self
            .http
            .get(format!(
                "{base}/latest/meta-data/iam/security-credentials/{}",
                aws_uri_encode(role_name)
            ))
            .header("X-aws-ec2-metadata-token", imds_token)
            .send()
            .await
            .map_err(|e| {
                AwsAuthError::CredentialsUnavailable(format!(
                    "IMDSv2 credentials fetch failed ({})",
                    sanitize_reqwest_error(&e)
                ))
            })?;
        if !creds_resp.status().is_success() {
            return Err(AwsAuthError::CredentialsUnavailable(format!(
                "IMDSv2 credentials fetch returned HTTP {}",
                creds_resp.status().as_u16()
            )));
        }
        let payload: MetadataCredsJson = creds_resp
            .json()
            .await
            .map_err(|e| AwsAuthError::Parse(format!("invalid IMDSv2 credentials JSON: {e}")))?;
        payload.into_credentials()
    }
}

/// Enforce the AWS SDK allowlist for `AWS_CONTAINER_CREDENTIALS_FULL_URI`:
/// HTTPS is allowed (validated via SSRF), or plain HTTP strictly to loopback
/// (`127.0.0.1`, `::1`, `localhost`) or ECS/EKS link-local endpoints
/// (`169.254.170.2`, `169.254.170.23`, `fd00:ec2::254`).
fn validate_ecs_full_uri(raw: &str) -> Result<(), AwsAuthError> {
    let url = Url::parse(raw)
        .map_err(|e| AwsAuthError::Config(format!("invalid ECS credentials URI: {e}")))?;
    match url.scheme() {
        "https" => {
            let _ = SsrfValidator::default_secure()
                .validate_url(raw)
                .map_err(|e| AwsAuthError::SsrfBlocked(e.to_string()))?;
            Ok(())
        }
        "http" => {
            let allowed = match url.host() {
                Some(url::Host::Ipv4(ip)) => {
                    ip.is_loopback()
                        || ip == std::net::Ipv4Addr::new(169, 254, 170, 2)
                        || ip == std::net::Ipv4Addr::new(169, 254, 170, 23)
                }
                Some(url::Host::Ipv6(ip)) => {
                    ip.is_loopback()
                        || ip == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
                }
                Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                None => false,
            };
            if allowed {
                Ok(())
            } else {
                Err(AwsAuthError::SsrfBlocked(
                    "HTTP AWS_CONTAINER_CREDENTIALS_FULL_URI is restricted to loopback or ECS metadata hosts"
                        .into(),
                ))
            }
        }
        other => Err(AwsAuthError::SsrfBlocked(format!(
            "unsupported scheme `{other}` in AWS_CONTAINER_CREDENTIALS_FULL_URI"
        ))),
    }
}

#[derive(Deserialize)]
struct MetadataCredsJson {
    #[serde(rename = "AccessKeyId")]
    access_key_id: String,
    #[serde(rename = "SecretAccessKey")]
    secret_access_key: String,
    #[serde(rename = "Token", default)]
    token: Option<String>,
    #[serde(rename = "Expiration", default)]
    expiration: Option<String>,
}

impl MetadataCredsJson {
    fn into_credentials(self) -> Result<AwsCredentials, AwsAuthError> {
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(AwsAuthError::Parse(
                "metadata credentials missing AccessKeyId or SecretAccessKey".into(),
            ));
        }
        let expires_at = match self.expiration.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(
                DateTime::parse_from_rfc3339(s)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(|e| AwsAuthError::Parse(format!("invalid Expiration timestamp: {e}")))?,
            ),
            None => None,
        };
        let session_token = self
            .token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(Secret::new);
        Ok(AwsCredentials::new(
            self.access_key_id.trim().to_string(),
            Secret::new(self.secret_access_key.trim().to_string()),
            session_token,
            expires_at,
        ))
    }
}

/// Parse `<AssumeRoleResponse>` or `<AssumeRoleWithWebIdentityResponse>` XML
/// via `roxmltree`.
pub fn parse_sts_credentials_xml(xml: &str) -> Result<AwsCredentials, AwsAuthError> {
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| AwsAuthError::Parse(format!("malformed STS XML: {e}")))?;

    let creds_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Credentials")
        .ok_or_else(|| AwsAuthError::Parse("STS XML missing <Credentials> element".into()))?;

    let child_text = |name: &str| -> Option<String> {
        creds_node
            .children()
            .find(|c| c.is_element() && c.tag_name().name() == name)
            .and_then(|c| c.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let access_key_id = child_text("AccessKeyId")
        .ok_or_else(|| AwsAuthError::Parse("STS <Credentials> missing <AccessKeyId>".into()))?;
    let secret_access_key = child_text("SecretAccessKey")
        .ok_or_else(|| AwsAuthError::Parse("STS <Credentials> missing <SecretAccessKey>".into()))?;
    let session_token = child_text("SessionToken").map(Secret::new);
    let expires_at = match child_text("Expiration") {
        Some(ts) => Some(
            DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| AwsAuthError::Parse(format!("invalid STS <Expiration>: {e}")))?,
        ),
        None => None,
    };

    Ok(AwsCredentials::new(
        access_key_id,
        Secret::new(secret_access_key),
        session_token,
        expires_at,
    ))
}

/// Extract `<Error><Code>` and `<Message>` from an AWS XML error response.
pub(crate) fn parse_aws_xml_error(xml: &str) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let err_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Error")?;
    let code = err_node
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "Code")
        .and_then(|c| c.text())
        .map(str::trim)
        .unwrap_or("UnknownError");
    let msg = err_node
        .children()
        .find(|c| c.is_element() && c.tag_name().name() == "Message")
        .and_then(|c| c.text())
        .map(str::trim)
        .unwrap_or("");
    if msg.is_empty() {
        Some(code.to_string())
    } else {
        Some(format!("{code}: {msg}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wave 6C (R1/R2 C3): without the operator's opt-in, no runtime source may use the host's
    /// ambient cloud identity: AWS (from_source_creds), GCP metadata, Azure managed identity.
    #[test]
    fn w6c_c3_runtime_sources_refuse_ambient_identity_without_opt_in() {
        if std::env::var_os(AMBIENT_IAM_OPT_IN_ENV).is_some() {
            eprintln!("skipped: {AMBIENT_IAM_OPT_IN_ENV} is set in this environment");
            return;
        }
        let aws = AwsAuthConfig::from_source_creds(None, "us-east-1", "runtime-src");
        assert!(aws.uses_ambient_identity());
        assert!(!aws.allow_ambient_credentials, "runtime AWS source must not fall back to IRSA/IMDS");
        let keyed = AwsAuthConfig::from_source_creds(
            Some(&serde_json::json!({"access_key_id": "AKIAEXAMPLE", "secret_access_key": "x"})),
            "us-east-1",
            "runtime-src",
        );
        assert!(!keyed.uses_ambient_identity(), "explicit keys still work");

        let gcp = crate::cloud_pull::gcp_pubsub::GcpTokenProvider::from_credentials_json(None);
        let gcp_err = gcp.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(gcp_err.contains(AMBIENT_IAM_OPT_IN_ENV), "GCP metadata must be refused: {gcp_err}");

        let az = crate::kafka_pull::sasl::AzureEntraTokenProvider::managed_identity("ns.servicebus.windows.net", None);
        let az_err = az.err().map(|e| e.to_string()).unwrap_or_default();
        assert!(az_err.contains(AMBIENT_IAM_OPT_IN_ENV), "Azure MI must be refused: {az_err}");
    }

    #[test]
    fn sigv4_matches_aws_get_vanilla_test_vector() {
        let url = Url::parse("https://example.amazonaws.com/").unwrap();
        let creds = AwsCredentials::new(
            "AKIDEXAMPLE",
            Secret::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"),
            None,
            None,
        );
        let now = DateTime::parse_from_rfc3339("2015-08-30T12:36:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let headers = sign_aws_request_with_options(
            "GET",
            &url,
            &[],
            b"",
            "us-east-1",
            "service",
            &creds,
            now,
            SignOptions {
                include_content_sha256: false,
                double_encode_path: true,
            },
        );
        let auth = headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1
            .as_str();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    #[test]
    fn sigv4_deterministic_with_query_sorting_and_session_token() {
        let url_a = Url::parse("https://s3.us-west-2.amazonaws.com/bucket/a%20b/file.gz?z=2&a=1").unwrap();
        let url_b = Url::parse("https://s3.us-west-2.amazonaws.com/bucket/a%20b/file.gz?a=1&z=2").unwrap();
        let creds = AwsCredentials::new(
            "ASIAEXAMPLE",
            Secret::new("secret-key-value"),
            Some(Secret::new("session-token-xyz")),
            None,
        );
        let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ha = sign_aws_request("GET", &url_a, &[], b"", "us-west-2", "s3", &creds, now);
        let hb = sign_aws_request("GET", &url_b, &[], b"", "us-west-2", "s3", &creds, now);
        assert_eq!(ha, hb);
        assert!(ha.iter().any(|(k, _)| k == "x-amz-security-token"));
        assert!(ha.iter().any(|(k, _)| k == "x-amz-content-sha256"));
        // Verify Debug never leaks secrets
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("secret-key-value"));
        assert!(!dbg.contains("session-token-xyz"));
    }

    #[test]
    fn parse_sts_assume_role_xml() {
        let xml = r#"
        <AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <AssumeRoleResult>
            <Credentials>
              <AccessKeyId>ASIA1234567890</AccessKeyId>
              <SecretAccessKey>top-secret-key</SecretAccessKey>
              <SessionToken>temp-session-tok</SessionToken>
              <Expiration>2030-01-01T12:00:00Z</Expiration>
            </Credentials>
          </AssumeRoleResult>
        </AssumeRoleResponse>"#;
        let creds = parse_sts_credentials_xml(xml).unwrap();
        assert_eq!(creds.access_key_id(), "ASIA1234567890");
        assert_eq!(creds.secret_access_key(), "top-secret-key");
        assert_eq!(creds.session_token(), Some("temp-session-tok"));
        assert!(creds.expires_at().is_some());
    }

    #[test]
    fn ssrf_blocks_metadata_private_and_loopback_in_production() {
        assert!(validate_aws_endpoint("http://169.254.169.254/latest/meta-data/", false).is_err());
        assert!(validate_aws_endpoint("http://127.0.0.1:4566/000000000000/q", false).is_err());
        assert!(validate_aws_endpoint("https://10.0.0.5/bucket", false).is_err());
        assert!(validate_aws_endpoint("https://sqs.us-east-1.amazonaws.com/123456789012/q", false).is_ok());

        // Loopback opt-in allows loopback ONLY; still blocks metadata and private RFC1918
        assert!(validate_aws_endpoint("http://127.0.0.1:4566/000000000000/q", true).is_ok());
        assert!(validate_aws_endpoint("http://169.254.169.254/latest/meta-data/", true).is_err());
        assert!(validate_aws_endpoint("https://10.0.0.5/bucket", true).is_err());
    }

    #[test]
    fn role_session_name_sanitizes_and_bounds_length() {
        assert_eq!(role_session_name("prod cloudtrail!@#"), "nano-prod-cloudtrail-@");
        assert_eq!(role_session_name("   "), "nano-");
        let long = "a".repeat(100);
        assert_eq!(role_session_name(&long).len(), 64);
    }

    #[test]
    fn canonical_query_string_preserves_plus_as_percent_2b_rfc3986() {
        let url_plus = Url::parse(
            "https://s3.us-east-1.amazonaws.com/bucket?continuation-token=abc+def%2Bghi&list-type=2&uploads",
        )
        .unwrap();
        let canonical = canonical_query_string(&url_plus);
        assert_eq!(
            canonical,
            "continuation-token=abc%2Bdef%2Bghi&list-type=2&uploads="
        );

        // Literal `+` MUST produce the exact same SigV4 signature as `%2B`, NOT `%20`!
        let url_pct2b = Url::parse(
            "https://s3.us-east-1.amazonaws.com/bucket?continuation-token=abc%2Bdef%2Bghi&list-type=2&uploads",
        )
        .unwrap();
        let url_space = Url::parse(
            "https://s3.us-east-1.amazonaws.com/bucket?continuation-token=abc%20def%2Bghi&list-type=2&uploads",
        )
        .unwrap();
        let creds = AwsCredentials::new("AKID", Secret::new("secret"), None, None);
        let now = DateTime::parse_from_rfc3339("2026-01-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sig_plus = sign_aws_request("GET", &url_plus, &[], b"", "us-east-1", "s3", &creds, now);
        let sig_pct2b = sign_aws_request("GET", &url_pct2b, &[], b"", "us-east-1", "s3", &creds, now);
        let sig_space = sign_aws_request("GET", &url_space, &[], b"", "us-east-1", "s3", &creds, now);
        assert_eq!(sig_plus, sig_pct2b);
        assert_ne!(sig_plus, sig_space);
    }

    #[test]
    fn aws_partition_suffix_and_china_sts_url() {
        assert_eq!(aws_partition_suffix("cn-north-1"), "amazonaws.com.cn");
        assert_eq!(aws_partition_suffix("cn-northwest-1"), "amazonaws.com.cn");
        assert_eq!(aws_partition_suffix("us-east-1"), "amazonaws.com");
        assert_eq!(aws_partition_suffix("us-gov-west-1"), "amazonaws.com");

        let cn_cfg = AwsAuthConfig::static_keys(
            "AKIA",
            Secret::new("secret"),
            None,
            "cn-north-1",
            "china-src",
        );
        assert_eq!(
            cn_cfg.effective_sts_url().unwrap().as_str(),
            "https://sts.cn-north-1.amazonaws.com.cn/"
        );
    }

    #[tokio::test]
    async fn ambient_identity_detection_and_opt_out_blocks_metadata_fallback() {
        // Non-empty JSON without static keys (e.g. `{"external_id":"x"}`) is STILL ambient!
        let external_only = serde_json::json!({ "external_id": "x" });
        let cfg_ext = AwsAuthConfig::from_source_creds(Some(&external_only), "us-east-1", "test")
            .with_ambient_credentials_allowed(false);
        assert!(cfg_ext.uses_ambient_identity());
        assert!(!cfg_ext.has_explicit_static_credentials());

        // Half-filled key pair is also ambient!
        let half_keys = serde_json::json!({ "access_key_id": "AKIAONLY" });
        let cfg_half = AwsAuthConfig::from_source_creds(Some(&half_keys), "us-east-1", "test")
            .with_ambient_credentials_allowed(false);
        assert!(cfg_half.uses_ambient_identity());

        // Full static key pair is NOT ambient.
        let full_keys = serde_json::json!({
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "secret-value"
        });
        let cfg_full = AwsAuthConfig::from_source_creds(Some(&full_keys), "us-east-1", "test");
        assert!(!cfg_full.uses_ambient_identity());
        assert!(cfg_full.has_explicit_static_credentials());

        // Disabling ambient credentials fails closed immediately without touching IMDS/IRSA/env.
        let provider = AwsCredentialsProvider::new(cfg_ext).unwrap();
        let err = provider.credentials().await.unwrap_err();
        assert!(
            matches!(err, AwsAuthError::CredentialsUnavailable(ref m) if m.contains("ambient")),
            "expected ambient credentials blocked error, got: {err:?}"
        );
    }
}
