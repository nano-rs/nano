// SPDX-License-Identifier: AGPL-3.0-or-later

//! SSRF-hardened read-only vendor rule pullers and offline paste/upload parsers.
//!
//! Security guarantees:
//! - Pulls **detection rule definitions ONLY** — never customer logs, search
//!   jobs, or mutating endpoints.
//! - Every outbound URL (including pagination `nextLink`s) is validated and
//!   DNS-pinned via [`nanosiem_core::inputlookup::SsrfValidator::build_pinned_client`]
//!   with `ProxyPolicy::Direct` and `reqwest::redirect::Policy::none()`.
//! - Enforces HTTPS-only in production (`allow_http: false`); loopback HTTP is
//!   strictly restricted to `#[cfg(test)]` harnesses and cannot be toggled via
//!   API input.
//! - Rejects cloud metadata endpoints, link-local, loopback, and non-HTTPS URLs.
//!   On self-hosted deployments, RFC 1918 / IPv6-ULA private networks are allowed
//!   for self-managed on-prem SIEMs (`Splunk`, `Elastic`, `Wazuh`, `Qradar`) unless
//!   explicitly opted out via `NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=false`.
//!   The caller needs `settings:system` for them
//!   ([`PullNetworkPolicy::public_addresses_only`]).
//!   On hosted enclaves (`NANO_ENCLAVE_ID` / `NANO_ENCLAVE_SLUG` /
//!   `NANO_HOSTED_INGEST_MODE` / `DEPLOYMENT_MODE=managed|demo`), public-only SSRF
//!   and strict TLS verification are unconditionally enforced.
//! - Supports optional ephemeral custom CA PEM bundles (`ca_pem`, <= 64 KiB) and
//!   opt-in self-signed TLS bypass (`allow_insecure_tls`, strictly refused on hosted
//!   enclaves and cloud SaaS vendors) while preserving SSRF DNS-pinning and redirect
//!   blocking.
//! - Caps response body reads at 10 MiB (`nanosiem_core::http_body::read_capped`),
//!   pagination at 20 pages, and pulled rules at 500 rules per request.
//! - Credentials and `ca_pem` are redacted in `Debug`, never persisted,
//!   and never echoed in logs or errors; credentials are zeroized on drop.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine as _;
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, AUTHORIZATION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;
use zeroize::Zeroize;

use nanosiem_core::ai_provider_safety::{
    is_api_version, is_safe_segment, join_segments, redact_url_for_log, redact_url_host,
    request_error, summarize_upstream_error,
};
use nanosiem_core::http_body::read_capped;
use nanosiem_core::inputlookup::{IpCidr, ProxyPolicy, SsrfConfig, SsrfError, SsrfValidator};

use super::{RuleFormat, VendorKind, VendorRule};

/// Maximum HTTP response size per page read from a vendor API (10 MiB).
pub const MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024;

/// Maximum paste / file upload payload size (5 MiB).
pub const MAX_PASTE_BYTES: usize = 5 * 1024 * 1024;

/// Maximum number of rules returned by a single pull or paste operation.
pub const MAX_PULL_RULES: usize = 500;

/// Maximum number of API pages fetched in one pull operation.
pub const MAX_PULL_PAGES: usize = 20;

/// Maximum byte size of an optional custom CA PEM certificate bundle (64 KiB).
pub const MAX_CA_PEM_BYTES: usize = 64 * 1024;

/// Maximum number of X.509 certificates permitted inside a single `ca_pem` bundle.
pub const MAX_CA_PEM_CERTS: usize = 16;

/// Per-request HTTP timeout for vendor rule APIs.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Default Microsoft Sentinel ARM API version (verified 2026 stable).
pub const DEFAULT_SENTINEL_API_VERSION: &str = "2025-09-01";

/// Default QRadar REST API `Version` header.
pub const DEFAULT_QRADAR_API_VERSION: &str = "20.0";

/// Errors produced while pulling or parsing vendor rules.
#[derive(Debug, thiserror::Error)]
pub enum PullError {
    #[error("invalid pull request: {0}")]
    InvalidRequest(String),
    #[error("pull policy denied: {0}")]
    PolicyDenied(String),
    #[error("SSRF policy blocked target URL: {0}")]
    SsrfBlocked(String),
    /// The host name has no address. Only an admin gets this one.
    #[error("SSRF policy blocked target URL: {0}")]
    NameNotResolved(String),
    /// The caller is not an admin (NAN-6317), and the address is internal or the
    /// name has none. The text is the same for both; `unresolved` is for the audit log.
    #[error("{}", address_refusal(.admin_can_pull))]
    AddressRefused { unresolved: bool, admin_can_pull: bool },
    #[error("vendor API request failed: {0}")]
    Upstream(String),
    #[error("vendor API response exceeded size limit: {0}")]
    ResponseTooLarge(String),
    #[error("failed to parse vendor rules: {0}")]
    ParseError(String),
}

impl From<SsrfError> for PullError {
    fn from(err: SsrfError) -> Self {
        Self::SsrfBlocked(err.to_string())
    }
}

/// Ephemeral vendor credentials held in memory only for one pull request.
///
/// Zeroized on drop; `Debug` always prints `[REDACTED]` for secret fields.
#[derive(Clone, Default, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PullCredentials {
    /// Bearer / OAuth2 / JWT / Splunk session token.
    #[serde(default)]
    pub token: Option<String>,
    /// Auth scheme override for Splunk (`"bearer"` default or `"splunk"` session key).
    #[serde(default)]
    pub token_scheme: Option<String>,
    /// Username (Splunk Basic, Elastic Basic, Wazuh Basic->JWT, Sumo Logic Access ID).
    #[serde(default)]
    pub username: Option<String>,
    /// Password (Splunk Basic, Elastic Basic, Wazuh Basic->JWT, Sumo Logic Access Key).
    #[serde(default)]
    pub password: Option<String>,
    /// API Key (Elastic `ApiKey`, Datadog `DD-API-KEY`).
    #[serde(default)]
    pub api_key: Option<String>,
    /// Application Key (Datadog `DD-APPLICATION-KEY`).
    #[serde(default)]
    pub app_key: Option<String>,
    /// QRadar `SEC` authorized service token.
    #[serde(default)]
    pub sec_token: Option<String>,
    /// Azure AD Tenant ID for optional OAuth2 client-credentials exchange.
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Azure AD Client ID for optional OAuth2 client-credentials exchange.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Azure AD Client Secret for optional OAuth2 client-credentials exchange.
    #[serde(default)]
    pub client_secret: Option<String>,
}

impl PullCredentials {
    pub fn bearer(token: impl Into<String>) -> Self {
        let mut s = Self::default();
        s.token = Some(token.into());
        s
    }

    pub fn basic(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut s = Self::default();
        s.username = Some(username.into());
        s.password = Some(password.into());
        s
    }

    pub fn api_key(key: impl Into<String>) -> Self {
        let mut s = Self::default();
        s.api_key = Some(key.into());
        s
    }

    pub fn datadog(api_key: impl Into<String>, app_key: impl Into<String>) -> Self {
        let mut s = Self::default();
        s.api_key = Some(api_key.into());
        s.app_key = Some(app_key.into());
        s
    }

    pub fn sec_token(sec: impl Into<String>) -> Self {
        let mut s = Self::default();
        s.sec_token = Some(sec.into());
        s
    }
}

impl std::fmt::Debug for PullCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mark = |opt: &Option<String>| if opt.is_some() { "[REDACTED]" } else { "<none>" };
        f.debug_struct("PullCredentials")
            .field("token", &mark(&self.token))
            .field("token_scheme", &self.token_scheme)
            .field("username", &mark(&self.username))
            .field("password", &mark(&self.password))
            .field("api_key", &mark(&self.api_key))
            .field("app_key", &mark(&self.app_key))
            .field("sec_token", &mark(&self.sec_token))
            .field("tenant_id", &self.tenant_id)
            .field("client_id", &mark(&self.client_id))
            .field("client_secret", &mark(&self.client_secret))
            .finish()
    }
}

impl Drop for PullCredentials {
    fn drop(&mut self) {
        for field in [
            &mut self.token,
            &mut self.username,
            &mut self.password,
            &mut self.api_key,
            &mut self.app_key,
            &mut self.sec_token,
            &mut self.client_id,
            &mut self.client_secret,
        ] {
            if let Some(secret) = field.as_mut() {
                secret.zeroize();
            }
        }
    }
}

/// Optional vendor-specific scoping parameters for live API rule pulls.
#[derive(Debug, Clone, Default, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct VendorPullOptions {
    /// Splunk app namespace (e.g. `SplunkEnterpriseSecuritySuite`, `SA-AccessProtection`).
    #[serde(default)]
    pub app: Option<String>,
    /// Splunk: pull only ES correlation searches (`action.notable=1` / `SA-*` / `DA-*`).
    #[serde(default)]
    pub correlation_only: bool,
    /// Microsoft Sentinel Azure subscription ID.
    #[serde(default)]
    pub subscription_id: Option<String>,
    /// Microsoft Sentinel Azure resource group name.
    #[serde(default)]
    pub resource_group: Option<String>,
    /// Microsoft Sentinel Log Analytics workspace name.
    #[serde(default)]
    pub workspace_name: Option<String>,
    /// API version override (Sentinel ARM default `2025-09-01`, QRadar default `20.0`, Chronicle `v1alpha`/`v1`).
    #[serde(default)]
    pub api_version: Option<String>,
    /// Google SecOps (Chronicle) GCP project ID or number.
    #[serde(default)]
    pub project_id: Option<String>,
    /// Google SecOps (Chronicle) GCP region/location (e.g. `us`, `europe-west1`).
    #[serde(default)]
    pub location: Option<String>,
    /// Google SecOps (Chronicle) instance ID.
    #[serde(default)]
    pub instance_id: Option<String>,
    /// Elastic Security Kibana Space ID (optional, mounts `/s/{space_id}`).
    #[serde(default)]
    pub space_id: Option<String>,
    /// Datadog regional site (e.g. `datadoghq.com`, `datadoghq.eu`, `us3.datadoghq.com`).
    #[serde(default)]
    pub datadog_site: Option<String>,
    /// Sumo Logic regional deployment code (e.g. `us2`, `eu`, `au`, `ca`, `jp`).
    #[serde(default)]
    pub sumo_region: Option<String>,
}

/// Parameters for a live read-only vendor rule API pull.
#[derive(Clone)]
pub struct LivePullRequest {
    pub vendor: VendorKind,
    /// Base URL for self-managed/custom endpoints (Splunk, Elastic, Wazuh, QRadar,
    /// or test mock override). Optional for fixed-host cloud vendors (Sentinel,
    /// Chronicle, Datadog, Sumo Logic).
    pub endpoint_url: Option<String>,
    pub credentials: PullCredentials,
    pub options: VendorPullOptions,
    pub max_rules: usize,
    /// Optional X.509 PEM certificate bundle (internal corporate CA or pinned
    /// self-signed cert, <= 64 KiB, <= 16 certs). Redacted in `Debug` and never
    /// logged or persisted.
    pub ca_pem: Option<String>,
    /// Opt-in bypass of TLS certificate verification for self-managed/on-prem
    /// vendors (`Splunk`, `Elastic`, `Wazuh`, `Qradar`). Strictly refused on
    /// hosted enclaves and on public cloud SaaS vendors.
    pub allow_insecure_tls: bool,
}

impl std::fmt::Debug for LivePullRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LivePullRequest")
            .field("vendor", &self.vendor)
            .field(
                "endpoint_url",
                &self
                    .endpoint_url
                    .as_deref()
                    .map(redact_url_for_log),
            )
            .field("credentials", &self.credentials)
            .field("options", &self.options)
            .field("max_rules", &self.max_rules)
            .field(
                "ca_pem",
                &if self.ca_pem.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    "[REDACTED]"
                } else {
                    "<none>"
                },
            )
            .field("allow_insecure_tls", &self.allow_insecure_tls)
            .finish()
    }
}

/// Output of a vendor rule pull or paste parse.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullResult {
    pub vendor: VendorKind,
    pub redacted_endpoint: Option<String>,
    pub rules: Vec<VendorRule>,
    pub truncated: bool,
    pub warnings: Vec<String>,
    /// Whether the live pull dialed an RFC 1918 / IPv6-ULA private-network
    /// target (used for audit logging; always `false` for public endpoints and
    /// offline paste/upload parses).
    #[serde(default)]
    pub used_private_network: bool,
}

/// What a caller without `settings:system` reads for an internal address and for
/// a name that does not resolve, so that the answer does not tell them apart.
pub const ADDRESS_NEEDS_ADMIN: &str = "nano cannot pull from this address. The name does not resolve, or it is inside a private network. Check the spelling, or ask an admin with settings:system to start the migration.";

/// The same where an admin could not pull from a private address either.
pub const ADDRESS_NOT_ALLOWED: &str = "nano cannot pull from this address. The name does not resolve, or it is inside a private network, which this server or vendor does not allow. Check the spelling, or use Paste / Upload Export instead.";

fn address_refusal(admin_can_pull: &bool) -> &'static str {
    if *admin_can_pull {
        ADDRESS_NEEDS_ADMIN
    } else {
        ADDRESS_NOT_ALLOWED
    }
}

/// Outbound network & TLS security policy for vendor rule pullers.
#[derive(Debug, Clone)]
pub struct PullNetworkPolicy {
    allow_http: bool,
    hosted_enclave: bool,
    allow_private_networks: bool,
    allow_insecure_tls: bool,
    allow_loopback_for_tests: bool,
    /// The caller may not reach internal addresses, whatever the server allows.
    public_addresses_only: bool,
    pub max_response_bytes: usize,
    pub max_pages: usize,
}

static RFC1918_AND_ULA_CIDRS: LazyLock<Vec<IpCidr>> = LazyLock::new(|| {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        .into_iter()
        .map(|cidr| IpCidr::parse(cidr).expect("static RFC1918/ULA CIDR is valid"))
        .collect()
});

fn rfc1918_and_ula_cidrs() -> Vec<IpCidr> {
    RFC1918_AND_ULA_CIDRS.clone()
}

fn is_rfc1918_or_ula(ip: IpAddr) -> bool {
    RFC1918_AND_ULA_CIDRS.iter().any(|cidr| cidr.contains(ip.to_canonical()))
}

/// Detect hosted/managed enclave execution from environment variables.
///
/// Returns `true` whenever ANY hosted/managed deployment marker is set:
/// - `NANO_ENCLAVE_ID` (non-empty)
/// - `NANO_ENCLAVE_SLUG` (non-empty)
/// - `NANO_HOSTED_INGEST_MODE` (non-empty, e.g. `https_edge`)
/// - `DEPLOYMENT_MODE` is `"managed"`, `"demo"`, or `"hosted"` (case-insensitive)
pub fn is_hosted_enclave_from_lookup<F>(lookup: F) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    let non_empty = |k: &str| lookup(k).is_some_and(|v| !v.trim().is_empty());
    if non_empty("NANO_ENCLAVE_ID")
        || non_empty("NANO_ENCLAVE_SLUG")
        || non_empty("NANO_HOSTED_INGEST_MODE")
    {
        return true;
    }
    lookup("DEPLOYMENT_MODE").is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "managed" | "demo" | "hosted"
        )
    })
}

/// Detect hosted/managed enclave execution from the current process environment.
pub fn is_hosted_enclave() -> bool {
    is_hosted_enclave_from_lookup(|k| std::env::var(k).ok())
}

impl Default for PullNetworkPolicy {
    fn default() -> Self {
        Self::from_lookup(false, |k| std::env::var(k).ok())
    }
}

impl PullNetworkPolicy {
    /// Resolve deployment policy from an explicit hosted-mode override plus an
    /// environment variable lookup (pure and deterministic for unit tests).
    ///
    /// - **Hosted enclaves** (`force_hosted == true` or any hosted marker env var
    ///   is set): unconditionally enforces public-only SSRF and strict TLS
    ///   verification, ignoring `NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS`.
    /// - **Self-hosted deployments**: defaults to permitting RFC 1918 / IPv6-ULA
    ///   for self-managed SIEM vendors (`Splunk`, `Elastic`, `Wazuh`, `Qradar`)
    ///   and opt-in `allow_insecure_tls`, while honoring
    ///   `NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=false` as an explicit hard
    ///   opt-out. Loopback, link-local, cloud metadata, and `http://` remain
    ///   strictly blocked in all production policies.
    pub fn from_lookup<F>(force_hosted: bool, lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let hosted = force_hosted || is_hosted_enclave_from_lookup(&lookup);
        if hosted {
            return Self::hosted_enclave();
        }
        let allow_private = match lookup("NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS")
            .map(|v| v.trim().to_ascii_lowercase())
            .filter(|v| !v.is_empty())
            .as_deref()
        {
            None => true,
            Some("1" | "true" | "yes" | "on") => true,
            Some("0" | "false" | "no" | "off") => false,
            Some(other) => {
                tracing::warn!(
                    value = other,
                    "Unrecognized NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS value; failing closed (disabling private-network pulls)"
                );
                false
            }
        };
        Self {
            allow_http: false,
            hosted_enclave: false,
            allow_private_networks: allow_private,
            allow_insecure_tls: true,
            allow_loopback_for_tests: false,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// Resolve policy for the current process given an explicit `is_hosted` flag
    /// (e.g. from `ApiConfig::deployment_mode != SelfHosted`).
    pub fn for_deployment(is_hosted: bool) -> Self {
        Self::from_lookup(is_hosted, |k| std::env::var(k).ok())
    }

    /// Hosted-enclave hard-lock policy: HTTPS-only, public-only SSRF, refuses
    /// RFC 1918 / ULA / loopback / link-local / IMDS and refuses `allow_insecure_tls`.
    pub fn hosted_enclave() -> Self {
        Self {
            allow_http: false,
            hosted_enclave: true,
            allow_private_networks: false,
            allow_insecure_tls: false,
            allow_loopback_for_tests: false,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// Strict production policy: HTTPS-only, rejects private/loopback/link-local/IMDS
    /// and rejects `allow_insecure_tls`.
    pub fn production_strict() -> Self {
        Self {
            allow_http: false,
            hosted_enclave: false,
            allow_private_networks: false,
            allow_insecure_tls: false,
            allow_loopback_for_tests: false,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// Self-hosted production policy permitting RFC1918 / IPv6-ULA on-prem SIEM
    /// endpoints for self-managed vendors via explicit `allowed_cidrs` and opt-in
    /// `allow_insecure_tls`, while STILL enforcing HTTPS-only and blocking
    /// loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`),
    /// and cloud metadata endpoints.
    pub fn production_with_private_networks() -> Self {
        Self {
            allow_http: false,
            hosted_enclave: false,
            allow_private_networks: true,
            allow_insecure_tls: true,
            allow_loopback_for_tests: false,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// The same policy for a caller without `settings:system`: public addresses
    /// only (NAN-6317). Decided on the resolved address that is then dialed.
    pub fn public_addresses_only(mut self) -> Self {
        self.public_addresses_only = true;
        self
    }

    /// Whether this policy enforces hosted-enclave hard locks.
    pub fn is_hosted_enclave(&self) -> bool {
        self.hosted_enclave
    }

    /// Whether this policy allows RFC 1918 / ULA private-network pulls for
    /// self-managed on-prem vendors.
    pub fn allows_private_networks(&self) -> bool {
        self.allow_private_networks && !self.hosted_enclave
    }

    /// Whether this policy permits opt-in `allow_insecure_tls` for self-managed
    /// on-prem vendors.
    pub fn allows_insecure_tls(&self) -> bool {
        self.allow_insecure_tls && !self.hosted_enclave
    }

    /// Test-only policy permitting loopback HTTP mock servers while still
    /// keeping cloud-metadata endpoints blocked.
    #[cfg(any(test, feature = "test-support"))]
    pub fn loopback_test_only() -> Self {
        Self {
            allow_http: true,
            hosted_enclave: false,
            allow_private_networks: true,
            allow_insecure_tls: true,
            allow_loopback_for_tests: true,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// Test-only policy permitting loopback HTTPS mock servers (enforcing
    /// `allow_http = false`) with selectable hosted-enclave enforcement for real
    /// rustls TLS verification tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn loopback_https_test_only(hosted_enclave: bool) -> Self {
        Self {
            allow_http: false,
            hosted_enclave,
            allow_private_networks: !hosted_enclave,
            allow_insecure_tls: !hosted_enclave,
            allow_loopback_for_tests: true,
            public_addresses_only: false,
            max_response_bytes: MAX_RESPONSE_BYTES,
            max_pages: MAX_PULL_PAGES,
        }
    }

    /// Test-only loopback policy with custom response-byte and page caps.
    #[cfg(any(test, feature = "test-support"))]
    pub fn loopback_test_with_limits(max_response_bytes: usize, max_pages: usize) -> Self {
        Self {
            allow_http: true,
            hosted_enclave: false,
            allow_private_networks: true,
            allow_insecure_tls: true,
            allow_loopback_for_tests: true,
            public_addresses_only: false,
            max_response_bytes,
            max_pages,
        }
    }

    fn ssrf_validator_for(&self, vendor: VendorKind) -> SsrfValidator {
        if self.allow_loopback_for_tests && !self.public_addresses_only {
            return SsrfValidator::new(SsrfConfig {
                allow_http: self.allow_http,
                allow_private_networks: true,
                max_redirects: 0,
                ..Default::default()
            });
        }
        let permit_rfc1918 = self.allows_private_networks()
            && vendor.is_self_managed()
            && !self.public_addresses_only;
        SsrfValidator::new(SsrfConfig {
            allow_http: self.allow_http,
            allow_private_networks: false,
            allowed_cidrs: if permit_rfc1918 {
                rfc1918_and_ula_cidrs()
            } else {
                Vec::new()
            },
            max_redirects: 0,
            ..Default::default()
        })
    }
}

#[derive(Clone)]
struct ResolvedTlsConfig {
    ca_certs: Vec<reqwest::Certificate>,
    allow_insecure_tls: bool,
}

struct PullExecContext<'a> {
    vendor: VendorKind,
    policy: &'a PullNetworkPolicy,
    tls: ResolvedTlsConfig,
    used_private_network: AtomicBool,
}

fn contains_private_key_pem(pem: &str) -> bool {
    pem.contains("PRIVATE KEY-----")
}

/// Validate and parse optional `ca_pem` + enforce `allow_insecure_tls` policy
/// BEFORE any DNS lookup or outbound connection is attempted.
fn resolve_tls_config(
    req: &LivePullRequest,
    policy: &PullNetworkPolicy,
) -> Result<ResolvedTlsConfig, PullError> {
    if req.allow_insecure_tls {
        if policy.is_hosted_enclave() {
            return Err(PullError::PolicyDenied(
                "allow_insecure_tls is prohibited on hosted enclaves; provide a valid public certificate or an optional custom CA PEM bundle instead".into(),
            ));
        }
        if !policy.allows_insecure_tls() {
            return Err(PullError::PolicyDenied(
                "allow_insecure_tls is disabled by server TLS policy; provide a custom CA PEM bundle instead".into(),
            ));
        }
        if !req.vendor.is_self_managed() {
            return Err(PullError::InvalidRequest(format!(
                "allow_insecure_tls is only supported for self-managed on-prem SIEMs (Splunk, Elastic, Wazuh, QRadar), not {}",
                req.vendor.display_name()
            )));
        }
    }

    let ca_certs = match req.ca_pem.as_deref() {
        None => Vec::new(),
        Some(untrimmed) => {
            if untrimmed.len() > MAX_CA_PEM_BYTES {
                return Err(PullError::InvalidRequest(format!(
                    "ca_pem exceeds maximum size of {MAX_CA_PEM_BYTES} bytes (64 KiB)"
                )));
            }
            let raw = untrimmed.trim();
            if raw.is_empty() {
                Vec::new()
            } else {
                if contains_private_key_pem(raw) {
                    return Err(PullError::InvalidRequest(
                        "ca_pem must contain only public X.509 CA certificates, not private keys"
                            .into(),
                    ));
                }
                let begin_any_count = raw.matches("-----BEGIN ").count();
                let begin_cert_count = raw.matches("-----BEGIN CERTIFICATE-----").count();
                let end_cert_count = raw.matches("-----END CERTIFICATE-----").count();
                if begin_cert_count == 0
                    || begin_cert_count != end_cert_count
                    || begin_any_count != begin_cert_count
                {
                    return Err(PullError::InvalidRequest(
                        "invalid ca_pem: expected one or more X.509 certificates in PEM format (-----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----)".into(),
                    ));
                }
                if begin_cert_count > MAX_CA_PEM_CERTS {
                    return Err(PullError::InvalidRequest(format!(
                        "ca_pem contains too many certificates (maximum {MAX_CA_PEM_CERTS})"
                    )));
                }
                let certs = reqwest::Certificate::from_pem_bundle(raw.as_bytes()).map_err(|_| {
                    PullError::InvalidRequest(
                        "invalid ca_pem: failed to parse X.509 certificate PEM bundle".into(),
                    )
                })?;
                if certs.is_empty() || certs.len() != begin_cert_count {
                    return Err(PullError::InvalidRequest(
                        "invalid ca_pem: one or more PEM certificate blocks could not be parsed"
                            .into(),
                    ));
                }
                certs
            }
        }
    };

    Ok(ResolvedTlsConfig {
        ca_certs,
        allow_insecure_tls: req.allow_insecure_tls,
    })
}

fn is_tls_cert_error(lower: &str) -> bool {
    lower.contains("invalid peer certificate")
        || lower.contains("unknownissuer")
        || lower.contains("unknown issuer")
        || lower.contains("self-signed")
        || lower.contains("self signed")
        || lower.contains("notvalidforname")
        || lower.contains("certificate verify failed")
        || lower.contains("badcertificate")
        || lower.contains("bad certificate")
        || lower.contains("webpki")
        || (lower.contains("certificate")
            && (lower.contains("expired")
                || lower.contains("notvalid")
                || lower.contains("untrusted")
                || lower.contains("tls")
                || lower.contains("handshake")
                || lower.contains("invalid")))
}

fn format_upstream_request_error(
    err: reqwest::Error,
    ctx: &PullExecContext<'_>,
) -> String {
    let raw = request_error(err);
    let lower = raw.to_ascii_lowercase();
    if is_tls_cert_error(&lower) {
        if ctx.vendor.is_self_managed() {
            if ctx.policy.allows_insecure_tls() {
                if !ctx.tls.ca_certs.is_empty() {
                    return format!(
                        "TLS certificate verification failed ({raw}). The provided custom CA PEM did not verify the server certificate (check that you pasted the issuing CA certificate and that the URL hostname/IP matches the certificate SAN), or enable 'Allow self-signed TLS certificate' under TLS & Network (on-prem)."
                    );
                }
                return format!(
                    "TLS certificate verification failed ({raw}). On-prem SIEMs commonly use a private corporate CA or self-signed certificate — expand 'TLS & Network (on-prem)' to paste your CA PEM certificate bundle or enable 'Allow self-signed TLS certificate'."
                );
            }
            return format!(
                "TLS certificate verification failed ({raw}). Hosted enclaves require valid TLS certificate verification — expand 'TLS & Network (on-prem)' to supply your internal CA certificate (PEM), or export rules and use Paste / Upload Export."
            );
        }
        return format!(
            "TLS certificate verification failed ({raw}). Verify the vendor endpoint hostname and TLS certificate chain."
        );
    }
    raw
}

fn map_ssrf_error(err: SsrfError, policy: &PullNetworkPolicy, vendor: VendorKind) -> PullError {
    let unresolved = matches!(err, SsrfError::DnsResolutionFailed(..));
    let internal = matches!(
        err,
        SsrfError::PrivateIpBlocked(_)
            | SsrfError::LocalhostBlocked
            | SsrfError::LinkLocalBlocked(_)
            | SsrfError::MetadataEndpointBlocked(_)
    );
    if (internal || unresolved) && policy.public_addresses_only {
        return PullError::AddressRefused {
            unresolved,
            admin_can_pull: policy.allows_private_networks() && vendor.is_self_managed(),
        };
    }
    match err {
        SsrfError::PrivateIpBlocked(_) => {
            if policy.is_hosted_enclave() {
                PullError::SsrfBlocked(format!(
                    "{err}. Hosted enclaves cannot connect to RFC 1918 / private internal networks; use a publicly reachable HTTPS endpoint or Paste / Upload Export."
                ))
            } else if !vendor.is_self_managed() {
                PullError::SsrfBlocked(format!(
                    "{err}. Cloud SaaS vendor {} must use a public HTTPS endpoint.",
                    vendor.display_name()
                ))
            } else if !policy.allows_private_networks() {
                PullError::SsrfBlocked(format!(
                    "{err}. Private RFC 1918 pulls are disabled by server policy (NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=false). Unset it or set NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=true to allow on-prem SIEM pulls."
                ))
            } else {
                PullError::SsrfBlocked(err.to_string())
            }
        }
        SsrfError::HttpNotAllowed => PullError::SsrfBlocked(
            "HTTP URLs are not allowed; use https:// (custom corporate CA PEM and self-signed on-prem TLS are supported under TLS & Network)".into(),
        ),
        err @ SsrfError::DnsResolutionFailed(..) => PullError::NameNotResolved(err.to_string()),
        other => PullError::SsrfBlocked(other.to_string()),
    }
}

/// Execute a read-only vendor rule API pull using the default production policy.
pub async fn pull_vendor_rules(req: &LivePullRequest) -> Result<PullResult, PullError> {
    pull_vendor_rules_with_policy(req, &PullNetworkPolicy::default()).await
}

/// Execute a read-only vendor rule API pull under an explicit [`PullNetworkPolicy`].
pub async fn pull_vendor_rules_with_policy(
    req: &LivePullRequest,
    policy: &PullNetworkPolicy,
) -> Result<PullResult, PullError> {
    if req.vendor == VendorKind::Sigma {
        return Err(PullError::InvalidRequest(
            "Sigma YAML does not use a live API; submit Sigma content with mode=manual_paste or file_upload".into(),
        ));
    }

    let tls = resolve_tls_config(req, policy)?;
    let ctx = PullExecContext {
        vendor: req.vendor,
        policy,
        tls,
        used_private_network: AtomicBool::new(false),
    };

    let max_rules = req.max_rules.clamp(1, MAX_PULL_RULES);
    let mut result = match req.vendor {
        VendorKind::Splunk => pull_splunk(req, &ctx, max_rules).await?,
        VendorKind::Sentinel => pull_sentinel(req, &ctx, max_rules).await?,
        VendorKind::Chronicle => pull_chronicle(req, &ctx, max_rules).await?,
        VendorKind::Elastic => pull_elastic(req, &ctx, max_rules).await?,
        VendorKind::Wazuh => pull_wazuh(req, &ctx, max_rules).await?,
        VendorKind::Datadog => pull_datadog(req, &ctx, max_rules).await?,
        VendorKind::SumoLogic => pull_sumo_logic(req, &ctx, max_rules).await?,
        VendorKind::Qradar => pull_qradar(req, &ctx, max_rules).await?,
        VendorKind::Sigma => unreachable!("handled above"),
    };

    result.used_private_network = ctx.used_private_network.load(Ordering::Relaxed);
    if ctx.tls.allow_insecure_tls {
        result.warnings.push(
            "Connected with TLS certificate verification disabled (allowInsecureTls=true). Supply your internal CA PEM when available.".into(),
        );
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// Shared SSRF-pinned HTTP helpers (GET only + auth-token POST only)
// ---------------------------------------------------------------------------

async fn pinned_get_json(
    url: &Url,
    headers: &HeaderMap,
    ctx: &PullExecContext<'_>,
    operator_configured: bool,
) -> Result<Value, PullError> {
    let bytes = pinned_request_bytes(
        reqwest::Method::GET,
        url,
        headers,
        None,
        ctx,
        operator_configured,
    )
    .await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| PullError::ParseError(format!("invalid JSON from vendor API: {e}")))
}

async fn pinned_request_bytes(
    method: reqwest::Method,
    url: &Url,
    headers: &HeaderMap,
    form_body: Option<&[(&str, &str)]>,
    ctx: &PullExecContext<'_>,
    operator_configured: bool,
) -> Result<Vec<u8>, PullError> {
    // Defense in depth: rule pullers may only GET, or POST strictly for
    // read-only auth token exchange (Wazuh JWT / Azure OAuth2 token).
    if method != reqwest::Method::GET && method != reqwest::Method::POST {
        return Err(PullError::InvalidRequest("unsupported HTTP method".into()));
    }

    // Ensure the workspace aws-lc-rs CryptoProvider is installed before reqwest
    // initializes rustls (idempotent Once guard; prevents multi-provider panic
    // when nano-migrate is called outside nanosiem-api's main()).
    nanosiem_core::db::tls_provider::install_default_crypto_provider();

    let validator = ctx.policy.ssrf_validator_for(ctx.vendor);
    let mut builder = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("nano-siem-migration-hub/1.0 (read-only)");

    for cert in &ctx.tls.ca_certs {
        builder = builder.add_root_certificate(cert.clone());
    }
    if ctx.tls.allow_insecure_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }

    let (client, validated_url, pinned_addrs) = validator
        .build_pinned_client_with_addrs(url.as_str(), builder, ProxyPolicy::Direct)
        .await
        .map_err(|e| map_ssrf_error(e, ctx.policy, ctx.vendor))?;

    let literal_ip = validated_url.host_str().and_then(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .ok()
    });
    if literal_ip
        .into_iter()
        .chain(pinned_addrs.iter().map(|a| a.ip()))
        .any(is_rfc1918_or_ula)
    {
        ctx.used_private_network.store(true, Ordering::Relaxed);
    }

    let mut req = client.request(method, validated_url.clone()).headers(headers.clone());
    if let Some(form) = form_body {
        req = req.form(form);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| PullError::Upstream(format_upstream_request_error(e, ctx)))?;

    let status = resp.status();
    if !status.is_success() {
        let excerpt = nanosiem_core::http_body::read_prefix_lossy(resp, 512).await;
        let host = if operator_configured {
            redact_url_host(validated_url.as_str())
        } else {
            None
        };
        return Err(PullError::Upstream(summarize_upstream_error(
            status.as_u16(),
            &excerpt,
            host.as_deref(),
        )));
    }

    read_capped(resp, ctx.policy.max_response_bytes)
        .await
        .map_err(|e| PullError::ResponseTooLarge(e.to_string()))
}

fn require_base_url(raw: Option<&str>, vendor: VendorKind) -> Result<Url, PullError> {
    let raw = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PullError::InvalidRequest(format!(
                "endpoint_url is required for {}",
                vendor.display_name()
            ))
        })?;
    let url = Url::parse(raw).map_err(|e| PullError::InvalidRequest(format!("invalid URL: {e}")))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(PullError::InvalidRequest(
            "do not embed credentials in endpoint_url; pass them in the credentials object".into(),
        ));
    }
    Ok(url)
}

fn basic_auth_header(username: &str, password: &str) -> Result<HeaderValue, PullError> {
    if username.chars().any(char::is_control) || password.chars().any(char::is_control) {
        return Err(PullError::InvalidRequest(
            "credentials must not contain control characters".into(),
        ));
    }
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    HeaderValue::from_str(&format!("Basic {encoded}"))
        .map_err(|_| PullError::InvalidRequest("invalid basic auth header".into()))
}

fn token_auth_header(scheme: &str, token: &str) -> Result<HeaderValue, PullError> {
    let token = token.trim();
    if token.is_empty() || token.chars().any(char::is_control) {
        return Err(PullError::InvalidRequest(
            "auth token is empty or contains invalid characters".into(),
        ));
    }
    HeaderValue::from_str(&format!("{scheme} {token}"))
        .map_err(|_| PullError::InvalidRequest("invalid authorization header".into()))
}

fn header_val(raw: &str) -> Result<HeaderValue, PullError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(PullError::InvalidRequest(
            "header value is empty or contains control characters".into(),
        ));
    }
    HeaderValue::from_str(trimmed)
        .map_err(|_| PullError::InvalidRequest("invalid header value".into()))
}

const ALLOWED_DATADOG_SITES: &[&str] = &[
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ddog-gov.com",
];

const ALLOWED_SUMO_REGIONS: &[&str] = &[
    "us1", "us2", "eu", "au", "ca", "de", "fed", "in", "jp", "kr",
];

fn validate_gcp_location(raw: &str) -> Result<String, PullError> {
    let loc = raw.trim().to_ascii_lowercase();
    if loc.is_empty()
        || loc.len() > 40
        || !loc
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || loc.starts_with('-')
        || loc.ends_with('-')
    {
        return Err(PullError::InvalidRequest(
            "invalid Chronicle location (expected GCP region like 'us' or 'europe-west1')".into(),
        ));
    }
    Ok(loc)
}

// ---------------------------------------------------------------------------
// 1. Splunk / Splunk ES: GET /services/saved/searches
// ---------------------------------------------------------------------------

async fn pull_splunk(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let base = require_base_url(req.endpoint_url.as_deref(), VendorKind::Splunk)?;
    let redacted = Some(redact_url_for_log(base.as_str()));

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some(tok) = req.credentials.token.as_deref().filter(|s| !s.trim().is_empty()) {
        let scheme = match req
            .credentials
            .token_scheme
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("splunk") => "Splunk",
            _ => "Bearer",
        };
        headers.insert(AUTHORIZATION, token_auth_header(scheme, tok)?);
    } else if let (Some(u), Some(p)) = (
        req.credentials.username.as_deref().filter(|s| !s.is_empty()),
        req.credentials.password.as_deref(),
    ) {
        headers.insert(AUTHORIZATION, basic_auth_header(u, p)?);
    } else {
        return Err(PullError::InvalidRequest(
            "Splunk requires credentials.token (Bearer/Splunk) or username+password".into(),
        ));
    }

    let base_path = if let Some(app) = req.options.app.as_deref().filter(|s| !s.trim().is_empty()) {
        if !is_safe_segment(app) {
            return Err(PullError::InvalidRequest("invalid Splunk app namespace".into()));
        }
        join_segments(&base, &["servicesNS", "nobody", app, "saved", "searches"])
            .map_err(PullError::InvalidRequest)?
    } else {
        join_segments(&base, &["services", "saved", "searches"])
            .map_err(PullError::InvalidRequest)?
    };

    let page_size = 100usize;
    let mut offset = 0usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let mut url = base_path.clone();
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("output_mode", "json")
            .append_pair("count", &page_size.to_string())
            .append_pair("offset", &offset.to_string());

        let body = pinned_get_json(&url, &headers, ctx, true).await?;
        let entries = body
            .get("entry")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        if entries.is_empty() {
            break;
        }
        let page_len = entries.len();

        for entry in entries {
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unnamed_saved_search")
                .to_string();
            let content = entry.get("content").cloned().unwrap_or(Value::Null);
            let search = content
                .get("search")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if search.is_empty() {
                continue;
            }
            let app_name = entry
                .pointer("/acl/app")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let is_notable = content
                .get("action.notable")
                .is_some_and(|v| v == &json!(1) || v == &json!("1") || v == &json!(true))
                || content
                    .get("actions")
                    .and_then(Value::as_str)
                    .is_some_and(|a| a.to_ascii_lowercase().contains("notable"))
                || app_name.starts_with("SA-")
                || app_name.starts_with("DA-")
                || app_name == "SplunkEnterpriseSecuritySuite";

            if req.options.correlation_only && !is_notable {
                continue;
            }

            let disabled = content
                .get("disabled")
                .and_then(|v| v.as_bool().or_else(|| v.as_str().map(|s| s == "1" || s.eq_ignore_ascii_case("true"))))
                .unwrap_or(false);
            let severity = content
                .get("action.notable.param.severity")
                .or_else(|| content.get("alert.severity"))
                .and_then(|v| v.as_str().map(String::from).or_else(|| v.as_i64().map(|n| n.to_string())));

            rules.push(VendorRule {
                vendor: VendorKind::Splunk,
                format: RuleFormat::Spl,
                vendor_rule_id: entry
                    .get("id")
                    .and_then(Value::as_str)
                    .map(|s| s.rsplit('/').next().unwrap_or(&name).to_string())
                    .unwrap_or_else(|| name.clone()),
                name,
                description: content
                    .get("description")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .map(String::from),
                severity,
                enabled: !disabled,
                raw_rule: search,
                metadata: json!({
                    "app": app_name,
                    "is_correlation_search": is_notable,
                    "cron_schedule": content.get("cron_schedule"),
                    "alert_comparator": content.get("alert_comparator"),
                    "alert_threshold": content.get("alert_threshold"),
                }),
                mitre_tactics: Vec::new(),
                mitre_techniques: extract_mitre_techniques_from_text(&content.to_string()),
                tags: if is_notable {
                    vec!["splunk_es".into(), "correlation_search".into()]
                } else {
                    vec!["splunk".into()]
                },
            });

            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }

        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        offset += page_len;
        let total = body
            .pointer("/paging/total")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        if total.is_some_and(|t| offset >= t) || page_len < page_size {
            break;
        }
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::Splunk,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

// ---------------------------------------------------------------------------
// 2. Microsoft Sentinel: Azure ARM alertRules
// ---------------------------------------------------------------------------

async fn pull_sentinel(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let sub = req
        .options
        .subscription_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_segment(s))
        .ok_or_else(|| PullError::InvalidRequest("Sentinel requires valid subscription_id".into()))?;
    let rg = req
        .options
        .resource_group
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_segment(s))
        .ok_or_else(|| PullError::InvalidRequest("Sentinel requires valid resource_group".into()))?;
    let ws = req
        .options
        .workspace_name
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_segment(s))
        .ok_or_else(|| PullError::InvalidRequest("Sentinel requires valid workspace_name".into()))?;
    let api_version = req
        .options
        .api_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SENTINEL_API_VERSION);
    if !is_api_version(api_version) {
        return Err(PullError::InvalidRequest(
            "invalid Sentinel api_version (expected YYYY-MM-DD or YYYY-MM-DD-preview)".into(),
        ));
    }

    // Acquire Bearer token directly or via Azure OAuth2 client credentials.
    let bearer_token = if let Some(tok) = req.credentials.token.as_deref().filter(|s| !s.trim().is_empty()) {
        tok.trim().to_string()
    } else if let (Some(tenant), Some(client_id), Some(client_secret)) = (
        req.credentials.tenant_id.as_deref().filter(|s| is_safe_segment(s)),
        req.credentials.client_id.as_deref().filter(|s| !s.trim().is_empty()),
        req.credentials.client_secret.as_deref().filter(|s| !s.trim().is_empty()),
    ) {
        let token_base = Url::parse("https://login.microsoftonline.com")
            .map_err(|e| PullError::InvalidRequest(e.to_string()))?;
        let token_url = join_segments(&token_base, &[tenant, "oauth2", "v2.0", "token"])
            .map_err(PullError::InvalidRequest)?;
        let mut h = HeaderMap::new();
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let bytes = pinned_request_bytes(
            reqwest::Method::POST,
            &token_url,
            &h,
            Some(&[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("scope", "https://management.azure.com/.default"),
            ]),
            ctx,
            false,
        )
        .await?;
        let parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|e| PullError::ParseError(format!("invalid Azure token response: {e}")))?;
        parsed
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or_else(|| PullError::Upstream("Azure OAuth2 response missing access_token".into()))?
            .to_string()
    } else {
        return Err(PullError::InvalidRequest(
            "Sentinel requires credentials.token or tenant_id+client_id+client_secret".into(),
        ));
    };

    let (base, operator_configured) = match req.endpoint_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => (require_base_url(Some(custom), VendorKind::Sentinel)?, true),
        None => (
            Url::parse("https://management.azure.com")
                .map_err(|e| PullError::InvalidRequest(e.to_string()))?,
            false,
        ),
    };
    let redacted = Some(redact_url_for_log(base.as_str()));

    let mut next_url = join_segments(
        &base,
        &[
            "subscriptions",
            sub,
            "resourceGroups",
            rg,
            "providers",
            "Microsoft.OperationalInsights",
            "workspaces",
            ws,
            "providers",
            "Microsoft.SecurityInsights",
            "alertRules",
        ],
    )
    .map_err(PullError::InvalidRequest)?;
    next_url.set_query(None);
    next_url
        .query_pairs_mut()
        .append_pair("api-version", api_version);

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(AUTHORIZATION, token_auth_header("Bearer", &bearer_token)?);

    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let body = pinned_get_json(&next_url, &headers, ctx, operator_configured).await?;
        let items = body
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for item in items {
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("Scheduled");
            let props = item.get("properties").cloned().unwrap_or(Value::Null);
            let query = props
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let name = props
                .get("displayName")
                .and_then(Value::as_str)
                .or_else(|| item.get("name").and_then(Value::as_str))
                .unwrap_or("Sentinel Alert Rule")
                .to_string();
            let id = item
                .get("name")
                .and_then(Value::as_str)
                .or_else(|| item.get("id").and_then(Value::as_str))
                .unwrap_or(&name)
                .to_string();
            let tactics: Vec<String> = props
                .get("tactics")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let techniques: Vec<String> = props
                .get("techniques")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();

            rules.push(VendorRule {
                vendor: VendorKind::Sentinel,
                format: RuleFormat::Kql,
                vendor_rule_id: id,
                name,
                description: props.get("description").and_then(Value::as_str).map(String::from),
                severity: props.get("severity").and_then(Value::as_str).map(String::from),
                enabled: props.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                raw_rule: query,
                metadata: json!({
                    "kind": kind,
                    "queryFrequency": props.get("queryFrequency"),
                    "queryPeriod": props.get("queryPeriod"),
                    "triggerOperator": props.get("triggerOperator"),
                    "triggerThreshold": props.get("triggerThreshold"),
                }),
                mitre_tactics: tactics,
                mitre_techniques: techniques,
                tags: vec!["sentinel".into(), kind.to_ascii_lowercase()],
            });

            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }

        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        let Some(next_link) = body.get("nextLink").and_then(Value::as_str).filter(|s| !s.is_empty()) else {
            break;
        };
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
        let parsed_next = Url::parse(next_link)
            .map_err(|e| PullError::Upstream(format!("invalid Sentinel nextLink: {e}")))?;
        // Pin pagination cursor to the exact same origin as the initial endpoint.
        if parsed_next.origin() != base.origin() {
            return Err(PullError::SsrfBlocked(
                "Sentinel nextLink changed origin; refused".into(),
            ));
        }
        next_url = parsed_next;
    }

    Ok(PullResult {
        vendor: VendorKind::Sentinel,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

// ---------------------------------------------------------------------------
// 3. Google SecOps / Chronicle: GET .../rules?view=FULL
// ---------------------------------------------------------------------------

async fn pull_chronicle(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let project = req
        .options
        .project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_segment(s))
        .ok_or_else(|| PullError::InvalidRequest("Chronicle requires valid project_id".into()))?;
    let location = validate_gcp_location(
        req.options
            .location
            .as_deref()
            .ok_or_else(|| PullError::InvalidRequest("Chronicle requires valid location".into()))?,
    )?;
    let instance = req
        .options
        .instance_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_safe_segment(s))
        .ok_or_else(|| PullError::InvalidRequest("Chronicle requires valid instance_id".into()))?;
    let api_ver = match req.options.api_version.as_deref().map(str::trim) {
        Some("v1") => "v1",
        Some("v1alpha") | None | Some("") => "v1alpha",
        Some(_) => {
            return Err(PullError::InvalidRequest(
                "Chronicle api_version must be 'v1alpha' or 'v1'".into(),
            ));
        }
    };
    let token = req
        .credentials
        .token
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            PullError::InvalidRequest("Chronicle requires OAuth2 credentials.token".into())
        })?;

    let (base, operator_configured) = match req.endpoint_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => (require_base_url(Some(custom), VendorKind::Chronicle)?, true),
        None => {
            let host = format!("{location}-chronicle.googleapis.com");
            (
                Url::parse(&format!("https://{host}"))
                    .map_err(|e| PullError::InvalidRequest(e.to_string()))?,
                false,
            )
        }
    };
    let redacted = Some(redact_url_for_log(base.as_str()));

    let base_rules_url = join_segments(
        &base,
        &[
            api_ver,
            "projects",
            project,
            "locations",
            location.as_str(),
            "instances",
            instance,
            "rules",
        ],
    )
    .map_err(PullError::InvalidRequest)?;

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(AUTHORIZATION, token_auth_header("Bearer", token)?);

    let mut page_token: Option<String> = None;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let mut url = base_rules_url.clone();
        url.set_query(None);
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("view", "FULL");
            qp.append_pair("pageSize", "100");
            if let Some(ref pt) = page_token {
                qp.append_pair("pageToken", pt);
            }
        }

        let body = pinned_get_json(&url, &headers, ctx, operator_configured).await?;
        let items = body
            .get("rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        for item in items {
            let text = item
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let full_name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("chronicle_rule");
            let id = full_name.rsplit('/').next().unwrap_or(full_name).to_string();
            let display_name = item
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let severity = item
                .pointer("/severity/displayName")
                .or_else(|| item.pointer("/metadata/severity"))
                .and_then(Value::as_str)
                .map(String::from);
            let description = item
                .pointer("/metadata/description")
                .and_then(Value::as_str)
                .map(String::from);

            rules.push(VendorRule {
                vendor: VendorKind::Chronicle,
                format: RuleFormat::Yaral,
                vendor_rule_id: id,
                name: display_name,
                description,
                severity,
                enabled: item
                    .get("liveRuleEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true),
                raw_rule: text.clone(),
                metadata: item.get("metadata").cloned().unwrap_or(json!({})),
                mitre_tactics: Vec::new(),
                mitre_techniques: extract_mitre_techniques_from_text(&text),
                tags: vec!["chronicle".into(), "yara-l".into()],
            });

            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }

        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        page_token = body
            .get("nextPageToken")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from);
        if page_token.is_none() {
            break;
        }
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::Chronicle,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

// ---------------------------------------------------------------------------
// 4. Elastic Security: GET [/s/{space_id}]/api/detection_engine/rules/_find
// ---------------------------------------------------------------------------

async fn pull_elastic(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let base = require_base_url(req.endpoint_url.as_deref(), VendorKind::Elastic)?;
    let redacted = Some(redact_url_for_log(base.as_str()));

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(
        HeaderName::from_static("kbn-xsrf"),
        HeaderValue::from_static("true"),
    );
    if let Some(key) = req.credentials.api_key.as_deref().filter(|s| !s.trim().is_empty()) {
        headers.insert(AUTHORIZATION, token_auth_header("ApiKey", key)?);
    } else if let Some(tok) = req.credentials.token.as_deref().filter(|s| !s.trim().is_empty()) {
        headers.insert(AUTHORIZATION, token_auth_header("ApiKey", tok)?);
    } else if let (Some(u), Some(p)) = (
        req.credentials.username.as_deref().filter(|s| !s.is_empty()),
        req.credentials.password.as_deref(),
    ) {
        headers.insert(AUTHORIZATION, basic_auth_header(u, p)?);
    } else {
        return Err(PullError::InvalidRequest(
            "Elastic Security requires credentials.api_key or username+password".into(),
        ));
    }

    let find_url = if let Some(space) = req.options.space_id.as_deref().filter(|s| !s.trim().is_empty()) {
        if !is_safe_segment(space) {
            return Err(PullError::InvalidRequest("invalid Elastic space_id".into()));
        }
        join_segments(&base, &["s", space, "api", "detection_engine", "rules", "_find"])
            .map_err(PullError::InvalidRequest)?
    } else {
        join_segments(&base, &["api", "detection_engine", "rules", "_find"])
            .map_err(PullError::InvalidRequest)?
    };

    let per_page = 100usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 1..=ctx.policy.max_pages {
        let mut url = find_url.clone();
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("page", &page.to_string())
            .append_pair("per_page", &per_page.to_string());

        let body = pinned_get_json(&url, &headers, ctx, true).await?;
        let items = body
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }
        let page_len = items.len();
        for item in items {
            rules.push(elastic_json_to_vendor_rule(&item));
            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }
        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        let total = body.get("total").and_then(Value::as_u64).map(|n| n as usize);
        let effective_per_page = body
            .get("per_page")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .filter(|&n| n > 0)
            .unwrap_or(per_page);
        let has_more = match total {
            Some(t) => rules.len() < t && page * effective_per_page < t,
            None => page_len >= effective_per_page,
        };
        if !has_more {
            break;
        }
        if page >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::Elastic,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

fn elastic_json_to_vendor_rule(item: &Value) -> VendorRule {
    let id = item
        .get("rule_id")
        .or_else(|| item.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("elastic_rule")
        .to_string();
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_string();
    let query = item
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let mut tactics = Vec::new();
    let mut techniques = Vec::new();
    if let Some(threats) = item.get("threat").and_then(Value::as_array) {
        for threat in threats {
            if let Some(tactic) = threat.pointer("/tactic/name").and_then(Value::as_str) {
                tactics.push(tactic.to_string());
            }
            if let Some(techs) = threat.get("technique").and_then(Value::as_array) {
                for t in techs {
                    if let Some(tid) = t.get("id").and_then(Value::as_str) {
                        techniques.push(tid.to_string());
                    }
                }
            }
        }
    }
    let tags = item
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    VendorRule {
        vendor: VendorKind::Elastic,
        format: RuleFormat::ElasticJson,
        vendor_rule_id: id,
        name,
        description: item.get("description").and_then(Value::as_str).map(String::from),
        severity: item.get("severity").and_then(Value::as_str).map(String::from),
        enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        raw_rule: if query.is_empty() {
            serde_json::to_string_pretty(item).unwrap_or_default()
        } else {
            query
        },
        metadata: json!({
            "type": item.get("type"),
            "language": item.get("language"),
            "risk_score": item.get("risk_score"),
            "threshold": item.get("threshold"),
            "index": item.get("index"),
            "interval": item.get("interval"),
            "from": item.get("from"),
        }),
        mitre_tactics: tactics,
        mitre_techniques: techniques,
        tags,
    }
}

// ---------------------------------------------------------------------------
// 5. Wazuh Manager API: POST /security/user/authenticate -> GET /rules
// ---------------------------------------------------------------------------

async fn pull_wazuh(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let base = require_base_url(req.endpoint_url.as_deref(), VendorKind::Wazuh)?;
    let redacted = Some(redact_url_for_log(base.as_str()));

    let jwt = if let Some(tok) = req.credentials.token.as_deref().filter(|s| !s.trim().is_empty()) {
        tok.trim().to_string()
    } else if let (Some(u), Some(p)) = (
        req.credentials.username.as_deref().filter(|s| !s.is_empty()),
        req.credentials.password.as_deref(),
    ) {
        let mut auth_url = join_segments(&base, &["security", "user", "authenticate"])
            .map_err(PullError::InvalidRequest)?;
        auth_url.query_pairs_mut().append_pair("raw", "true");
        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(AUTHORIZATION, basic_auth_header(u, p)?);
        let bytes = pinned_request_bytes(
            reqwest::Method::POST,
            &auth_url,
            &auth_headers,
            None,
            ctx,
            true,
        )
        .await?;
        let text = String::from_utf8_lossy(&bytes).trim().to_string();
        // Support both `raw=true` plain token and JSON `{"data":{"token":"..."}}` responses.
        if text.starts_with('{') {
            let v: Value = serde_json::from_str(&text)
                .map_err(|e| PullError::ParseError(format!("invalid Wazuh auth JSON: {e}")))?;
            v.pointer("/data/token")
                .and_then(Value::as_str)
                .ok_or_else(|| PullError::Upstream("Wazuh authenticate response missing token".into()))?
                .to_string()
        } else {
            text
        }
    } else {
        return Err(PullError::InvalidRequest(
            "Wazuh requires credentials.token (JWT) or username+password".into(),
        ));
    };

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(AUTHORIZATION, token_auth_header("Bearer", &jwt)?);

    let rules_url = join_segments(&base, &["rules"]).map_err(PullError::InvalidRequest)?;
    let limit = 100usize;
    let mut offset = 0usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let mut url = rules_url.clone();
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("offset", &offset.to_string())
            .append_pair("limit", &limit.to_string());

        let body = pinned_get_json(&url, &headers, ctx, true).await?;
        let items = body
            .pointer("/data/affected_items")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }
        let page_len = items.len();

        for item in items {
            let id = item
                .get("id")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_else(|| "0".into());
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Wazuh Rule")
                .to_string();
            let level = item.get("level").and_then(Value::as_u64).unwrap_or(5);
            let severity = wazuh_level_to_severity(level);
            let groups: Vec<String> = item
                .get("groups")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let mitre_techniques: Vec<String> = item
                .pointer("/mitre/id")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let mitre_tactics: Vec<String> = item
                .pointer("/mitre/tactic")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                .unwrap_or_default();

            rules.push(VendorRule {
                vendor: VendorKind::Wazuh,
                format: RuleFormat::WazuhXml,
                vendor_rule_id: id.clone(),
                name: format!("Wazuh {id}: {desc}"),
                description: Some(desc),
                severity: Some(severity.into()),
                enabled: item
                    .get("status")
                    .and_then(Value::as_str)
                    .is_none_or(|s| !s.eq_ignore_ascii_case("disabled")),
                raw_rule: serde_json::to_string_pretty(&item).unwrap_or_default(),
                metadata: json!({
                    "level": level,
                    "filename": item.get("filename"),
                    "groups": groups,
                    "details": item.get("details"),
                }),
                mitre_tactics,
                mitre_techniques,
                tags: groups,
            });

            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }

        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        offset += page_len;
        let total = body
            .pointer("/data/total_affected_items")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        if total.is_some_and(|t| offset >= t) || page_len < limit {
            break;
        }
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::Wazuh,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

fn wazuh_level_to_severity(level: u64) -> &'static str {
    match level {
        12.. => "critical",
        8..=11 => "high",
        5..=7 => "medium",
        3..=4 => "low",
        _ => "informational",
    }
}

// ---------------------------------------------------------------------------
// 6. Datadog Cloud SIEM: GET /api/v2/security_monitoring/rules
// ---------------------------------------------------------------------------

async fn pull_datadog(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let api_key = req
        .credentials
        .api_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| PullError::InvalidRequest("Datadog requires credentials.api_key".into()))?;
    let app_key = req
        .credentials
        .app_key
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| PullError::InvalidRequest("Datadog requires credentials.app_key".into()))?;

    let (base, operator_configured) = match req.endpoint_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => (require_base_url(Some(custom), VendorKind::Datadog)?, true),
        None => {
            let site = req
                .options
                .datadog_site
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "datadoghq.com".to_string());
            if !ALLOWED_DATADOG_SITES.contains(&site.as_str()) {
                return Err(PullError::InvalidRequest(format!(
                    "unsupported datadog_site '{site}' (expected one of: {})",
                    ALLOWED_DATADOG_SITES.join(", ")
                )));
            }
            (
                Url::parse(&format!("https://api.{site}"))
                    .map_err(|e| PullError::InvalidRequest(e.to_string()))?,
                false,
            )
        }
    };
    let redacted = Some(redact_url_for_log(base.as_str()));

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(HeaderName::from_static("dd-api-key"), header_val(api_key)?);
    headers.insert(
        HeaderName::from_static("dd-application-key"),
        header_val(app_key)?,
    );

    let rules_url = join_segments(&base, &["api", "v2", "security_monitoring", "rules"])
        .map_err(PullError::InvalidRequest)?;

    let page_size = 100usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page_num in 0..ctx.policy.max_pages {
        let mut url = rules_url.clone();
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("page[size]", &page_size.to_string())
            .append_pair("page[number]", &page_num.to_string());

        let body = pinned_get_json(&url, &headers, ctx, operator_configured).await?;
        let items = body
            .get("data")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }
        let page_len = items.len();

        for item in items {
            rules.push(datadog_json_to_vendor_rule(&item));
            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }
        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        let total = body
            .pointer("/meta/page/totalCount")
            .or_else(|| body.pointer("/meta/page/total_count"))
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        if total.is_some_and(|t| (page_num + 1) * page_size >= t) || page_len < page_size {
            break;
        }
        if page_num + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::Datadog,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

fn datadog_json_to_vendor_rule(item: &Value) -> VendorRule {
    // Handle both JSON:API envelope (`attributes.{...}`) and flat v2 payload.
    let attrs = item.get("attributes").unwrap_or(item);
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("datadog_rule")
        .to_string();
    let name = attrs
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_string();
    let primary_query = attrs
        .pointer("/queries/0/query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let severity = attrs
        .pointer("/cases/0/status")
        .and_then(Value::as_str)
        .map(String::from);
    let tags: Vec<String> = attrs
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let techniques = extract_mitre_techniques_from_text(&tags.join(" "));

    VendorRule {
        vendor: VendorKind::Datadog,
        format: RuleFormat::DatadogJson,
        vendor_rule_id: id,
        name,
        description: attrs.get("message").and_then(Value::as_str).map(String::from),
        severity,
        enabled: attrs.get("isEnabled").and_then(Value::as_bool).unwrap_or(true),
        raw_rule: if primary_query.is_empty() {
            serde_json::to_string_pretty(attrs).unwrap_or_default()
        } else {
            primary_query
        },
        metadata: json!({
            "type": attrs.get("type"),
            "queries": attrs.get("queries"),
            "cases": attrs.get("cases"),
            "options": attrs.get("options"),
        }),
        mitre_tactics: Vec::new(),
        mitre_techniques: techniques,
        tags,
    }
}

// ---------------------------------------------------------------------------
// 7. Sumo Logic Cloud SIEM: GET /api/sec/v1/rules
// ---------------------------------------------------------------------------

async fn pull_sumo_logic(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let access_id = req
        .credentials
        .username
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            PullError::InvalidRequest("Sumo Logic requires credentials.username (Access ID)".into())
        })?;
    let access_key = req
        .credentials
        .password
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            PullError::InvalidRequest("Sumo Logic requires credentials.password (Access Key)".into())
        })?;

    let (base, operator_configured) = match req.endpoint_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => (require_base_url(Some(custom), VendorKind::SumoLogic)?, true),
        None => {
            let region = req
                .options
                .sumo_region
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let host = match region.as_deref() {
                None | Some("us1") => "api.sumologic.com".to_string(),
                Some(r) if ALLOWED_SUMO_REGIONS.contains(&r) => format!("api.{r}.sumologic.com"),
                Some(other) => {
                    return Err(PullError::InvalidRequest(format!(
                        "unsupported sumo_region '{other}' (expected one of: {})",
                        ALLOWED_SUMO_REGIONS.join(", ")
                    )));
                }
            };
            (
                Url::parse(&format!("https://{host}"))
                    .map_err(|e| PullError::InvalidRequest(e.to_string()))?,
                false,
            )
        }
    };
    let redacted = Some(redact_url_for_log(base.as_str()));

    let mut headers = HeaderMap::new();
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    headers.insert(AUTHORIZATION, basic_auth_header(access_id, access_key)?);

    let rules_url = join_segments(&base, &["api", "sec", "v1", "rules"])
        .map_err(PullError::InvalidRequest)?;

    let limit = 100usize;
    let mut offset = 0usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let mut url = rules_url.clone();
        url.set_query(None);
        url.query_pairs_mut()
            .append_pair("limit", &limit.to_string())
            .append_pair("offset", &offset.to_string());

        let body = pinned_get_json(&url, &headers, ctx, operator_configured).await?;
        let items = body
            .pointer("/data/objects")
            .or_else(|| body.get("data"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if items.is_empty() {
            break;
        }
        let page_len = items.len();

        for item in items {
            rules.push(sumo_json_to_vendor_rule(&item));
            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }
        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        offset += page_len;
        let has_next = body
            .pointer("/data/hasNextPage")
            .and_then(Value::as_bool)
            .unwrap_or_else(|| body.get("next").and_then(Value::as_str).is_some_and(|s| !s.is_empty()));
        if !has_next || page_len < limit {
            break;
        }
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
    }

    Ok(PullResult {
        vendor: VendorKind::SumoLogic,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

fn sumo_json_to_vendor_rule(item: &Value) -> VendorRule {
    let id = item
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("sumo_rule")
        .to_string();
    let name = item
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&id)
        .to_string();
    let expr = item
        .get("expression")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let severity = item.get("severity").and_then(|v| {
        v.as_str().map(String::from).or_else(|| {
            v.as_u64().map(|n| {
                match n {
                    8.. => "critical",
                    6..=7 => "high",
                    4..=5 => "medium",
                    2..=3 => "low",
                    _ => "informational",
                }
                .to_string()
            })
        })
    });
    let tags: Vec<String> = item
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    VendorRule {
        vendor: VendorKind::SumoLogic,
        format: RuleFormat::SumoJson,
        vendor_rule_id: id,
        name,
        description: item.get("description").and_then(Value::as_str).map(String::from),
        severity,
        enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
        raw_rule: if expr.is_empty() {
            serde_json::to_string_pretty(item).unwrap_or_default()
        } else {
            expr
        },
        metadata: json!({
            "ruleType": item.get("ruleType"),
            "limit": item.get("limit"),
            "windowSize": item.get("windowSize"),
            "groupByFields": item.get("groupByFields"),
            "entitySelectors": item.get("entitySelectors"),
        }),
        mitre_tactics: Vec::new(),
        mitre_techniques: extract_mitre_techniques_from_text(&tags.join(" ")),
        tags,
    }
}

// ---------------------------------------------------------------------------
// 8. IBM QRadar: GET /api/analytics/rules (SEC + Version + Range headers)
// ---------------------------------------------------------------------------

async fn pull_qradar(
    req: &LivePullRequest,
    ctx: &PullExecContext<'_>,
    max_rules: usize,
) -> Result<PullResult, PullError> {
    let base = require_base_url(req.endpoint_url.as_deref(), VendorKind::Qradar)?;
    let redacted = Some(redact_url_for_log(base.as_str()));

    let sec = req
        .credentials
        .sec_token
        .as_deref()
        .or(req.credentials.token.as_deref())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| PullError::InvalidRequest("QRadar requires credentials.sec_token".into()))?;
    let version = req
        .options
        .api_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_QRADAR_API_VERSION);
    if !version
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'.')
        || version.len() > 16
    {
        return Err(PullError::InvalidRequest(
            "invalid QRadar API Version header (expected numeric e.g. 20.0)".into(),
        ));
    }

    let rules_url = join_segments(&base, &["api", "analytics", "rules"])
        .map_err(PullError::InvalidRequest)?;

    let page_size = 50usize;
    let mut start = 0usize;
    let mut rules = Vec::new();
    let mut truncated = false;
    let mut warnings = Vec::new();

    for page in 0..ctx.policy.max_pages {
        let end = start + page_size - 1;
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(HeaderName::from_static("sec"), header_val(sec)?);
        headers.insert(HeaderName::from_static("version"), header_val(version)?);
        headers.insert(
            HeaderName::from_static("range"),
            header_val(&format!("items={start}-{end}"))?,
        );

        let body = pinned_get_json(&rules_url, &headers, ctx, true).await?;
        let items = body.as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            break;
        }
        let page_len = items.len();
        for item in items {
            let id = item
                .get("identifier")
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| item.get("id").map(|v| v.to_string()))
                .unwrap_or_else(|| "qradar_rule".into());
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&id)
                .to_string();
            let raw = item
                .get("aql")
                .or_else(|| item.get("rule_xml"))
                .and_then(Value::as_str)
                .map(String::from)
                .unwrap_or_else(|| serde_json::to_string_pretty(&item).unwrap_or_default());

            rules.push(VendorRule {
                vendor: VendorKind::Qradar,
                format: RuleFormat::QradarAql,
                vendor_rule_id: id,
                name,
                description: item.get("description").and_then(Value::as_str).map(String::from),
                severity: None,
                enabled: item.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                raw_rule: raw,
                metadata: json!({
                    "type": item.get("type"),
                    "origin": item.get("origin"),
                    "owner": item.get("owner"),
                }),
                mitre_tactics: Vec::new(),
                mitre_techniques: Vec::new(),
                tags: vec!["qradar".into()],
            });

            if rules.len() >= max_rules {
                truncated = true;
                break;
            }
        }
        if truncated {
            warnings.push(format!("Pulled rule count reached cap ({max_rules})"));
            break;
        }
        if page_len < page_size {
            break;
        }
        if page + 1 >= ctx.policy.max_pages {
            truncated = true;
            warnings.push(format!("Pulled page count reached cap ({})", ctx.policy.max_pages));
            break;
        }
        start += page_len;
    }

    Ok(PullResult {
        vendor: VendorKind::Qradar,
        redacted_endpoint: redacted,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

// ---------------------------------------------------------------------------
// Offline Manual Paste / File Upload Parsers (all 9 formats)
// ---------------------------------------------------------------------------

/// Parse pasted or uploaded rule text into canonical [`VendorRule`] entries.
pub fn parse_pasted_rules(
    format: RuleFormat,
    content: &str,
    default_name: Option<&str>,
) -> Result<PullResult, PullError> {
    if content.len() > MAX_PASTE_BYTES {
        return Err(PullError::ResponseTooLarge(format!(
            "pasted rule content exceeds {MAX_PASTE_BYTES} bytes"
        )));
    }
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(PullError::InvalidRequest("rule content must not be empty".into()));
    }

    let mut rules = match format {
        RuleFormat::SigmaYaml => parse_sigma_yaml(trimmed)?,
        RuleFormat::Spl => parse_spl_paste(trimmed, default_name)?,
        RuleFormat::Kql => parse_kql_paste(trimmed, default_name)?,
        RuleFormat::Yaral => parse_yaral_paste(trimmed, default_name)?,
        RuleFormat::ElasticJson => parse_elastic_paste(trimmed)?,
        RuleFormat::WazuhXml => parse_wazuh_xml(trimmed)?,
        RuleFormat::DatadogJson => parse_datadog_paste(trimmed)?,
        RuleFormat::SumoJson => parse_sumo_paste(trimmed)?,
        RuleFormat::QradarAql => parse_qradar_aql_paste(trimmed, default_name)?,
    };

    if rules.is_empty() {
        return Err(PullError::ParseError(format!(
            "no rules found in {} input",
            format.as_str()
        )));
    }

    let mut truncated = false;
    let mut warnings = Vec::new();
    if rules.len() > MAX_PULL_RULES {
        rules.truncate(MAX_PULL_RULES);
        truncated = true;
        warnings.push(format!("Parsed rule count capped at {MAX_PULL_RULES}"));
    }

    Ok(PullResult {
        vendor: format.vendor(),
        redacted_endpoint: None,
        rules,
        truncated,
        warnings,
        used_private_network: false,
    })
}

/// Whether untrusted YAML uses aliases (`*name`), which repeat an anchored
/// node and let a few lines expand without limit (P1-7, NAN-6307).
///
/// The YAML parser itself decides what is an alias, so a `*` in quoted text,
/// a block scalar or a comment is never one. [`yaml_expands_past_its_text`]
/// guards the rest: a document that multiplies its content is refused however
/// it does it.
pub(crate) fn contains_yaml_anchor_or_alias(input: &str) -> bool {
    yaml_has_alias(input) || yaml_expands_past_its_text(input)
}

/// Rename every `*name` to a name no anchor has. In text that only changes
/// the text; a real alias becomes an unknown anchor, which the parser reports
/// before it expands anything.
fn yaml_has_alias(input: &str) -> bool {
    use serde::de::{Deserialize, IgnoredAny};

    let is_name_byte = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-');
    if !input.as_bytes().windows(2).any(|w| w[0] == b'*' && is_name_byte(&w[1])) {
        return false;
    }
    // Every number that starts an `&x<number>` in the text, found in one pass.
    let mut used = std::collections::HashSet::new();
    for (at, _) in input.match_indices("&x") {
        let mut number = 0u64;
        for digit in input[at + 2..].bytes().take_while(u8::is_ascii_digit).take(12) {
            number = number * 10 + u64::from(digit - b'0');
            used.insert(number);
        }
    }
    let unused = (1u64..).find(|n| !used.contains(n)).map(|n| format!("x{n}")).unwrap_or_default();
    let mut renamed = String::with_capacity(input.len() + 64);
    let mut parts = input.split('*').peekable();
    while let Some(part) = parts.next() {
        renamed.push_str(part);
        if let Some(next) = parts.peek() {
            renamed.push('*');
            if next.as_bytes().first().is_some_and(is_name_byte) {
                renamed.push_str(&unused);
            }
        }
    }
    let first_error =
        yaml_documents(&renamed).find_map(|document| IgnoredAny::deserialize(document).err());
    // A document with a syntax error is refused in any case. If it also seems
    // to use an alias, that is the error to name.
    first_error
        .is_some_and(|e| e.to_string().contains("unknown anchor") || seems_to_use_alias(input))
}

/// A `*name` where a YAML value can start.
fn seems_to_use_alias(input: &str) -> bool {
    input.match_indices('*').any(|(at, _)| {
        input[..at].trim_end_matches(' ').ends_with(['[', ',', ':', '-', '{'])
            && input[at + 1..].starts_with(|c: char| c.is_ascii_alphanumeric())
    })
}

/// The documents of `input`. After a syntax error `serde_yaml` returns that
/// error again and again, so stop at the most documents the text can hold:
/// each `---` or `...` needs its own line.
fn yaml_documents(input: &str) -> impl Iterator<Item = serde_yaml::Deserializer<'_>> {
    serde_yaml::Deserializer::from_str(input).take(input.lines().count() + 1)
}

/// Reads the documents through once, storing nothing, and stops as soon as
/// they hold more than the text could without aliases.
fn yaml_expands_past_its_text(input: &str) -> bool {
    use serde::de::{DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor};
    use std::cell::Cell;

    /// Counts one unit per node and per byte of text.
    #[derive(Clone, Copy)]
    struct Count<'a>(&'a Cell<Option<usize>>);

    impl Count<'_> {
        fn spend<E: Error>(self, units: usize) -> Result<(), E> {
            let left = self.0.get().and_then(|left| left.checked_sub(units));
            self.0.set(left);
            left.map(|_| ()).ok_or_else(|| E::custom("expands past its text"))
        }
    }

    impl<'de> DeserializeSeed<'de> for Count<'_> {
        type Value = ();
        fn deserialize<D: Deserializer<'de>>(self, node: D) -> Result<(), D::Error> {
            self.spend(1)?;
            node.deserialize_any(self)
        }
    }

    impl<'de> Visitor<'de> for Count<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("any YAML value")
        }
        fn visit_bool<E: Error>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E: Error>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_i128<E: Error>(self, _: i128) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E: Error>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u128<E: Error>(self, _: u128) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E: Error>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E: Error>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_none<E: Error>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E: Error>(self, text: &str) -> Result<(), E> {
            self.spend(text.len())
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<(), A::Error> {
            while items.next_element_seed(self)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<(), A::Error> {
            while entries.next_key_seed(self)?.is_some() {
                entries.next_value_seed(self)?;
            }
            Ok(())
        }
        fn visit_enum<A: EnumAccess<'de>>(self, tagged: A) -> Result<(), A::Error> {
            let ((), value) = tagged.variant_seed(self)?;
            value.newtype_variant_seed(self)
        }
    }

    // Without aliases every node and every byte of text is written out at
    // least once, so twice the input plus a little is never reached.
    let left = Cell::new(Some(input.len().saturating_mul(2).saturating_add(1024)));
    for document in yaml_documents(input) {
        // A malformed document is the caller's parse to report.
        let _ = Count(&left).deserialize(document);
        if left.get().is_none() {
            return true;
        }
    }
    false
}

fn split_rule_documents(input: &str) -> Vec<String> {
    let mut chunks = Vec::new();
    let mut cur = Vec::new();
    for line in input.lines() {
        if line.trim() == "---" {
            let joined = cur.join("\n").trim().to_string();
            if !joined.is_empty() {
                chunks.push(joined);
            }
            cur.clear();
        } else {
            cur.push(line);
        }
    }
    let joined = cur.join("\n").trim().to_string();
    if !joined.is_empty() {
        chunks.push(joined);
    }
    chunks
}

fn is_plausible_spl(raw: &str) -> bool {
    static SPL_PREDICATE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|[\s(])[A-Za-z_][A-Za-z0-9_.:-]*\s*(?:!=|>=|<=|=|>|<|\bIN\s*\()")
            .expect("static spl predicate regex")
    });
    static SPL_PIPE_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\|\s*[A-Za-z_][A-Za-z0-9_]*").expect("static spl pipe regex")
    });
    static SPL_LEADING_CMD_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^\s*(?:search|tstats|mstats|datamodel|from|inputlookup|metadata|rest)\b\s+\S")
            .expect("static spl leading command regex")
    });

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    SPL_PIPE_CMD_RE.is_match(trimmed)
        || SPL_PREDICATE_RE.is_match(trimmed)
        || SPL_LEADING_CMD_RE.is_match(trimmed)
}

fn is_plausible_kql(raw: &str) -> bool {
    static KQL_PIPE_OP_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\|\s*(?:where|summarize|project|project-away|project-keep|project-rename|project-reorder|extend|join|union|distinct|count|take|limit|top|sort|order|parse|parse-where|mv-expand|mv-apply|evaluate|make-series|render|search|invoke|lookup|as|serialize|scan|sample|fork|facet|datatable)\b",
        )
        .expect("static kql pipe op regex")
    });
    static KQL_STMT_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^\s*(?:let\s+[A-Za-z_]\w*\s*=|union\b\s+\S|search\b\s+\S|datatable\s*\()")
            .expect("static kql stmt regex")
    });
    static KQL_WHERE_PRED_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\bwhere\b[\s\S]*(?:==|!=|=~|!~|[<>]=?|\b(?:contains|has|has_any|has_all|startswith|endswith|matches\s+regex|in~?)\b)",
        )
        .expect("static kql where regex")
    });

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    KQL_PIPE_OP_RE.is_match(trimmed)
        || KQL_STMT_RE.is_match(trimmed)
        || KQL_WHERE_PRED_RE.is_match(trimmed)
}

fn is_plausible_qradar_aql(raw: &str) -> bool {
    static AQL_SELECT_FROM_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?is)\bSELECT\b[\s\S]+\bFROM\b\s+[A-Za-z_][A-Za-z0-9_]*")
            .expect("static aql select-from regex")
    });
    static AQL_WHERE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?is)\bWHERE\b[\s\S]+(?:!=|<>|>=|<=|=|>|<|\b(?:ILIKE|LIKE|IMATCHES|MATCHES|IN|IS\s+NOT\s+NULL|IS\s+NULL)\b)",
        )
        .expect("static aql where regex")
    });
    static QRADAR_RULE_CLAUSE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|\n)\s*(?:and\s+)?when\s+\S+\s+\S+")
            .expect("static qradar rule clause regex")
    });

    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    AQL_SELECT_FROM_RE.is_match(trimmed)
        || AQL_WHERE_RE.is_match(trimmed)
        || QRADAR_RULE_CLAUSE_RE.is_match(trimmed)
}

fn parse_sigma_yaml(input: &str) -> Result<Vec<VendorRule>, PullError> {
    use serde::Deserialize as _;
    if contains_yaml_anchor_or_alias(input) {
        return Err(PullError::ParseError(
            "Sigma YAML anchors and aliases (`&`/`*`) are rejected for security".into(),
        ));
    }
    let mut rules = Vec::new();
    for (idx, doc) in serde_yaml::Deserializer::from_str(input).enumerate() {
        if rules.len() >= MAX_PULL_RULES {
            break;
        }
        let value = Value::deserialize(doc)
            .map_err(|e| PullError::ParseError(format!("invalid Sigma YAML document #{}: {e}", idx + 1)))?;
        if value.is_null() {
            continue;
        }
        if !value.is_object() {
            return Err(PullError::ParseError(
                "Invalid Sigma YAML: each rule must be a YAML mapping with `title` and `detection` fields".into(),
            ));
        }
        let Some(title) = value
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
        else {
            return Err(PullError::ParseError(
                "Invalid Sigma YAML: each rule must be a YAML mapping with `title` and `detection` fields".into(),
            ));
        };
        let has_valid_detection = value
            .get("detection")
            .and_then(Value::as_object)
            .is_some_and(|map| !map.is_empty());
        if !has_valid_detection {
            return Err(PullError::ParseError(
                "Invalid Sigma YAML: each rule must be a YAML mapping with `title` and `detection` fields".into(),
            ));
        }
        let id = value
            .get("id")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| format!("sigma_{}", idx + 1));
        let tags: Vec<String> = value
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
            .unwrap_or_default();
        let mut raw_tactics = Vec::new();
        let mut raw_techniques = Vec::new();
        for tag in &tags {
            let lower = tag.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix("attack.") {
                if let Some(tech) = crate::canonicalize_mitre_technique(rest) {
                    raw_techniques.push(tech);
                } else if let Some(tac) = crate::canonicalize_mitre_tactic(rest) {
                    raw_tactics.push(tac);
                }
            }
        }
        let (tactics, techniques) = crate::normalize_mitre_mappings(&raw_tactics, &raw_techniques);
        let raw_yaml = serde_yaml::to_string(&value).unwrap_or_else(|_| input.to_string());
        rules.push(VendorRule {
            vendor: VendorKind::Sigma,
            format: RuleFormat::SigmaYaml,
            vendor_rule_id: id,
            name: title,
            description: value.get("description").and_then(Value::as_str).map(String::from),
            severity: value.get("level").and_then(Value::as_str).map(String::from),
            enabled: value
                .get("status")
                .and_then(Value::as_str)
                .is_none_or(|s| !s.eq_ignore_ascii_case("deprecated")),
            raw_rule: raw_yaml,
            metadata: json!({
                "logsource": value.get("logsource"),
                "detection": value.get("detection"),
                "falsepositives": value.get("falsepositives"),
                "references": value.get("references"),
            }),
            mitre_tactics: tactics,
            mitre_techniques: techniques,
            tags,
        });
    }
    Ok(rules)
}

fn parse_spl_paste(input: &str, default_name: Option<&str>) -> Result<Vec<VendorRule>, PullError> {
    // Support Splunk savedsearches.conf stanzas (`[Rule Name]\nsearch = ...`) or raw SPL blocks.
    if input.lines().any(|l| l.trim().starts_with('[') && l.trim().ends_with(']'))
        && input.to_ascii_lowercase().contains("search")
    {
        let mut out = Vec::new();
        let mut cur_name: Option<String> = None;
        let mut cur_search = String::new();
        let mut cur_desc: Option<String> = None;
        let flush = |out: &mut Vec<VendorRule>,
                     name: &mut Option<String>,
                     search: &mut String,
                     desc: &mut Option<String>|
         -> Result<(), PullError> {
            if let (Some(n), false) = (name.take(), search.trim().is_empty()) {
                let s = search.trim().to_string();
                if !is_plausible_spl(&s) {
                    return Err(PullError::ParseError(format!(
                        "Invalid Splunk SPL in stanza `{n}`: expected a search predicate (field=value) or SPL pipe command"
                    )));
                }
                let id = format!("spl_{}", out.len() + 1);
                out.push(VendorRule {
                    vendor: VendorKind::Splunk,
                    format: RuleFormat::Spl,
                    vendor_rule_id: id,
                    name: n,
                    description: desc.take(),
                    severity: None,
                    enabled: true,
                    raw_rule: s,
                    metadata: json!({}),
                    mitre_tactics: Vec::new(),
                    mitre_techniques: Vec::new(),
                    tags: vec!["splunk".into()],
                });
            }
            search.clear();
            *desc = None;
            Ok(())
        };
        for line in input.lines() {
            let t = line.trim();
            if t.starts_with('[') && t.ends_with(']') && t.len() > 2 {
                flush(&mut out, &mut cur_name, &mut cur_search, &mut cur_desc)?;
                cur_name = Some(t[1..t.len() - 1].trim().to_string());
            } else if let Some((k, v)) = t.split_once('=') {
                match k.trim().to_ascii_lowercase().as_str() {
                    "search" => cur_search = v.trim().to_string(),
                    "description" => cur_desc = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }
        flush(&mut out, &mut cur_name, &mut cur_search, &mut cur_desc)?;
        if !out.is_empty() {
            return Ok(out);
        }
    }

    let chunks = split_rule_documents(input);
    let mut rules = Vec::with_capacity(chunks.len());
    for (i, raw) in chunks.into_iter().enumerate() {
        if !is_plausible_spl(&raw) {
            return Err(PullError::ParseError(
                "Invalid Splunk SPL: expected a search predicate (e.g. `index=... field=value`), pipe command (`| stats`, `| tstats`), or savedsearches.conf stanza".into(),
            ));
        }
        rules.push(VendorRule {
            vendor: VendorKind::Splunk,
            format: RuleFormat::Spl,
            vendor_rule_id: format!("spl_paste_{}", i + 1),
            name: default_name
                .map(|n| if i == 0 { n.to_string() } else { format!("{n} #{}", i + 1) })
                .unwrap_or_else(|| format!("Splunk SPL Rule #{}", i + 1)),
            description: None,
            severity: None,
            enabled: true,
            mitre_techniques: extract_mitre_techniques_from_text(&raw),
            raw_rule: raw,
            metadata: json!({}),
            mitre_tactics: Vec::new(),
            tags: vec!["splunk".into()],
        });
    }
    Ok(rules)
}

fn parse_kql_paste(input: &str, default_name: Option<&str>) -> Result<Vec<VendorRule>, PullError> {
    // Allow pasting Sentinel ARM alertRules JSON OR raw KQL query blocks.
    if input.starts_with('{') || input.starts_with('[') {
        let v: Value = serde_json::from_str(input)
            .map_err(|e| PullError::ParseError(format!("invalid Microsoft Sentinel rule JSON: {e}")))?;
        let items = if let Some(arr) = v.get("value").and_then(Value::as_array) {
            arr.clone()
        } else if let Some(arr) = v.as_array() {
            arr.clone()
        } else {
            vec![v]
        };
        let mut out = Vec::new();
        for (idx, item) in items.into_iter().enumerate() {
            let props = item.get("properties").unwrap_or(&item);
            let query = props
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            if query.is_empty() {
                continue;
            }
            let name = props
                .get("displayName")
                .or_else(|| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("Sentinel KQL Rule")
                .to_string();
            out.push(VendorRule {
                vendor: VendorKind::Sentinel,
                format: RuleFormat::Kql,
                vendor_rule_id: item
                    .get("name")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_else(|| format!("sentinel_{}", idx + 1)),
                name,
                description: props.get("description").and_then(Value::as_str).map(String::from),
                severity: props.get("severity").and_then(Value::as_str).map(String::from),
                enabled: props.get("enabled").and_then(Value::as_bool).unwrap_or(true),
                raw_rule: query,
                metadata: props.clone(),
                mitre_tactics: props
                    .get("tactics")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
                mitre_techniques: props
                    .get("techniques")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                    .unwrap_or_default(),
                tags: vec!["sentinel".into()],
            });
        }
        if out.is_empty() {
            return Err(PullError::ParseError(
                "Invalid Microsoft Sentinel JSON: expected alertRules objects with a non-empty `query` field".into(),
            ));
        }
        return Ok(out);
    }

    let chunks = split_rule_documents(input);
    let mut rules = Vec::with_capacity(chunks.len());
    for (i, raw) in chunks.into_iter().enumerate() {
        if !is_plausible_kql(&raw) {
            return Err(PullError::ParseError(
                "Invalid KQL rule: expected a KQL query with pipe operators (e.g. `SecurityEvent | where ...`) or Sentinel ARM JSON".into(),
            ));
        }
        rules.push(VendorRule {
            vendor: VendorKind::Sentinel,
            format: RuleFormat::Kql,
            vendor_rule_id: format!("kql_paste_{}", i + 1),
            name: default_name
                .map(|n| if i == 0 { n.to_string() } else { format!("{n} #{}", i + 1) })
                .unwrap_or_else(|| format!("Sentinel KQL Rule #{}", i + 1)),
            description: None,
            severity: None,
            enabled: true,
            mitre_techniques: extract_mitre_techniques_from_text(&raw),
            raw_rule: raw,
            metadata: json!({}),
            mitre_tactics: Vec::new(),
            tags: vec!["sentinel".into()],
        });
    }
    Ok(rules)
}

fn parse_yaral_paste(input: &str, _default_name: Option<&str>) -> Result<Vec<VendorRule>, PullError> {
    static RULE_START_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?m)^\s*rule\s+([A-Za-z0-9_]+)\s*\{").expect("static yaral regex"));
    static EVENTS_SECTION_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bevents\s*:").expect("static yaral events regex"));
    static CONDITION_SECTION_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)\bcondition\s*:").expect("static yaral condition regex"));
    static DESC_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"description\s*=\s*"([^"]+)""#).expect("static desc regex"));
    static SEV_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"severity\s*=\s*"([^"]+)""#).expect("static sev regex"));

    let starts: Vec<(usize, String)> = RULE_START_RE
        .captures_iter(input)
        .filter_map(|c| Some((c.get(0)?.start(), c.get(1)?.as_str().to_string())))
        .collect();

    if starts.is_empty() {
        return Err(PullError::ParseError(
            "Invalid YARA-L 2.0 rule: expected `rule <name> { ... events: ... condition: ... }`".into(),
        ));
    }

    let mut out = Vec::new();
    for (idx, (start, name)) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).map(|(s, _)| *s).unwrap_or(input.len());
        let body = input[*start..end].trim();
        if !body.contains('}')
            || !EVENTS_SECTION_RE.is_match(body)
            || !CONDITION_SECTION_RE.is_match(body)
        {
            return Err(PullError::ParseError(format!(
                "Invalid YARA-L 2.0 rule `{name}`: each rule must contain `events:` and `condition:` blocks inside `{{ ... }}`"
            )));
        }
        let description = DESC_RE.captures(body).and_then(|c| c.get(1)).map(|m| m.as_str().to_string());
        let severity = SEV_RE.captures(body).and_then(|c| c.get(1)).map(|m| m.as_str().to_string());
        out.push(VendorRule {
            vendor: VendorKind::Chronicle,
            format: RuleFormat::Yaral,
            vendor_rule_id: name.clone(),
            name: name.clone(),
            description,
            severity,
            enabled: true,
            raw_rule: body.to_string(),
            metadata: json!({}),
            mitre_tactics: Vec::new(),
            mitre_techniques: extract_mitre_techniques_from_text(body),
            tags: vec!["chronicle".into(), "yara-l".into()],
        });
    }
    Ok(out)
}

fn parse_elastic_paste(input: &str) -> Result<Vec<VendorRule>, PullError> {
    // Support JSON object (`_find` response or single rule), JSON array, or NDJSON (`_export`).
    if let Ok(val) = serde_json::from_str::<Value>(input) {
        let items = if let Some(arr) = val.get("data").and_then(Value::as_array) {
            arr.clone()
        } else if let Some(arr) = val.as_array() {
            arr.clone()
        } else {
            vec![val]
        };
        return Ok(items
            .iter()
            .filter(|v| v.is_object() && (v.get("name").is_some() || v.get("query").is_some()))
            .map(elastic_json_to_vendor_rule)
            .collect());
    }
    let mut rules = Vec::new();
    for line in input.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(t)
            .map_err(|e| PullError::ParseError(format!("invalid Elastic NDJSON line: {e}")))?;
        if val.get("exported_count").is_some() && val.get("name").is_none() {
            continue;
        }
        if !val.is_object() || (val.get("name").is_none() && val.get("query").is_none()) {
            return Err(PullError::ParseError(
                "Invalid Elastic Security JSON: expected rule objects with `name` or `query`".into(),
            ));
        }
        rules.push(elastic_json_to_vendor_rule(&val));
    }
    Ok(rules)
}

fn parse_wazuh_xml(input: &str) -> Result<Vec<VendorRule>, PullError> {
    // Also accept Wazuh JSON output if pasted directly.
    if input.starts_with('{') || input.starts_with('[') {
        let val: Value = serde_json::from_str(input)
            .map_err(|e| PullError::ParseError(format!("invalid Wazuh rule JSON: {e}")))?;
        let items = val
            .pointer("/data/affected_items")
            .and_then(Value::as_array)
            .cloned()
            .or_else(|| val.as_array().cloned())
            .unwrap_or_else(|| vec![val]);
        let mut out = Vec::new();
        for item in items {
            if !item.is_object()
                || (item.get("id").is_none() && item.get("description").is_none())
            {
                continue;
            }
            let id = item
                .get("id")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_else(|| "wazuh".into());
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Wazuh Rule")
                .to_string();
            let level = item.get("level").and_then(Value::as_u64).unwrap_or(5);
            out.push(VendorRule {
                vendor: VendorKind::Wazuh,
                format: RuleFormat::WazuhXml,
                vendor_rule_id: id.clone(),
                name: format!("Wazuh {id}: {desc}"),
                description: Some(desc),
                severity: Some(wazuh_level_to_severity(level).into()),
                enabled: true,
                raw_rule: serde_json::to_string_pretty(&item).unwrap_or_default(),
                metadata: item,
                mitre_tactics: Vec::new(),
                mitre_techniques: Vec::new(),
                tags: vec!["wazuh".into()],
            });
        }
        if out.is_empty() {
            return Err(PullError::ParseError(
                "Invalid Wazuh JSON: expected rule object(s) with `id` or `description`".into(),
            ));
        }
        return Ok(out);
    }

    static RULE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?s)<rule\s+([^>]+)>(.*?)</rule>"#).expect("static wazuh rule regex"));
    static ID_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"id\s*=\s*"(\d+)""#).expect("static id regex"));
    static LEVEL_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"level\s*=\s*"(\d+)""#).expect("static level regex"));
    static FREQ_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"frequency\s*=\s*"(\d+)""#).expect("static freq regex"));
    static TIMEFRAME_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"timeframe\s*=\s*"(\d+)""#).expect("static tf regex"));
    static DESC_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)<description>(.*?)</description>").expect("static desc regex"));
    static MATCH_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)<match[^>]*>(.*?)</match>").expect("static match regex"));
    static REGEX_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)<regex[^>]*>(.*?)</regex>").expect("static regex tag"));
    static FIELD_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?s)<field\s+([^>]+)>(.*?)</field>"#).expect("static field tag"));
    static FIELD_NAME_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)name\s*=\s*"([^"]+)""#).expect("static field name"));
    static FIELD_NEG_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)negate\s*=\s*"yes""#).expect("static field negate"));
    static IF_SID_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)<if_sid>(.*?)</if_sid>").expect("static if_sid"));
    static MITRE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?s)<id>(T\d{4}(?:\.\d{3})?)</id>").expect("static mitre"));

    let mut rules = Vec::new();
    for cap in RULE_RE.captures_iter(input) {
        let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let body = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let full = cap.get(0).map(|m| m.as_str()).unwrap_or("");

        let id = ID_RE
            .captures(attrs)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| format!("wazuh_{}", rules.len() + 1));
        let level: u64 = LEVEL_RE
            .captures(attrs)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(5);
        let frequency: Option<u64> = FREQ_RE
            .captures(attrs)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse().ok());
        let timeframe: Option<u64> = TIMEFRAME_RE
            .captures(attrs)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse().ok());
        let description = DESC_RE
            .captures(body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
            .unwrap_or_else(|| format!("Wazuh Rule {id}"));
        let matches: Vec<String> = MATCH_RE
            .captures_iter(body)
            .filter_map(|c| c.get(1).map(|m| m.as_str().trim().to_string()))
            .collect();
        let regexes: Vec<String> = REGEX_RE
            .captures_iter(body)
            .filter_map(|c| c.get(1).map(|m| m.as_str().trim().to_string()))
            .collect();
        let fields: Vec<Value> = FIELD_RE
            .captures_iter(body)
            .filter_map(|c| {
                let f_attrs = c.get(1)?.as_str();
                let name = FIELD_NAME_RE.captures(f_attrs)?.get(1)?.as_str().trim();
                let negate = FIELD_NEG_RE.is_match(f_attrs);
                Some(json!({
                    "name": name,
                    "pattern": c.get(2)?.as_str().trim(),
                    "negate": negate,
                }))
            })
            .collect();
        let if_sid = IF_SID_RE
            .captures(body)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string());
        let mut techniques: Vec<String> = MITRE_RE
            .captures_iter(body)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();
        if techniques.is_empty() {
            techniques = extract_mitre_techniques_from_text(full);
        }

        rules.push(VendorRule {
            vendor: VendorKind::Wazuh,
            format: RuleFormat::WazuhXml,
            vendor_rule_id: id.clone(),
            name: format!("Wazuh {id}: {description}"),
            description: Some(description),
            severity: Some(wazuh_level_to_severity(level).into()),
            enabled: true,
            raw_rule: full.trim().to_string(),
            metadata: json!({
                "level": level,
                "frequency": frequency,
                "timeframe": timeframe,
                "if_sid": if_sid,
                "same_source_ip": body.contains("<same_source_ip"),
                "matches": matches,
                "regexes": regexes,
                "fields": fields,
            }),
            mitre_tactics: Vec::new(),
            mitre_techniques: techniques,
            tags: vec!["wazuh".into(), "xml".into()],
        });
    }

    Ok(rules)
}

fn parse_datadog_paste(input: &str) -> Result<Vec<VendorRule>, PullError> {
    let val: Value = serde_json::from_str(input)
        .map_err(|e| PullError::ParseError(format!("invalid Datadog rule JSON: {e}")))?;
    let items = if let Some(arr) = val.get("data").and_then(Value::as_array) {
        arr.clone()
    } else if let Some(arr) = val.as_array() {
        arr.clone()
    } else {
        vec![val]
    };
    let valid: Vec<VendorRule> = items
        .iter()
        .filter(|v| {
            v.is_object()
                && (v.get("attributes").is_some()
                    || v.get("queries").is_some()
                    || v.get("name").is_some())
        })
        .map(datadog_json_to_vendor_rule)
        .collect();
    if valid.is_empty() {
        return Err(PullError::ParseError(
            "Invalid Datadog rule JSON: expected rule object(s) with `name`, `queries`, or `attributes`".into(),
        ));
    }
    Ok(valid)
}

fn parse_sumo_paste(input: &str) -> Result<Vec<VendorRule>, PullError> {
    let val: Value = serde_json::from_str(input)
        .map_err(|e| PullError::ParseError(format!("invalid Sumo Logic rule JSON: {e}")))?;
    let items = val
        .pointer("/data/objects")
        .or_else(|| val.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .or_else(|| val.as_array().cloned())
        .unwrap_or_else(|| vec![val]);
    let valid: Vec<VendorRule> = items
        .iter()
        .filter(|v| {
            v.is_object()
                && (v.get("expression").is_some()
                    || v.get("name").is_some()
                    || v.get("ruleType").is_some())
        })
        .map(sumo_json_to_vendor_rule)
        .collect();
    if valid.is_empty() {
        return Err(PullError::ParseError(
            "Invalid Sumo Logic rule JSON: expected CSE rule object(s) with `name`, `expression`, or `ruleType`".into(),
        ));
    }
    Ok(valid)
}

fn parse_qradar_aql_paste(input: &str, default_name: Option<&str>) -> Result<Vec<VendorRule>, PullError> {
    let chunks = split_rule_documents(input);
    let mut rules = Vec::with_capacity(chunks.len());
    for (i, raw) in chunks.into_iter().enumerate() {
        if !is_plausible_qradar_aql(&raw) {
            return Err(PullError::ParseError(
                "Invalid QRadar AQL: expected a `SELECT ... FROM events WHERE ...` query or QRadar rule predicate".into(),
            ));
        }
        rules.push(VendorRule {
            vendor: VendorKind::Qradar,
            format: RuleFormat::QradarAql,
            vendor_rule_id: format!("qradar_aql_{}", i + 1),
            name: default_name
                .map(|n| if i == 0 { n.to_string() } else { format!("{n} #{}", i + 1) })
                .unwrap_or_else(|| format!("QRadar AQL Rule #{}", i + 1)),
            description: None,
            severity: None,
            enabled: true,
            mitre_techniques: extract_mitre_techniques_from_text(&raw),
            raw_rule: raw,
            metadata: json!({}),
            mitre_tactics: Vec::new(),
            tags: vec!["qradar".into(), "aql".into()],
        });
    }
    Ok(rules)
}

fn extract_mitre_techniques_from_text(text: &str) -> Vec<String> {
    static MITRE_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(T\d{4}(?:\.\d{3})?)\b").expect("static mitre regex"));
    let mut seen = std::collections::BTreeSet::new();
    for cap in MITRE_RE.captures_iter(text) {
        if let Some(m) = cap.get(1) {
            seen.insert(m.as_str().to_string());
        }
    }
    seen.into_iter().collect()
}

#[cfg(test)]
mod address_permission_tests {
    use super::*;

    /// NAN-6317: which addresses an admin and everyone else may pull from. The same check runs on
    /// literal addresses and on every address a name resolves to.
    #[test]
    fn only_an_admin_reaches_private_addresses() {
        let server = PullNetworkPolicy::production_with_private_networks();
        let allowed = |policy: &PullNetworkPolicy, vendor: VendorKind, ip: &str| {
            policy.ssrf_validator_for(vendor).validate_ip_address(ip.parse().unwrap()).is_ok()
        };
        let others = server.clone().public_addresses_only();
        for vendor in [VendorKind::Splunk, VendorKind::Elastic, VendorKind::Wazuh, VendorKind::Qradar] {
            for public in ["8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8"] {
                assert!(allowed(&server, vendor, public) && allowed(&others, vendor, public), "{public}");
            }
            for private in ["10.0.0.5", "172.16.4.20", "192.168.1.50", "::ffff:10.0.0.5", "fd12::1"] {
                assert!(allowed(&server, vendor, private), "admin, as in v2.7.6: {private}");
                assert!(is_rfc1918_or_ula(private.parse().unwrap()), "audited as private: {private}");
                assert!(!allowed(&others, vendor, private), "{private}");
            }
            // Refused for an admin too, as before.
            for never in ["127.0.0.1", "::1", "169.254.1.1", "fe80::1", "169.254.169.254", "100.64.0.1"] {
                assert!(!allowed(&server, vendor, never) && !allowed(&others, vendor, never), "{never}");
            }
        }
    }

    #[test]
    fn the_refusal_does_not_tell_what_a_name_resolves_to() {
        let server = PullNetworkPolicy::production_with_private_networks();
        let ip: IpAddr = "10.0.0.5".parse().unwrap();
        let refused = || {
            [
                SsrfError::DnsResolutionFailed("siem.corp".into(), "no such host 10.0.0.5".into()),
                SsrfError::PrivateIpBlocked(ip),
                SsrfError::LocalhostBlocked,
                SsrfError::LinkLocalBlocked(ip),
                SsrfError::MetadataEndpointBlocked("10.0.0.5".into()),
            ]
        };
        for err in refused() {
            let shown = map_ssrf_error(err, &server.clone().public_addresses_only(), VendorKind::Splunk);
            assert!(matches!(shown, PullError::AddressRefused { admin_can_pull: true, .. }), "{shown:?}");
            assert_eq!(shown.to_string(), ADDRESS_NEEDS_ADMIN);
        }
        // An admin keeps the exact DNS error.
        let dns = SsrfError::DnsResolutionFailed("siem.corp".into(), "no such host".into());
        let exact = dns.to_string();
        match map_ssrf_error(dns, &server, VendorKind::Splunk) {
            PullError::NameNotResolved(message) => assert_eq!(message, exact),
            other => panic!("{other:?}"),
        }
        // An admin could not pull there either, so the message does not send anyone to one.
        for (policy, vendor) in [
            (PullNetworkPolicy::hosted_enclave(), VendorKind::Splunk),
            (PullNetworkPolicy::production_strict(), VendorKind::Splunk),
            (server.clone(), VendorKind::Datadog),
        ] {
            for err in refused() {
                let shown = map_ssrf_error(err, &policy.clone().public_addresses_only(), vendor);
                assert!(matches!(shown, PullError::AddressRefused { admin_can_pull: false, .. }), "{shown:?}");
                assert_eq!(shown.to_string(), ADDRESS_NOT_ALLOWED);
            }
        }
    }
}
