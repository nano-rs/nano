// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP fetcher for inputlookup with SSRF protection, caching, and rate limiting
//!
//! This module provides a secure HTTP client that:
//! - Validates URLs against SSRF attacks
//! - Caches responses with configurable TTL
//! - Applies rate limiting per user
//! - Follows redirects safely

use std::net::SocketAddr;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use url::Url;
use governor::{
    clock::DefaultClock,
    state::{InMemoryState, NotKeyed},
    Quota, RateLimiter,
};
use reqwest::{redirect::Policy, Client, Response};
use thiserror::Error;
use tracing::{debug, warn};

use super::allowlist::{self, DeploymentAllowlist, FetchOutcome};
use super::ssrf::{SsrfConfig, SsrfError, SsrfValidator};
use super::types::InputLookupConfig;

/// Errors that can occur during URL fetching
#[derive(Debug, Error)]
pub enum FetchError {
    #[error("SSRF validation failed: {0}")]
    SsrfValidation(#[from] SsrfError),

    #[error("HTTP request failed: {0}")]
    HttpError(#[from] reqwest::Error),

    #[error("Rate limit exceeded. Please wait before making more requests")]
    RateLimitExceeded,

    #[error(
        "outbound lookup to host '{host}' is not permitted: it is not in the lookup URL \
         allowlist. An administrator can add it in Settings > Lookup URLs ({path})",
        path = allowlist::SETTINGS_PATH
    )]
    DomainNotAllowed { host: String },

    #[error(
        "outbound lookups are unavailable: the lookup URL allowlist has not been read from \
         the database yet. Retry shortly"
    )]
    AllowlistUnavailable,

    #[error("Response too large: {size} bytes exceeds limit of {limit} bytes")]
    ResponseTooLarge { size: usize, limit: usize },

    #[error("HTTP error {status}: {message}")]
    HttpStatus { status: u16, message: String },

    #[error("Request timeout after {timeout_secs} seconds")]
    Timeout { timeout_secs: u32 },

    #[error("Failed to read response body: {0}")]
    BodyReadError(String),

    #[error("Outbound URL lookups are disabled in air-gapped mode (AIRGAP_MODE=true)")]
    AirGapDisabled,
}

/// Cached response entry
struct CacheEntry {
    /// The response body
    body: Arc<str>,
    /// When this entry was created
    created_at: Instant,
    /// TTL for this entry
    ttl: Duration,
}

impl CacheEntry {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed() > self.ttl
    }
}

/// Most responses the cache holds.
const MAX_CACHE_ENTRIES: usize = 256;
/// Most text (URLs plus bodies) the cache holds.
const MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// URL -> response, bounded by entry count and by total size. Every new URL a
/// caller asks for adds an entry, so without a bound the cache grows for as
/// long as the process lives.
#[derive(Default)]
struct ResponseCache {
    entries: HashMap<String, CacheEntry>,
    bytes: usize,
}

impl ResponseCache {
    fn remove(&mut self, url: &str) {
        if let Some((url, entry)) = self.entries.remove_entry(url) {
            self.bytes = self.bytes.saturating_sub(url.len() + entry.body.len());
        }
    }

    fn drop_expired(&mut self) {
        self.entries.retain(|_, entry| !entry.is_expired());
        self.bytes = self.entries.iter().map(|(url, e)| url.len() + e.body.len()).sum();
    }

    /// Store `entry`, dropping expired entries first and then the oldest ones
    /// to make room. A response too big for the whole cache is not kept.
    fn insert(&mut self, url: &str, entry: CacheEntry) {
        self.remove(url);
        let size = url.len() + entry.body.len();
        if size > MAX_CACHE_BYTES {
            return;
        }
        let full = |c: &Self| c.entries.len() >= MAX_CACHE_ENTRIES || c.bytes + size > MAX_CACHE_BYTES;
        if full(self) {
            self.drop_expired();
        }
        while full(self) {
            let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.created_at)
                .map(|(url, _)| url.clone())
            else {
                break;
            };
            self.remove(&oldest);
        }
        self.bytes += size;
        self.entries.insert(url.to_string(), entry);
    }
}

/// HTTP fetcher with SSRF protection, caching, and rate limiting
pub struct UrlFetcher {
    /// HTTP client
    client: Client,
    /// SSRF validator
    validator: SsrfValidator,
    /// Response cache (URL -> cached response)
    cache: Arc<Mutex<ResponseCache>>,
    /// Rate limiter (requests per minute)
    rate_limiter: Arc<RateLimiter<NotKeyed, InMemoryState, DefaultClock>>,
    /// Configuration
    config: InputLookupConfig,
    /// Where the host allowlist comes from.
    host_policy: HostPolicy,
}

/// Where a fetcher's host allowlist comes from.
#[derive(Debug, Clone)]
enum HostPolicy {
    /// A fixed list (`InputLookupConfig::allowed_domains`).
    Static(Vec<String>),
    /// The deployment list merged with the admin list from Settings, read
    /// process-wide ([`allowlist`]).
    Managed(DeploymentAllowlist),
}

impl UrlFetcher {
    /// Create a new URL fetcher with the given configuration
    /// Base reqwest client config shared by the default client and the
    /// per-request IP-pinned clients (NAN-2011), so the two can never drift.
    fn base_client_builder(config: &InputLookupConfig) -> reqwest::ClientBuilder {
        Client::builder()
            .user_agent(&config.user_agent)
            // We handle redirects manually to validate each redirect target.
            .redirect(Policy::none())
            .timeout(Duration::from_secs(config.default_timeout_secs as u64))
            .connect_timeout(Duration::from_secs(10))
            // Never through an env proxy: it re-resolves the host and would
            // undo the SSRF pin below (DNS rebind to an internal address).
            .no_proxy()
    }

    pub fn new(config: InputLookupConfig) -> Self {
        // Build HTTP client with custom redirect policy
        let client = Self::base_client_builder(&config)
            .build()
            .expect("Failed to build HTTP client");

        // Create SSRF validator
        let ssrf_config = SsrfConfig {
            allow_http: config.allow_http,
            blocked_domains: config.blocked_domains.clone(),
            max_redirects: 5,
            ..Default::default()
        };
        let validator = SsrfValidator::new(ssrf_config);

        // Create rate limiter
        let quota = Quota::per_minute(
            std::num::NonZeroU32::new(config.rate_limit_per_minute)
                .unwrap_or(std::num::NonZeroU32::new(60).unwrap()),
        );
        let rate_limiter = Arc::new(RateLimiter::direct(quota));

        // Create cache
        let cache = Arc::new(Mutex::new(ResponseCache::default()));

        let host_policy = HostPolicy::Static(config.allowed_domains.clone());
        Self {
            client,
            validator,
            cache,
            rate_limiter,
            config,
            host_policy,
        }
    }

    /// Use the managed allowlist (NAN-5443): `deployment` merged with the
    /// admin list from Settings, as last read by this process.
    pub fn with_managed_allowlist(mut self, deployment: DeploymentAllowlist) -> Self {
        self.host_policy = HostPolicy::Managed(deployment);
        self
    }

    /// The host allowlist in force now. Empty = no host restriction.
    fn allowed_domains(&self) -> Result<Vec<String>, FetchError> {
        match &self.host_policy {
            HostPolicy::Static(domains) => Ok(domains.clone()),
            HostPolicy::Managed(deployment) if deployment.locked => Ok(deployment.domains.clone()),
            HostPolicy::Managed(deployment) => allowlist::admin_domains()
                .map(|admin| deployment.effective(&admin))
                .ok_or(FetchError::AllowlistUnavailable),
        }
    }

    /// Enforce the outbound host allowlist (NAN-5436, managed since NAN-5443).
    ///
    /// - the allowlist is empty → no restriction here (unchanged behavior; the
    ///   SSRF guard and `blocked_domains` still apply).
    /// - non-empty → the host must equal an entry or be a subdomain of one,
    ///   case-insensitively, ignoring a trailing root dot.
    ///
    /// Callers run this BEFORE any DNS resolution of the host.
    fn check_domain_allowed(&self, url: &Url) -> Result<(), FetchError> {
        let allowed = self.allowed_domains()?;
        if allowed.is_empty() {
            return Ok(());
        }
        let host = url
            .host_str()
            .ok_or_else(|| FetchError::DomainNotAllowed {
                host: "<missing host>".to_string(),
            })?
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if allowlist::host_allowed(&host, &allowed) {
            Ok(())
        } else {
            Err(FetchError::DomainNotAllowed { host })
        }
    }

    /// Resolve a redirect `Location` against the current hop and apply the
    /// allowlist to the target before anything resolves it.
    /// Whether `url` parses and its host passes the allowlist in force now
    /// (gates the cache read, NAN-5443).
    fn host_allowed_now(&self, url: &str) -> bool {
        Url::parse(url).is_ok_and(|parsed| self.check_domain_allowed(&parsed).is_ok())
    }

    fn redirect_target(&self, base: &Url, location: &str) -> Result<Url, FetchError> {
        let target = base
            .join(location)
            .map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
        self.check_domain_allowed(&target)?;
        Ok(target)
    }

    /// Fetch a URL with SSRF validation, caching, and rate limiting
    ///
    /// # Arguments
    /// * `url` - The URL to fetch
    /// * `timeout_secs` - Optional custom timeout (uses default if None)
    /// * `cache_ttl_secs` - Cache TTL in seconds (0 = no cache)
    pub async fn fetch(
        &self,
        url: &str,
        timeout_secs: Option<u32>,
        cache_ttl_secs: u32,
    ) -> Result<FetchResult, FetchError> {
        self.fetch_with_airgap(
            crate::ai_provider::airgap_mode_enabled(),
            url,
            timeout_secs,
            cache_ttl_secs,
        )
        .await
    }

    async fn fetch_with_airgap(
        &self,
        air_gapped: bool,
        url: &str,
        timeout_secs: Option<u32>,
        cache_ttl_secs: u32,
    ) -> Result<FetchResult, FetchError> {
        // Air-gap transport chokepoint: refuse all outbound URL fetches before
        // cache lookup, DNS resolution, or TCP connect when AIRGAP_MODE=true.
        if air_gapped {
            return Err(FetchError::AirGapDisabled);
        }

        // Check cache first (if caching is enabled). NAN-5443: only for a host
        // the allowlist admits NOW, so a host an administrator removes stops
        // being served from cache at once. A refused host skips the cache and
        // takes the normal path, which rate-limits, refuses and audits it.
        if cache_ttl_secs > 0 && self.host_allowed_now(url) {
            if let Some(cached) = self.get_cached(url) {
                debug!("Cache hit for URL: {}", url);
                return Ok(FetchResult {
                    body: cached,
                    from_cache: true,
                    status_code: None,
                    fetch_duration: None,
                });
            }
        }

        // NAN-5443: every outbound attempt and every allowlist/SSRF refusal is
        // audited with the host only (never the path or query). Cache hits and
        // rate-limited calls are not: nothing leaves the process. Every audited
        // call passed the rate limiter, so audit volume is bounded by it.
        let audit_host = allowlist::audit_host(url).unwrap_or_else(|| "<invalid url>".to_string());

        // Check rate limit
        if self.rate_limiter.check().is_err() {
            // Not audited: nothing left the process, and an enrichment over
            // many keys would write one event per key past the limit.
            warn!("Rate limit exceeded for inputlookup");
            return Err(FetchError::RateLimitExceeded);
        }

        // Perform the fetch. `fetch_with_redirects` SSRF-validates AND IP-pins
        // every hop (NAN-2011), so no separate pre-validation is needed here.
        let start = Instant::now();
        let timeout =
            Duration::from_secs(timeout_secs.unwrap_or(self.config.default_timeout_secs) as u64);

        let response = match self.fetch_with_redirects(url, timeout, 0).await {
            Ok(response) => response,
            Err(error) => {
                let (outcome, refused) = classify_fetch_error(&error);
                allowlist::audit_fetch(&audit_host, outcome, None, refused);
                return Err(error);
            }
        };
        let status = response.status();

        // Check status code
        if !status.is_success() {
            allowlist::audit_fetch(&audit_host, FetchOutcome::HttpError, Some(status.as_u16()), None);
            return Err(FetchError::HttpStatus {
                status: status.as_u16(),
                message: status.canonical_reason().unwrap_or("Unknown").to_string(),
            });
        }

        // Read body with size limit
        let body = match self.read_body_limited(response).await {
            Ok(body) => body,
            Err(error) => {
                allowlist::audit_fetch(&audit_host, FetchOutcome::Failed, Some(status.as_u16()), None);
                return Err(error);
            }
        };
        let fetch_duration = start.elapsed();
        allowlist::audit_fetch(&audit_host, FetchOutcome::Fetched, Some(status.as_u16()), None);

        // Cache the response if caching is enabled
        if cache_ttl_secs > 0 {
            self.set_cached(url, &body, Duration::from_secs(cache_ttl_secs as u64));
        }

        Ok(FetchResult {
            body,
            from_cache: false,
            status_code: Some(status.as_u16()),
            fetch_duration: Some(fetch_duration),
        })
    }

    /// Fetch with redirect handling
    fn fetch_with_redirects<'a>(
        &'a self,
        url: &'a str,
        timeout: Duration,
        redirect_count: u32,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Response, FetchError>> + Send + 'a>,
    > {
        Box::pin(async move {
            if redirect_count > 5 {
                return Err(FetchError::HttpStatus {
                    status: 310,
                    message: "Too many redirects".to_string(),
                });
            }

            // NAN-2011 (F29): SSRF-validate AND resolve the host, then PIN the
            // validated addresses into the client so the connection dials exactly
            // what was checked — closing the DNS-rebinding TOCTOU window between
            // the SSRF check and the connect. `self.client` re-resolved DNS at
            // connect time, so a rebind between validate and dial reached
            // internal addresses. Every redirect hop re-validates and re-pins
            // (this fn recurses per hop).
            // NAN-5436: enforce the host allowlist on every hop BEFORE any DNS
            // resolution. `validate_and_resolve` looks the host up, and a
            // templated host carries field values in the query itself, so the
            // check must not wait for it. The SSRF validator guards only IP
            // classes and blocked domains; this decides which hosts may be
            // contacted at all (see `check_domain_allowed`).
            let parsed = Url::parse(url).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
            self.check_domain_allowed(&parsed)?;
            let (validated, addrs) = self.validator.validate_and_resolve(url).await?;
            let client = self.pinned_client(&validated, &addrs)?;
            let response = client.get(validated.clone()).timeout(timeout).send().await?;

            // Handle redirects (Policy::none, so 3xx surfaces here).
            if response.status().is_redirection() {
                if let Some(location) = response.headers().get("location") {
                    let redirect_url = location.to_str().map_err(|_| FetchError::HttpStatus {
                        status: response.status().as_u16(),
                        message: "Invalid redirect location header".to_string(),
                    })?;

                    // Resolve relative URLs against the validated base, and
                    // allowlist the target before the redirect validator
                    // resolves it.
                    let redirect_url = self.redirect_target(&validated, redirect_url)?;

                    // Stricter redirect policy (blocks IP-literal / non-https
                    // redirects); the recursion below re-validates and re-pins.
                    let validated_redirect = self
                        .validator
                        .validate_redirect(redirect_url.as_str())
                        .await?;

                    debug!("Following redirect to: {}", validated_redirect);
                    return self
                        .fetch_with_redirects(
                            validated_redirect.as_str(),
                            timeout,
                            redirect_count + 1,
                        )
                        .await;
                }
            }

            Ok(response)
        })
    }

    /// Build a reqwest client that dials ONLY the SSRF-validated `addrs` for
    /// `validated`'s host (NAN-2011), so a DNS rebind after validation cannot
    /// redirect the connection to an internal address. For an IP-literal host
    /// `addrs` is empty (it was validated directly) and the shared client is
    /// reused — reqwest dials the literal with no rebinding window.
    fn pinned_client(&self, validated: &Url, addrs: &[SocketAddr]) -> Result<Client, FetchError> {
        let settings = crate::egress_proxy::EgressSettings::current();
        let plain_direct = !settings.required && matches!(settings.destination, Ok(None));
        if addrs.is_empty() && plain_direct {
            return Ok(self.client.clone());
        }
        // Shared pin (NAN-5441): through DESTINATION_EGRESS_PROXY_URL with a
        // pinned-IP CONNECT when set, refused under NANO_EGRESS_PROXY_REQUIRED
        // with no destination proxy, otherwise the pinned addrs directly.
        super::ssrf::pin_resolved_addrs_with(
            Self::base_client_builder(&self.config),
            validated,
            addrs,
            super::ssrf::ProxyPolicy::Direct,
            &settings,
        )?
        .build()
        .map_err(FetchError::HttpError)
    }

    /// Read response body with size limit.
    ///
    /// Streams the body with a running byte count (security review
    /// 2026-11-08): the old `Content-Length` check did nothing for a chunked
    /// response, which was then buffered whole before its size was checked.
    async fn read_body_limited(&self, response: Response) -> Result<String, FetchError> {
        let limit = self.config.max_response_size;
        let bytes = crate::http_body::read_capped(response, limit)
            .await
            .map_err(|e| match e {
                crate::http_body::BodyReadError::TooLarge { limit, observed } => {
                    FetchError::ResponseTooLarge {
                        size: usize::try_from(observed).unwrap_or(usize::MAX),
                        limit,
                    }
                }
                crate::http_body::BodyReadError::Transport(e) => {
                    FetchError::BodyReadError(e.to_string())
                }
            })?;

        String::from_utf8(bytes)
            .map_err(|e| FetchError::BodyReadError(format!("Invalid UTF-8: {}", e)))
    }

    fn cache(&self) -> MutexGuard<'_, ResponseCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Get a cached response if available and not expired
    fn get_cached(&self, url: &str) -> Option<String> {
        let body = self
            .cache()
            .entries
            .get(url)
            .filter(|entry| !entry.is_expired())
            .map(|entry| Arc::clone(&entry.body))?;
        Some(body.to_string())
    }

    /// Set a cached response
    fn set_cached(&self, url: &str, body: &str, ttl: Duration) {
        let entry = CacheEntry { body: body.into(), created_at: Instant::now(), ttl };
        self.cache().insert(url, entry);
    }

    /// Clean up expired cache entries
    pub fn cleanup_cache(&self) {
        self.cache().drop_expired();
    }

    /// Clear all cached entries
    pub fn clear_cache(&self) {
        *self.cache() = ResponseCache::default();
    }

    /// Get cache statistics
    pub fn cache_stats(&self) -> CacheStats {
        let cache = self.cache();
        let total = cache.entries.len();
        let expired = cache.entries.values().filter(|e| e.is_expired()).count();
        CacheStats {
            total_entries: total,
            expired_entries: expired,
            active_entries: total - expired,
        }
    }
}

/// The audit outcome of a failed fetch, plus the refused host when a redirect
/// target (not the first host) was refused.
fn classify_fetch_error(error: &FetchError) -> (FetchOutcome, Option<&str>) {
    match error {
        FetchError::DomainNotAllowed { host } => (FetchOutcome::RefusedAllowlist, Some(host.as_str())),
        FetchError::AllowlistUnavailable => (FetchOutcome::AllowlistUnavailable, None),
        FetchError::SsrfValidation(_) => (FetchOutcome::RefusedSsrf, None),
        FetchError::RateLimitExceeded => (FetchOutcome::RateLimited, None),
        FetchError::Timeout { .. } => (FetchOutcome::Timeout, None),
        FetchError::HttpError(e) if e.is_timeout() => (FetchOutcome::Timeout, None),
        FetchError::HttpStatus { .. } => (FetchOutcome::HttpError, None),
        FetchError::HttpError(_)
        | FetchError::ResponseTooLarge { .. }
        | FetchError::BodyReadError(_)
        | FetchError::AirGapDisabled => (FetchOutcome::Failed, None),
    }
}

/// Result of a URL fetch operation
#[derive(Debug)]
pub struct FetchResult {
    /// The response body as a string
    pub body: String,
    /// Whether the result came from cache
    pub from_cache: bool,
    /// HTTP status code (if not from cache)
    pub status_code: Option<u16>,
    /// Time taken to fetch (if not from cache)
    pub fetch_duration: Option<Duration>,
}

/// Cache statistics
#[derive(Debug, Clone)]
pub struct CacheStats {
    /// Total number of cache entries
    pub total_entries: usize,
    /// Number of expired entries
    pub expired_entries: usize,
    /// Number of active (non-expired) entries
    pub active_entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cache_entry_expiration() {
        let entry = CacheEntry {
            body: "test".into(),
            created_at: Instant::now() - Duration::from_secs(10),
            ttl: Duration::from_secs(5),
        };
        assert!(entry.is_expired());

        let fresh_entry = CacheEntry {
            body: "test".into(),
            created_at: Instant::now(),
            ttl: Duration::from_secs(60),
        };
        assert!(!fresh_entry.is_expired());
    }

    #[tokio::test]
    async fn test_fetcher_rejects_private_ip() {
        let config = InputLookupConfig {
            allow_http: true,
            ..Default::default()
        };
        let fetcher = UrlFetcher::new(config);

        let result = fetcher.fetch("http://192.168.1.1/", None, 0).await;
        assert!(matches!(result, Err(FetchError::SsrfValidation(_))));
    }

    #[tokio::test]
    async fn test_fetcher_rejects_localhost() {
        let config = InputLookupConfig {
            allow_http: true,
            ..Default::default()
        };
        let fetcher = UrlFetcher::new(config);

        let result = fetcher.fetch("http://127.0.0.1/", None, 0).await;
        assert!(matches!(result, Err(FetchError::SsrfValidation(_))));
    }

    /// NAN-2011 (F29): the fetch path now validates AND resolves through
    /// `validate_and_resolve`, so the cloud-metadata endpoint is rejected by
    /// both its IP literal and its hostname before any connect.
    #[tokio::test]
    async fn test_fetcher_rejects_cloud_metadata_ip() {
        let config = InputLookupConfig {
            allow_http: true,
            ..Default::default()
        };
        let fetcher = UrlFetcher::new(config);

        let result = fetcher
            .fetch("http://169.254.169.254/latest/meta-data/", None, 0)
            .await;
        assert!(matches!(result, Err(FetchError::SsrfValidation(_))));
    }

    #[tokio::test]
    async fn test_fetcher_rejects_cloud_metadata_hostname() {
        let config = InputLookupConfig {
            allow_http: true,
            ..Default::default()
        };
        let fetcher = UrlFetcher::new(config);

        // Blocked by hostname (no DNS needed) — a rebind can't even begin.
        let result = fetcher
            .fetch("http://metadata.google.internal/", None, 0)
            .await;
        assert!(matches!(result, Err(FetchError::SsrfValidation(_))));
    }

    /// The IP-literal branch of `pinned_client` reuses the shared client (empty
    /// addrs = nothing to override); a hostname with pinned addrs builds a
    /// dedicated client. Exercises the branch without a live connection.
    #[test]
    fn pinned_client_reuses_shared_client_for_ip_literal() {
        let fetcher = UrlFetcher::new(InputLookupConfig::default());
        let url = Url::parse("https://93.184.216.34/").unwrap();
        // Empty addrs (IP literal) => must not fail building a client.
        assert!(fetcher.pinned_client(&url, &[]).is_ok());
    }

    // --- NAN-5436: outbound host allowlist ---

    fn listed(domains: &[&str]) -> InputLookupConfig {
        InputLookupConfig {
            allowed_domains: domains.iter().map(|d| d.to_string()).collect(),
            ..Default::default()
        }
    }

    fn check(config: InputLookupConfig, url: &str) -> Result<(), FetchError> {
        UrlFetcher::new(config).check_domain_allowed(&Url::parse(url).unwrap())
    }

    fn denied(r: Result<(), FetchError>) -> bool {
        matches!(r, Err(FetchError::DomainNotAllowed { .. }))
    }

    /// Empty list = unchanged behavior: any host passes this check; the SSRF
    /// guard (covered above) remains the only gate.
    #[test]
    fn allowlist_empty_leaves_behavior_unchanged() {
        let config = InputLookupConfig::default();
        assert!(config.allowed_domains.is_empty());
        assert!(check(config.clone(), "https://example.com/x").is_ok());
        assert!(check(config, "https://anything.test/{v}").is_ok());
    }

    #[test]
    fn allowlist_permits_listed_hosts_and_subdomains_only() {
        let config = listed(&["api.ipinfo.io", "Intel.Example.com"]);
        assert!(check(config.clone(), "https://api.ipinfo.io/8.8.8.8/json").is_ok());
        assert!(check(config.clone(), "https://INTEL.EXAMPLE.COM/x").is_ok());
        assert!(check(config.clone(), "https://feeds.intel.example.com/x").is_ok());
        // Trailing root dot names the same host.
        assert!(check(config.clone(), "https://api.ipinfo.io./x").is_ok());
        // Unlisted, suffix confusion, and prefix confusion are denied.
        assert!(denied(check(config.clone(), "https://example.com/x")));
        assert!(denied(check(config.clone(), "https://notintel.example.com/x")));
        assert!(denied(check(config.clone(), "https://evilexample.com/x")));
        assert!(denied(check(config, "https://api.ipinfo.io.other.test/x")));
    }

    /// A templated host carries field values in its DNS query, so a denied host
    /// must be rejected before resolution. `.invalid` never resolves: reaching
    /// DNS would surface an SSRF/DNS error instead of `DomainNotAllowed`.
    #[tokio::test]
    async fn allowlist_rejects_before_dns_resolution() {
        let fetcher = UrlFetcher::new(listed(&["good.example"]));
        let err = fetcher
            .fetch("https://row-value.not-listed.invalid/x", None, 0)
            .await
            .unwrap_err();
        assert!(
            matches!(err, FetchError::DomainNotAllowed { ref host } if host == "row-value.not-listed.invalid"),
            "{err}"
        );
    }

    /// Every redirect target is allowlisted (absolute and relative Location).
    #[test]
    fn allowlist_applies_to_redirect_targets() {
        let fetcher = UrlFetcher::new(listed(&["good.example"]));
        let base = Url::parse("https://good.example/feed").unwrap();
        assert_eq!(
            fetcher.redirect_target(&base, "/v2/feed").unwrap().as_str(),
            "https://good.example/v2/feed"
        );
        assert!(fetcher
            .redirect_target(&base, "https://cdn.good.example/f")
            .is_ok());
        assert!(matches!(
            fetcher.redirect_target(&base, "https://elsewhere.test/f?u=row"),
            Err(FetchError::DomainNotAllowed { ref host }) if host == "elsewhere.test"
        ));
        // Empty list: redirects behave as before (no allowlist restriction).
        let open = UrlFetcher::new(InputLookupConfig::default());
        assert!(open.redirect_target(&base, "https://elsewhere.test/f").is_ok());
    }

    /// NAN-5443: the allowlist gates the cache read, so a host removed from
    /// the list stops being served from cache at once; a listed host still is.
    #[tokio::test]
    async fn allowlist_is_checked_before_the_cache() {
        let fetcher = UrlFetcher::new(listed(&["good.example"]));
        fetcher.set_cached("https://gone.invalid/x", "stale", Duration::from_secs(60));
        fetcher.set_cached("https://good.example/x", "fresh", Duration::from_secs(60));
        let err = fetcher.fetch("https://gone.invalid/x", None, 60).await.unwrap_err();
        assert!(matches!(err, FetchError::DomainNotAllowed { ref host } if host == "gone.invalid"), "{err}");
        let hit = fetcher.fetch("https://good.example/x", None, 60).await.unwrap();
        assert!(hit.from_cache);
        assert_eq!(hit.body, "fresh");
    }

    /// Asking for ever-new URLs must not grow the cache without end.
    #[test]
    fn cache_is_bounded_by_entries_and_by_size() {
        let ttl = Duration::from_secs(3600);
        let fetcher = UrlFetcher::new(InputLookupConfig::default());
        for i in 0..MAX_CACHE_ENTRIES * 3 {
            fetcher.set_cached(&format!("https://a.example/{i}"), "x", ttl);
        }
        assert_eq!(fetcher.cache_stats().total_entries, MAX_CACHE_ENTRIES);
        let newest = format!("https://a.example/{}", MAX_CACHE_ENTRIES * 3 - 1);
        assert_eq!(fetcher.get_cached(&newest).as_deref(), Some("x"), "newest is kept");
        assert!(fetcher.get_cached("https://a.example/0").is_none(), "oldest goes first");

        let body = "y".repeat(MAX_CACHE_BYTES / 4);
        for i in 0..12 {
            fetcher.set_cached(&format!("https://b.example/{i}"), &body, ttl);
        }
        let held: usize = fetcher.cache().entries.iter().map(|(u, e)| u.len() + e.body.len()).sum();
        assert!(held <= MAX_CACHE_BYTES, "{held}");
        assert_eq!(held, fetcher.cache().bytes);
        assert!(fetcher.get_cached("https://b.example/11").is_some());

        // Refreshing one URL does not count twice; a too-big body is skipped.
        fetcher.clear_cache();
        for _ in 0..50 {
            fetcher.set_cached("https://c.example/", "zz", ttl);
        }
        assert_eq!(fetcher.cache().bytes, "https://c.example/zz".len());
        fetcher.set_cached("https://d.example/", &"z".repeat(MAX_CACHE_BYTES), ttl);
        assert!(fetcher.get_cached("https://d.example/").is_none());
        assert!(fetcher.get_cached("https://c.example/").is_some());

        // Expired entries make room before live ones do.
        fetcher.clear_cache();
        fetcher.set_cached("https://live.example/", "keep", ttl);
        for i in 0..MAX_CACHE_ENTRIES - 1 {
            fetcher.set_cached(&format!("https://e.example/{i}"), "x", Duration::ZERO);
        }
        std::thread::sleep(Duration::from_millis(5));
        fetcher.set_cached("https://new.example/", "x", ttl);
        assert_eq!(fetcher.get_cached("https://live.example/").as_deref(), Some("keep"));
        assert_eq!(fetcher.cache_stats().total_entries, 2);
    }

    #[tokio::test]
    async fn airgap_mode_refuses_url_fetch_before_cache_or_network() {
        let fetcher = UrlFetcher::new(listed(&["good.example"]));
        // Even a cached entry must be refused when air-gap mode is active.
        fetcher.set_cached("https://good.example/x", "cached", Duration::from_secs(60));
        let err = fetcher
            .fetch_with_airgap(true, "https://good.example/x", None, 60)
            .await
            .expect_err("airgap must refuse outbound URL fetches");
        assert!(matches!(err, FetchError::AirGapDisabled), "got {err:?}");
    }
}

#[cfg(test)]
#[path = "fetcher_body_cap_tests.rs"]
mod body_cap_tests;
