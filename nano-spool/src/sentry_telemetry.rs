// SPDX-License-Identifier: AGPL-3.0-or-later

//! Self-contained zero-new-crate opt-in Sentry Envelope v7 telemetry for `nano-spool` (NAN-6097).
//!
//! `nano-spool` intentionally does not depend on `nanosiem-core`, so this module
//! provides an identical, zero-new-crate Sentry Envelope v7 reporter using only
//! dependencies already in `nano-spool/Cargo.toml` (`tokio`, `reqwest`,
//! `serde_json`, `regex`, `chrono`, `uuid`, `tracing`, `tracing-subscriber`).
//!
//! Activated **only** when `SENTRY_DSN` is non-empty. When unset or blank,
//! [`init_from_env`] returns `None` immediately with zero overhead (no thread,
//! no HTTP client, no panic hook).

use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::panic::PanicHookInfo;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;
use uuid::Uuid;

/// Environment variable that enables opt-in Sentry Envelope v7 telemetry.
pub const ENV_SENTRY_DSN: &str = "SENTRY_DSN";
/// Secondary environment variable fallback for Sentry DSN.
pub const ENV_NANO_SENTRY_DSN: &str = "NANO_SENTRY_DSN";
/// Environment variable overriding the Sentry `environment` tag.
pub const ENV_SENTRY_ENVIRONMENT: &str = "SENTRY_ENVIRONMENT";
/// Environment variable overriding the Sentry `release` tag.
pub const ENV_SENTRY_RELEASE: &str = "SENTRY_RELEASE";
/// Optional hosted enclave slug attached as a Sentry tag (`enclave_slug`) and `server_name`.
pub const ENV_NANO_ENCLAVE_SLUG: &str = "NANO_ENCLAVE_SLUG";
/// Optional hosted plan tier attached as a Sentry tag (`plan_tier`).
pub const ENV_NANO_PLAN_TIER: &str = "NANO_PLAN_TIER";
/// Optional hosted cell identifier attached as a Sentry tag (`cell_id`).
pub const ENV_NANO_CELL_ID: &str = "NANO_CELL_ID";

/// Default Sentry environment when `SENTRY_ENVIRONMENT` is unset.
pub const DEFAULT_ENVIRONMENT: &str = "development";
/// Storage engine tag attached to every event.
pub const STORAGE_ENGINE_TAG: &str = "nanostore";
/// Sentry SDK identifier sent in `X-Sentry-Auth` and envelope headers.
pub const SENTRY_CLIENT_NAME: &str = "nanosiem/2.0";
/// Bounded channel capacity between callers and the background delivery worker.
pub const QUEUE_CAPACITY: usize = 256;
/// Maximum events sent per minute before rate limiting drops excess traffic.
pub const RATE_LIMIT_PER_MIN: u32 = 30;
/// Window within which duplicate fingerprints are suppressed.
pub const DEDUP_WINDOW_SECS: u64 = 60;
/// Per-request HTTP timeout when POSTing Sentry envelopes.
pub const HTTP_TIMEOUT_SECS: u64 = 3;
/// Hard cap on deduplication map entries to guarantee bounded memory over long soaks.
pub const MAX_DEDUP_ENTRIES: usize = 1024;
/// Replacement marker inserted by the secret scrubber.
pub const REDACTED: &str = "[REDACTED]";

const MAX_MESSAGE_BYTES: usize = 8192;
const MAX_BACKTRACE_LINES: usize = 40;
const MAX_BACKTRACE_BYTES: usize = 4096;
const SHUTDOWN_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);

static GLOBAL_CLIENT: RwLock<Option<Arc<SentryClient>>> = RwLock::new(None);
static PANIC_HOOK_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Errors returned when parsing a Sentry DSN string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsnError {
    Empty,
    InvalidScheme(String),
    MissingAuthority,
    MissingPublicKey,
    MissingHost,
    MissingProjectId,
    InvalidProjectId(String),
    InvalidCharacters,
}

impl fmt::Display for DsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "DSN is empty"),
            Self::InvalidScheme(s) => write!(f, "unsupported DSN scheme: {s:?}"),
            Self::MissingAuthority => write!(f, "DSN missing authority component"),
            Self::MissingPublicKey => write!(f, "DSN missing public key before '@'"),
            Self::MissingHost => write!(f, "DSN missing host"),
            Self::MissingProjectId => write!(f, "DSN missing project id"),
            Self::InvalidProjectId(id) => write!(f, "DSN project id must be numeric, got {id:?}"),
            Self::InvalidCharacters => write!(f, "DSN contains whitespace or control characters"),
        }
    }
}

impl std::error::Error for DsnError {}

/// Parsed Sentry DSN with envelope URL and v7 auth header derivation.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedDsn {
    pub scheme: String,
    pub public_key: String,
    pub secret_key: Option<String>,
    pub host: String,
    pub path_prefix: String,
    pub project_id: String,
}

impl fmt::Debug for ParsedDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedDsn")
            .field("scheme", &self.scheme)
            .field("public_key", &REDACTED)
            .field("has_secret_key", &self.secret_key.is_some())
            .field("host", &self.host)
            .field("path_prefix", &self.path_prefix)
            .field("project_id", &self.project_id)
            .finish()
    }
}

impl ParsedDsn {
    /// Parse a Sentry DSN of the form
    /// `http(s)://<public_key>[:<secret>]@<host>[:port][/<prefix>]/<project_id>`.
    pub fn parse(raw: &str) -> Result<Self, DsnError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DsnError::Empty);
        }
        if trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(DsnError::InvalidCharacters);
        }

        let (scheme_raw, rest) = trimmed
            .split_once("://")
            .ok_or_else(|| DsnError::InvalidScheme(trimmed.to_string()))?;
        let scheme = scheme_raw.to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(DsnError::InvalidScheme(scheme));
        }

        let rest = rest.split(['?', '#']).next().unwrap_or(rest);
        let (authority, path) = rest.split_once('/').ok_or(DsnError::MissingProjectId)?;
        if authority.is_empty() {
            return Err(DsnError::MissingAuthority);
        }

        let (userinfo, host) = authority
            .rsplit_once('@')
            .ok_or(DsnError::MissingPublicKey)?;
        if host.is_empty() {
            return Err(DsnError::MissingHost);
        }

        let (public_key, secret_key) = match userinfo.split_once(':') {
            Some((pk, sk)) if !sk.is_empty() => (pk, Some(sk.to_string())),
            Some((pk, _)) => (pk, None),
            None => (userinfo, None),
        };
        if public_key.is_empty() {
            return Err(DsnError::MissingPublicKey);
        }

        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let (&project_id, prefix_segments) = segments
            .split_last()
            .ok_or(DsnError::MissingProjectId)?;
        if project_id.is_empty() || !project_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DsnError::InvalidProjectId(project_id.to_string()));
        }

        let path_prefix = if prefix_segments.is_empty() {
            String::new()
        } else {
            format!("/{}", prefix_segments.join("/"))
        };

        Ok(Self {
            scheme,
            public_key: public_key.to_string(),
            secret_key,
            host: host.to_string(),
            path_prefix,
            project_id: project_id.to_string(),
        })
    }

    /// Envelope v7 ingestion endpoint (`https://<host>/api/<project_id>/envelope/`).
    pub fn envelope_url(&self) -> String {
        format!(
            "{}://{}{}/api/{}/envelope/",
            self.scheme, self.host, self.path_prefix, self.project_id
        )
    }

    /// Standard `X-Sentry-Auth` v7 header value.
    pub fn auth_header(&self) -> String {
        match &self.secret_key {
            Some(secret) => format!(
                "Sentry sentry_version=7, sentry_client={SENTRY_CLIENT_NAME}, sentry_key={}, sentry_secret={secret}",
                self.public_key
            ),
            None => format!(
                "Sentry sentry_version=7, sentry_client={SENTRY_CLIENT_NAME}, sentry_key={}",
                self.public_key
            ),
        }
    }

    /// Public DSN string (never includes any legacy secret key) for envelope headers.
    pub fn public_dsn(&self) -> String {
        format!(
            "{}://{}@{}{}/{}",
            self.scheme, self.public_key, self.host, self.path_prefix, self.project_id
        )
    }
}

/// Runtime configuration for opt-in Sentry telemetry.
#[derive(Debug, Clone)]
pub struct SentryConfig {
    pub dsn: ParsedDsn,
    pub service: String,
    pub environment: String,
    pub release: String,
    pub hostname: String,
    pub storage_engine: String,
    pub enclave_slug: Option<String>,
    pub plan_tier: Option<String>,
    pub cell_id: Option<String>,
    pub queue_capacity: usize,
    pub rate_limit_per_min: u32,
    pub dedup_window: Duration,
    pub http_timeout: Duration,
}

impl SentryConfig {
    /// Build configuration from an environment lookup function.
    ///
    /// Checks `SENTRY_DSN` first, then `NANO_SENTRY_DSN`. Returns `Ok(None)` when
    /// both are unset or blank.
    pub fn from_lookup(
        service: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, DsnError> {
        let non_empty = |key: &str| {
            lookup(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        let Some(raw_dsn) = non_empty(ENV_SENTRY_DSN).or_else(|| non_empty(ENV_NANO_SENTRY_DSN))
        else {
            return Ok(None);
        };

        let dsn = ParsedDsn::parse(&raw_dsn)?;
        let environment =
            non_empty(ENV_SENTRY_ENVIRONMENT).unwrap_or_else(|| DEFAULT_ENVIRONMENT.to_string());
        let release = non_empty(ENV_SENTRY_RELEASE)
            .unwrap_or_else(|| format!("nano@{}", env!("CARGO_PKG_VERSION")));
        let hostname = resolve_hostname_with(&lookup);
        let enclave_slug = non_empty(ENV_NANO_ENCLAVE_SLUG);
        let plan_tier = non_empty(ENV_NANO_PLAN_TIER);
        let cell_id = non_empty(ENV_NANO_CELL_ID);

        Ok(Some(Self {
            dsn,
            service: service.to_string(),
            environment,
            release,
            hostname,
            storage_engine: STORAGE_ENGINE_TAG.to_string(),
            enclave_slug,
            plan_tier,
            cell_id,
            queue_capacity: QUEUE_CAPACITY,
            rate_limit_per_min: RATE_LIMIT_PER_MIN,
            dedup_window: Duration::from_secs(DEDUP_WINDOW_SECS),
            http_timeout: Duration::from_secs(HTTP_TIMEOUT_SECS),
        }))
    }
}

fn resolve_hostname_with(lookup: &impl Fn(&str) -> Option<String>) -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Some(val) = lookup(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    for path in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Ok(contents) = std::fs::read_to_string(path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

// =============================================================================
// Secret Scrubbing
// =============================================================================

struct ScrubRegexes {
    pem_block: Regex,
    url_userinfo: Regex,
    cookie_header: Regex,
    auth_header: Regex,
    nano_token_header: Regex,
    auth_scheme: Regex,
    nano_prefixed_token: Regex,
    anthropic_key: Regex,
    openai_key: Regex,
    jwt_token: Regex,
    kv_secret: Regex,
    query_secret: Regex,
}

fn scrub_regexes() -> &'static ScrubRegexes {
    static REGEXES: OnceLock<ScrubRegexes> = OnceLock::new();
    REGEXES.get_or_init(|| ScrubRegexes {
        pem_block: Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem regex"),
        url_userinfo: Regex::new(r"([A-Za-z][A-Za-z0-9+.-]{1,20})://([^\s/@\x22'<>]+)@")
            .expect("valid url userinfo regex"),
        cookie_header: Regex::new(r"(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+")
            .expect("valid cookie header regex"),
        auth_header: Regex::new(
            r"(?i)\b(authorization)\s*:\s*(?:(?:bearer|basic|token|splunk|digest|aws4-hmac-sha256)\s+)?[^\s\r\n,;\x22'\}]+",
        )
        .expect("valid authorization header regex"),
        nano_token_header: Regex::new(
            r"(?i)\b(x-nano-ingest-token|x-nano-internal-token|x-api-key)\s*:\s*[^\s\r\n,;\x22'\}]+",
        )
        .expect("valid nano header regex"),
        auth_scheme: Regex::new(r"(?i)\b(bearer|splunk)\s+[A-Za-z0-9._~+/=-]{6,}")
            .expect("valid auth scheme regex"),
        nano_prefixed_token: Regex::new(r"\b(?:nal|nit|nsk|nano)_[A-Za-z0-9._-]{4,}")
            .expect("valid nal/nit/nsk/nano token regex"),
        anthropic_key: Regex::new(r"\bsk-ant-[A-Za-z0-9._-]{6,}")
            .expect("valid anthropic key regex"),
        openai_key: Regex::new(r"\bsk-[A-Za-z0-9._-]{8,}").expect("valid openai key regex"),
        jwt_token: Regex::new(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        )
        .expect("valid jwt regex"),
        kv_secret: Regex::new(
            r#"(?i)\b([a-z0-9_]*(?:secret|secret_key|private_key|password|passwd|token|api_key|apikey|encryption_key|dsn))\s*([=:])\s*(?:"[^"]*"|'[^']*'|[^\s,;'"\]\)}]+)"#,
        )
        .expect("valid kv secret regex"),
        query_secret: Regex::new(
            r"(?i)([?&](?:token|access_token|api_key|apikey|key|secret|password|passwd|auth|sig|signature|cookie)=)[^&\s#\x22'<>]+",
        )
        .expect("valid query secret regex"),
    })
}

/// Exact first-party Rust crate identifiers that share the `nano_` prefix with
/// secret tokens (`nano_*`) and must remain readable in Sentry `logger`/backtraces.
const SAFE_NANO_CRATE_IDENTIFIERS: &[&str] = &[
    "nano_spool",
    "nano_mssp",
    "nano_mssp_control_plane",
    "nano_mssp_ingest_edge",
    "nano_budget",
    "nano_connector",
];

/// Scrub credentials, tokens, headers, and URL userinfo from arbitrary text
/// before it can leave the process in a Sentry envelope.
pub fn scrub_sensitive_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }
    let rx = scrub_regexes();
    let s = rx.pem_block.replace_all(input, REDACTED);
    let s = rx.cookie_header.replace_all(&s, "$1: [REDACTED]");
    let s = rx.auth_header.replace_all(&s, "$1: [REDACTED]");
    let s = rx.kv_secret.replace_all(&s, "$1$2[REDACTED]");
    let s = rx.url_userinfo.replace_all(&s, "$1://[REDACTED]@");
    let s = rx.nano_token_header.replace_all(&s, "$1: [REDACTED]");
    let s = rx.auth_scheme.replace_all(&s, "$1 [REDACTED]");
    let s = rx.anthropic_key.replace_all(&s, REDACTED);
    let s = rx.openai_key.replace_all(&s, REDACTED);
    let s = rx
        .nano_prefixed_token
        .replace_all(&s, |caps: &regex::Captures<'_>| {
            let matched = caps.get(0).map(|m| m.as_str()).unwrap_or("");
            SAFE_NANO_CRATE_IDENTIFIERS
                .iter()
                .copied()
                .find(|&id| id == matched)
                .unwrap_or(REDACTED)
        });
    let s = rx.jwt_token.replace_all(&s, REDACTED);
    let s = rx.query_secret.replace_all(&s, "$1[REDACTED]");
    s.into_owned()
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase();
    matches!(
        normalized.as_str(),
        "authorization"
            | "cookie"
            | "set-cookie"
            | "x-nano-ingest-token"
            | "x-nano-internal-token"
            | "x-api-key"
            | "jwt_secret"
            | "postgres_password"
            | "nanosiem_encryption_key"
            | "nano_cold_tier_sse_c_key"
            | "nano_object_store_sse_c_key"
            | "x-amz-server-side-encryption-customer-key"
            | "sse_c_key"
            | "sentry_dsn"
            | "nano_sentry_dsn"
            | "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "api_secret"
            | "access_token"
            | "refresh_token"
            | "client_secret"
            | "private_key"
            | "secret_key"
            | "database_url"
            | "redis_url"
    ) || normalized.ends_with("_secret")
        || normalized.ends_with("_password")
        || normalized.ends_with("_token")
        || normalized.ends_with("_api_key")
        || normalized.ends_with("_encryption_key")
        || normalized.ends_with("_sse_c_key")
}

/// Recursively scrub every string and sensitive field in a JSON value in place.
pub fn scrub_json_value(value: &mut Value) {
    match value {
        Value::String(s) => {
            let scrubbed = scrub_sensitive_text(s);
            if scrubbed != *s {
                *s = scrubbed;
            }
        }
        Value::Array(items) => {
            for item in items {
                scrub_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if is_sensitive_key(k) {
                    match v {
                        Value::Object(_) | Value::Array(_) => scrub_json_value(v),
                        Value::Null => {}
                        _ => *v = Value::String(REDACTED.to_string()),
                    }
                } else {
                    scrub_json_value(v);
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

// =============================================================================
// Rate Limiter + Fingerprint Deduplication
// =============================================================================

/// Result of evaluating an event against the rate limiter and deduplicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allow,
    Deduplicated,
    RateLimited,
}

/// Token-bucket rate limiter paired with a bounded fingerprint dedup table.
pub struct EventRateLimiter {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
    dedup_window: Duration,
    seen: HashMap<String, Instant>,
}

impl EventRateLimiter {
    pub fn new(rate_limit_per_min: u32, dedup_window: Duration, now: Instant) -> Self {
        let cap = f64::from(rate_limit_per_min.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: cap / 60.0,
            last_refill: now,
            dedup_window,
            seen: HashMap::new(),
        }
    }

    /// Evaluate whether `fingerprint` is permitted at `now`.
    pub fn check_and_record(&mut self, fingerprint: &str, now: Instant) -> RateLimitDecision {
        if let Some(&last_seen) = self.seen.get(fingerprint) {
            if now.saturating_duration_since(last_seen) < self.dedup_window {
                return RateLimitDecision::Deduplicated;
            }
        }

        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }

        if self.tokens < 1.0 {
            return RateLimitDecision::RateLimited;
        }
        self.tokens -= 1.0;

        if self.seen.len() >= MAX_DEDUP_ENTRIES {
            let window = self.dedup_window;
            self.seen
                .retain(|_, ts| now.saturating_duration_since(*ts) < window);
            if self.seen.len() >= MAX_DEDUP_ENTRIES {
                if let Some(oldest_key) = self
                    .seen
                    .iter()
                    .min_by_key(|(_, ts)| *ts)
                    .map(|(k, _)| k.clone())
                {
                    self.seen.remove(&oldest_key);
                }
            }
        }
        self.seen.insert(fingerprint.to_string(), now);
        RateLimitDecision::Allow
    }
}

// =============================================================================
// Event Model & Envelope v7 Serialization
// =============================================================================

/// Severity level emitted in a Sentry event payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLevel {
    Fatal,
    Error,
    Warning,
}

impl EventLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fatal => "fatal",
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

/// Structured event queued for Sentry Envelope v7 delivery.
#[derive(Debug, Clone)]
pub struct SentryEvent {
    pub level: EventLevel,
    pub category: String,
    pub message: String,
    pub fingerprint_key: String,
    pub exception_type: Option<String>,
    pub handled: bool,
    pub tags: BTreeMap<String, String>,
    pub extra: Map<String, Value>,
}

impl SentryEvent {
    pub fn error(
        category: impl Into<String>,
        message: impl Into<String>,
        tags: BTreeMap<String, String>,
    ) -> Self {
        let category = category.into();
        let message = truncate_utf8(&message.into(), MAX_MESSAGE_BYTES);
        let fingerprint_key = normalize_fingerprint_key(&category, &message);
        Self {
            level: EventLevel::Error,
            category,
            message,
            fingerprint_key,
            exception_type: None,
            handled: true,
            tags,
            extra: Map::new(),
        }
    }
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...[truncated]", &input[..end])
}

fn normalize_fingerprint_key(category: &str, message: &str) -> String {
    let first_line = message.lines().next().unwrap_or(message).trim();
    let prefix = truncate_utf8(first_line, 160);
    format!("{category}::{prefix}")
}

/// Build a Sentry Envelope v7 wire payload (`application/x-sentry-envelope`).
pub fn build_envelope_bytes(
    config: &SentryConfig,
    event: &SentryEvent,
    event_id: &str,
    sent_at: DateTime<Utc>,
) -> Vec<u8> {
    let mut tags = Map::new();
    tags.insert("service".into(), Value::String(config.service.clone()));
    tags.insert(
        "environment".into(),
        Value::String(config.environment.clone()),
    );
    tags.insert("release".into(), Value::String(config.release.clone()));
    tags.insert("hostname".into(), Value::String(config.hostname.clone()));
    tags.insert(
        "storage_engine".into(),
        Value::String(config.storage_engine.clone()),
    );
    if config.enclave_slug.is_some() || config.cell_id.is_some() {
        tags.insert("deployment_model".into(), Value::String("hosted".into()));
    }
    if let Some(ref slug) = config.enclave_slug {
        tags.insert("enclave_slug".into(), Value::String(slug.clone()));
    }
    if let Some(ref tier) = config.plan_tier {
        tags.insert("plan_tier".into(), Value::String(tier.clone()));
    }
    if let Some(ref cell) = config.cell_id {
        tags.insert("cell_id".into(), Value::String(cell.clone()));
    }
    for (k, v) in &event.tags {
        tags.insert(k.clone(), Value::String(v.clone()));
    }

    let server_name = config
        .enclave_slug
        .as_deref()
        .map(|slug| format!("enclave-{slug}"))
        .unwrap_or_else(|| config.hostname.clone());

    let mut payload = Map::new();
    payload.insert("event_id".into(), Value::String(event_id.to_string()));
    payload.insert(
        "timestamp".into(),
        Value::from(
            sent_at.timestamp() as f64 + f64::from(sent_at.timestamp_subsec_millis()) / 1000.0,
        ),
    );
    payload.insert("platform".into(), Value::String("rust".into()));
    payload.insert(
        "level".into(),
        Value::String(event.level.as_str().to_string()),
    );
    payload.insert("logger".into(), Value::String(event.category.clone()));
    payload.insert("server_name".into(), Value::String(server_name));
    payload.insert("release".into(), Value::String(config.release.clone()));
    payload.insert(
        "environment".into(),
        Value::String(config.environment.clone()),
    );
    payload.insert(
        "sdk".into(),
        serde_json::json!({ "name": "nanosiem.rust", "version": "2.0" }),
    );
    payload.insert("tags".into(), Value::Object(tags));
    payload.insert(
        "fingerprint".into(),
        serde_json::json!([config.service, event.category, event.fingerprint_key]),
    );
    payload.insert(
        "message".into(),
        serde_json::json!({ "formatted": event.message }),
    );

    if let Some(ref exc_type) = event.exception_type {
        payload.insert(
            "exception".into(),
            serde_json::json!({
                "values": [{
                    "type": exc_type,
                    "value": event.message,
                    "mechanism": {
                        "type": if event.handled { "generic" } else { "panic" },
                        "handled": event.handled
                    }
                }]
            }),
        );
    }

    if !event.extra.is_empty() {
        payload.insert("extra".into(), Value::Object(event.extra.clone()));
    }

    let mut payload_val = Value::Object(payload);
    scrub_json_value(&mut payload_val);

    let payload_bytes = serde_json::to_vec(&payload_val).unwrap_or_else(|_| b"{}".to_vec());

    let env_header = serde_json::json!({
        "event_id": event_id,
        "sent_at": sent_at.to_rfc3339_opts(SecondsFormat::Millis, true),
        "dsn": config.dsn.public_dsn(),
        "sdk": { "name": "nanosiem.rust", "version": "2.0" }
    });
    let item_header = serde_json::json!({
        "type": "event",
        "length": payload_bytes.len(),
        "content_type": "application/json"
    });

    let env_header_str = env_header.to_string();
    let item_header_str = item_header.to_string();

    let mut out =
        Vec::with_capacity(env_header_str.len() + item_header_str.len() + payload_bytes.len() + 3);
    out.extend_from_slice(env_header_str.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(item_header_str.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&payload_bytes);
    out.push(b'\n');
    out
}

// =============================================================================
// Bounded Background Delivery Worker
// =============================================================================

/// Outcome of attempting to enqueue a Sentry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureOutcome {
    Enqueued,
    Disabled,
    Deduplicated,
    RateLimited,
    QueueFull,
}

/// Snapshot of local delivery telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TelemetryStats {
    pub enqueued: u64,
    pub sent_ok: u64,
    pub send_failed: u64,
    pub dropped_dedup: u64,
    pub dropped_rate_limited: u64,
    pub dropped_queue_full: u64,
}

struct AtomicStats {
    enqueued: AtomicU64,
    sent_ok: AtomicU64,
    send_failed: AtomicU64,
    dropped_dedup: AtomicU64,
    dropped_rate_limited: AtomicU64,
    dropped_queue_full: AtomicU64,
}

impl AtomicStats {
    fn new() -> Self {
        Self {
            enqueued: AtomicU64::new(0),
            sent_ok: AtomicU64::new(0),
            send_failed: AtomicU64::new(0),
            dropped_dedup: AtomicU64::new(0),
            dropped_rate_limited: AtomicU64::new(0),
            dropped_queue_full: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> TelemetryStats {
        TelemetryStats {
            enqueued: self.enqueued.load(Ordering::Relaxed),
            sent_ok: self.sent_ok.load(Ordering::Relaxed),
            send_failed: self.send_failed.load(Ordering::Relaxed),
            dropped_dedup: self.dropped_dedup.load(Ordering::Relaxed),
            dropped_rate_limited: self.dropped_rate_limited.load(Ordering::Relaxed),
            dropped_queue_full: self.dropped_queue_full.load(Ordering::Relaxed),
        }
    }
}

enum WorkerCommand {
    Send(Vec<u8>),
    Flush(SyncSender<()>),
    Shutdown,
}

/// Bounded non-blocking Sentry Envelope v7 client.
pub struct SentryClient {
    config: SentryConfig,
    limiter: Mutex<EventRateLimiter>,
    tx: SyncSender<WorkerCommand>,
    stats: Arc<AtomicStats>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl SentryClient {
    /// Start a dedicated background delivery thread for `config`.
    pub fn start(config: SentryConfig) -> Result<Self, std::io::Error> {
        let cap = config.queue_capacity.max(1);
        let (tx, rx) = mpsc::sync_channel::<WorkerCommand>(cap);
        let stats = Arc::new(AtomicStats::new());
        let worker_stats = Arc::clone(&stats);
        let envelope_url = config.dsn.envelope_url();
        let auth_header = config.dsn.auth_header();
        let http_timeout = config.http_timeout;

        let handle = std::thread::Builder::new()
            .name("sentry-telemetry".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(_) => return,
                };
                let client = match reqwest::Client::builder().timeout(http_timeout).build() {
                    Ok(c) => c,
                    Err(_) => return,
                };

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        WorkerCommand::Send(body) => {
                            let res = rt.block_on(async {
                                client
                                    .post(&envelope_url)
                                    .header("Content-Type", "application/x-sentry-envelope")
                                    .header("X-Sentry-Auth", &auth_header)
                                    .body(body)
                                    .send()
                                    .await
                            });
                            match res {
                                Ok(resp) if resp.status().is_success() => {
                                    worker_stats.sent_ok.fetch_add(1, Ordering::Relaxed);
                                }
                                _ => {
                                    worker_stats.send_failed.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        WorkerCommand::Flush(ack) => {
                            let _ = ack.try_send(());
                        }
                        WorkerCommand::Shutdown => break,
                    }
                }
            })?;

        let limiter = EventRateLimiter::new(
            config.rate_limit_per_min,
            config.dedup_window,
            Instant::now(),
        );

        Ok(Self {
            config,
            limiter: Mutex::new(limiter),
            tx,
            stats,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Non-blocking event capture. Never blocks the calling thread.
    pub fn capture_event(&self, event: SentryEvent) -> CaptureOutcome {
        let decision = match self.limiter.lock() {
            Ok(mut guard) => guard.check_and_record(&event.fingerprint_key, Instant::now()),
            Err(_) => RateLimitDecision::RateLimited,
        };
        match decision {
            RateLimitDecision::Deduplicated => {
                self.stats.dropped_dedup.fetch_add(1, Ordering::Relaxed);
                return CaptureOutcome::Deduplicated;
            }
            RateLimitDecision::RateLimited => {
                self.stats
                    .dropped_rate_limited
                    .fetch_add(1, Ordering::Relaxed);
                return CaptureOutcome::RateLimited;
            }
            RateLimitDecision::Allow => {}
        }

        let event_id = Uuid::new_v4().simple().to_string();
        let envelope = build_envelope_bytes(&self.config, &event, &event_id, Utc::now());

        match self.tx.try_send(WorkerCommand::Send(envelope)) {
            Ok(()) => {
                self.stats.enqueued.fetch_add(1, Ordering::Relaxed);
                CaptureOutcome::Enqueued
            }
            Err(TrySendError::Full(_)) => {
                self.stats
                    .dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
                CaptureOutcome::QueueFull
            }
            Err(TrySendError::Disconnected(_)) => CaptureOutcome::Disabled,
        }
    }

    /// Convenience helper for explicit error capture with custom tags.
    pub fn capture_error(
        &self,
        category: &str,
        message: &str,
        tags: BTreeMap<String, String>,
    ) -> CaptureOutcome {
        self.capture_event(SentryEvent::error(category, message, tags))
    }

    /// Capture a Rust panic with location and truncated backtrace summary.
    pub fn capture_panic(
        &self,
        message: &str,
        location: Option<String>,
        thread: Option<String>,
        backtrace_summary: Option<String>,
    ) -> CaptureOutcome {
        let loc_key = location.clone().unwrap_or_else(|| "unknown".to_string());
        let mut extra = Map::new();
        if let Some(loc) = location {
            extra.insert("panic_location".into(), Value::String(loc));
        }
        if let Some(t) = thread {
            extra.insert("thread".into(), Value::String(t));
        }
        if let Some(bt) = backtrace_summary {
            extra.insert("backtrace_summary".into(), Value::String(bt));
        }
        let event = SentryEvent {
            level: EventLevel::Fatal,
            category: "panic".to_string(),
            message: truncate_utf8(message, MAX_MESSAGE_BYTES),
            fingerprint_key: format!("panic::{loc_key}"),
            exception_type: Some("Panic".to_string()),
            handled: false,
            tags: BTreeMap::new(),
            extra,
        };
        self.capture_event(event)
    }

    /// Wait up to `timeout` for all currently queued envelopes to finish sending.
    pub fn flush(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(1);
        if self.tx.try_send(WorkerCommand::Flush(ack_tx)).is_err() {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }

    /// Flush pending events and terminate the background worker thread.
    pub fn shutdown(&self, timeout: Duration) {
        let _ = self.flush(timeout);
        let _ = self.tx.try_send(WorkerCommand::Shutdown);
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }

    /// Return current delivery statistics.
    pub fn stats(&self) -> TelemetryStats {
        self.stats.snapshot()
    }
}

/// Lifetime guard returned by [`init_from_env`]. Dropping flushes queued events
/// and tears down the background worker.
pub struct SentryGuard {
    client: Arc<SentryClient>,
}

impl SentryGuard {
    /// Flush queued events up to `timeout`.
    pub fn flush(&self, timeout: Duration) -> bool {
        self.client.flush(timeout)
    }

    /// Access the underlying client (for explicit capture or metrics).
    pub fn client(&self) -> &Arc<SentryClient> {
        &self.client
    }
}

impl Drop for SentryGuard {
    fn drop(&mut self) {
        if let Ok(mut slot) = GLOBAL_CLIENT.write() {
            if slot
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &self.client))
            {
                *slot = None;
            }
        }
        self.client.shutdown(SHUTDOWN_FLUSH_TIMEOUT);
    }
}

// =============================================================================
// Process-Wide Opt-In Initialization & Panic Hook
// =============================================================================

/// Initialize opt-in Sentry Envelope v7 telemetry from `SENTRY_DSN`.
///
/// Returns `None` immediately (zero overhead, no thread, no panic hook) when
/// `SENTRY_DSN` is unset or empty.
pub fn init_from_env(service: &str) -> Option<SentryGuard> {
    let config = match SentryConfig::from_lookup(service, |k| std::env::var(k).ok()) {
        Ok(Some(cfg)) => cfg,
        Ok(None) => return None,
        Err(err) => {
            eprintln!("sentry_telemetry: disabled due to invalid SENTRY_DSN ({err})");
            return None;
        }
    };

    let client = match SentryClient::start(config) {
        Ok(c) => Arc::new(c),
        Err(err) => {
            eprintln!("sentry_telemetry: failed to start worker thread ({err})");
            return None;
        }
    };

    if let Ok(mut slot) = GLOBAL_CLIENT.write() {
        *slot = Some(Arc::clone(&client));
    }

    install_panic_hook_once();

    Some(SentryGuard { client })
}

/// Returns `true` if opt-in Sentry telemetry is currently active.
pub fn is_enabled() -> bool {
    GLOBAL_CLIENT
        .read()
        .ok()
        .is_some_and(|slot| slot.is_some())
}

/// Capture an error via the process-wide opt-in Sentry client (no-op when disabled).
pub fn capture_error(
    category: &str,
    message: &str,
    tags: BTreeMap<String, String>,
) -> CaptureOutcome {
    let client = match GLOBAL_CLIENT.read() {
        Ok(slot) => slot.clone(),
        Err(_) => None,
    };
    match client {
        Some(c) => c.capture_error(category, message, tags),
        None => CaptureOutcome::Disabled,
    }
}

fn install_panic_hook_once() {
    if PANIC_HOOK_INSTALLED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }

    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if let Ok(slot) = GLOBAL_CLIENT.read() {
            if let Some(client) = slot.as_ref() {
                let message = extract_panic_message(info);
                let location = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()));
                let thread = std::thread::current().name().map(str::to_string);
                let bt = capture_backtrace_summary();
                let _ = client.capture_panic(&message, location, thread, bt);
                let _ = client.flush(Duration::from_millis(500));
            }
        }
        previous(info);
    }));
}

fn extract_panic_message(info: &PanicHookInfo<'_>) -> String {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "panic occurred (non-string payload)".to_string()
    }
}

fn capture_backtrace_summary() -> Option<String> {
    let bt = std::backtrace::Backtrace::force_capture();
    let rendered = bt.to_string();
    if rendered.trim().is_empty() {
        return None;
    }
    let summary: String = rendered
        .lines()
        .take(MAX_BACKTRACE_LINES)
        .collect::<Vec<_>>()
        .join("\n");
    Some(truncate_utf8(&summary, MAX_BACKTRACE_BYTES))
}

// =============================================================================
// Tracing Layer (`tracing::Level::ERROR` capture)
// =============================================================================

/// `tracing_subscriber::Layer` that forwards `ERROR`-level tracing events to
/// Sentry Envelope v7 telemetry. No-op with zero allocations when disabled.
#[derive(Clone, Default)]
pub struct SentryTracingLayer {
    explicit_client: Option<Arc<SentryClient>>,
    use_global: bool,
}

impl SentryTracingLayer {
    pub fn from_global() -> Self {
        Self {
            explicit_client: None,
            use_global: true,
        }
    }

    pub fn with_client(client: Arc<SentryClient>) -> Self {
        Self {
            explicit_client: Some(client),
            use_global: false,
        }
    }

    pub fn disabled() -> Self {
        Self {
            explicit_client: None,
            use_global: false,
        }
    }

    fn resolve_client(&self) -> Option<Arc<SentryClient>> {
        if let Some(ref c) = self.explicit_client {
            return Some(Arc::clone(c));
        }
        if self.use_global {
            return GLOBAL_CLIENT.read().ok().and_then(|slot| slot.clone());
        }
        None
    }
}

/// Convenience constructor returning a [`SentryTracingLayer`] wired to the global client.
pub fn tracing_layer() -> SentryTracingLayer {
    SentryTracingLayer::from_global()
}

struct EventFieldVisitor {
    message: Option<String>,
    fields: Map<String, Value>,
}

impl EventFieldVisitor {
    fn new() -> Self {
        Self {
            message: None,
            fields: Map::new(),
        }
    }
}

impl Visit for EventFieldVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.fields.insert(field.name().to_string(), Value::from(value));
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields.insert(field.name().to_string(), Value::from(value));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields.insert(field.name().to_string(), Value::from(value));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields.insert(field.name().to_string(), Value::from(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_string());
        } else {
            self.fields
                .insert(field.name().to_string(), Value::String(value.to_string()));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let formatted = format!("{value:?}");
        if field.name() == "message" {
            self.message = Some(formatted);
        } else {
            self.fields
                .insert(field.name().to_string(), Value::String(formatted));
        }
    }
}

fn is_ignored_tracing_target(target: &str) -> bool {
    target.starts_with("reqwest")
        || target.starts_with("hyper")
        || target.starts_with("rustls")
        || target.starts_with("h2")
        || target.contains("sentry_telemetry")
}

impl<S: Subscriber> Layer<S> for SentryTracingLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if *meta.level() != Level::ERROR {
            return;
        }
        let target = meta.target();
        if is_ignored_tracing_target(target) {
            return;
        }
        let Some(client) = self.resolve_client() else {
            return;
        };

        let mut visitor = EventFieldVisitor::new();
        event.record(&mut visitor);

        let message = visitor
            .message
            .unwrap_or_else(|| meta.name().to_string());
        let fingerprint_key = match (meta.file(), meta.line()) {
            (Some(file), Some(line)) => format!("tracing::{target}::{file}:{line}"),
            _ => normalize_fingerprint_key(target, &message),
        };

        let mut extra = visitor.fields;
        if let Some(file) = meta.file() {
            extra.insert("file".into(), Value::String(file.to_string()));
        }
        if let Some(line) = meta.line() {
            extra.insert("line".into(), Value::from(line));
        }

        let sentry_event = SentryEvent {
            level: EventLevel::Error,
            category: target.to_string(),
            message: truncate_utf8(&message, MAX_MESSAGE_BYTES),
            fingerprint_key,
            exception_type: None,
            handled: true,
            tags: BTreeMap::new(),
            extra,
        };
        let _ = client.capture_event(sentry_event);
    }
}

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    #[test]
    fn parse_dsn_valid_and_invalid() {
        let dsn = ParsedDsn::parse("https://ingestkey42@sentry.example.com/101").unwrap();
        assert_eq!(
            dsn.envelope_url(),
            "https://sentry.example.com/api/101/envelope/"
        );
        assert_eq!(
            dsn.auth_header(),
            "Sentry sentry_version=7, sentry_client=nanosiem/2.0, sentry_key=ingestkey42"
        );

        assert_eq!(ParsedDsn::parse(""), Err(DsnError::Empty));
        assert!(ParsedDsn::parse("https://no-key.example.com/1").is_err());
        assert!(ParsedDsn::parse("https://key@host/abc").is_err());
        assert!(SentryConfig::from_lookup("nano-spool", |_| None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn scrub_redacts_secrets_and_urls() {
        let input = "Authorization: Bearer tok_secret_123\nCookie: s=1; csrf=2\nX-Nano-Ingest-Token: t1\nnal_abc12345 sk-ant-xyz987654 POSTGRES_PASSWORD=pw1 https://u:p@host/db";
        let out = scrub_sensitive_text(input);
        for secret in [
            "tok_secret_123",
            "s=1",
            "t1",
            "nal_abc12345",
            "sk-ant-xyz987654",
            "pw1",
            "u:p",
        ] {
            assert!(!out.contains(secret), "leaked {secret:?} in {out}");
        }
        assert!(out.contains("https://[REDACTED]@host/db"));
    }

    #[test]
    fn rate_limit_and_dedup_behavior() {
        let t0 = Instant::now();
        let mut rl = EventRateLimiter::new(30, Duration::from_secs(60), t0);
        assert_eq!(rl.check_and_record("dup", t0), RateLimitDecision::Allow);
        assert_eq!(
            rl.check_and_record("dup", t0 + Duration::from_secs(30)),
            RateLimitDecision::Deduplicated
        );
        for i in 1..30 {
            assert_eq!(
                rl.check_and_record(&format!("k-{i}"), t0),
                RateLimitDecision::Allow
            );
        }
        assert_eq!(
            rl.check_and_record("over", t0),
            RateLimitDecision::RateLimited
        );
    }

    #[test]
    fn live_loopback_envelope_delivery() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();

        let (req_tx, req_rx) = mpsc::channel::<(String, HashMap<String, String>, Vec<u8>)>();
        let server_thread = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());

            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();

            let mut headers = HashMap::new();
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if trimmed.is_empty() {
                    break;
                }
                if let Some((k, v)) = trimmed.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    if key == "content-length" {
                        content_length = val.parse().unwrap_or(0);
                    }
                    headers.insert(key, val);
                }
            }
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).unwrap();
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"id\":\"ok\"}",
            );
            let _ = stream.flush();
            let _ = req_tx.send((request_line, headers, body));
        });

        let dsn = format!("http://ocsfkey@127.0.0.1:{}/99", addr.port());
        let cfg = SentryConfig::from_lookup("nano-spool", |key| match key {
            ENV_SENTRY_DSN => Some(dsn.clone()),
            ENV_SENTRY_ENVIRONMENT => Some("soak".to_string()),
            ENV_SENTRY_RELEASE => Some("0.1.0-soak".to_string()),
            "HOSTNAME" => Some("ingest-01".to_string()),
            _ => None,
        })
        .unwrap()
        .unwrap();

        let client = SentryClient::start(cfg).unwrap();
        let outcome = client.capture_error(
            "ingest.wal",
            "wal flush error with X-Nano-Ingest-Token: secret_ingest_abc and sk-1234567890",
            BTreeMap::new(),
        );
        assert_eq!(outcome, CaptureOutcome::Enqueued);
        assert!(client.flush(Duration::from_secs(3)));
        client.shutdown(Duration::from_secs(2));
        assert_eq!(client.stats().sent_ok, 1);

        let (request_line, headers, body) = req_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        server_thread.join().unwrap();

        assert!(request_line.starts_with("POST /api/99/envelope/ HTTP/"));
        assert_eq!(
            headers.get("x-sentry-auth").map(String::as_str),
            Some("Sentry sentry_version=7, sentry_client=nanosiem/2.0, sentry_key=ocsfkey")
        );
        let text = String::from_utf8(body).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3);
        let event: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(event["tags"]["service"], "nano-spool");
        assert_eq!(event["tags"]["storage_engine"], "nanostore");
        let msg = event["message"]["formatted"].as_str().unwrap();
        assert!(!msg.contains("secret_ingest_abc"));
        assert!(!msg.contains("sk-1234567890"));
    }

    #[test]
    fn tracing_layer_captures_only_non_self_error_events() {
        use tracing_subscriber::layer::SubscriberExt;

        let cfg = SentryConfig::from_lookup("nano-spool", |key| match key {
            ENV_SENTRY_DSN => Some("http://key@127.0.0.1:9/1".to_string()),
            _ => None,
        })
        .unwrap()
        .unwrap();

        let client = Arc::new(SentryClient::start(cfg).unwrap());
        let layer = SentryTracingLayer::with_client(Arc::clone(&client));
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "nano_spool::ingest", "ignored info");
            tracing::warn!(target: "nano_spool::ingest", "ignored warn");
            tracing::error!("ignored self-target error");
            tracing::error!(target: "nano_spool::ingest", "wal write failed");
        });

        assert_eq!(client.stats().enqueued, 1);
        client.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn scrub_widened_kv_secret_splunk_scheme_and_nsk_nano_tokens() {
        let input = concat!(
            "webhook_secret=whsec_alpha123 ",
            "db_password: \"s3cr3t pass\" ",
            "custom_passwd='pw_single' ",
            "partner_token=ptok_999 ",
            "svc_api_key=ak_888 ",
            "vendor_apikey: vk_777 ",
            "master_encryption_key=enc_666 ",
            "backup_dsn=https://key@sentry.example.com/42 ",
            "Splunk hec_tok_abcdef1234 ",
            "nsk_live_secret999 ",
            "nano_prod_token888 ",
            "token_count=42"
        );
        let out = scrub_sensitive_text(input);
        for leaked in [
            "whsec_alpha123",
            "s3cr3t pass",
            "pw_single",
            "ptok_999",
            "ak_888",
            "vk_777",
            "enc_666",
            "https://key@sentry.example.com/42",
            "hec_tok_abcdef1234",
            "nsk_live_secret999",
            "nano_prod_token888",
        ] {
            assert!(!out.contains(leaked), "secret {leaked:?} leaked in: {out}");
        }
        assert!(
            out.contains("token_count=42"),
            "benign counter should not be over-scrubbed: {out}"
        );
        assert!(out.contains("Splunk [REDACTED]"), "missing Splunk redaction: {out}");
    }

    #[test]
    fn default_release_uses_nano_at_workspace_version() {
        let cfg = SentryConfig::from_lookup("nano-spool", |key| match key {
            ENV_SENTRY_DSN => Some("https://key@sentry.example.com/1".to_string()),
            _ => None,
        })
        .unwrap()
        .unwrap();
        assert_eq!(cfg.release, format!("nano@{}", env!("CARGO_PKG_VERSION")));
        assert_ne!(
            env!("CARGO_PKG_VERSION"),
            "0.1.0",
            "nano-spool must inherit workspace release version, not hardcoded 0.1.0"
        );
    }

    #[test]
    fn hosted_enclave_tags_and_nano_sentry_dsn_fallback_are_attached() {
        let cfg = SentryConfig::from_lookup("nano-spool", |k| match k {
            ENV_NANO_SENTRY_DSN => Some("https://pub@o123.ingest.sentry.io/456".to_string()),
            ENV_NANO_ENCLAVE_SLUG => Some("foozbah".to_string()),
            ENV_NANO_PLAN_TIER => Some("startup".to_string()),
            ENV_NANO_CELL_ID => Some("prod-us-east-01".to_string()),
            _ => None,
        })
        .unwrap()
        .unwrap();

        let evt = SentryEvent::error("spool.hosted", "r2 timeout", BTreeMap::new());
        let env_bytes = build_envelope_bytes(&cfg, &evt, "abcdef1234567890abcdef1234567890", Utc::now());
        let env_str = String::from_utf8(env_bytes).unwrap();
        let payload: Value = serde_json::from_str(env_str.lines().nth(2).unwrap()).unwrap();
        assert_eq!(payload["server_name"], "enclave-foozbah");
        assert_eq!(payload["tags"]["deployment_model"], "hosted");
        assert_eq!(payload["tags"]["enclave_slug"], "foozbah");
        assert_eq!(payload["tags"]["plan_tier"], "startup");
        assert_eq!(payload["tags"]["cell_id"], "prod-us-east-01");
    }

    #[test]
    fn scrubber_preserves_rust_crate_identifiers_but_redacts_nano_tokens() {
        assert_eq!(
            scrub_sensitive_text("nano_spool::ingest::control_plane_sync"),
            "nano_spool::ingest::control_plane_sync"
        );
        assert_eq!(
            scrub_sensitive_text("nano_mssp_control_plane::drivers::cloudflare"),
            "nano_mssp_control_plane::drivers::cloudflare"
        );
        assert_eq!(scrub_sensitive_text("nano_secret456"), REDACTED);
        assert_eq!(scrub_sensitive_text("nano_spool_secret123"), REDACTED);
        assert_eq!(scrub_sensitive_text("nit_ingest789"), REDACTED);
    }
}
