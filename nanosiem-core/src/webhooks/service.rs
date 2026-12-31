// SPDX-License-Identifier: AGPL-3.0-or-later

//! Webhook Service
//!
//! Handles webhook delivery for alert events.
//! Fire-and-forget via tokio::spawn — never blocks the detection pipeline.

use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::auth::source_scope_resolver::SourceScopeResolver;
use crate::inputlookup::{IpCidr, SsrfConfig, SsrfValidator};

use super::channels::{build_channel_body, ChannelType, FormatContext};
use super::models::*;
use super::repository::WebhookRepository;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of matched events included in the webhook payload
const MAX_MATCHED_EVENTS: usize = 10;

/// HTTP request timeout for webhook delivery
const DELIVERY_TIMEOUT_SECS: u64 = 10;

/// Maximum concurrent webhook deliveries (actual in-flight HTTP requests).
const MAX_CONCURRENT_DELIVERIES: usize = 20;

/// Upper bound on total outstanding delivery tasks (in-flight + queued-for-a-
/// permit). Each alert/case fans out one spawned task per subscribed webhook;
/// without a cap an alert storm (or a slow/black-hole endpoint holding the 20
/// concurrency permits) would accumulate unbounded tasks + cloned payloads and
/// can OOM. Beyond this cap deliveries are shed with a warning rather than
/// queued forever — webhooks are best-effort notifications.
const MAX_INFLIGHT_DELIVERIES: usize = 512;

/// Total delivery attempts (1 initial + retries) before giving up. Retryable
/// failures are transport errors, HTTP 5xx, and 429.
const MAX_DELIVERY_ATTEMPTS: u32 = 3;

/// Base backoff between delivery attempts; doubles each retry (0.5s, 1s).
const RETRY_BASE_DELAY_MS: u64 = 500;

/// Parse the `NANOSIEM_WEBHOOK_EGRESS_ALLOWLIST` value — a comma-separated list
/// of CIDRs / bare IPs (e.g. `10.0.0.0/8, 192.168.5.0/24, 10.1.2.3`). Invalid
/// entries are logged and skipped rather than failing the whole subsystem, so
/// one typo can't take webhooks down. Pure (no env read) for testability.
pub(crate) fn parse_egress_allowlist(raw: &str) -> Vec<IpCidr> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| match IpCidr::parse(entry) {
            Ok(c) => Some(c),
            Err(e) => {
                warn!("Ignoring invalid NANOSIEM_WEBHOOK_EGRESS_ALLOWLIST entry '{entry}': {e}");
                None
            }
        })
        .collect()
}

/// Normalize a configured/env base into a scheme-qualified origin with no
/// trailing slash: `nano.example.com` → `https://nano.example.com`,
/// `http://host/` → `http://host`. Pure (no env read) for testability.
///
/// F-40: canonicalizes to a bare origin (`scheme://host[:port]`), stripping any
/// userinfo / path / query / fragment. This is the defense-in-depth read side:
/// a legacy DB row already holding a hostile value (e.g.
/// `https://nano.example.com@evil.example/phish?next=x#y`) is reduced to its
/// true origin here so it can't build first-party-looking deep links.
pub(crate) fn normalize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    // On a parse failure keep the scheme-qualified string; `ui_link` then
    // fails safe (returns None) rather than concatenating an unvalidated base.
    canonical_origin(&with_scheme).unwrap_or(with_scheme)
}

/// F-40: reduce a parsed http(s) URL to a bare origin string
/// (`scheme://host[:port]`), or `None` if it can't be parsed, uses a non-http(s)
/// scheme, or has no host. Inherently DROPS any userinfo, path, query, and
/// fragment — it only re-serializes scheme + host + explicit port.
pub(crate) fn canonical_origin(raw: &str) -> Option<String> {
    let url = url::Url::parse(raw.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    let mut origin = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        origin.push_str(&format!(":{port}"));
    }
    Some(origin)
}

/// Whether a channel's optional severity filter admits `severity` (an unset
/// or empty filter admits everything). Case-insensitive.
pub fn passes_severity_filter(webhook: &Webhook, severity: &str) -> bool {
    match &webhook.severity_filter {
        Some(filter) if !filter.is_empty() => filter.iter().any(|s| s.eq_ignore_ascii_case(severity)),
        _ => true,
    }
}

/// F-40: validate a notification base URL is a *bare origin* and return its
/// canonical `scheme://host[:port]` form. Unlike [`canonical_origin`] (which
/// silently strips), this REJECTS (Err) a deceptive value — userinfo, a
/// non-root path, a query, or a fragment — so the write path can 400 instead of
/// storing a caller string that would build first-party-looking links resolving
/// to another host. Also rejects non-http(s) schemes and host-less URLs.
pub fn validate_base_origin(raw: &str) -> Result<String, String> {
    let url = url::Url::parse(raw.trim())
        .map_err(|_| "base_url must be a valid URL".to_string())?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("base_url must use http or https".to_string());
    }
    if !url.username().is_empty()
        || url.password().map(|p| !p.is_empty()).unwrap_or(false)
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
        || url.port() == Some(0)
    {
        return Err(
            "base_url must be a bare origin (scheme://host[:port]) with no user, path, query, or fragment"
                .to_string(),
        );
    }
    canonical_origin(&url.to_string()).ok_or_else(|| "base_url must include a host".to_string())
}

/// Hard cap on how many bytes of a receiver's response we read before dropping
/// the rest. A malicious/compromised endpoint must not be able to exhaust
/// memory by returning a huge body (the delivery-log truncation happens only
/// *after* the buffer, so the read itself must be bounded). 8 KiB comfortably
/// covers the 1 KiB we persist.
const RESPONSE_READ_CAP: usize = 8 * 1024;

#[derive(Clone)]
pub struct WebhookService {
    repo: WebhookRepository,
    /// Redacts restricted-source alert content at the webhook egress choke
    /// point (NAN-1800).
    ///
    /// ALWAYS `Some` in production: [`new`](Self::new) self-builds a resolver
    /// from the repository's pool, so redaction is live at every construction
    /// site. `None` is reachable only by constructing the struct directly in a
    /// test, and means "skip redaction entirely".
    ///
    /// NAN-2207: this doc previously claimed the service *could not* self-build
    /// a resolver and that egress redaction was therefore inert until a call
    /// site chained [`with_scope_resolver`](Self::with_scope_resolver). That was
    /// false — and load-bearing, because the only way to conclude "the
    /// redaction branch is dead code" is to believe it. Keep it accurate.
    scope_resolver: Option<SourceScopeResolver>,
    /// Gates actual in-flight HTTP requests.
    semaphore: Arc<Semaphore>,
    /// Bounds total outstanding delivery tasks (see `MAX_INFLIGHT_DELIVERIES`).
    /// A permit is taken before spawning; deliveries are shed when exhausted.
    inflight: Arc<Semaphore>,
}

impl WebhookService {
    pub fn new(repo: WebhookRepository) -> Self {
        // NOTE: the HTTP client is built per-delivery, not stored, because the
        // SSRF guard pins the connection to the target's validated IP(s) via
        // `resolve_to_addrs` (see `ssrf_checked_client`) — a shared client can't
        // be pinned to a per-URL address set. Redirects are disabled on every
        // client so there is no second, unvalidated hop.
        // Self-build the scope resolver from the repo's pool so restricted-source
        // redaction (NAN-1800) is active at every construction site. Its own
        // cache converges with other processes via the NAN-1807 version counter.
        let scope_resolver = Some(SourceScopeResolver::new(repo.pool()));
        Self {
            repo,
            scope_resolver,
            semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_DELIVERIES)),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_DELIVERIES)),
        }
    }

    /// Override the self-built [`SourceScopeResolver`] with a shared one
    /// (NAN-1800).
    ///
    /// Redaction is already active without this — [`new`](Self::new) builds a
    /// resolver from the repo's pool. Chaining this only swaps in an instance
    /// whose caches are shared with other consumers, which converges scope
    /// changes marginally faster than the NAN-1807 cross-process version poll.
    /// It has no production call site today.
    pub fn with_scope_resolver(mut self, resolver: SourceScopeResolver) -> Self {
        self.scope_resolver = Some(resolver);
        self
    }

    /// The SSRF validator used for BOTH the create-time URL check and the
    /// delivery-time re-resolve/pin. Single source of truth so the two can never
    /// diverge (a URL that passes at config time must be evaluated by identical
    /// rules at fire time). Delegates to the shared DNS-aware `SsrfValidator`
    /// (NAN-1369): loopback / private / CGNAT / link-local / cloud-metadata /
    /// scheme are all blocked. `allow_http` is on (webhook receivers are often
    /// plain-http); the instance's own hostname is blocked to keep the
    /// alert → webhook → alert self-reference loop guard.
    pub(super) fn validator() -> SsrfValidator {
        let mut blocked_domains = vec![
            "localhost".to_string(), "svc".to_string(), "cluster.local".to_string(),
        ];
        if let Ok(self_hostname) = std::env::var("NANOSIEM_HOSTNAME") {
            if !self_hostname.is_empty() {
                blocked_domains.push(self_hostname);
            }
        }

        // Internal-target egress controls (secure default: all private blocked).
        // Two knobs, most-scoped first:
        //   NANOSIEM_WEBHOOK_EGRESS_ALLOWLIST — CIDRs/IPs that a webhook MAY
        //     reach even though they're private (e.g. "10.0.0.0/8,192.168.5.7").
        //     Preferred: it scopes egress to exactly the intended receivers
        //     (NAN-1633).
        //   NANOSIEM_WEBHOOK_ALLOW_PRIVATE=1 — legacy blanket opt-in that allows
        //     ALL private/loopback ranges. Kept for back-compat; the allowlist
        //     is the narrower, recommended replacement.
        // Either way, cloud-metadata, loopback, link-local, and the
        // `localhost` + self-hostname loop guard stay blocked (the allowlist
        // only rescues RFC1918 / CGNAT / IPv6-ULA; SsrfConfig upholds the rest).
        let allow_private = std::env::var("NANOSIEM_WEBHOOK_ALLOW_PRIVATE")
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE"))
            .unwrap_or(false);
        let allowed_cidrs = std::env::var("NANOSIEM_WEBHOOK_EGRESS_ALLOWLIST")
            .ok()
            .map(|raw| parse_egress_allowlist(&raw))
            .unwrap_or_default();

        SsrfValidator::new(SsrfConfig {
            allow_http: true,
            blocked_domains,
            allow_private_networks: allow_private,
            allowed_cidrs,
            ..Default::default()
        })
    }

    /// Validate that a webhook URL is safe to call (not targeting internal
    /// services). Rejects private IPs, loopback, link-local (cloud metadata),
    /// cloud-metadata hostnames, self-referencing URLs, and non-HTTP schemes.
    /// Performs DNS resolution to catch rebinding at config time. This is the
    /// fast create/update UX check; `ssrf_checked_client` re-validates and pins
    /// again at delivery so a rebind after config-time can't get through.
    pub async fn validate_url(url: &str) -> Result<(), String> {
        Self::validator()
            .validate_with_dns(url)
            .await
            .map(|_| ())
            .map_err(|e| format!("Webhook URL rejected: {}", e))
    }

    /// Build a reqwest client whose connection is pinned to the validated,
    /// resolved IP(s) of `url` — the delivery-time SSRF guard (NAN-1546).
    ///
    /// Mirrors the synthetic runner: `validate_and_resolve` rejects bad schemes
    /// and blocked IP literals, then resolves the host and re-validates every
    /// resolved IP, returning the addrs to pin. We pin reqwest to exactly those
    /// via `resolve_to_addrs` so DNS can't be rebound to an internal IP between
    /// config-time validation and connect. Redirects are disabled so there is no
    /// second, unvalidated hop. Returns the rejection reason on block (recorded
    /// as the delivery failure).
    pub(crate) async fn ssrf_checked_client(url: &str) -> Result<reqwest::Client, String> {
        let (parsed, addrs) = Self::validator()
            .validate_and_resolve(url)
            .await
            .map_err(|e| format!("blocked by SSRF guard: {e}"))?;

        let builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(DELIVERY_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none());

        // Shared pin (NAN-5441): dials the pre-validated addrs, never the env
        // proxy (it would resolve the destination itself and bypass the pins);
        // through DESTINATION_EGRESS_PROXY_URL with a pinned-IP CONNECT when
        // the operator set one; refused when NANO_EGRESS_PROXY_REQUIRED is on
        // and no destination proxy is set.
        crate::inputlookup::pin_resolved_addrs(
            builder,
            &parsed,
            &addrs,
            crate::inputlookup::ProxyPolicy::Direct,
        )
        .map_err(|e| format!("blocked by egress policy: {e}"))?
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))
    }

    /// Read at most `RESPONSE_READ_CAP` bytes of a receiver's response, then
    /// drop the rest. Bounds memory against a hostile endpoint returning a huge
    /// body — `reqwest::Response::text()`/`bytes()` would buffer it all first.
    async fn read_body_capped(mut response: reqwest::Response) -> String {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            if buf.len() >= RESPONSE_READ_CAP {
                break;
            }
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let remaining = RESPONSE_READ_CAP - buf.len();
                    let take = remaining.min(chunk.len());
                    buf.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break; // hit the cap mid-chunk; discard the remainder
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Resolve the external base origin (e.g. `https://nano.example.com`) for
    /// notification deep links. Resolution order (NAN-1790):
    ///   1. the admin-configured `system_settings.notification_base_url`
    ///   2. the `NANOSIEM_HOSTNAME` env var (as `https://<host>`; same source
    ///      the OIDC issuer uses)
    ///   3. `None` — deep links are omitted from payloads
    /// Returned without a trailing slash. Read once per fire so the deep link is
    /// consistent across all channels fanned out from a single alert. Public so
    /// the settings handler can surface the effective (resolved) base URL.
    pub async fn resolve_base_url(&self) -> Option<String> {
        // Prefer the DB setting; a DB error falls through to the env var rather
        // than dropping the link entirely.
        if let Ok(Some(configured)) = self.repo.notification_base_url().await {
            return Some(normalize_base_url(&configured));
        }
        std::env::var("NANOSIEM_HOSTNAME")
            .ok()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .map(|h| normalize_base_url(&h))
    }

    /// [`Self::resolve_base_url`] executed strictly on an existing connection
    /// or open transaction (`&mut PgConnection`), propagating DB errors so
    /// callers never continue on an aborted (`25P02`) transaction (`NAN-6448`).
    pub async fn resolve_base_url_on(
        &self,
        conn: &mut sqlx::PgConnection,
    ) -> Result<Option<String>, super::repository::WebhookRepositoryError> {
        if let Some(configured) = self.repo.notification_base_url_on(&mut *conn).await? {
            return Ok(Some(normalize_base_url(&configured)));
        }
        Ok(std::env::var("NANOSIEM_HOSTNAME")
            .ok()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .map(|h| normalize_base_url(&h)))
    }

    /// Build a deep link back to a resource in the nano UI from a resolved
    /// `base` (see [`resolve_base_url`]), or `None` when no base is configured.
    /// `path` is the SPA route without a leading slash, e.g. `alerts/alert_…`.
    ///
    /// F-40: resolve `path` against `base` with proper URL joining instead of
    /// string concatenation, and return `None` on any parse error. Combined with
    /// the origin canonicalization in [`normalize_base_url`]/`validate_base_origin`,
    /// a hostile stored base can no longer produce first-party-looking links that
    /// resolve to an attacker host. `pub(crate)` so the join is unit-testable.
    pub(crate) fn ui_link(base: Option<&str>, path: &str) -> Option<String> {
        let base = base?;
        reqwest::Url::parse(base)
            .ok()
            .and_then(|u| u.join(path).ok())
            .map(|u| u.to_string())
    }

    /// Public, safe deep-link builder for durable notification producers.
    pub fn ui_link_public(base: Option<&str>, path: &str) -> Option<String> {
        Self::ui_link(base, path)
    }

    /// Should this alert's payload be redacted because it derives from a
    /// restricted source (NAN-1800)?
    ///
    /// Origin attribution comes from the stored `matched_events` blob: raw
    /// event rows carry `source_type`; aggregate rows carry the detection
    /// engine's trusted `_nano_source_types` annotation. Three regimes:
    ///
    /// - **No resolver wired** (`scope_resolver = None`): status-quo — no
    ///   redaction. Not a new leak; the construction site simply hasn't been
    ///   migrated to [`with_scope_resolver`](Self::with_scope_resolver) yet.
    /// - **Fully attributed blob**: redact iff ANY origin `source_type` is
    ///   restricted, per [`SourceScopeResolver::any_restricted`] (which is
    ///   fail-closed when the registry is unavailable).
    /// - **Unattributed blob** (notable results, empty array, non-array, or any
    ///   event missing both `source_type` and a trustworthy engine stamp): the
    ///   origin cannot be proven unrestricted, so FAIL CLOSED whenever any
    ///   restriction exists — redact if the registry is non-empty, and also
    ///   when the registry is unavailable. An empty registry (pre-feature)
    ///   never redacts unless the unresolved sentinel was still recovered.
    ///
    /// NAN-2207: an `audit` origin is NOT unconditionally redacted here (it
    /// still is for finding storage). NAN-2155 hard-wired it, which broke every
    /// SOAR integration built on an audit-sourced detection rule — the payload
    /// silently lost `matched_events` + `entity` while keeping
    /// `matched_event_count`, on deployments with no source scoping configured
    /// and therefore no RBAC boundary to protect. Audit evidence is redacted
    /// here iff an admin registered `audit` in `restricted_source_types`, via
    /// the ordinary registry branches below.
    async fn origin_restricted(&self, kind: &str, matched_events: &serde_json::Value) -> bool {
        let Some(resolver) = &self.scope_resolver else {
            return false;
        };
        // NAN-2227: observability alerts are not source-derived AT ALL. Their
        // `matched_events` is a producer-built descriptor of the monitor, series,
        // threshold and observed value — there is no ingested event in it and no
        // `source_type` to attribute. They nonetheless took the unattributed
        // fallback below and lost their payload on every deployment that had
        // configured ANY restricted source, which contradicted the alert ROW:
        // `distinct_source_types` stores `'{}'` for these, the value the read side
        // treats as "known not source-derived, visible to everyone". The webhook
        // and the alert disagreed about the same alert.
        //
        // `risk_notable` is deliberately NOT in this set: it maps to the SIEM
        // stream and is derived from the findings stream, so it CAN carry
        // restricted-origin entity data and must keep going through the checks.
        if matches!(kind, "metric_monitor" | "slo" | "synthetic") {
            return false;
        }
        let (source_types, fully_attributed) = origin_source_types(matched_events);
        // The unresolved sentinel wins before the completeness split. Otherwise
        // a mixed batch containing unresolved evidence plus one malformed row
        // would take the incomplete fallback and could egress when the
        // configurable registry is empty.
        if crate::auth::is_unresolved_provenance(&source_types) {
            return true;
        }
        if fully_attributed {
            resolver.any_restricted(&source_types).await
        } else {
            match resolver.restricted_snapshot().await {
                Ok(restricted) => !restricted.is_empty(),
                // Registry never loaded + PG down: fail closed.
                Err(_) => true,
            }
        }
    }

    /// Fire webhook notifications for a newly created alert of any `kind`
    /// (`detection` | `metric_monitor` | `slo` | `synthetic`).
    ///
    /// Loads enabled webhooks, filters by (a) subscription category — SIEM vs
    /// observability, derived from `kind` — and (b) severity, then spawns async
    /// delivery tasks. Never blocks the caller. `rule_id` is `None` for
    /// observability alerts (which have a monitor/check as `source_id`, not a
    /// rule); `rule_name` carries the human name of the producer either way.
    #[allow(clippy::too_many_arguments)]
    pub async fn fire_alert(
        &self,
        alert_id: Uuid,
        kind: &str,
        rule_id: Option<Uuid>,
        rule_name: &str,
        severity: &str,
        entity: Option<String>,
        matched_events: &serde_json::Value,
        created_at: chrono::DateTime<Utc>,
    ) {
        let webhooks = match self.repo.list_enabled().await {
            Ok(w) => w,
            Err(e) => {
                error!("Failed to load webhooks: {}", e);
                return;
            }
        };

        if webhooks.is_empty() {
            return;
        }

        // Which subscription checkbox gates this alert (siem_alert | obs_alert).
        let category = alert_kind_to_event_type(kind);

        // Build the payload once for all webhooks
        let events_array = match matched_events.as_array() {
            Some(arr) => arr.iter().take(MAX_MATCHED_EVENTS).cloned().collect(),
            None => vec![],
        };
        // A13 (NAN-1747): this counts the STORED matched_events array, which is
        // capped at max_events_per_alert when the alert is written — so it is the
        // sample size, not the true match count. A large match undercounts here
        // (and in the payload's `matched_event_count`). Carrying the true count
        // would need it stored on the alert row (schema+model change, out of scope).
        let matched_event_count = matched_events.as_array().map_or(0, |a| a.len()) as i64;

        // Resolve the deep-link base once so every fanned-out channel links
        // consistently (NAN-1790).
        let base = self.resolve_base_url().await;

        // NAN-1800: webhook receivers sit OUTSIDE per-user RBAC — once a
        // restricted-source event body leaves here, source scoping is moot.
        // Redact the shared payload ONCE, before the fanout clone, so every
        // channel formatter (generic serializes full matched_events;
        // Slack/Teams/PagerDuty embed `entity`) is covered by construction.
        // The notification still fires as a redacted stub (rule name /
        // severity / count / link kept) — the receiver learns something
        // happened and pivots into the UI, where read-path RBAC applies.
        let origin_restricted = self.origin_restricted(kind, matched_events).await;
        if origin_restricted {
            info!(
                alert_id = %alert_id,
                rule_name = %rule_name,
                "Webhook payload redacted: alert derives from a restricted source (matched_events + entity stripped)"
            );
        }

        let payload = WebhookPayload {
            event_type: "alert.created".to_string(),
            kind: Some(kind.to_string()),
            alert_id: Some(alert_id),
            rule_id,
            rule_name: Some(rule_name.to_string()),
            severity: Some(severity.to_string()),
            entity: if origin_restricted { None } else { entity },
            link_url: Self::ui_link(
                base.as_deref(),
                &format!(
                    "alerts/{}",
                    crate::typeid::encode(crate::typeid::alert::PREFIX, &alert_id)
                ),
            ),
            matched_event_count: Some(matched_event_count),
            matched_events: if origin_restricted {
                None
            } else {
                Some(events_array)
            },
            created_at,
            health_event_id: None,
            health_status: None,
            health_category: None,
            health_resource_type: None,
            health_resource_id: None,
            health_summary: None,
            health_diagnostic_context: None,
            health_remediation: None,
            idempotency_key: None,
            // Two times and fixed text, so it stays on a redacted payload as well.
            summary: crate::detection::late_event::late_event_note(matched_events),
            details: None,
        };

        let severity_lower = severity.to_lowercase();

        for webhook in webhooks {
            // Subscription filter: skip webhooks not subscribed to this stream.
            if !webhook.subscribes_to(category) {
                debug!(
                    webhook_id = %webhook.id,
                    webhook_name = %webhook.name,
                    category = category,
                    "Skipping webhook: not subscribed to event stream"
                );
                continue;
            }

            // Detection-rule routing filter (NAN-1790): skip channels scoped to
            // specific rules when this alert didn't come from one of them.
            if !webhook.passes_rule_filter(rule_id) {
                debug!(
                    webhook_id = %webhook.id,
                    webhook_name = %webhook.name,
                    "Skipping channel: alert rule not in channel rule filter"
                );
                continue;
            }

            // Check severity filter
            if let Some(ref filter) = webhook.severity_filter {
                if !filter.is_empty() {
                    let matches = filter.iter().any(|s| s.to_lowercase() == severity_lower);
                    if !matches {
                        debug!(
                            webhook_id = %webhook.id,
                            webhook_name = %webhook.name,
                            severity = %severity,
                            "Skipping webhook: severity not in filter"
                        );
                        continue;
                    }
                }
            }

            // Bound total outstanding tasks: take an in-flight slot before
            // spawning, shed (don't queue) when saturated so a storm / slow
            // endpoint can't OOM us.
            let inflight_permit = match self.inflight.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        "Webhook delivery shed: in-flight cap reached (alert storm or slow endpoint)"
                    );
                    // A11 (NAN-1747): persist the shed as a failed delivery-log
                    // row so the delivery-log UI shows a trace precisely during a
                    // storm — otherwise a shed webhook leaves no record at all.
                    // No HTTP attempted → duration 0. Bounded: only fires once the
                    // in-flight cap (512) is reached.
                    self.record(
                        &webhook,
                        Some(alert_id),
                        "alert.created",
                        None,
                        None,
                        false,
                        Some("shed: in-flight cap"),
                        0,
                    )
                    .await;
                    continue;
                }
            };

            let svc = self.clone();
            let payload = payload.clone();
            let alert_id_copy = alert_id;

            // Fire-and-forget with concurrency limit
            tokio::spawn(async move {
                let _inflight = inflight_permit; // held for the task's lifetime
                let _permit = svc.semaphore.acquire().await;
                svc.deliver(&webhook, &payload, Some(alert_id_copy), "alert.created")
                    .await;
            });
        }
    }

    /// Fire webhook notifications for a case lifecycle event (created / status
    /// changed). Gated by the `case` subscription category. Called from the
    /// enterprise case service (cases are enterprise-only); no-op for any
    /// webhook that hasn't opted into the `case` stream.
    ///
    /// `event_type` is the fine-grained event name (`case.created` /
    /// `case.status_changed`); `case_id` is the raw UUID (encoded to a `case_…`
    /// typeid for the link-back). `title` / `status` / `assignee` populate the
    /// payload for the consumer.
    #[allow(clippy::too_many_arguments)]
    pub async fn fire_case_event(
        &self,
        case_id: Uuid,
        event_type: &str,
        title: &str,
        status: &str,
        assignee: Option<String>,
        created_at: chrono::DateTime<Utc>,
    ) {
        let webhooks = match self.repo.list_enabled().await {
            Ok(w) => w,
            Err(e) => {
                error!("Failed to load webhooks: {}", e);
                return;
            }
        };
        if webhooks.is_empty() {
            return;
        }

        let base = self.resolve_base_url().await;

        // Reuse WebhookPayload: case events carry title in `rule_name`, status in
        // `severity`, assignee in `entity` — the generic string slots — plus the
        // case typeid link. `kind = "case"` disambiguates for the consumer.
        let payload = WebhookPayload {
            event_type: event_type.to_string(),
            kind: Some("case".to_string()),
            alert_id: None,
            rule_id: None,
            rule_name: Some(title.to_string()),
            severity: Some(status.to_string()),
            entity: assignee,
            link_url: Self::ui_link(
                base.as_deref(),
                &format!(
                    "cases/{}",
                    crate::typeid::encode(crate::typeid::case::PREFIX, &case_id)
                ),
            ),
            matched_event_count: None,
            matched_events: None,
            created_at,
            health_event_id: None,
            health_status: None,
            health_category: None,
            health_resource_type: None,
            health_resource_id: None,
            health_summary: None,
            health_diagnostic_context: None,
            health_remediation: None,
            idempotency_key: None,
            summary: None,
            details: None,
        };

        for webhook in webhooks {
            if !webhook.subscribes_to(EVENT_TYPE_CASE) {
                continue;
            }
            let inflight_permit = match self.inflight.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        "Webhook case delivery shed: in-flight cap reached"
                    );
                    // A11 (NAN-1747): persist the shed as a failed delivery-log
                    // row (see fire_alert). `event_type` is the fine-grained case
                    // event name; no alert id for case events.
                    self.record(
                        &webhook,
                        None,
                        event_type,
                        None,
                        None,
                        false,
                        Some("shed: in-flight cap"),
                        0,
                    )
                    .await;
                    continue;
                }
            };
            let svc = self.clone();
            let payload = payload.clone();
            let event_type = event_type.to_string();
            tokio::spawn(async move {
                let _inflight = inflight_permit;
                let _permit = svc.semaphore.acquire().await;
                svc.deliver(&webhook, &payload, None, &event_type).await;
            });
        }
    }

    /// Fire `report_ready` webhooks when a scheduled report finishes (NAN-1793).
    ///
    /// Additive event stream (`EVENT_TYPE_REPORT`), gated by the opt-in `report`
    /// subscription category — a future notification-channels layer can route it.
    /// Reuses [`WebhookPayload`]'s generic slots the same way `fire_case_event`
    /// does: `rule_name` carries the report name, `severity` the run status,
    /// `entity` the source type (search | dashboard), and `matched_event_count`
    /// the result row count. Fire-and-forget; never blocks the scheduler.
    #[allow(clippy::too_many_arguments)]
    pub async fn fire_report_ready(
        &self,
        report_id: Uuid,
        report_name: &str,
        source_type: &str,
        status: &str,
        row_count: Option<i64>,
        created_at: chrono::DateTime<Utc>,
    ) {
        let webhooks = match self.repo.list_enabled().await {
            Ok(w) => w,
            Err(e) => {
                error!("Failed to load webhooks: {}", e);
                return;
            }
        };
        if webhooks.is_empty() {
            return;
        }

        let base = self.resolve_base_url().await;

        let payload = WebhookPayload {
            event_type: "report_ready".to_string(),
            kind: Some("report".to_string()),
            alert_id: None,
            rule_id: None,
            rule_name: Some(report_name.to_string()),
            severity: Some(status.to_string()),
            entity: Some(source_type.to_string()),
            link_url: Self::ui_link(
                base.as_deref(),
                &format!(
                    "reports?report={}",
                    crate::typeid::encode(crate::typeid::report::PREFIX, &report_id)
                ),
            ),
            matched_event_count: row_count,
            matched_events: None,
            created_at,
            health_event_id: None,
            health_status: None,
            health_category: None,
            health_resource_type: None,
            health_resource_id: None,
            health_summary: None,
            health_diagnostic_context: None,
            health_remediation: None,
            idempotency_key: None,
            summary: None,
            details: None,
        };

        for webhook in webhooks {
            if !webhook.subscribes_to(EVENT_TYPE_REPORT) {
                continue;
            }
            let inflight_permit = match self.inflight.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        "Webhook report delivery shed: in-flight cap reached"
                    );
                    self.record(
                        &webhook,
                        None,
                        "report_ready",
                        None,
                        None,
                        false,
                        Some("shed: in-flight cap"),
                        0,
                    )
                    .await;
                    continue;
                }
            };
            let svc = self.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                let _inflight = inflight_permit;
                let _permit = svc.semaphore.acquire().await;
                svc.deliver(&webhook, &payload, None, "report_ready").await;
            });
        }
    }

    /// Fire an event of an extension-registered stream
    /// ([`register_extension_event_types`]). Gated by that stream's
    /// subscription AND the channel's severity filter, rendered by the same
    /// channel formatters, delivered and logged by the same spine. The core
    /// knows nothing about the extension's concept: it routes an
    /// [`ExtensionEvent`]. Fire-and-forget; returns how many deliveries were
    /// scheduled (0 when no channel subscribes, or the stream is not
    /// registered in this build).
    pub async fn fire_extension_event(&self, event: &ExtensionEvent) -> usize {
        if !is_subscribable_event_type(event.stream) {
            warn!(stream = event.stream, "Webhook extension event for an unregistered stream; dropped");
            return 0;
        }
        let webhooks = match self.repo.list_enabled().await {
            Ok(w) => w,
            Err(e) => {
                error!("Failed to load webhooks: {}", e);
                return 0;
            }
        };
        let targets: Vec<_> = webhooks
            .into_iter()
            .filter(|w| w.subscribes_to(event.stream) && passes_severity_filter(w, &event.severity))
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let base = self.resolve_base_url().await;
        let link = event.link_path.as_deref().and_then(|path| Self::ui_link(base.as_deref(), path));
        let payload = event.to_payload(link);
        let mut scheduled = 0usize;
        for webhook in targets {
            let inflight_permit = match self.inflight.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        stream = event.stream,
                        "Webhook extension delivery shed: in-flight cap reached"
                    );
                    self.record(&webhook, None, &payload.event_type, None, None, false, Some("shed: in-flight cap"), 0)
                        .await;
                    continue;
                }
            };
            let svc = self.clone();
            let payload = payload.clone();
            scheduled += 1;
            tokio::spawn(async move {
                let _inflight = inflight_permit;
                let _permit = svc.semaphore.acquire().await;
                let event_type = payload.event_type.clone();
                svc.deliver(&webhook, &payload, None, &event_type).await;
            });
        }
        scheduled
    }

    /// Build a request with custom headers and HMAC signature. The `client` is
    /// the per-delivery SSRF-pinned client (see `ssrf_checked_client`).
    ///
    /// **Fails closed on a crypto error.** If a webhook has configured custom
    /// headers or an HMAC secret that cannot be decrypted (e.g. the encryption
    /// key was rotated), this returns `Err` and the caller must NOT send — a
    /// silent downgrade to an unsigned request, or one missing its configured
    /// auth headers, would be a security regression the receiver can't detect.
    fn build_request(
        &self,
        client: &reqwest::Client,
        webhook: &super::models::Webhook,
        payload_bytes: &[u8],
        sign_generic: bool,
    ) -> Result<reqwest::RequestBuilder, String> {
        let mut request = client
            .post(&webhook.url)
            .header("Content-Type", "application/json")
            .header("User-Agent", "NanoSIEM-Webhook/1.0");

        // Custom headers + HMAC signing apply ONLY to the generic channel
        // (`sign_generic`). Provider channels (Slack / Teams / PagerDuty)
        // authenticate by their secret URL or in-body routing key, and their
        // receivers reject unexpected headers; `secret_encrypted` for those
        // holds the routing key, NOT an HMAC secret, so it must never be signed
        // over here.
        if sign_generic {
            // Add custom headers. reqwest's typed `HeaderName`/`HeaderValue`
            // reject CRLF / control chars, so a header key/value can't be used
            // to inject a second header or smuggle a request; an invalid pair
            // surfaces as a build error at send. A decrypt failure fails closed.
            if let Some(ref encrypted) = webhook.headers_encrypted {
                if !encrypted.is_empty() {
                    let headers = self
                        .repo
                        .decrypt_json::<HashMap<String, String>>(encrypted)
                        .map_err(|e| {
                            format!("configured custom headers could not be decrypted: {e}")
                        })?;
                    for (key, value) in &headers {
                        request = request.header(key, value);
                    }
                }
            }

            // Add HMAC signature. If a secret is configured it MUST sign; a
            // decrypt failure fails closed rather than delivering unsigned.
            if let Some(ref encrypted_secret) = webhook.secret_encrypted {
                if !encrypted_secret.is_empty() {
                    let secret = self.repo.decrypt_string(encrypted_secret).map_err(|e| {
                        format!("configured HMAC secret could not be decrypted: {e}")
                    })?;
                    // Sign `<unix_ts>.<body>` (Stripe-style) and send the
                    // timestamp in `X-NanoSIEM-Timestamp` so a receiver can
                    // reject stale replays within a freshness window — HMAC-over-
                    // body alone is replayable forever. A fresh timestamp per
                    // attempt is fine (each retry is an independently-fresh
                    // request).
                    let timestamp = Utc::now().timestamp();
                    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                        .map_err(|e| format!("HMAC init failed: {e}"))?;
                    mac.update(timestamp.to_string().as_bytes());
                    mac.update(b".");
                    mac.update(payload_bytes);
                    let signature = hex::encode(mac.finalize().into_bytes());
                    request = request
                        .header("X-NanoSIEM-Timestamp", timestamp.to_string())
                        .header("X-NanoSIEM-Signature", format!("sha256={}", signature));
                }
            }
        }

        Ok(request)
    }

    /// Render the outbound body for a channel and whether it should be HMAC-
    /// signed (generic only). Decrypts the PagerDuty routing key here (fail
    /// closed — a channel whose secret can't be decrypted must not deliver an
    /// unauthenticated event). Deterministic, so `deliver` computes it once
    /// before the retry loop.
    fn channel_body(
        &self,
        webhook: &super::models::Webhook,
        payload: &WebhookPayload,
    ) -> Result<(Vec<u8>, bool), String> {
        // Strict: an unknown stored channel_type fails closed rather than
        // silently delivering as `generic` (which would sign + ship this row's
        // secret to its endpoint).
        let channel_type = webhook.resolve_channel_type()?;

        // PagerDuty carries its routing key in the encrypted secret column.
        let routing_key = if channel_type == ChannelType::PagerDuty {
            match &webhook.secret_encrypted {
                Some(enc) if !enc.is_empty() => Some(
                    self.repo
                        .decrypt_string(enc)
                        .map_err(|e| format!("PagerDuty routing key could not be decrypted: {e}"))?,
                ),
                _ => None, // build_channel_body reports the missing-key error
            }
        } else {
            None
        };

        let ctx = FormatContext {
            routing_key: routing_key.as_deref(),
        };
        let formatted = build_channel_body(channel_type, payload, &ctx)?;
        Ok((formatted.bytes, formatted.sign_hmac))
    }

    /// Deliver a webhook payload with delivery-time SSRF pinning and bounded
    /// retries, then log a single delivery-log row for the final outcome.
    ///
    /// Retry policy: up to `MAX_DELIVERY_ATTEMPTS` attempts, exponential backoff
    /// (`RETRY_BASE_DELAY_MS` doubling each retry). Transport errors, HTTP 5xx,
    /// and 429 are retried; 2xx succeeds; other 4xx are terminal (a bad request
    /// won't fix itself). Each attempt is traced; only the final result is
    /// persisted to the delivery log (one row per logical delivery). Runs inside
    /// the fire-and-forget spawn, so the backoff sleeps never block the caller.
    /// Non-secret SHA-256 fingerprint of immutable webhook credential material
    /// (URL + encrypted secret/headers) so rotating webhook credentials
    /// immediately resets an open auth circuit without false resets on unrelated
    /// row metadata updates.
    fn webhook_credential_fingerprint(webhook: &super::models::Webhook) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(webhook.url.as_bytes());
        h.update(b"\0");
        if let Some(ref sec) = webhook.secret_encrypted {
            h.update(sec);
        }
        h.update(b"\0");
        if let Some(ref hdr) = webhook.headers_encrypted {
            h.update(hdr);
        }
        hex::encode(&h.finalize()[..16])
    }

    async fn deliver(
        &self,
        webhook: &super::models::Webhook,
        payload: &WebhookPayload,
        alert_id: Option<Uuid>,
        event_type: &str,
    ) -> WebhookTestResult {
        let start = Instant::now();
        let circuit_key = format!("webhook:{}", webhook.id);
        let cred_fp = Self::webhook_credential_fingerprint(webhook);
        if let crate::system_health::AuthCircuitDecision::Blocked {
            retry_after_secs,
            consecutive_failures,
            last_status_code,
            ..
        } = crate::system_health::global_auth_circuit_registry().allow_request(
            &circuit_key,
            Utc::now(),
            Some(cred_fp.as_str()),
        ) {
            let reason = format!(
                "Webhook auth circuit open after {consecutive_failures} consecutive HTTP {} failures (retry in {retry_after_secs}s); update webhook credentials to resume",
                last_status_code.unwrap_or(401)
            );
            warn!(
                webhook_id = %webhook.id,
                webhook_name = %webhook.name,
                event_type = %event_type,
                consecutive_failures,
                retry_after_secs,
                "Webhook delivery failed fast: auth circuit breaker is open"
            );
            let duration_ms = start.elapsed().as_millis() as i32;
            self.record(
                webhook,
                alert_id,
                event_type,
                last_status_code.map(i32::from),
                None,
                false,
                Some(&reason),
                duration_ms,
            )
            .await;
            return WebhookTestResult {
                success: false,
                status_code: last_status_code,
                error: Some(reason),
                duration_ms: start.elapsed().as_millis() as u64,
            };
        }

        // Render the provider-specific body once (deterministic across retries).
        // A formatter or secret-decrypt failure is recorded as a failed delivery
        // and never retried (it won't fix itself).
        let (payload_bytes, sign_generic) = match self.channel_body(webhook, payload) {
            Ok(v) => v,
            Err(reason) => {
                warn!(
                    webhook_id = %webhook.id,
                    webhook_name = %webhook.name,
                    reason = %reason,
                    "Webhook not sent (fail-closed): channel body could not be built"
                );
                let duration_ms = start.elapsed().as_millis() as i32;
                self.record(
                    webhook,
                    alert_id,
                    event_type,
                    None,
                    None,
                    false,
                    Some(&reason),
                    duration_ms,
                )
                .await;
                return WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(reason),
                    duration_ms: duration_ms as u64,
                };
            }
        };

        // Delivery-time SSRF guard: re-resolve + pin to validated IP(s). A
        // blocked target is recorded as a failed delivery and never sent — this
        // closes the DNS-rebind window between config-time validation and fire.
        let client = match Self::ssrf_checked_client(&webhook.url).await {
            Ok(c) => c,
            Err(reason) => {
                warn!(
                    webhook_id = %webhook.id,
                    webhook_name = %webhook.name,
                    reason = %reason,
                    "Webhook delivery blocked by SSRF guard"
                );
                let duration_ms = start.elapsed().as_millis() as i32;
                self.record(
                    webhook,
                    alert_id,
                    event_type,
                    None,
                    None,
                    false,
                    Some(&reason),
                    duration_ms,
                )
                .await;
                return WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(reason),
                    duration_ms: duration_ms as u64,
                };
            }
        };

        for attempt in 1..=MAX_DELIVERY_ATTEMPTS {
            // Fail closed on a crypto error (deterministic — don't burn retries).
            let request = match self.build_request(&client, webhook, &payload_bytes, sign_generic) {
                Ok(r) => r,
                Err(reason) => {
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        reason = %reason,
                        "Webhook not sent (fail-closed): request could not be built with configured auth"
                    );
                    let duration_ms = start.elapsed().as_millis() as i32;
                    self.record(
                        webhook,
                        alert_id,
                        event_type,
                        None,
                        None,
                        false,
                        Some(&reason),
                        duration_ms,
                    )
                    .await;
                    return WebhookTestResult {
                        success: false,
                        status_code: None,
                        error: Some(reason),
                        duration_ms: duration_ms as u64,
                    };
                }
            };
            let request = if let Some(key) = payload.idempotency_key.as_deref() {
                request.header("X-NanoSIEM-Idempotency-Key", key)
            } else {
                request
            };
            match request.body(payload_bytes.clone()).send().await {
                Ok(response) => {
                    let status = response.status().as_u16() as i32;
                    let success = response.status().is_success();
                    let retryable = response.status().is_server_error() || status == 429;
                    let body = Self::read_body_capped(response).await;

                    if success {
                        let was_open =
                            crate::system_health::global_auth_circuit_registry().record_success(
                                &circuit_key,
                                Utc::now(),
                                Some(cred_fp.as_str()),
                            );
                        let pool = self.repo.pool();
                        crate::system_health::resolve_auth_circuit_if_closed(
                            &pool,
                            &circuit_key,
                            was_open,
                        )
                        .await;
                        info!(
                            webhook_id = %webhook.id,
                            webhook_name = %webhook.name,
                            status_code = status,
                            attempt,
                            "Webhook delivered successfully"
                        );
                        let duration_ms = start.elapsed().as_millis() as i32;
                        self.record(
                            webhook,
                            alert_id,
                            event_type,
                            Some(status),
                            Some(&body),
                            true,
                            None,
                            duration_ms,
                        )
                        .await;
                        return WebhookTestResult {
                            success: true,
                            status_code: Some(status as u16),
                            error: None,
                            duration_ms: duration_ms as u64,
                        };
                    }

                    if retryable && attempt < MAX_DELIVERY_ATTEMPTS {
                        let delay = RETRY_BASE_DELAY_MS << (attempt - 1);
                        warn!(
                            webhook_id = %webhook.id,
                            status_code = status,
                            attempt,
                            next_delay_ms = delay,
                            "Webhook returned retryable status; retrying"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }

                    // Terminal 4xx, or a retryable status on the final attempt.
                    // Trip the shared webhook circuit ONLY on HTTP 401 (invalid/expired
                    // credentials), NOT HTTP 403 which can come from a per-payload WAF rule.
                    let status_u16 = status as u16;
                    if status_u16 == 401 {
                        let registry = crate::system_health::global_auth_circuit_registry();
                        let outcome = registry.record_auth_failure(
                            &circuit_key,
                            &webhook.name,
                            status_u16,
                            "Webhook endpoint returned HTTP 401",
                            Utc::now(),
                            Some(cred_fp.as_str()),
                        );
                        let pool = self.repo.pool();
                        crate::system_health::publish_auth_circuit_if_opened(
                            &pool,
                            registry,
                            &circuit_key,
                            &outcome,
                            "webhook_service",
                        )
                        .await;
                    } else {
                        crate::system_health::global_auth_circuit_registry()
                            .record_non_auth_error(&circuit_key, Utc::now());
                    }
                    warn!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        status_code = status,
                        attempt,
                        "Webhook delivery failed (non-success status)"
                    );
                    let duration_ms = start.elapsed().as_millis() as i32;
                    let err = format!("HTTP {status} after {attempt} attempt(s)");
                    self.record(
                        webhook,
                        alert_id,
                        event_type,
                        Some(status),
                        Some(&body),
                        false,
                        Some(&err),
                        duration_ms,
                    )
                    .await;
                    return WebhookTestResult {
                        success: false,
                        status_code: Some(status as u16),
                        error: Some(err),
                        duration_ms: duration_ms as u64,
                    };
                }
                Err(e) => {
                    // F-39: strip the URL from the transport error — reqwest
                    // formats it as "… for url (<full-url>)", and for a
                    // Slack/Teams webhook the URL path IS the bearer credential.
                    // This string is persisted to the delivery log and emitted
                    // to tracing, so it must never carry the secret.
                    let error_msg = e.without_url().to_string();

                    if attempt < MAX_DELIVERY_ATTEMPTS {
                        let delay = RETRY_BASE_DELAY_MS << (attempt - 1);
                        warn!(
                            webhook_id = %webhook.id,
                            error = %error_msg,
                            attempt,
                            next_delay_ms = delay,
                            "Webhook transport error; retrying"
                        );
                        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                        continue;
                    }

                    error!(
                        webhook_id = %webhook.id,
                        webhook_name = %webhook.name,
                        error = %error_msg,
                        attempt,
                        "Webhook delivery failed (transport error, retries exhausted)"
                    );
                    crate::system_health::global_auth_circuit_registry()
                        .record_non_auth_error(&circuit_key, Utc::now());
                    let duration_ms = start.elapsed().as_millis() as i32;
                    let err = format!("{error_msg} after {attempt} attempt(s)");
                    self.record(
                        webhook,
                        alert_id,
                        event_type,
                        None,
                        None,
                        false,
                        Some(&err),
                        duration_ms,
                    )
                    .await;
                    return WebhookTestResult {
                        success: false,
                        status_code: None,
                        error: Some(err),
                        duration_ms: duration_ms as u64,
                    };
                }
            }
        }

        WebhookTestResult {
            success: false,
            status_code: None,
            error: Some("delivery attempts exhausted".to_string()),
            duration_ms: start.elapsed().as_millis() as u64,
        }
    }

    /// Deliver one durable payload to a pre-selected channel and wait for its
    /// final result. The caller owns outbox retry state; this method continues
    /// to provide the existing SSRF pinning, HMAC signing, provider formatting,
    /// bounded HTTP retries, and ordinary webhook delivery log.
    pub async fn deliver_persisted(
        &self,
        webhook_id: Uuid,
        payload: &WebhookPayload,
        subscription_type: &str,
        delivery_event_type: &str,
    ) -> Result<WebhookTestResult, String> {
        let webhook = self
            .repo
            .get(webhook_id)
            .await
            .map_err(|e| format!("Webhook not found: {e}"))?;
        if !webhook.enabled {
            return Err("notification channel is disabled".to_string());
        }
        if !webhook.subscribes_to(subscription_type) {
            return Err(format!(
                "notification channel is not subscribed to {subscription_type}"
            ));
        }
        let _permit = self.semaphore.acquire().await;
        Ok(self
            .deliver(&webhook, payload, None, delivery_event_type)
            .await)
    }

    /// Deliver a payload to a channel explicitly chosen by an operator (e.g.
    /// per-source health alert rules, NAN-6187).
    ///
    /// Unlike broadcast [`Self::deliver_persisted`], this does not require the
    /// channel's global `event_types` filter to include the stream because the
    /// operator explicitly bound this channel to the source rule. Still enforces
    /// `webhook.enabled`, SSRF pinning, auth circuit breaker, HMAC signing /
    /// provider formatting (Slack, Teams, PagerDuty), retries, and delivery logs.
    pub async fn deliver_to_channel(
        &self,
        webhook_id: Uuid,
        payload: &WebhookPayload,
        delivery_event_type: &str,
    ) -> Result<WebhookTestResult, String> {
        let webhook = self
            .repo
            .get(webhook_id)
            .await
            .map_err(|e| format!("Webhook not found: {e}"))?;
        if !webhook.enabled {
            return Err("notification channel is disabled".to_string());
        }
        let _permit = self.semaphore.acquire().await;
        Ok(self
            .deliver(&webhook, payload, None, delivery_event_type)
            .await)
    }

    /// Deliver one extension event to ONE pre-selected channel and wait for
    /// the result (the durable path: the caller owns its outbox and retry
    /// state). The link is resolved here, the payload is the same bounded
    /// [`ExtensionEvent::to_payload`], and the existing spine applies (SSRF
    /// pinning, signing, provider formatter, bounded HTTP retries, delivery
    /// log, the channel's subscription check). The channel's severity filter
    /// is re-checked: a filter edited after the event was queued still holds.
    pub async fn deliver_extension_event(
        &self,
        webhook_id: Uuid,
        event: &ExtensionEvent,
    ) -> Result<WebhookTestResult, String> {
        if !is_subscribable_event_type(event.stream) {
            return Err(format!("stream {} is not registered in this build", event.stream));
        }
        let webhook = self.repo.get(webhook_id).await.map_err(|e| format!("Webhook not found: {e}"))?;
        if !passes_severity_filter(&webhook, &event.severity) {
            return Err("the channel's severity filter no longer admits this event".to_string());
        }
        let base = self.resolve_base_url().await;
        let link = event.link_path.as_deref().and_then(|path| Self::ui_link(base.as_deref(), path));
        let payload = event.to_payload(link);
        self.deliver_persisted(webhook_id, &payload, event.stream, &payload.event_type).await
    }

    /// Persist a single delivery-log row, logging (but not propagating) a
    /// logging failure. Centralizes the `log_delivery` error handling shared by
    /// `deliver` and `send_test`.
    #[allow(clippy::too_many_arguments)]
    async fn record(
        &self,
        webhook: &super::models::Webhook,
        alert_id: Option<Uuid>,
        event_type: &str,
        status_code: Option<i32>,
        response_body: Option<&str>,
        success: bool,
        error_message: Option<&str>,
        duration_ms: i32,
    ) {
        if let Err(e) = self
            .repo
            .log_delivery(
                webhook.id,
                alert_id,
                event_type,
                status_code,
                response_body,
                success,
                error_message,
                Some(duration_ms),
            )
            .await
        {
            error!(webhook_id = %webhook.id, "Failed to log webhook delivery: {}", e);
        }
    }

    /// One delivery attempt of a caller-rendered body to a caller-held
    /// channel snapshot: no re-fetch of the channel row, no internal retry.
    ///
    /// For callers that own their retry / approval state and must not have a
    /// request silently repeated (a receiver that may already have acted).
    /// The SSRF pin, custom headers and HMAC signing (when `sign_hmac`) are
    /// the same as every other delivery. The outcome says whether the request
    /// can have reached the receiver.
    pub async fn send_once(
        &self,
        webhook: &super::models::Webhook,
        body: Vec<u8>,
        sign_hmac: bool,
        idempotency_key: Option<&str>,
        event_type: &str,
    ) -> SingleAttempt {
        let start = Instant::now();
        let circuit_key = format!("webhook:{}", webhook.id);
        let cred_fp = Self::webhook_credential_fingerprint(webhook);
        if let crate::system_health::AuthCircuitDecision::Blocked {
            retry_after_secs,
            consecutive_failures,
            last_status_code,
            ..
        } = crate::system_health::global_auth_circuit_registry().allow_request(
            &circuit_key,
            Utc::now(),
            Some(cred_fp.as_str()),
        ) {
            let reason = format!(
                "webhook auth circuit open after {consecutive_failures} consecutive 401 failures (retry in {retry_after_secs}s)"
            );
            warn!(
                webhook_id = %webhook.id,
                webhook_name = %webhook.name,
                event_type = %event_type,
                consecutive_failures,
                retry_after_secs,
                "Single-attempt webhook delivery refused: auth circuit breaker is open"
            );
            let duration_ms = start.elapsed().as_millis() as i32;
            self.record(
                webhook,
                None,
                event_type,
                last_status_code.map(i32::from),
                None,
                false,
                Some(&reason),
                duration_ms,
            )
            .await;
            return SingleAttempt {
                outcome: SingleAttemptOutcome::NotSent,
                status_code: last_status_code,
                error: Some(reason),
            };
        }
        let outcome = async {
            let client = match Self::ssrf_checked_client(&webhook.url).await {
                Ok(c) => c,
                Err(reason) => return (SingleAttemptOutcome::Blocked, None, Some(reason)),
            };
            let request = match self.build_request(&client, webhook, &body, sign_hmac) {
                Ok(r) => r,
                Err(reason) => return (SingleAttemptOutcome::NotSent, None, Some(reason)),
            };
            let request = match idempotency_key {
                Some(key) => request.header("X-NanoSIEM-Idempotency-Key", key),
                None => request,
            };
            match request.body(body.clone()).send().await {
                Ok(response) => {
                    let status = response.status();
                    let _ = Self::read_body_capped(response).await;
                    if status.is_success() {
                        (SingleAttemptOutcome::Delivered, Some(status.as_u16()), None)
                    } else if status.is_server_error() {
                        // The receiver may have acted before failing.
                        (SingleAttemptOutcome::MaybeDelivered, Some(status.as_u16()), Some(format!("HTTP {status}")))
                    } else {
                        (SingleAttemptOutcome::Rejected, Some(status.as_u16()), Some(format!("HTTP {status}")))
                    }
                }
                // F-39: never carry the URL (a bearer credential) in the error.
                Err(e) if e.is_connect() || e.is_builder() => {
                    (SingleAttemptOutcome::NotSent, None, Some(e.without_url().to_string()))
                }
                Err(e) => (SingleAttemptOutcome::MaybeDelivered, None, Some(e.without_url().to_string())),
            }
        }
        .await;
        let (outcome, status, error) = outcome;
        let registry = crate::system_health::global_auth_circuit_registry();
        if outcome == SingleAttemptOutcome::Delivered {
            let was_open = registry.record_success(&circuit_key, Utc::now(), Some(cred_fp.as_str()));
            let pool = self.repo.pool();
            crate::system_health::resolve_auth_circuit_if_closed(&pool, &circuit_key, was_open)
                .await;
        } else if status == Some(401) {
            let auth_out = registry.record_auth_failure(
                &circuit_key,
                &webhook.name,
                401,
                "Webhook endpoint returned HTTP 401",
                Utc::now(),
                Some(cred_fp.as_str()),
            );
            let pool = self.repo.pool();
            crate::system_health::publish_auth_circuit_if_opened(
                &pool,
                registry,
                &circuit_key,
                &auth_out,
                "webhook_service",
            )
            .await;
        } else {
            registry.record_non_auth_error(&circuit_key, Utc::now());
        }
        let duration_ms = start.elapsed().as_millis() as i32;
        self.record(
            webhook,
            None,
            event_type,
            status.map(i32::from),
            None,
            outcome == SingleAttemptOutcome::Delivered,
            error.as_deref(),
            duration_ms,
        )
        .await;
        SingleAttempt { outcome, status_code: status, error }
    }

    /// Decrypt a channel's stored secret (the PagerDuty routing key, or the
    /// generic channel's HMAC secret) for a caller rendering its own body.
    pub fn channel_secret(&self, webhook: &super::models::Webhook) -> Result<Option<String>, String> {
        match &webhook.secret_encrypted {
            Some(enc) if !enc.is_empty() => self
                .repo
                .decrypt_string(enc)
                .map(Some)
                .map_err(|e| format!("channel secret could not be decrypted: {e}")),
            _ => Ok(None),
        }
    }

    /// Send a synchronous test delivery to a webhook endpoint.
    pub async fn send_test(&self, webhook_id: Uuid) -> Result<WebhookTestResult, String> {
        let webhook = self
            .repo
            .get(webhook_id)
            .await
            .map_err(|e| format!("Webhook not found: {}", e))?;

        let base = self.resolve_base_url().await;
        let payload = WebhookPayload {
            event_type: "webhook.test".to_string(),
            kind: None,
            alert_id: None,
            rule_id: None,
            rule_name: Some("nano test notification".to_string()),
            severity: Some("informational".to_string()),
            entity: None,
            link_url: Self::ui_link(base.as_deref(), "settings/notifications"),
            matched_event_count: Some(0),
            matched_events: Some(vec![]),
            created_at: Utc::now(),
            health_event_id: None,
            health_status: None,
            health_category: None,
            health_resource_type: None,
            health_resource_id: None,
            health_summary: None,
            health_diagnostic_context: None,
            health_remediation: None,
            idempotency_key: None,
            summary: None,
            details: None,
        };

        let start = Instant::now();

        // Render the body for this channel's type (Slack/Teams/PagerDuty/generic).
        // A formatter or secret-decrypt failure surfaces as a failed test rather
        // than a 500 — the operator sees exactly why nothing could be sent.
        let (payload_bytes, sign_generic) = match self.channel_body(&webhook, &payload) {
            Ok(v) => v,
            Err(reason) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let _ = self
                    .repo
                    .log_delivery(
                        webhook.id,
                        None,
                        "webhook.test",
                        None,
                        None,
                        false,
                        Some(&reason),
                        Some(duration_ms as i32),
                    )
                    .await;
                return Ok(WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(reason),
                    duration_ms,
                });
            }
        };

        // Test delivery is a single, synchronous attempt (immediate UX feedback,
        // no retries), but still SSRF-pinned like real delivery.
        let client = match Self::ssrf_checked_client(&webhook.url).await {
            Ok(c) => c,
            Err(reason) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let _ = self
                    .repo
                    .log_delivery(
                        webhook.id,
                        None,
                        "webhook.test",
                        None,
                        None,
                        false,
                        Some(&reason),
                        Some(duration_ms as i32),
                    )
                    .await;
                return Ok(WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(reason),
                    duration_ms,
                });
            }
        };

        let request = match self.build_request(&client, &webhook, &payload_bytes, sign_generic) {
            Ok(r) => r,
            Err(reason) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let _ = self
                    .repo
                    .log_delivery(
                        webhook.id,
                        None,
                        "webhook.test",
                        None,
                        None,
                        false,
                        Some(&reason),
                        Some(duration_ms as i32),
                    )
                    .await;
                return Ok(WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(reason),
                    duration_ms,
                });
            }
        };
        let result = request.body(payload_bytes).send().await;
        let duration_ms = start.elapsed().as_millis() as u64;

        match result {
            Ok(response) => {
                let status = response.status().as_u16();
                let success = response.status().is_success();
                let body = Self::read_body_capped(response).await;

                // Log test delivery
                let _ = self
                    .repo
                    .log_delivery(
                        webhook.id,
                        None,
                        "webhook.test",
                        Some(status as i32),
                        Some(&body),
                        success,
                        if success {
                            None
                        } else {
                            Some("Non-success status code")
                        },
                        Some(duration_ms as i32),
                    )
                    .await;

                if success {
                    let circuit_key = format!("webhook:{}", webhook.id);
                    let cred_fp = Self::webhook_credential_fingerprint(&webhook);
                    let _ = crate::system_health::global_auth_circuit_registry().record_success(
                        &circuit_key,
                        Utc::now(),
                        Some(cred_fp.as_str()),
                    );
                    // Explicit operator test succeeded: resolve any cross-replica or
                    // post-restart PG circuit alert immediately.
                    let pool = self.repo.pool();
                    crate::system_health::resolve_auth_circuit_if_closed(&pool, &circuit_key, true)
                        .await;
                }

                Ok(WebhookTestResult {
                    success,
                    status_code: Some(status),
                    error: if success {
                        None
                    } else {
                        Some(format!("HTTP {}", status))
                    },
                    duration_ms,
                })
            }
            Err(e) => {
                // F-39: strip the URL from the transport error — it is returned
                // directly in the test-endpoint API response and logged, and a
                // Slack/Teams webhook URL path is a bearer credential.
                let error_msg = e.without_url().to_string();

                let _ = self
                    .repo
                    .log_delivery(
                        webhook.id,
                        None,
                        "webhook.test",
                        None,
                        None,
                        false,
                        Some(&error_msg),
                        Some(duration_ms as i32),
                    )
                    .await;

                Ok(WebhookTestResult {
                    success: false,
                    status_code: None,
                    error: Some(error_msg),
                    duration_ms,
                })
            }
        }
    }

    /// Get the repository (for use by API handlers)
    pub fn repo(&self) -> &WebhookRepository {
        &self.repo
    }
}

/// Result of [`WebhookService::send_once`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SingleAttemptOutcome {
    /// 2xx.
    Delivered,
    /// A terminal non-5xx refusal: the receiver did not act.
    Rejected,
    /// Refused by the delivery-time SSRF guard; nothing was sent.
    Blocked,
    /// Nothing left this process (no connection, or the request could not be built).
    NotSent,
    /// The request may have reached the receiver (5xx, timeout, reset).
    MaybeDelivered,
}

#[derive(Debug, Clone)]
pub struct SingleAttempt {
    pub outcome: SingleAttemptOutcome,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// Extract the distinct origin `source_type`s from a stored `matched_events`
/// blob (NAN-1800). Returns `(source_types, fully_attributed)`:
///
/// - `source_types`: deduped, normalized (`trim` + `lowercase` — OCSF
///   `source_type` is NOT ingest-lowercased) values found either in the
///   ingest-controlled per-event field or the engine-written aggregate stamp.
/// - `fully_attributed`: `true` only when the blob is a non-empty array whose
///   EVERY element carries a usable per-event `source_type` or a non-empty,
///   well-formed `_nano_source_types` stamp. Empty arrays, non-array blobs, and
///   malformed/unattributed elements are NOT fully attributed — the caller
///   must treat those fail-closed.
///
/// Pure so the attribution semantics are unit-testable without a database.
pub(crate) fn origin_source_types(matched_events: &serde_json::Value) -> (Vec<String>, bool) {
    let Some(events) = matched_events.as_array() else {
        return (Vec::new(), false);
    };
    if events.is_empty() {
        return (Vec::new(), false);
    }
    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut fully_attributed = true;
    for event in events {
        let mut event_attributed = false;
        let mut external_source_present = false;

        // NAN-2155 (codex round 3): the per-event `source_type` is
        // ingest-controlled. A sender claiming the reserved
        // unresolved-provenance sentinel is treated as UNATTRIBUTED (not as an
        // unresolved origin), which is the fail-closed direction here — the
        // caller redacts an unattributed blob whenever any restriction exists.
        let external_source = event
            .get("source_type")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty());
        if let Some(source_type) = external_source {
            external_source_present = true;
            if !crate::auth::is_reserved_source_type(&source_type) {
                types.insert(source_type);
                event_attributed = true;
            }
        }

        // Only engine-stamped aggregate rows lack a non-empty external field.
        // Ignore `_nano_source_types` beside a real (or forged reserved)
        // per-event field: accepting both would let ingest/query-controlled data
        // impersonate the engine annotation and suppress webhook delivery.
        if !external_source_present {
            // NAN-2155 (branch-wide review): aggregate rows intentionally lack the
            // per-event field. Their authoritative origin is the engine-written
            // annotation that also becomes `alerts.source_types`. Harvest it here
            // so the unresolved sentinel reaches `SourceScopeResolver::any_restricted`
            // and redacts unconditionally, even when the registry is empty.
            if let Some(stamp) = event.get("_nano_source_types") {
                match stamp.as_array() {
                    Some(values) if !values.is_empty() => {
                        let mut stamp_valid = true;
                        for value in values {
                            match value
                                .as_str()
                                .map(|s| s.trim().to_lowercase())
                                .filter(|s| !s.is_empty())
                            {
                                Some(source_type) => {
                                    // Unlike the ingest-controlled field above, the
                                    // engine annotation is the one channel allowed
                                    // to carry the reserved sentinel.
                                    types.insert(source_type);
                                }
                                None => stamp_valid = false,
                            }
                        }
                        if stamp_valid {
                            event_attributed = true;
                        } else {
                            fully_attributed = false;
                        }
                    }
                    // NAN-2227: an EMPTY array is a positive engine statement —
                    // "I resolved this window's provenance and nothing about it
                    // is source-derived" — not a failure to resolve. Two engine
                    // branches emit it deliberately:
                    //
                    //   * `ReservedOnly` — the window WAS attributed, but only to
                    //     forged reserved names we refuse to honour. Treating that
                    //     as unattributed would let one forged `X-Source-Type`
                    //     suppress a detection's evidence.
                    //   * `DatasetProvenance::NotSourceDerived` — spans/metrics,
                    //     whose tables have no `source_type` column and are not
                    //     covered by per-source RBAC at all.
                    //
                    // Every FAILURE branch stamps `fail_closed_stamp`, which is
                    // never empty (it always unions the sentinel and `audit`), so
                    // "empty" cannot arise from a fail-closed path. The stamp key
                    // is `_nano_`-prefixed and unforgeable by ingest, so this
                    // cannot be reached by a sender.
                    Some(values) if values.is_empty() => event_attributed = true,
                    // A non-array stamp is malformed and may not certify anything.
                    _ => fully_attributed = false,
                }
            }
        }

        if !event_attributed {
            fully_attributed = false;
        }
    }
    (types.into_iter().collect(), fully_attributed)
}
