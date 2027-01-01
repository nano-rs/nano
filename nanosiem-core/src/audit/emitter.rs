// SPDX-License-Identifier: AGPL-3.0-or-later

//! Audit Event Emitter
//!
//! Writes audit events directly to ClickHouse for searchability.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde_json::json;

use super::outbox::SecurityAuditOutbox;
use super::{AuditEvent, AuditSource};
use crate::db::DualPool;
use crate::ingestion::ClickHouseLogRow;

/// Default `nanostore` HTTP ingest endpoint when `NANO_OCSF_DATA_DIR` is set
/// and `NANO_OCSF_INGEST_URL` is not explicitly configured.
pub const DEFAULT_NANO_OCSF_INGEST_URL: &str = "http://127.0.0.1:18080/ingest";

/// Timeout for HTTP audit delivery to `nanostore` ingest (15s accommodates WAL
/// flush / compaction bursts without premature client timeouts that trigger
/// in-flight `409 Conflict` idempotency retries).
pub(super) const NANO_INGEST_HTTP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

fn normalize_nano_ingest_endpoint_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with("/ingest") {
        Some(trimmed.to_string())
    } else if let Some(base) = trimmed.strip_suffix("/health") {
        Some(format!("{base}/ingest"))
    } else {
        Some(format!("{trimmed}/ingest"))
    }
}

/// Parse a comma- or whitespace-separated list of `nanostore` HTTP ingest endpoints,
/// normalizing each URL to `/ingest` and deduplicating while preserving order (WS3 P1-6).
pub fn parse_nano_ocsf_ingest_urls(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        if let Some(norm) = normalize_nano_ingest_endpoint_url(part) {
            if !out.iter().any(|existing| existing == &norm) {
                out.push(norm);
            }
        }
    }
    out
}

/// Resolve ALL configured `nanostore` HTTP ingest URLs for Multi-VM failover (WS3 P1-6).
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_URLS` (comma/whitespace-separated list, plus `NANO_OCSF_INGEST_URL` if distinct)
/// 2. `NANO_OCSF_INGEST_URL` (if set and non-empty)
/// 3. `http://127.0.0.1:18080/ingest` when `NANO_OCSF_DATA_DIR` is set and non-empty
pub fn resolve_nano_ocsf_ingest_urls() -> Vec<String> {
    resolve_nano_ocsf_ingest_urls_with(|k| std::env::var(k).ok())
}

pub(crate) fn resolve_nano_ocsf_ingest_urls_with(
    get: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut urls = Vec::new();
    if let Some(raw_list) = get("NANO_OCSF_INGEST_URLS") {
        for url in parse_nano_ocsf_ingest_urls(&raw_list) {
            if !urls.iter().any(|e| e == &url) {
                urls.push(url);
            }
        }
    }
    if let Some(raw_single) = get("NANO_OCSF_INGEST_URL") {
        let trimmed = raw_single.trim();
        if !trimmed.is_empty() {
            // Preserve exact configured single URL (e.g. custom path in tests), falling back to
            // dedup check against normalized entries.
            if !urls.iter().any(|e| e == trimmed) {
                urls.push(trimmed.to_string());
            }
        }
    }
    if !urls.is_empty() {
        return urls;
    }
    if let Some(dir) = get("NANO_OCSF_DATA_DIR") {
        if !dir.trim().is_empty() {
            return vec![DEFAULT_NANO_OCSF_INGEST_URL.to_string()];
        }
    }
    Vec::new()
}

/// Resolve the primary `nanostore` HTTP ingest URL from environment variables.
///
/// Precedence:
/// 1. First entry of `NANO_OCSF_INGEST_URLS` (if set and non-empty)
/// 2. `NANO_OCSF_INGEST_URL` (if set and non-empty)
/// 3. `http://127.0.0.1:18080/ingest` when `NANO_OCSF_DATA_DIR` is set and non-empty
/// 4. `None` (ClickHouse mode — all ClickHouse paths stay 100% untouched)
pub fn resolve_nano_ocsf_ingest_url() -> Option<String> {
    resolve_nano_ocsf_ingest_urls().into_iter().next()
}

/// Idempotency header NanoStore ingest deduplicates on (per tenant, body-hash checked).
pub const NANO_IDEMPOTENCY_KEY_HEADER: &str = "Idempotency-Key";

/// Concurrent per-event requests in one durable nanostore delivery.
const NANO_AUDIT_SEND_CONCURRENCY: usize = 8;

/// `Idempotency-Key` for one audit event request: `audit-` + 128 bits of the SHA-256 of the
/// internal token the request carries (if any) and the body. Ingest keys idempotency by tenant
/// and body, not by how the request is trusted, so binding the token keeps a trusted delivery
/// and an untrusted (or wrongly authenticated) one of the same body from being taken for each
/// other. The key is a one-way hash; it does not expose the token.
pub(crate) fn nano_audit_idempotency_key(body: &[u8], internal_token: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    match internal_token {
        Some(tok) => {
            h.update(b"t");
            h.update((tok.len() as u64).to_le_bytes());
            h.update(tok.as_bytes());
        }
        None => h.update(b"u"),
    }
    h.update(body);
    format!("audit-{}", hex::encode(&h.finalize()[..16]))
}

/// HTTP header carrying the `nanostore` ingest authentication token (`NEW-P0-2`).
pub const NANO_INGEST_TOKEN_HEADER: &str = "X-Nano-Ingest-Token";

/// HTTP header carrying the internal control token. NanoStore ingest trusts a body as direct
/// OCSF only when this header matches its `NANO_INTERNAL_CONTROL_TOKEN` (C1); audit events
/// sent with only the ingest token land as `class_uid = 0` with every field under
/// `unmapped.*` (R2 bug 4).
pub const NANO_INTERNAL_TOKEN_HEADER: &str = "X-Nano-Internal-Token";

/// The internal control token for NanoStore audit writes (`NANO_INTERNAL_CONTROL_TOKEN`, alias
/// `NANO_OCSF_INTERNAL_TOKEN`). Logs one warning per process when it is missing, since the
/// audit events then cannot be stored as OCSF.
fn resolve_audit_internal_token() -> Option<String> {
    let token = crate::enrichment::nano_feeds::resolve_nano_internal_control_token();
    if token.is_none() {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            tracing::warn!(
                "NANO_INTERNAL_CONTROL_TOKEN is not set: audit events sent to NanoStore ingest \
                 cannot be trusted as OCSF and will be stored as class_uid 0 with their fields \
                 under unmapped.*. Set the same NANO_INTERNAL_CONTROL_TOKEN on the API, jobs and \
                 ingest services."
            );
        });
    }
    token
}

/// Resolve the `nanostore` HTTP ingest authentication token from environment variables.
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_TOKEN` (trimmed, non-empty)
/// 2. `NANO_INGEST_TOKEN` (trimmed, non-empty)
/// 3. First non-empty comma-separated entry of `NANO_INGEST_TOKENS`
pub fn resolve_nano_ocsf_ingest_token() -> Option<String> {
    if let Ok(tok) = std::env::var("NANO_OCSF_INGEST_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(tok) = std::env::var("NANO_INGEST_TOKEN") {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Ok(raw) = std::env::var("NANO_INGEST_TOKENS") {
        if let Some(first) = raw.split(',').map(str::trim).find(|s| !s.is_empty()) {
            return Some(first.to_string());
        }
    }
    None
}

fn build_nano_http_client() -> reqwest::Client {
    crate::internal_tls_client::nanostore_client_builder()
        .timeout(NANO_INGEST_HTTP_TIMEOUT)
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn is_valid_ocsf_email(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') || !domain.contains('.') {
        return false;
    }
    let local_ok = local.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'/'
                    | b'='
                    | b'?'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'{'
                    | b'|'
                    | b'}'
                    | b'~'
                    | b'.'
                    | b'-'
            )
    });
    let (dom_head, dom_tail) = match domain.split_once('.') {
        Some((h, t)) if !h.is_empty() && !t.is_empty() => (h, t),
        _ => return false,
    };
    let head_ok = dom_head
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let tail_ok = dom_tail
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    local_ok && head_ok && tail_ok
}

fn infer_actor_email(event: &AuditEvent) -> Option<String> {
    if let Some(ref name) = event.actor_name {
        let trimmed = name.trim();
        if is_valid_ocsf_email(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    event.details.as_ref().and_then(|d| {
        d.get("actor_email")
            .or_else(|| d.get("email"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| is_valid_ocsf_email(s))
            .map(String::from)
    })
}

fn auth_activity_for_action(action: &str) -> (i64, &'static str) {
    let lc = action.to_ascii_lowercase();
    if lc.contains("logout") || lc.contains("logoff") || lc.contains("session_terminated") {
        (2, "Logoff")
    } else if lc.contains("login")
        || lc.contains("logon")
        || lc.contains("mfa")
        || lc.contains("oidc")
        || lc.contains("auth")
    {
        (1, "Logon")
    } else if lc.contains("refresh") || lc.contains("token") || lc.contains("ticket") {
        (3, "Authentication Ticket")
    } else {
        (99, "Other")
    }
}

fn api_activity_for_action(action: &str) -> (i64, &'static str) {
    let lc = action.to_ascii_lowercase();
    if lc.contains("creat") || lc.contains("import") || lc.contains("install") {
        (1, "Create")
    } else if lc.contains("read")
        || lc.contains("export")
        || lc.contains("view")
        || lc.contains("download")
    {
        (2, "Read")
    } else if lc.contains("updat")
        || lc.contains("enabl")
        || lc.contains("disabl")
        || lc.contains("chang")
        || lc.contains("edit")
    {
        (3, "Update")
    } else if lc.contains("delet") || lc.contains("remov") || lc.contains("uninstall") {
        (4, "Delete")
    } else {
        (99, "Other")
    }
}

/// Serialize a platform [`AuditEvent`] into a pure canonical **OCSF 1.10.0 JSON** event
/// for native `nanostore` ingestion (`NAN-6009`, upgraded to OCSF `1.10.0` in `NAN-6010`,
/// promoted to zero-`unmapped` canonical OCSF `1.10.0` in `NAN-6085`).
///
/// - `AuditSource::Auth` -> `class_uid = 3002` (`Authentication`), populating canonical
///   `user`, `actor`, `service`, `api` (under `cloud` profile), `session` (when
///   `resource_type == "session"`), `authentication_token` (for API key auth),
///   `observables` (for resource attributes), `src_endpoint`, and `http_request`.
/// - All other sources -> `class_uid = 6003` (`API Activity`), populating canonical
///   `actor`, `api.{operation,service,request,token}`, `resources[]`, `src_endpoint`,
///   and `http_request`.
/// - Structured `details` live in canonical `api.request.data` (with `api.request.uid`).
/// - Sets `metadata.version = "1.10.0"`, `metadata.log_source = "audit"`,
///   `metadata.log_name = "audit"`, `metadata.uid = event_id`, and `source_type = "audit"`.
/// - Emits **zero `unmapped` keys** (omits `unmapped` completely).
pub fn audit_event_to_nano_ocsf(event: &AuditEvent) -> serde_json::Value {
    let (status_id, status_title) = if event.success {
        (1i64, "Success")
    } else {
        (2i64, "Failure")
    };
    let event_id_str = event.event_id.to_string();
    let actor_id_str = event.actor_id.map(|id| id.to_string());
    let actor_name = event
        .actor_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let api_key_id_str = event.api_key_id.map(|id| id.to_string());
    let api_key_name = event
        .api_key_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resource_type = event
        .resource_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let resource_id_str = event.resource_id.map(|id| id.to_string());
    let resource_name = event
        .resource_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let ip_address = event
        .ip_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let user_agent = event
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let actor_email = infer_actor_email(event);
    let source_str = event.source.to_string();
    let message = event.message();

    // Canonical OCSF `user` object (satisfies `at_least_one: [account, name, uid]` when present).
    let user_obj: Option<serde_json::Value> = if actor_id_str.is_some() || actor_name.is_some() {
        let mut u = serde_json::Map::new();
        if let Some(name) = actor_name {
            u.insert("name".to_string(), json!(name));
        }
        if let Some(ref uid) = actor_id_str {
            u.insert("uid".to_string(), json!(uid));
        }
        if let Some(ref email) = actor_email {
            u.insert("email_addr".to_string(), json!(email));
        }
        Some(serde_json::Value::Object(u))
    } else {
        None
    };

    // Canonical OCSF `actor` object (satisfies `at_least_one: [process, user, ..., invoked_by, app_name, app_uid]`).
    let mut actor_map = serde_json::Map::new();
    if let Some(ref u) = user_obj {
        actor_map.insert("user".to_string(), u.clone());
    }
    if let Some(ref key_id) = api_key_id_str {
        actor_map.insert("app_uid".to_string(), json!(key_id));
    }
    if let Some(key_name) = api_key_name {
        actor_map.insert("app_name".to_string(), json!(key_name));
    }
    if actor_map.is_empty() {
        actor_map.insert("invoked_by".to_string(), json!("system"));
    }
    let actor_val = serde_json::Value::Object(actor_map);

    // Canonical OCSF `token` / `authentication_token` object for API key authentication.
    let token_obj: Option<serde_json::Value> =
        if api_key_id_str.is_some() || api_key_name.is_some() {
            let mut t = serde_json::Map::new();
            t.insert("type_id".to_string(), json!(6));
            t.insert("type".to_string(), json!("API Token"));
            if let Some(ref key_id) = api_key_id_str {
                t.insert("uid".to_string(), json!(key_id));
            }
            if let Some(key_name) = api_key_name {
                t.insert("name".to_string(), json!(key_name));
            }
            Some(serde_json::Value::Object(t))
        } else {
            None
        };

    // Canonical OCSF `api` object: `operation`, `service.name`, `request.{uid,data}`, `token`.
    let build_api = |svc_name: &str| {
        let mut api = serde_json::Map::new();
        api.insert("operation".to_string(), json!(event.action));
        api.insert("service".to_string(), json!({ "name": svc_name }));
        if let Some(details) = event.details.as_ref().filter(|d| !d.is_null()) {
            api.insert(
                "request".to_string(),
                json!({
                    "uid": event_id_str,
                    "data": details,
                }),
            );
        }
        if let Some(ref tok) = token_obj {
            api.insert("token".to_string(), tok.clone());
        }
        serde_json::Value::Object(api)
    };

    let build_src_endpoint = |required: bool| -> Option<serde_json::Value> {
        if let Some(ip) = ip_address {
            if ip.parse::<std::net::IpAddr>().is_ok() {
                Some(json!({ "ip": ip }))
            } else {
                Some(json!({ "hostname": ip }))
            }
        } else if required {
            Some(json!({ "svc_name": "nano" }))
        } else {
            None
        }
    };

    if matches!(event.source, AuditSource::Auth) {
        const CLASS_UID: i64 = 3002;
        let (activity_id, activity_name) = auth_activity_for_action(&event.action);

        let mut root = serde_json::Map::new();
        root.insert("class_uid".to_string(), json!(CLASS_UID));
        root.insert("class_name".to_string(), json!("Authentication"));
        root.insert("category_uid".to_string(), json!(3));
        root.insert(
            "category_name".to_string(),
            json!("Identity & Access Management"),
        );
        root.insert("activity_id".to_string(), json!(activity_id));
        root.insert("activity_name".to_string(), json!(activity_name));
        root.insert("type_uid".to_string(), json!(CLASS_UID * 100 + activity_id));
        root.insert("time".to_string(), json!(event.occurred_at.timestamp_millis()));
        root.insert("message".to_string(), json!(message));
        root.insert("severity_id".to_string(), json!(1));
        root.insert("severity".to_string(), json!("Informational"));
        root.insert("status_id".to_string(), json!(status_id));
        root.insert("status".to_string(), json!(status_title));
        root.insert("source_type".to_string(), json!("audit"));
        root.insert(
            "metadata".to_string(),
            json!({
                "version": "1.10.0",
                "uid": event_id_str,
                "log_source": "audit",
                "log_name": "audit",
                "event_code": event.action,
                "profiles": ["cloud"],
                "product": { "name": "nano", "vendor_name": "nano" },
            }),
        );
        root.insert("cloud".to_string(), json!({ "provider": "nano" }));
        root.insert(
            "user".to_string(),
            user_obj.unwrap_or_else(|| json!({ "uid": "system" })),
        );
        root.insert("actor".to_string(), actor_val);
        root.insert("service".to_string(), json!({ "name": "auth" }));
        root.insert("api".to_string(), build_api("auth"));
        if let Some(ref tok) = token_obj {
            root.insert("authentication_token".to_string(), tok.clone());
        }
        if resource_type.is_some_and(|rt| rt.eq_ignore_ascii_case("session")) {
            let mut session = serde_json::Map::new();
            if let Some(ref rid) = resource_id_str {
                session.insert("uid".to_string(), json!(rid));
            } else if let Some(rname) = resource_name {
                session.insert("uid".to_string(), json!(rname));
            }
            if !session.is_empty() {
                root.insert("session".to_string(), serde_json::Value::Object(session));
            }
        }
        // OCSF 1.10.0 class 3002 does not define `resources`, so preserve resource metadata
        // canonically via `observables` (which is a recommended attribute on 3002).
        let mut observables: Vec<serde_json::Value> = Vec::new();
        if let Some(rt) = resource_type {
            observables.push(json!({
                "name": "resource.type",
                "value": rt,
                "type_id": 99,
                "type": "Other",
            }));
        }
        if let Some(ref rid) = resource_id_str {
            observables.push(json!({
                "name": "resource.uid",
                "value": rid,
                "type_id": 10,
                "type": "Resource UID",
            }));
        }
        if let Some(rname) = resource_name {
            observables.push(json!({
                "name": "resource.name",
                "value": rname,
                "type_id": 99,
                "type": "Other",
            }));
        }
        if !observables.is_empty() {
            root.insert(
                "observables".to_string(),
                serde_json::Value::Array(observables),
            );
        }
        if let Some(src_ep) = build_src_endpoint(false) {
            root.insert("src_endpoint".to_string(), src_ep);
        }
        if let Some(ua) = user_agent {
            root.insert("http_request".to_string(), json!({ "user_agent": ua }));
        }
        serde_json::Value::Object(root)
    } else {
        const CLASS_UID: i64 = 6003;
        let (activity_id, activity_name) = api_activity_for_action(&event.action);

        let mut root = serde_json::Map::new();
        root.insert("class_uid".to_string(), json!(CLASS_UID));
        root.insert("class_name".to_string(), json!("API Activity"));
        root.insert("category_uid".to_string(), json!(6));
        root.insert("category_name".to_string(), json!("Application Activity"));
        root.insert("activity_id".to_string(), json!(activity_id));
        root.insert("activity_name".to_string(), json!(activity_name));
        root.insert("type_uid".to_string(), json!(CLASS_UID * 100 + activity_id));
        root.insert("time".to_string(), json!(event.occurred_at.timestamp_millis()));
        root.insert("message".to_string(), json!(message));
        root.insert("severity_id".to_string(), json!(1));
        root.insert("severity".to_string(), json!("Informational"));
        root.insert("status_id".to_string(), json!(status_id));
        root.insert("status".to_string(), json!(status_title));
        root.insert("source_type".to_string(), json!("audit"));
        root.insert(
            "metadata".to_string(),
            json!({
                "version": "1.10.0",
                "uid": event_id_str,
                "log_source": "audit",
                "log_name": "audit",
                "event_code": event.action,
                "product": { "name": "nano", "vendor_name": "nano" },
            }),
        );
        root.insert("actor".to_string(), actor_val);
        root.insert("api".to_string(), build_api(&source_str));
        if let Some(src_ep) = build_src_endpoint(true) {
            root.insert("src_endpoint".to_string(), src_ep);
        }
        if let Some(ua) = user_agent {
            root.insert("http_request".to_string(), json!({ "user_agent": ua }));
        }
        if resource_type.is_some() || resource_id_str.is_some() || resource_name.is_some() {
            let mut res = serde_json::Map::new();
            if let Some(rt) = resource_type {
                res.insert("type".to_string(), json!(rt));
            }
            if let Some(ref rid) = resource_id_str {
                res.insert("uid".to_string(), json!(rid));
            }
            if let Some(rname) = resource_name {
                res.insert("name".to_string(), json!(rname));
            } else if resource_id_str.is_none() {
                if let Some(rt) = resource_type {
                    // Satisfy OCSF `resource_details` constraint `at_least_one: [name, uid]`.
                    res.insert("name".to_string(), json!(rt));
                }
            }
            root.insert("resources".to_string(), json!([serde_json::Value::Object(res)]));
        }
        serde_json::Value::Object(root)
    }
}

/// Audit event emitter for storing platform audit events
///
/// This writes audit events directly to ClickHouse as searchable logs
/// with source_type='audit'.
///
/// Each event is written once, to the active profile's store:
///
/// - **UDM:** a row in the shard-local UDM `logs` table. Clustered reads
///   still use the distributed wrapper, so the audit page sees the complete
///   canonical audit store without re-fanning an already shard-routed write.
/// - **OCSF:** an OCSF API Activity (6003) row in `ocsf_logs` (NAN-1390 /
///   G16), which the search bar and the Audit page both read. NAN-5354
///   (v2.0.23): no UDM `logs` row is written any more. v2.0.20 to v2.0.22 dual-write so
///   N-1 pods that read only `logs` kept working during the rolling upgrade;
///   v2.0.20 is a required upgrade stop (`deploy/release/upgrade-policy.json`),
///   so every reader is already on the union path
///   (`audit::query`, which still reads historical `logs` rows).
///
/// Security-critical events ([`Self::emit_durable`]) are first recorded in the
/// PostgreSQL `security_audit_events` table (NAN-4954), so a ClickHouse
/// failure defers their delivery instead of losing them.
pub struct AuditEmitter {
    dual_pool: DualPool,
    /// Whether the active schema profile is OCSF (resolved once at
    /// construction; the profile is boot-fixed env config). When set, events
    /// are written to `ocsf_logs` only (NAN-5354).
    mirror_to_ocsf: bool,
    /// PostgreSQL record of truth + delivery outbox for security-critical
    /// events (NAN-4954).
    outbox: SecurityAuditOutbox,
    /// Optional `nanostore` HTTP ingest endpoint(s) (`NANO_OCSF_INGEST_URLS` /
    /// `NANO_OCSF_INGEST_URL`, or default `http://127.0.0.1:18080/ingest` when
    /// `NANO_OCSF_DATA_DIR` is set). When `Some`, audit writes ship OCSF 1.9.0 JSON to `nanostore`
    /// with automatic failover across all configured URLs instead of ClickHouse (NAN-6009 / WS3 P1-6).
    nano_ingest_url: Option<String>,
    /// Ordered Multi-VM failover list of `nanostore` HTTP ingest endpoints (WS3 P1-6).
    nano_ingest_urls: Vec<String>,
    /// Optional `X-Nano-Ingest-Token` authenticating `nanostore` HTTP audit
    /// writes (`NANO_OCSF_INGEST_TOKEN` -> `NANO_INGEST_TOKEN` -> `NANO_INGEST_TOKENS`).
    nano_ingest_token: Option<String>,
    /// Optional `X-Nano-Internal-Token` so NanoStore stores the audit OCSF as sent instead
    /// of re-parsing it as untrusted input (R2 bug 4).
    nano_internal_token: Option<String>,
    nano_http: Option<reqwest::Client>,
}

/// How a security-critical event was persisted by [`AuditEmitter::emit_durable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DurableOutcome {
    /// Recorded in PostgreSQL and written to ClickHouse.
    Delivered,
    /// Recorded in PostgreSQL; the ClickHouse write failed. The outbox drainer
    /// delivers it once ClickHouse accepts writes again. Not a loss.
    Deferred { clickhouse_error: String },
    /// Written to ClickHouse, but the PostgreSQL record failed. The ClickHouse
    /// copy is durable (synchronous insert); only the PostgreSQL copy is missing.
    DeliveredWithoutRecord { record_error: String },
}

/// Content-derived id of an event's UDM row (stable across re-deliveries
/// because the row is dated at `occurred_at`).
pub(crate) fn udm_row_id(event: &AuditEvent) -> uuid::Uuid {
    ClickHouseLogRow::from_parsed_log(&event.to_parsed_log(), Utc::now()).id
}

/// Bound on the PostgreSQL outbox write, so a stuck control-plane DB cannot
/// hold an audit task (the ClickHouse write is still attempted after it).
const OUTBOX_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Why a bounded ClickHouse insert did not land.
#[derive(Debug)]
enum InsertFailure {
    /// The process-global insert bound was full.
    Saturated,
    /// The insert exceeded the backstop timeout.
    Timeout,
    /// ClickHouse returned an error.
    Storage(String),
}

impl std::fmt::Display for InsertFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Saturated => write!(f, "audit insert concurrency bound saturated"),
            Self::Timeout => write!(f, "audit insert timed out"),
            Self::Storage(e) => write!(f, "{e}"),
        }
    }
}

/// Process-global backstop bound on concurrent audit ClickHouse inserts
/// (NAN-1625). EVERY audit insert — whether dispatched by the API layer
/// (`AppState::emit_audit`) or issued by a DIRECT caller that holds its own
/// `AuditEmitter` (the health scheduler, the disk-pressure monitor, …) — funnels
/// through [`AuditEmitter::emit_batch_inner`], which acquires a permit here. That
/// makes the whole audit subsystem provably bounded with no bypass: at most this
/// many audit inserts hit ClickHouse concurrently, regardless of caller. It is a
/// `static` (not a struct field) precisely because direct callers each construct
/// their own emitter — a per-instance bound would not be global.
///
/// Sized well above the API-layer caps (`DURABLE_AUDIT_INSERTS` 12 +
/// `ROUTINE_AUDIT_INSERTS` 64 = 76) so it never throttles the normal dispatch
/// path; it is the ceiling that also covers the low-volume direct callers.
static AUDIT_INSERT_BOUND: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(128);

/// A permit from `bound`, waiting at most `wait`. Unlike `try_acquire`, a
/// saturated bound delays the caller instead of failing it: NAN-5362 callers
/// retry on their own and prefer a short wait to an immediate refusal, and the
/// NAN-5354 OCSF-only write is the event's only copy, so a burst must queue.
/// Still saturated after `wait` is [`InsertFailure::Saturated`].
async fn acquire_within(
    bound: &tokio::sync::Semaphore,
    wait: std::time::Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, InsertFailure> {
    match tokio::time::timeout(wait, bound.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(InsertFailure::Saturated),
    }
}

/// Backstop timeout for a single audit insert at the emitter level. Generous on
/// purpose — API callers wrap their own tighter 4s/5s bounds on top of this; the
/// backstop only exists so a slow/unresponsive ClickHouse can never hold a permit
/// (or block a direct caller's background loop) indefinitely.
const AUDIT_INSERT_BACKSTOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// How long an OCSF-only write ([`AuditEmitter::emit_ocsf_durable`]) waits for
/// an [`AUDIT_INSERT_BOUND`] permit before failing (NAN-5354). It is the only
/// copy of the event, so a momentary burst must queue, not drop it.
const OCSF_ONLY_PERMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Record an audit event (or batch) dropped by the emitter-level backstop —
/// loud + observable + log-recoverable, consistent with the API-layer drop
/// semantics. Logs the FULL event and increments the shared
/// `nanosiem_audit_emit_failures_total{action, critical, reason}` counter.
/// `reason` is `emitter_saturated` (concurrency bound full), `emitter_timeout`
/// (insert exceeded the backstop timeout), or for routine events shipped to
/// NanoStore, `nanostore_unreachable` / `nanostore_rejected` (no outbox holds them).
fn record_dropped(events: &[AuditEvent], durable: bool, reason: &'static str) {
    for event in events {
        let event_json =
            serde_json::to_string(event).unwrap_or_else(|_| "<unserializable>".to_string());
        tracing::error!(
            source = %event.source,
            action = %event.action,
            reason = %reason,
            event = %event_json,
            "Audit event dropped by the emitter; full event logged for recovery",
        );
        metrics::counter!(
            "nanosiem_audit_emit_failures_total",
            "action" => event.action.clone(),
            "critical" => if durable { "true" } else { "false" },
            "reason" => reason,
        )
        .increment(1);
    }
}

/// Compute retry delay for a non-2xx `nano/spool` ingest HTTP response, or `None` if non-retryable.
///
/// Retries transient overload/availability statuses (`408`, `429`, `502`, `503`, `504`) as well as
/// in-flight `409 Conflict` responses (`Retry-After` present or body mentions `"still being written"`),
/// while still failing fast on true `409` idempotency body-mismatch conflicts.
fn nano_ingest_retry_delay(
    status: reqwest::StatusCode,
    retry_after_header: Option<&reqwest::header::HeaderValue>,
    resp_body: &str,
    default_backoff_ms: u64,
) -> Option<std::time::Duration> {
    let is_inflight_409 = status == reqwest::StatusCode::CONFLICT
        && (retry_after_header.is_some()
            || resp_body
                .to_ascii_lowercase()
                .contains("still being written"));
    let retryable = is_inflight_409
        || matches!(
            status,
            reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::TOO_MANY_REQUESTS
                | reqwest::StatusCode::BAD_GATEWAY
                | reqwest::StatusCode::SERVICE_UNAVAILABLE
                | reqwest::StatusCode::GATEWAY_TIMEOUT
        );
    if !retryable {
        return None;
    }
    let retry_after_ms = retry_after_header
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(1, 5).saturating_mul(1_000));
    let min_ms = if is_inflight_409 { 1_000 } else { 0 };
    let delay_ms = default_backoff_ms
        .max(min_ms)
        .max(retry_after_ms.unwrap_or(0))
        .min(5_000);
    Some(std::time::Duration::from_millis(delay_ms))
}

impl AuditEmitter {
    /// Create a new audit emitter with DualPool for ClickHouse storage
    /// (or `nanostore` HTTP ingest when `NANO_OCSF_INGEST_URLS` / `NANO_OCSF_INGEST_URL` /
    /// `NANO_OCSF_DATA_DIR` is set, with automatic Multi-VM failover across all URLs — WS3 P1-6).
    pub fn new(dual_pool: DualPool) -> Self {
        let urls = resolve_nano_ocsf_ingest_urls();
        if !urls.is_empty() {
            return Self::with_nano_ingest_urls(dual_pool, urls);
        }
        let mirror_to_ocsf = crate::schema::active_profile_from_env()
            .map(|p| p.id() == crate::schema::SchemaId::Ocsf)
            // A malformed profile env fails boot before this (NAN-800
            // fail-fast); defaulting UDM here just keeps audit emission alive
            // no matter what.
            .unwrap_or(false);
        Self::with_profile(dual_pool, mirror_to_ocsf)
    }

    /// Create an emitter explicitly targeting a `nanostore` HTTP ingest URL
    /// (zero ClickHouse calls; PostgreSQL security-critical outbox remains intact).
    pub fn with_nano_ingest_url(dual_pool: DualPool, ingest_url: impl Into<String>) -> Self {
        Self::with_nano_ingest_urls(dual_pool, vec![ingest_url.into()])
    }

    /// Create an emitter targeting an ordered list of `nanostore` HTTP ingest endpoints with
    /// immediate failover across healthy sibling nodes on transport or 5xx errors (WS3 P1-6).
    pub fn with_nano_ingest_urls(dual_pool: DualPool, ingest_urls: Vec<String>) -> Self {
        let urls: Vec<String> = ingest_urls
            .into_iter()
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .collect();
        let primary = urls.first().cloned();
        let outbox = SecurityAuditOutbox::new(dual_pool.postgres().clone());
        Self {
            dual_pool,
            mirror_to_ocsf: true,
            outbox,
            nano_ingest_url: primary,
            nano_ingest_urls: urls,
            nano_ingest_token: resolve_nano_ocsf_ingest_token(),
            nano_internal_token: resolve_audit_internal_token(),
            nano_http: Some(build_nano_http_client()),
        }
    }

    /// Override the `X-Nano-Internal-Token` header attached to `nanostore` HTTP audit writes
    /// (trimmed; empty strings clear the token).
    pub fn with_nano_internal_token(mut self, token: Option<String>) -> Self {
        self.nano_internal_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        self
    }

    /// Override the `X-Nano-Ingest-Token` header attached to `nanostore` HTTP
    /// audit writes (trimmed; empty strings clear the token).
    pub fn with_nano_ingest_token(mut self, token: Option<String>) -> Self {
        self.nano_ingest_token = token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        self
    }

    /// HTTP header name carrying the `nanostore` ingest token (`NEW-P0-2`).
    pub const NANO_INGEST_TOKEN_HEADER: &'static str = NANO_INGEST_TOKEN_HEADER;

    /// Resolve the active `nanostore` HTTP ingest token from environment variables.
    pub fn resolve_nano_ingest_token() -> Option<String> {
        resolve_nano_ocsf_ingest_token()
    }

    /// An emitter for an explicit profile (`ocsf = true` for OCSF), instead of
    /// the boot env. Tests use it to exercise both profiles in one process.
    pub(crate) fn with_profile(dual_pool: DualPool, ocsf: bool) -> Self {
        let outbox = SecurityAuditOutbox::new(dual_pool.postgres().clone());
        Self {
            dual_pool,
            mirror_to_ocsf: ocsf,
            outbox,
            nano_ingest_url: None,
            nano_ingest_urls: Vec::new(),
            nano_ingest_token: None,
            nano_internal_token: None,
            nano_http: None,
        }
    }

    /// Whether this emitter ships audit events to `nanostore` HTTP ingest instead of ClickHouse.
    pub fn uses_nano_ocsf(&self) -> bool {
        self.nano_ingest_url.is_some()
    }

    /// Resolve the active `nanostore` HTTP ingest URL from environment variables
    /// (`NANO_OCSF_INGEST_URL`, or default `http://127.0.0.1:18080/ingest` when
    /// `NANO_OCSF_DATA_DIR` is set).
    pub fn resolve_nano_ingest_url() -> Option<String> {
        resolve_nano_ocsf_ingest_url()
    }

    /// Serialize an [`AuditEvent`] into a clean OCSF 1.9.0 JSON payload for
    /// `nanostore` ingestion (`class_uid = 3002` for `AuditSource::Auth`,
    /// `class_uid = 6003` for all other sources).
    pub fn to_nano_ocsf_event(event: &AuditEvent) -> serde_json::Value {
        audit_event_to_nano_ocsf(event)
    }

    /// Whether this emitter writes audit events to OCSF `ocsf_logs` (and, since
    /// NAN-5354, ONLY there: no UDM `logs` row).
    pub fn mirrors_ocsf(&self) -> bool {
        self.mirror_to_ocsf
    }

    /// The security-critical event outbox this emitter records into.
    pub fn outbox(&self) -> &SecurityAuditOutbox {
        &self.outbox
    }

    /// Record a security-critical event in the PostgreSQL outbox WITHOUT an
    /// inline ClickHouse attempt; the drainer delivers it. Used when the
    /// API-layer durable-insert cap is saturated (NAN-4954), so a burst of
    /// security events degrades to "delivered a few seconds later" instead of
    /// to the lossy async-insert path.
    pub async fn enqueue_only(&self, event: &AuditEvent) -> Result<(), AuditEmitError> {
        match tokio::time::timeout(OUTBOX_WRITE_TIMEOUT, self.outbox.enqueue(event, true)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(AuditEmitError::Storage(format!("audit outbox write failed: {e}"))),
            Err(_) => Err(AuditEmitError::Storage("audit outbox write timed out".to_string())),
        }
    }

    /// Emit an audit event to ClickHouse (default fire-and-forget async-insert
    /// semantics — see [`Self::emit_durable`] for the synchronous variant).
    pub async fn emit(&self, event: &AuditEvent) -> Result<(), AuditEmitError> {
        self.emit_batch(std::slice::from_ref(event)).await?;

        tracing::debug!(
            source = %event.source,
            action = %event.action,
            "Emitted audit event"
        );

        Ok(())
    }

    /// Emit a single security-critical audit event **durably** (NAN-1625,
    /// NAN-4954).
    ///
    /// 1. Record the event in the PostgreSQL `security_audit_events` outbox.
    /// 2. Write it to ClickHouse synchronously: `async_insert=0` +
    ///    `wait_end_of_query=1` hold the response until the row is flushed to a
    ///    part (under the default async-insert path ClickHouse acks on
    ///    *receipt*, so only this form proves the row landed).
    /// 3. On ClickHouse success stamp the outbox row delivered; on failure leave
    ///    it pending for [`super::AuditOutboxDrainer`].
    ///
    /// Returns `Ok` whenever at least one store holds the event (see
    /// [`DurableOutcome`]), and [`AuditEmitError::NotDurable`] only when both
    /// writes failed — the one case where the event is genuinely lost.
    ///
    /// Reserved for the low-volume, non-floodable security actions in
    /// [`crate::audit::SECURITY_CRITICAL_ACTIONS`]; routine events keep the
    /// cheaper async-insert path.
    pub async fn emit_durable(&self, event: &AuditEvent) -> Result<DurableOutcome, AuditEmitError> {
        match self.record(event).await {
            Ok(()) => Ok(self.deliver_recorded(event).await),
            Err(record_error) => match self.bounded_insert(std::slice::from_ref(event), true).await {
                Ok(()) => {
                    tracing::warn!(
                        source = %event.source,
                        action = %event.action,
                        event_id = %event.event_id,
                        error = %record_error,
                        "Security-critical audit event written to ClickHouse but its PostgreSQL record failed",
                    );
                    metrics::counter!(
                        "nanosiem_audit_outbox_record_failures_total",
                        "action" => event.action.clone(),
                    )
                    .increment(1);
                    Ok(DurableOutcome::DeliveredWithoutRecord { record_error })
                }
                Err(failure) => {
                    metrics::counter!(
                        "nanosiem_audit_security_events_lost_total",
                        "action" => event.action.clone(),
                    )
                    .increment(1);
                    Err(AuditEmitError::NotDurable {
                        record_error,
                        clickhouse_error: failure.to_string(),
                    })
                }
            },
        }
    }

    /// NAN-5785: the durable path for MANY events at once (a bulk delete's
    /// audit rows). One batched outbox insert under ONE
    /// `OUTBOX_WRITE_TIMEOUT`, then the drainer delivers them (no per-event
    /// inline ClickHouse write, no per-event task). If PostgreSQL cannot take
    /// the batch, ONE bounded ClickHouse insert of the whole batch is the
    /// fallback, so an outbox stall costs a fixed budget, never N of them.
    /// Never falls back to fire-and-forget: the error names every event lost.
    pub async fn emit_durable_batch(&self, events: &[AuditEvent]) -> Result<DurableOutcome, AuditEmitError> {
        if events.is_empty() {
            return Ok(DurableOutcome::Delivered);
        }
        let record_error =
            match tokio::time::timeout(OUTBOX_WRITE_TIMEOUT, self.outbox.enqueue_batch(events)).await {
                Ok(Ok(())) => {
                    tracing::debug!(count = events.len(), "Recorded a batch of security-critical audit events");
                    // Recorded (cannot be lost); ClickHouse delivery is the drainer's.
                    return Ok(DurableOutcome::Deferred {
                        clickhouse_error: "batch queued for the outbox drainer".to_string(),
                    });
                }
                Ok(Err(e)) => format!("audit outbox batch write failed: {e}"),
                Err(_) => "audit outbox batch write timed out".to_string(),
            };
        match self.bounded_insert(events, true).await {
            Ok(()) => {
                tracing::warn!(count = events.len(), error = %record_error,
                    "Security-critical audit batch written to ClickHouse but its PostgreSQL record failed");
                Ok(DurableOutcome::DeliveredWithoutRecord { record_error })
            }
            Err(failure) => {
                metrics::counter!("nanosiem_audit_security_events_lost_total", "action" => "batch")
                    .increment(events.len() as u64);
                Err(AuditEmitError::NotDurable { record_error, clickhouse_error: failure.to_string() })
            }
        }
    }

    /// Step 1 of the durable path: record the event in the PostgreSQL outbox
    /// (bounded in time). Once this returns `Ok`, the event can no longer be
    /// lost — the drainer delivers it even if this process dies (NAN-4954).
    pub async fn record(&self, event: &AuditEvent) -> Result<(), String> {
        match tokio::time::timeout(OUTBOX_WRITE_TIMEOUT, self.outbox.enqueue(event, false)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(format!("audit outbox write failed: {e}")),
            Err(_) => Err("audit outbox write timed out".to_string()),
        }
    }

    /// Step 2 of the durable path, for an event ALREADY recorded in the outbox
    /// (by [`Self::record`] or [`SecurityAuditOutbox::enqueue_tx`]): write it
    /// to ClickHouse synchronously and stamp the outbox row, or leave it
    /// pending for the drainer. Never loses the event, so it returns the
    /// outcome rather than an error.
    pub async fn deliver_recorded(&self, event: &AuditEvent) -> DurableOutcome {
        match self.bounded_insert(std::slice::from_ref(event), true).await {
            Ok(()) => {
                if let Err(e) = self.outbox.mark_delivered(event.event_id, self.mirror_to_ocsf).await {
                    // Harmless: the drainer re-checks ClickHouse for the row
                    // ids before re-inserting, then stamps it.
                    tracing::warn!(event_id = %event.event_id, error = %e,
                        "Audit outbox delivery stamp failed; the drainer will reconcile it");
                }
                tracing::debug!(
                    source = %event.source,
                    action = %event.action,
                    "Emitted audit event (durable, synchronous insert)"
                );
                DurableOutcome::Delivered
            }
            Err(failure) => {
                let error = failure.to_string();
                if let Err(e) = self.outbox.record_inline_failure(event.event_id, &error).await {
                    tracing::warn!(event_id = %event.event_id, error = %e,
                        "Could not record the inline audit insert failure on the outbox row");
                }
                tracing::warn!(
                    source = %event.source,
                    action = %event.action,
                    event_id = %event.event_id,
                    clickhouse_error = %error,
                    "Security-critical audit event recorded in PostgreSQL; ClickHouse delivery deferred to the outbox drainer",
                );
                metrics::counter!(
                    "nanosiem_audit_outbox_deferred_total",
                    "action" => event.action.clone(),
                )
                .increment(1);
                DurableOutcome::Deferred { clickhouse_error: error }
            }
        }
    }

    /// Emit multiple audit events in a batch (async-insert / fire-and-forget).
    pub async fn emit_batch(&self, events: &[AuditEvent]) -> Result<(), AuditEmitError> {
        self.emit_batch_inner(events, false).await
    }

    /// Whether this emitter writes the UDM `logs` row: only on UDM installs
    /// (NAN-5354; an OCSF install writes `ocsf_logs` only). Must match
    /// [`Self::perform_insert`] (pinned by `checked_path_writes_the_same_stores_as_emit`).
    fn writes_udm(&self) -> bool {
        !self.mirror_to_ocsf
    }

    /// Write a batch synchronously (`async_insert=0`, `wait_end_of_query=1`)
    /// and report every failure instead of dropping the batch (NAN-5362).
    ///
    /// For callers that keep their own record of truth and retry until the
    /// write lands (the Agent Lane query-audit harvester re-reads
    /// `system.query_log`). Waits up to `wait` for the process-wide insert
    /// bound instead of failing at once when it is momentarily full.
    ///
    /// Writes the same single store as [`Self::emit`] (NAN-5354): UDM `logs`
    /// on a UDM install, `ocsf_logs` on an OCSF install. With `verify`, that
    /// store is checked first and only events it does not yet hold are
    /// written, so a retry after a write that landed (but whose ack was lost)
    /// never duplicates it. Without it (events known to be new) every event is
    /// written.
    pub async fn emit_batch_checked(
        &self,
        events: &[AuditEvent],
        verify: bool,
        wait: std::time::Duration,
    ) -> Result<(), AuditEmitError> {
        if events.is_empty() {
            return Ok(());
        }
        let _permit = acquire_within(&AUDIT_INSERT_BOUND, wait)
            .await
            .map_err(|failure| AuditEmitError::Storage(failure.to_string()))?;
        if self.nano_ingest_url.is_some() {
            return match tokio::time::timeout(
                AUDIT_INSERT_BACKSTOP_TIMEOUT,
                self.send_nano_ocsf_batch(events),
            )
            .await
            {
                Ok(r) => r,
                Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
            };
        }
        let work = async {
            let (udm, ocsf): (Vec<AuditEvent>, Vec<AuditEvent>) = if verify {
                let udm_present = if self.writes_udm() { self.existing_udm_ids(events).await? } else { HashSet::new() };
                let ocsf_present = self.existing_ocsf_ids(events).await?;
                (
                    events.iter().filter(|e| self.writes_udm() && !udm_present.contains(&udm_row_id(e))).cloned().collect(),
                    events.iter().filter(|e| self.mirror_to_ocsf && !ocsf_present.contains(&e.event_id)).cloned().collect(),
                )
            } else {
                (
                    if self.writes_udm() { events.to_vec() } else { Vec::new() },
                    if self.mirror_to_ocsf { events.to_vec() } else { Vec::new() },
                )
            };
            let client = self.write_client(true);
            if !udm.is_empty() {
                self.insert_udm(&client, &udm).await?;
            }
            if !ocsf.is_empty() {
                self.insert_ocsf_mirror(&client, &ocsf).await?;
            }
            Ok::<(), AuditEmitError>(())
        };
        match tokio::time::timeout(AUDIT_INSERT_BACKSTOP_TIMEOUT, work).await {
            Ok(r) => r,
            Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
        }
    }

    /// `event_id`s of `events` that the store this emitter writes already
    /// holds (NAN-5362): the content-derived UDM `logs` row on a UDM install,
    /// the `ocsf_logs` row (whose `id` is the `event_id`) on an OCSF install
    /// (NAN-5354: one store per profile). Events must keep their
    /// `occurred_at` between the write and this check.
    pub async fn delivered_event_ids(
        &self,
        events: &[AuditEvent],
    ) -> Result<HashSet<uuid::Uuid>, AuditEmitError> {
        if self.nano_ingest_url.is_some() {
            return Ok(HashSet::new());
        }
        let mut delivered: HashSet<uuid::Uuid> = events.iter().map(|e| e.event_id).collect();
        if self.writes_udm() {
            let present = self.existing_udm_ids(events).await?;
            let with_udm: HashSet<uuid::Uuid> =
                events.iter().filter(|e| present.contains(&udm_row_id(e))).map(|e| e.event_id).collect();
            delivered.retain(|id| with_udm.contains(id));
        }
        if self.mirror_to_ocsf {
            let present = self.existing_ocsf_ids(events).await?;
            delivered.retain(|id| present.contains(id));
        }
        Ok(delivered)
    }

    /// Shared batch-insert entry point for the routine (non-outbox) paths —
    /// applies the emitter-level backstop via [`Self::bounded_insert`]. On
    /// saturation or backstop timeout the batch is DROPPED (full event logged +
    /// metric, via [`record_dropped`]) rather than blocking a caller's loop.
    async fn emit_batch_inner(
        &self,
        events: &[AuditEvent],
        durable: bool,
    ) -> Result<(), AuditEmitError> {
        match self.bounded_insert(events, durable).await {
            Ok(()) => Ok(()),
            Err(InsertFailure::Saturated) => {
                record_dropped(events, durable, "emitter_saturated");
                Ok(())
            }
            Err(InsertFailure::Timeout) => {
                record_dropped(events, durable, "emitter_timeout");
                Ok(())
            }
            Err(InsertFailure::Storage(e)) => Err(AuditEmitError::Storage(e)),
        }
    }

    /// The single chokepoint every audit ClickHouse insert funnels through:
    /// acquires the process-global backstop permit ([`AUDIT_INSERT_BOUND`],
    /// never blocking) and bounds the insert in time
    /// ([`AUDIT_INSERT_BACKSTOP_TIMEOUT`]), so no caller can issue an unbounded
    /// audit insert. Reports WHY an insert did not land; callers decide whether
    /// that is a drop (routine) or a deferral (outbox-backed).
    async fn bounded_insert(&self, events: &[AuditEvent], durable: bool) -> Result<(), InsertFailure> {
        if events.is_empty() {
            return Ok(());
        }
        let _permit = AUDIT_INSERT_BOUND
            .try_acquire()
            .map_err(|_| InsertFailure::Saturated)?;
        match tokio::time::timeout(
            AUDIT_INSERT_BACKSTOP_TIMEOUT,
            self.perform_insert(events, durable),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(InsertFailure::Storage(e.to_string())),
            Err(_) => Err(InsertFailure::Timeout),
        }
        // `_permit` released here.
    }

    /// Outbox-drainer delivery of the UDM half (synchronous insert, bounded).
    /// Each event keeps its own `occurred_at`, so re-deliveries produce the same
    /// content-derived row id.
    pub(crate) async fn deliver_udm(&self, events: &[AuditEvent]) -> Result<(), AuditEmitError> {
        if self.nano_ingest_url.is_some() {
            return self.bounded_call(self.send_nano_ocsf_batch(events)).await;
        }
        self.bounded_call(self.insert_udm(&self.write_client(true), events))
            .await
    }

    /// Write ONLY the OCSF `ocsf_logs` rows for `events` (NAN-5271). For
    /// callers that write their own UDM `logs` row under UDM (case lifecycle
    /// audit) and need this store under OCSF. A no-op under UDM.
    ///
    /// NAN-5354: on OCSF this is the event's ONLY copy, so the write is
    /// durable: a synchronous insert (`async_insert=0`, `wait_end_of_query=1`,
    /// so a flush error is returned instead of lost after an ack on receipt),
    /// and a saturated [`AUDIT_INSERT_BOUND`] is waited on for up to
    /// [`OCSF_ONLY_PERMIT_WAIT`] instead of failing at once. Bounded by the
    /// backstop timeout; any failure is returned.
    pub async fn emit_ocsf_durable(&self, events: &[AuditEvent]) -> Result<(), AuditEmitError> {
        self.emit_ocsf_durable_within(events, OCSF_ONLY_PERMIT_WAIT).await
    }

    pub(crate) async fn emit_ocsf_durable_within(
        &self,
        events: &[AuditEvent],
        permit_wait: std::time::Duration,
    ) -> Result<(), AuditEmitError> {
        if events.is_empty() || (!self.mirror_to_ocsf && self.nano_ingest_url.is_none()) {
            return Ok(());
        }
        let _permit = acquire_within(&AUDIT_INSERT_BOUND, permit_wait)
            .await
            .map_err(|failure| {
                AuditEmitError::Storage(format!("{failure} for {}ms", permit_wait.as_millis()))
            })?;
        if self.nano_ingest_url.is_some() {
            return match tokio::time::timeout(
                AUDIT_INSERT_BACKSTOP_TIMEOUT,
                self.send_nano_ocsf_batch(events),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
            };
        }
        match tokio::time::timeout(
            AUDIT_INSERT_BACKSTOP_TIMEOUT,
            self.insert_ocsf_mirror(&self.write_client(true), events),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
        }
    }

    /// Outbox-drainer delivery of the OCSF mirror half (synchronous, bounded).
    pub(crate) async fn deliver_ocsf(&self, events: &[AuditEvent]) -> Result<(), AuditEmitError> {
        if self.nano_ingest_url.is_some() {
            return self.bounded_call(self.send_nano_ocsf_batch(events)).await;
        }
        if !self.mirror_to_ocsf {
            return Ok(());
        }
        self.bounded_call(self.insert_ocsf_mirror(&self.write_client(true), events))
            .await
    }

    async fn bounded_call<F>(&self, fut: F) -> Result<(), AuditEmitError>
    where
        F: std::future::Future<Output = Result<(), AuditEmitError>>,
    {
        let _permit = AUDIT_INSERT_BOUND.try_acquire().map_err(|_| {
            AuditEmitError::Storage(InsertFailure::Saturated.to_string())
        })?;
        match tokio::time::timeout(AUDIT_INSERT_BACKSTOP_TIMEOUT, fut).await {
            Ok(res) => res,
            Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
        }
    }

    /// Ids of `events` whose UDM row is already in ClickHouse (NAN-4954). The
    /// drainer skips those, so a row whose inline write landed but whose
    /// delivery stamp was lost is not inserted twice.
    pub(crate) async fn existing_udm_ids(
        &self,
        events: &[AuditEvent],
    ) -> Result<HashSet<uuid::Uuid>, AuditEmitError> {
        if events.is_empty() || self.nano_ingest_url.is_some() {
            return Ok(HashSet::new());
        }
        let ingest_time = Utc::now();
        let mut ids = Vec::with_capacity(events.len());
        let mut min_ts = i64::MAX;
        let mut max_ts = i64::MIN;
        for e in events {
            let row = ClickHouseLogRow::from_parsed_log(&e.to_parsed_log(), ingest_time);
            min_ts = min_ts.min(row.timestamp);
            max_ts = max_ts.max(row.timestamp);
            ids.push(row.id.to_string());
        }
        let placeholders = vec!["?"; ids.len()].join(", ");
        let sql = format!(
            "SELECT toString(id) FROM {} \
             WHERE timestamp >= fromUnixTimestamp64Micro(toInt64(?), 'UTC') \
               AND timestamp <= fromUnixTimestamp64Micro(toInt64(?), 'UTC') \
               AND source_type = 'audit' AND toString(id) IN ({})",
            self.dual_pool.logs_table(),
            placeholders
        );
        let mut q = self.dual_pool.clickhouse().query(&sql).bind(min_ts).bind(max_ts);
        for id in &ids {
            q = q.bind(id.as_str());
        }
        let found: Vec<String> = self
            .bounded_call_value(q.fetch_all::<String>())
            .await?;
        Ok(found
            .into_iter()
            .filter_map(|s| uuid::Uuid::parse_str(&s).ok())
            .collect())
    }

    /// Event ids of `events` whose OCSF mirror row is already in `ocsf_logs`
    /// (NAN-4954). The mirror row's `id` is the event's `event_id`, so the
    /// drainer can skip mirrors that landed before a delivery stamp was lost.
    pub(crate) async fn existing_ocsf_ids(
        &self,
        events: &[AuditEvent],
    ) -> Result<HashSet<uuid::Uuid>, AuditEmitError> {
        if events.is_empty() || !self.mirror_to_ocsf || self.nano_ingest_url.is_some() {
            return Ok(HashSet::new());
        }
        let min_ms = events.iter().map(|e| e.occurred_at.timestamp_millis()).min().unwrap_or(0);
        let max_ms = events.iter().map(|e| e.occurred_at.timestamp_millis()).max().unwrap_or(0);
        let placeholders = vec!["toUUID(?)"; events.len()].join(", ");
        let sql = format!(
            "SELECT toString(id) FROM {} \
             WHERE timestamp >= fromUnixTimestamp64Milli(toInt64(?), 'UTC') \
               AND timestamp <= fromUnixTimestamp64Milli(toInt64(?), 'UTC') \
               AND source_type = 'audit' AND id IN ({})",
            self.dual_pool.table_names().read("ocsf_logs"),
            placeholders
        );
        let mut q = self.dual_pool.clickhouse().query(&sql).bind(min_ms).bind(max_ms);
        for e in events {
            q = q.bind(e.event_id.to_string());
        }
        let found: Vec<String> = self.bounded_call_value(q.fetch_all::<String>()).await?;
        Ok(found
            .into_iter()
            .filter_map(|s| uuid::Uuid::parse_str(&s).ok())
            .collect())
    }

    async fn bounded_call_value<T, F>(&self, fut: F) -> Result<T, AuditEmitError>
    where
        F: std::future::Future<Output = Result<T, clickhouse::error::Error>>,
    {
        match tokio::time::timeout(AUDIT_INSERT_BACKSTOP_TIMEOUT, fut).await {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(AuditEmitError::Storage(e.to_string())),
            Err(_) => Err(AuditEmitError::Storage(InsertFailure::Timeout.to_string())),
        }
    }

    /// Perform the actual ClickHouse insert for a batch: the UDM `logs` row
    /// under UDM, the `ocsf_logs` row under OCSF. NAN-5354: an OCSF install
    /// writes the audit event once; its Audit page reads the OCSF row through
    /// the union reader (`audit::query`).
    ///
    /// Callers reach this only via [`Self::bounded_insert`], which holds the
    /// [`AUDIT_INSERT_BOUND`] permit and applies the backstop timeout.
    async fn perform_insert(
        &self,
        events: &[AuditEvent],
        durable: bool,
    ) -> Result<(), AuditEmitError> {
        if self.nano_ingest_url.is_some() {
            if durable {
                self.send_nano_ocsf_batch(events).await?;
            } else {
                self.spawn_nano_ocsf_batch(events);
            }
            tracing::debug!(
                count = events.len(),
                durable,
                "Emitted batch of OCSF 1.9.0 audit events to nanostore"
            );
            return Ok(());
        }
        let client = self.write_client(durable);
        if self.mirror_to_ocsf {
            self.insert_ocsf_mirror(&client, events).await?;
        } else {
            self.insert_udm(&client, events).await?;
        }
        tracing::debug!(count = events.len(), "Emitted batch of audit events");
        Ok(())
    }

    /// Synchronously ship a batch of OCSF 1.9.0 audit events to the `nanostore`
    /// HTTP ingest endpoint (used for security-critical outbox delivery so
    /// outbox rows are only marked delivered after HTTP 2xx).
    ///
    /// FABLE wave 1 (scenario C): one event per request, each carrying an
    /// `Idempotency-Key` derived from its exact body. NanoStore has no
    /// "already stored?" check for the drainer to consult (unlike ClickHouse,
    /// see [`Self::existing_ocsf_ids`]), so a delivery whose ack was lost (a
    /// stalled ingest answering after the client timeout, or a failed outbox
    /// stamp / commit after a 2xx) used to be written twice when the drainer
    /// retried it. With the key, ingest answers the retry from its idempotency
    /// cache instead of storing it again (within its TTL, 15 min by default).
    /// The key hashes the body, so a different body can never be refused as a
    /// reused key.
    async fn send_nano_ocsf_batch(&self, events: &[AuditEvent]) -> Result<(), AuditEmitError> {
        if events.is_empty() || self.nano_ingest_url.is_none() || self.nano_http.is_none() {
            return Ok(());
        }
        // Stop at the first chunk with a failure; the caller retries the whole set later, and
        // the events of it that did land are answered from ingest's idempotency cache.
        let mut first_err = None;
        for chunk in events.chunks(NANO_AUDIT_SEND_CONCURRENCY) {
            let results =
                futures::future::join_all(chunk.iter().map(|e| self.send_nano_ocsf_event(e))).await;
            for res in results {
                if let Err(e) = res {
                    first_err.get_or_insert(e);
                }
            }
            if first_err.is_some() {
                break;
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// One audit event, one request, keyed by its body (see [`Self::send_nano_ocsf_batch`]).
    ///
    /// Retries transient overload / availability errors (`429`, `502`, `503`, `504`, or transient
    /// transport failures) up to 4 attempts with short backoff while reusing the exact same
    /// `Idempotency-Key` so nanostore deduplicates any ambiguous retry (`NANO-SERVER-W`).
    async fn send_nano_ocsf_event(&self, event: &AuditEvent) -> Result<(), AuditEmitError> {
        const RETRY_BACKOFFS_MS: [u64; 3] = [150, 400, 900];
        let Some(client) = self.nano_http.as_ref() else {
            return Ok(());
        };
        let urls: Vec<&str> = if !self.nano_ingest_urls.is_empty() {
            self.nano_ingest_urls.iter().map(String::as_str).collect()
        } else if let Some(u) = self.nano_ingest_url.as_deref() {
            vec![u]
        } else {
            return Ok(());
        };
        let body = serde_json::to_vec(&[audit_event_to_nano_ocsf(event)]).map_err(|e| {
            AuditEmitError::Storage(format!("serialize audit event for nanostore: {e}"))
        })?;
        let idem_key = nano_audit_idempotency_key(&body, self.nano_internal_token.as_deref());

        let mut last_err = String::new();
        for attempt in 0..=RETRY_BACKOFFS_MS.len() {
            let mut retry_delay_for_round: Option<std::time::Duration> = None;
            let mut saw_non_retryable = false;
            // WS3 P1-6: Iterate across every configured Multi-VM ingest node within each round
            // so a dead `ingest-1` fails over immediately to healthy `ingest-2` with zero backoff!
            for url in &urls {
                let mut req = client
                    .post(*url)
                    .header("x-source-type", "audit")
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header(NANO_IDEMPOTENCY_KEY_HEADER, &idem_key);
                if let Some(ref token) = self.nano_ingest_token {
                    req = req.header(NANO_INGEST_TOKEN_HEADER, token);
                }
                if let Some(ref token) = self.nano_internal_token {
                    req = req.header(NANO_INTERNAL_TOKEN_HEADER, token);
                }
                match req.body(body.clone()).send().await {
                    Ok(resp) if resp.status().is_success() => return Ok(()),
                    Ok(resp) => {
                        let status = resp.status();
                        let retry_after = resp.headers().get(reqwest::header::RETRY_AFTER).cloned();
                        let resp_body = resp.text().await.unwrap_or_default();
                        last_err =
                            format!("nanostore audit ingest ({url}) returned HTTP {status}: {resp_body}");
                        let min_ms = RETRY_BACKOFFS_MS
                            .get(attempt)
                            .copied()
                            .unwrap_or(900);
                        if let Some(delay) = nano_ingest_retry_delay(
                            status,
                            retry_after.as_ref(),
                            &resp_body,
                            min_ms,
                        ) {
                            retry_delay_for_round = Some(
                                retry_delay_for_round
                                    .map_or(delay, |prev| prev.min(delay)),
                            );
                        } else {
                            saw_non_retryable = true;
                            break;
                        }
                    }
                    Err(e) => {
                        last_err = format!("nanostore audit ingest ({url}) failed: {e}");
                        let min_ms = RETRY_BACKOFFS_MS
                            .get(attempt)
                            .copied()
                            .unwrap_or(900);
                        let delay = std::time::Duration::from_millis(min_ms);
                        retry_delay_for_round = Some(
                            retry_delay_for_round.map_or(delay, |prev| prev.min(delay)),
                        );
                    }
                }
            }
            if saw_non_retryable || attempt == RETRY_BACKOFFS_MS.len() {
                return Err(AuditEmitError::Storage(last_err));
            }
            if let Some(delay) = retry_delay_for_round {
                tokio::time::sleep(delay).await;
            }
        }
        Err(AuditEmitError::Storage(last_err))
    }

    /// Non-blocking fire-and-forget shipping of routine audit events to
    /// `nanostore` HTTP ingest (never fails against dead ClickHouse or blocks
    /// request handlers, and strictly bounded in concurrency so a stalled
    /// ingest endpoint cannot spawn unbounded background HTTP tasks).
    fn spawn_nano_ocsf_batch(&self, events: &[AuditEvent]) {
        static NANO_ROUTINE_INFLIGHT: tokio::sync::Semaphore =
            tokio::sync::Semaphore::const_new(64);
        // 4 retries (with >=1s Retry-After floor on in-flight 409 Conflict) give slow
        // WAL-flush / backfill bursts ~7-10s to settle after a 15s timeout so routine audit
        // events deduplicate cleanly to 200 OK instead of being dropped prematurely.
        const ROUTINE_RETRY_BACKOFFS_MS: [u64; 4] = [150, 400, 1_500, 3_000];

        if events.is_empty() {
            return;
        }
        let Some(client) = self.nano_http.clone() else {
            return;
        };
        let urls: Vec<String> = if !self.nano_ingest_urls.is_empty() {
            self.nano_ingest_urls.clone()
        } else if let Some(u) = self.nano_ingest_url.clone() {
            vec![u]
        } else {
            return;
        };
        let ingest_token = self.nano_ingest_token.clone();
        let internal_token = self.nano_internal_token.clone();
        let Ok(permit) = NANO_ROUTINE_INFLIGHT.try_acquire() else {
            record_dropped(events, false, "emitter_saturated");
            return;
        };
        let payloads: Vec<serde_json::Value> =
            events.iter().map(audit_event_to_nano_ocsf).collect();
        let Ok(body) = serde_json::to_vec(&payloads) else {
            record_dropped(events, false, "serialize_failed");
            return;
        };
        let idem_key = nano_audit_idempotency_key(&body, internal_token.as_deref());
        let count = payloads.len();
        let dropped = events.to_vec();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _permit = permit;
                for attempt in 0..=ROUTINE_RETRY_BACKOFFS_MS.len() {
                    let mut retry_delay_for_round: Option<std::time::Duration> = None;
                    let mut saw_non_retryable = false;
                    let mut last_drop_reason = "nanostore_unreachable";
                    for url in &urls {
                        let mut req = client
                            .post(url)
                            .header("x-source-type", "audit")
                            .header(reqwest::header::CONTENT_TYPE, "application/json")
                            .header(NANO_IDEMPOTENCY_KEY_HEADER, &idem_key);
                        if let Some(ref token) = ingest_token {
                            req = req.header(NANO_INGEST_TOKEN_HEADER, token);
                        }
                        if let Some(ref token) = internal_token {
                            req = req.header(NANO_INTERNAL_TOKEN_HEADER, token);
                        }
                        match req.body(body.clone()).send().await {
                            Ok(resp) if resp.status().is_success() => {
                                tracing::debug!(
                                    count,
                                    url = %url,
                                    "Shipped routine audit batch to nanostore"
                                );
                                return;
                            }
                            Ok(resp) => {
                                let status = resp.status();
                                let retry_after =
                                    resp.headers().get(reqwest::header::RETRY_AFTER).cloned();
                                let resp_body = resp.text().await.unwrap_or_default();
                                let min_ms = ROUTINE_RETRY_BACKOFFS_MS
                                    .get(attempt)
                                    .copied()
                                    .unwrap_or(3_000);
                                if let Some(delay) = nano_ingest_retry_delay(
                                    status,
                                    retry_after.as_ref(),
                                    &resp_body,
                                    min_ms,
                                ) {
                                    last_drop_reason = "nanostore_rejected";
                                    retry_delay_for_round = Some(
                                        retry_delay_for_round
                                            .map_or(delay, |prev| prev.min(delay)),
                                    );
                                } else {
                                    tracing::warn!(
                                        count,
                                        url = %url,
                                        %status,
                                        body = %resp_body,
                                        "Nanostore audit ingest returned non-success status"
                                    );
                                    saw_non_retryable = true;
                                    last_drop_reason = "nanostore_rejected";
                                    break;
                                }
                            }
                            Err(err) => {
                                last_drop_reason = "nanostore_unreachable";
                                if attempt == ROUTINE_RETRY_BACKOFFS_MS.len() {
                                    tracing::warn!(
                                        count,
                                        url = %url,
                                        error = %err,
                                        "Failed to ship routine audit batch to nanostore"
                                    );
                                }
                                let min_ms = ROUTINE_RETRY_BACKOFFS_MS
                                    .get(attempt)
                                    .copied()
                                    .unwrap_or(3_000);
                                let delay = std::time::Duration::from_millis(min_ms);
                                retry_delay_for_round = Some(
                                    retry_delay_for_round.map_or(delay, |prev| prev.min(delay)),
                                );
                            }
                        }
                    }
                    if saw_non_retryable || attempt == ROUTINE_RETRY_BACKOFFS_MS.len() {
                        record_dropped(&dropped, false, last_drop_reason);
                        return;
                    }
                    if let Some(delay) = retry_delay_for_round {
                        tokio::time::sleep(delay).await;
                    }
                }
            });
        }
    }

    /// The ClickHouse client for an audit write.
    ///
    /// When `durable` is true the client carries synchronous-write options
    /// (`async_insert=0` + `wait_end_of_query=1`) so the await blocks until the
    /// write is flushed to a part rather than merely received (NAN-1625).
    ///
    /// NAN-1724: the NON-durable (routine) path must be genuinely
    /// fire-and-forget. The server default is `async_insert=0`, so without an
    /// explicit option the "async" routine path was a SYNCHRONOUS insert that
    /// blocked on the `logs` table's MATERIALIZED-column + MV cascade and the
    /// OCSF mirror write. `async_insert=1, wait_for_async_insert=0` makes
    /// ClickHouse buffer the row and ACK on receipt.
    fn write_client(&self, durable: bool) -> clickhouse::Client {
        // The writer targets a fully-qualified local table (`nanosiem.logs`).
        // clickhouse-rs 0.14's validation metadata query does not split a
        // qualified name: it looks for table=`nanosiem.logs` inside database
        // `nanosiem`, gets an empty schema, and rejects every row before an
        // INSERT is sent. The row type and target schema are pinned together
        // in this crate, so use the direct RowBinary path, as the other
        // fully-qualified native writers do.
        let base = self.dual_pool.clickhouse().clone().with_validation(false);
        if durable {
            base
                .with_setting("async_insert", "0")
                .with_setting("wait_end_of_query", "1")
        } else {
            base.with_setting("async_insert", "1")
                .with_setting("wait_for_async_insert", "0")
        }
    }

    /// Insert the UDM rows into the local logs table. The service connection is
    /// already routed to one shard; distributed reads provide cluster-wide
    /// visibility. Each row is dated at its event's `occurred_at`.
    async fn insert_udm(
        &self,
        client: &clickhouse::Client,
        events: &[AuditEvent],
    ) -> Result<(), AuditEmitError> {
        let ingest_time = Utc::now();
        let logs_table = self.dual_pool.table_names().local("logs");
        let mut insert = crate::db::clickhouse_insert::insert::<ClickHouseLogRow>(client, &logs_table)
            .await
            .map_err(|e| AuditEmitError::Storage(e.to_string()))?;
        for e in events {
            let row = ClickHouseLogRow::from_parsed_log(&e.to_parsed_log(), ingest_time);
            insert
                .write(&row)
                .await
                .map_err(|e| AuditEmitError::Storage(e.to_string()))?;
        }
        insert
            .end()
            .await
            .map_err(|e| AuditEmitError::Storage(e.to_string()))
    }

    /// Under the OCSF profile, mirror each event into `ocsf_logs` as an OCSF
    /// API Activity (6003) record so the search bar — which reads `ocsf_logs`
    /// under OCSF — can surface audit events to AUDIT_VIEW principals
    /// (NAN-1390 / G16). NAN-1443: write into the `ocsf_logs_raw` ENGINE=Null
    /// landing table — the `ocsf_logs_raw_mv` MV derives the stored row. Always
    /// the local table: a Null landing table has no distributed wrapper.
    async fn insert_ocsf_mirror(
        &self,
        client: &clickhouse::Client,
        events: &[AuditEvent],
    ) -> Result<(), AuditEmitError> {
        // NAN-5032: the platform-only landing (ocsf/193). `ocsf_logs_raw`, the
        // INGEST landing, rewrites `audit` to `reserved_spoof`.
        let ocsf_table = self.dual_pool.table_names().local("ocsf_logs_system_raw");
        // NAN-4939: omit the storage timestamp. Migration ocsf/190 derives and
        // clamps it from event.time, while the OCSF payload keeps the exact
        // occurred_at value for audit semantics and provenance.
        // NAN-4954: the row `id` is the event's own `event_id` (a UUIDv7, the
        // same type the column defaults to), so a retried delivery is
        // recognisable and the drainer can skip mirrors that already landed.
        let ocsf_query = ocsf_mirror_insert_sql(&ocsf_table, events.len());
        let mut query = client.query(&ocsf_query);
        for event in events {
            let time: DateTime<Utc> = event.occurred_at;
            query = query
                .bind(event.to_ocsf_event(time).to_string())
                .bind(event.event_id.to_string());
        }
        query
            .execute()
            .await
            .map_err(|e| AuditEmitError::Storage(e.to_string()))
    }
}

fn ocsf_mirror_insert_sql(table: &str, rows: usize) -> String {
    let placeholders = vec!["(?, 'audit', toUUID(?))"; rows].join(", ");
    format!("INSERT INTO {table} (event, source_type, id) VALUES {placeholders}")
}

#[cfg(test)]
#[path = "emitter_future_timestamp_tests.rs"]
mod future_timestamp_tests;

#[cfg(test)]
#[path = "emitter_single_write_tests.rs"]
mod single_write_tests;

#[cfg(test)]
#[path = "emitter_ocsf_durable_tests.rs"]
mod ocsf_durable_tests;

#[cfg(test)]
#[path = "emitter_checked_tests.rs"]
mod checked_tests;

#[cfg(test)]
mod nano_ocsf_sink_tests {
    use super::*;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn assert_strict_ocsf_1_10_zero_unmapped(label: &str, event: &serde_json::Value) {
        assert!(
            event.get("unmapped").is_none(),
            "{label}: canonical OCSF 1.10.0 audit event must emit zero unmapped keys, got: {event:#}"
        );
        assert_eq!(event["source_type"], "audit", "{label}: source_type");
        assert_eq!(event["metadata"]["version"], "1.10.0", "{label}: version");
        assert_eq!(event["metadata"]["log_source"], "audit", "{label}: log_source");
        assert_eq!(event["metadata"]["log_name"], "audit", "{label}: log_name");
        let mut stripped = event.clone();
        if let Some(obj) = stripped.as_object_mut() {
            obj.remove("source_type");
        }
        let res = crate::schema::ocsf_validation::validate_ocsf_event(&stripped);
        assert!(
            res.valid,
            "{label}: failed OCSF 1.10.0 schema validation: {:#?}\n{stripped:#}",
            res.errors
        );
    }

    #[test]
    fn auth_audit_event_serializes_to_ocsf_3002_and_other_sources_to_6003() {
        let uid = uuid::Uuid::now_v7();
        let session_id = uuid::Uuid::now_v7();
        let auth_event = AuditEvent::builder(AuditSource::Auth, "login_failed")
            .actor(Some(uid), Some("alice@example.com".to_string()))
            .resource("session", Some(session_id), None)
            .client(Some("203.0.113.5".to_string()), Some("Mozilla/5.0".to_string()))
            .success(false)
            .details(serde_json::json!({ "reason": "bad_password" }))
            .build();
        let auth_json = AuditEmitter::to_nano_ocsf_event(&auth_event);
        assert_strict_ocsf_1_10_zero_unmapped("auth_3002", &auth_json);
        assert_eq!(auth_json["class_uid"], 3002);
        assert_eq!(auth_json["user"]["name"], "alice@example.com");
        assert_eq!(auth_json["user"]["email_addr"], "alice@example.com");
        assert_eq!(auth_json["actor"]["user"]["uid"], uid.to_string());
        assert_eq!(auth_json["status_id"], 2);
        assert_eq!(auth_json["status"], "Failure");
        assert_eq!(auth_json["api"]["operation"], "login_failed");
        assert_eq!(auth_json["api"]["service"]["name"], "auth");
        assert_eq!(auth_json["api"]["request"]["uid"], auth_event.event_id.to_string());
        assert_eq!(auth_json["api"]["request"]["data"]["reason"], "bad_password");
        assert_eq!(auth_json["session"]["uid"], session_id.to_string());
        assert_eq!(auth_json["src_endpoint"]["ip"], "203.0.113.5");
        assert_eq!(auth_json["http_request"]["user_agent"], "Mozilla/5.0");

        let rule_id = uuid::Uuid::now_v7();
        let api_key_id = uuid::Uuid::now_v7();
        let det_event = AuditEvent::builder(AuditSource::Detection, "rule_created")
            .actor(Some(uid), Some("Bob".to_string()))
            .api_key(Some(api_key_id), Some("ci-deployer".to_string()))
            .resource("detection_rule", Some(rule_id), Some("Brute Force".to_string()))
            .details(serde_json::json!({ "mode": "alerting" }))
            .success(true)
            .build();
        let det_json = AuditEmitter::to_nano_ocsf_event(&det_event);
        assert_strict_ocsf_1_10_zero_unmapped("detection_6003", &det_json);
        assert_eq!(det_json["class_uid"], 6003);
        assert_eq!(det_json["api"]["operation"], "rule_created");
        assert_eq!(det_json["api"]["service"]["name"], "detection");
        assert_eq!(det_json["api"]["request"]["uid"], det_event.event_id.to_string());
        assert_eq!(det_json["api"]["request"]["data"]["mode"], "alerting");
        assert_eq!(det_json["api"]["token"]["uid"], api_key_id.to_string());
        assert_eq!(det_json["api"]["token"]["name"], "ci-deployer");
        assert_eq!(det_json["resources"][0]["type"], "detection_rule");
        assert_eq!(det_json["resources"][0]["uid"], rule_id.to_string());
        assert_eq!(det_json["resources"][0]["name"], "Brute Force");

        // System-actor & type-only-resource edge cases must also validate cleanly with 0 unmapped.
        let sys_auth = AuditEvent::builder(AuditSource::Auth, "system_initialized")
            .resource("system", None, None)
            .build();
        assert_strict_ocsf_1_10_zero_unmapped("sys_auth_3002", &AuditEmitter::to_nano_ocsf_event(&sys_auth));

        let type_only_6003 = AuditEvent::builder(AuditSource::Mitre, "mitre_catalog_synced")
            .resource("mitre_catalog", None, None)
            .build();
        assert_strict_ocsf_1_10_zero_unmapped(
            "type_only_6003",
            &AuditEmitter::to_nano_ocsf_event(&type_only_6003),
        );
    }

    #[tokio::test]
    async fn nano_ocsf_emitter_ships_to_http_ingest_with_zero_clickhouse_calls() {
        let ch_server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .mount(&ch_server)
            .await;

        let nano_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .and(header("x-source-type", "audit"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "text": "Success",
                "code": 0,
                "accepted": 1
            })))
            .mount(&nano_server)
            .await;

        let emitter = AuditEmitter::with_nano_ingest_url(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            format!("{}/ingest", nano_server.uri()),
        );
        assert!(emitter.uses_nano_ocsf());

        let event = AuditEvent::builder(AuditSource::Auth, "login_success")
            .actor(Some(uuid::Uuid::now_v7()), Some("dan@nano.rs".to_string()))
            .success(true)
            .build();

        // Durable checked write awaits HTTP 200 on nanostore and never touches ClickHouse.
        emitter
            .emit_batch_checked(&[event.clone()], true, std::time::Duration::from_secs(1))
            .await
            .expect("nanostore ingest must succeed");

        let ch_reqs = ch_server.received_requests().await.unwrap_or_default();
        assert!(ch_reqs.is_empty(), "zero ClickHouse requests allowed in nanostore mode");

        let nano_reqs = nano_server.received_requests().await.unwrap_or_default();
        assert_eq!(nano_reqs.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&nano_reqs[0].body).unwrap();
        assert_eq!(body[0]["class_uid"], 3002);
        assert_eq!(body[0]["source_type"], "audit");
        assert_eq!(body[0]["api"]["operation"], "login_success");
        assert!(body[0].get("unmapped").is_none());
    }

    #[tokio::test]
    async fn nano_ocsf_emitter_attaches_ingest_token_on_durable_and_routine_batches() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

        let expected_token = "audit-ingest-secret-token-42";

        // 1. Verify env resolution precedence: NANO_OCSF_INGEST_TOKEN > NANO_INGEST_TOKEN.
        {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev_ocsf = std::env::var_os("NANO_OCSF_INGEST_TOKEN");
            let prev_std = std::env::var_os("NANO_INGEST_TOKEN");
            let prev_multi = std::env::var_os("NANO_INGEST_TOKENS");

            std::env::remove_var("NANO_OCSF_INGEST_TOKEN");
            std::env::set_var("NANO_INGEST_TOKEN", format!("  {expected_token}  "));
            std::env::remove_var("NANO_INGEST_TOKENS");
            assert_eq!(
                resolve_nano_ocsf_ingest_token().as_deref(),
                Some(expected_token)
            );

            std::env::set_var("NANO_OCSF_INGEST_TOKEN", "  override-audit-token  ");
            assert_eq!(
                resolve_nano_ocsf_ingest_token().as_deref(),
                Some("override-audit-token")
            );

            // Empty/whitespace override falls back cleanly to NANO_INGEST_TOKEN.
            std::env::set_var("NANO_OCSF_INGEST_TOKEN", "   ");
            assert_eq!(
                resolve_nano_ocsf_ingest_token().as_deref(),
                Some(expected_token)
            );

            // Restore prior environment cleanly.
            match prev_ocsf {
                Some(v) => std::env::set_var("NANO_OCSF_INGEST_TOKEN", v),
                None => std::env::remove_var("NANO_OCSF_INGEST_TOKEN"),
            }
            match prev_std {
                Some(v) => std::env::set_var("NANO_INGEST_TOKEN", v),
                None => std::env::remove_var("NANO_INGEST_TOKEN"),
            }
            match prev_multi {
                Some(v) => std::env::set_var("NANO_INGEST_TOKENS", v),
                None => std::env::remove_var("NANO_INGEST_TOKENS"),
            }
        }

        // 2. Mount a real loopback token-enforcing ingest endpoint:
        //    - Requests carrying the exact `X-Nano-Ingest-Token` return 200 OK.
        //    - Any other request (missing or wrong token) returns 401 Unauthorized.
        let ch_server = MockServer::start().await;
        let nano_server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/ingest"))
            .and(header("x-source-type", "audit"))
            .and(header(NANO_INGEST_TOKEN_HEADER, expected_token))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "text": "Success",
                "code": 0,
                "accepted": 1
            })))
            .with_priority(1)
            .mount(&nano_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
                "error": "missing or invalid X-Nano-Ingest-Token"
            })))
            .with_priority(2)
            .mount(&nano_server)
            .await;

        let event = AuditEvent::builder(AuditSource::Auth, "login_success")
            .actor(Some(uuid::Uuid::now_v7()), Some("dan@nano.rs".to_string()))
            .success(true)
            .build();

        // Unauthenticated emitter (no token) is rejected with HTTP 401.
        let unauth_emitter = AuditEmitter::with_nano_ingest_url(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            format!("{}/ingest", nano_server.uri()),
        )
        .with_nano_ingest_token(None);
        let err = unauth_emitter
            .emit_batch_checked(&[event.clone()], true, std::time::Duration::from_secs(1))
            .await
            .expect_err("missing token must fail against token-enforcing ingest");
        assert!(
            err.to_string().contains("401"),
            "expected HTTP 401 error, got: {err}"
        );

        // Emitter initialized from NANO_INGEST_TOKEN sends `X-Nano-Ingest-Token` on BOTH
        // durable (`send_nano_ocsf_batch`) AND routine (`spawn_nano_ocsf_batch`) writes.
        let authed_emitter = {
            let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev_ocsf = std::env::var_os("NANO_OCSF_INGEST_TOKEN");
            let prev_std = std::env::var_os("NANO_INGEST_TOKEN");
            std::env::remove_var("NANO_OCSF_INGEST_TOKEN");
            std::env::set_var("NANO_INGEST_TOKEN", expected_token);
            let em = AuditEmitter::with_nano_ingest_url(
                DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
                format!("{}/ingest", nano_server.uri()),
            );
            match prev_ocsf {
                Some(v) => std::env::set_var("NANO_OCSF_INGEST_TOKEN", v),
                None => std::env::remove_var("NANO_OCSF_INGEST_TOKEN"),
            }
            match prev_std {
                Some(v) => std::env::set_var("NANO_INGEST_TOKEN", v),
                None => std::env::remove_var("NANO_INGEST_TOKEN"),
            }
            em
        };

        // Durable write (`send_nano_ocsf_batch`): succeeds 200 OK.
        authed_emitter
            .emit_batch_checked(&[event.clone()], true, std::time::Duration::from_secs(1))
            .await
            .expect("durable audit write must authenticate with X-Nano-Ingest-Token");

        // Routine async write (`spawn_nano_ocsf_batch`): delivers 200 OK in background.
        authed_emitter
            .emit_batch_checked(&[event], false, std::time::Duration::from_secs(1))
            .await
            .expect("routine audit write must enqueue cleanly");

        // Wait briefly for the spawned routine HTTP request to arrive.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut authed_hits = 0usize;
        while tokio::time::Instant::now() < deadline {
            let reqs = nano_server.received_requests().await.unwrap_or_default();
            authed_hits = reqs
                .iter()
                .filter(|r| {
                    r.headers
                        .get(NANO_INGEST_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        == Some(expected_token)
                })
                .count();
            if authed_hits >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert_eq!(
            authed_hits, 2,
            "both durable send_nano_ocsf_batch and routine spawn_nano_ocsf_batch must attach X-Nano-Ingest-Token"
        );
    }

    #[tokio::test]
    async fn nano_server_w_send_nano_ocsf_event_retries_429_with_identical_idempotency_key() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct Two429ThenOk(AtomicUsize);
        impl Respond for Two429ThenOk {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                let n = self.0.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    ResponseTemplate::new(429).set_body_string(r#"{"text":"Server is busy","code":9}"#)
                } else {
                    ResponseTemplate::new(200).set_body_string(r#"{"text":"Success","code":0,"accepted":1}"#)
                }
            }
        }

        let ch_server = MockServer::start().await;
        let nano_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(Two429ThenOk(AtomicUsize::new(0)))
            .mount(&nano_server)
            .await;

        let emitter = AuditEmitter::with_nano_ingest_url(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            format!("{}/ingest", nano_server.uri()),
        );
        let event = AuditEvent::builder(AuditSource::Case, "alert_added")
            .resource("case", Some(uuid::Uuid::now_v7()), Some("case-1705".to_string()))
            .success(true)
            .build();

        emitter
            .emit_ocsf_durable(&[event])
            .await
            .expect("durable audit write must recover after transient 429s");

        let reqs = nano_server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 3, "expected 2 transient 429 retries + 1 success");
        let keys: Vec<String> = reqs
            .iter()
            .map(|r| {
                r.headers
                    .get(NANO_IDEMPOTENCY_KEY_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .expect("Idempotency-Key header required")
                    .to_string()
            })
            .collect();
        assert_eq!(keys[0], keys[1], "retry 1 must reuse identical Idempotency-Key");
        assert_eq!(keys[1], keys[2], "retry 2 must reuse identical Idempotency-Key");
    }

    #[test]
    fn nano_ingest_retry_delay_honors_inflight_409_and_rejects_body_mismatch_409() {
        let ra1 = reqwest::header::HeaderValue::from_static("1");
        let ra3 = reqwest::header::HeaderValue::from_static("3");
        let ra99 = reqwest::header::HeaderValue::from_static("99");

        // In-flight 409 with Retry-After: 1 must sleep >= 1s (not 150ms)
        assert_eq!(
            nano_ingest_retry_delay(
                reqwest::StatusCode::CONFLICT,
                Some(&ra1),
                r#"{"text":"A request with this Idempotency-Key is still being written; retry shortly"}"#,
                150,
            ),
            Some(std::time::Duration::from_millis(1_000))
        );
        // Retry-After: 3 honored and capped at 5s
        assert_eq!(
            nano_ingest_retry_delay(reqwest::StatusCode::CONFLICT, Some(&ra3), "", 150),
            Some(std::time::Duration::from_millis(3_000))
        );
        assert_eq!(
            nano_ingest_retry_delay(reqwest::StatusCode::CONFLICT, Some(&ra99), "", 150),
            Some(std::time::Duration::from_millis(5_000))
        );
        // In-flight 409 detected from body even without Retry-After header
        assert_eq!(
            nano_ingest_retry_delay(
                reqwest::StatusCode::CONFLICT,
                None,
                "still being written",
                150,
            ),
            Some(std::time::Duration::from_millis(1_000))
        );
        // Body-mismatch 409 must NOT retry (fail fast)
        assert_eq!(
            nano_ingest_retry_delay(
                reqwest::StatusCode::CONFLICT,
                None,
                r#"{"text":"This Idempotency-Key was already used with a different request body"}"#,
                150,
            ),
            None
        );
        // 408 Request Timeout is retryable
        assert_eq!(
            nano_ingest_retry_delay(reqwest::StatusCode::REQUEST_TIMEOUT, None, "timeout", 400),
            Some(std::time::Duration::from_millis(400))
        );
    }

    #[tokio::test]
    async fn send_nano_ocsf_event_retries_inflight_409_and_fails_fast_on_mismatch_409() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

        struct OneInflight409ThenOk(AtomicUsize);
        impl Respond for OneInflight409ThenOk {
            fn respond(&self, _req: &Request) -> ResponseTemplate {
                if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(409)
                        .insert_header("Retry-After", "1")
                        .set_body_string(
                            r#"{"text":"A request with this Idempotency-Key is still being written; retry shortly","code":409,"accepted":0}"#,
                        )
                } else {
                    ResponseTemplate::new(200)
                        .set_body_string(r#"{"text":"Success","code":0,"accepted":1}"#)
                }
            }
        }

        let ch_server = MockServer::start().await;
        let nano_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(OneInflight409ThenOk(AtomicUsize::new(0)))
            .mount(&nano_server)
            .await;

        let emitter = AuditEmitter::with_nano_ingest_url(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            format!("{}/ingest", nano_server.uri()),
        );
        let event = AuditEvent::builder(AuditSource::Case, "alert_added")
            .resource("case", Some(uuid::Uuid::now_v7()), Some("case-409".to_string()))
            .success(true)
            .build();

        let started = std::time::Instant::now();
        emitter
            .emit_ocsf_durable(&[event.clone()])
            .await
            .expect("durable audit write must recover after in-flight 409");
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(900),
            "in-flight 409 retry must honor Retry-After: 1"
        );
        let reqs = nano_server.received_requests().await.unwrap();
        assert_eq!(reqs.len(), 2, "expected 1 in-flight 409 retry + 1 success");

        // Body-mismatch 409 (no Retry-After) must fail on attempt 1 without retrying.
        let mismatch_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(ResponseTemplate::new(409).set_body_string(
                r#"{"text":"This Idempotency-Key was already used with a different request body","code":409,"accepted":0}"#,
            ))
            .mount(&mismatch_server)
            .await;
        let mismatch_emitter = AuditEmitter::with_nano_ingest_url(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            format!("{}/ingest", mismatch_server.uri()),
        );
        assert!(mismatch_emitter.emit_ocsf_durable(&[event]).await.is_err());
        assert_eq!(
            mismatch_server.received_requests().await.unwrap().len(),
            1,
            "body-mismatch 409 must fail fast without retrying"
        );
    }

    #[test]
    fn ws3_p1_6_resolve_nano_ocsf_ingest_urls_parses_multinode_list_and_deduplicates() {
        let urls = resolve_nano_ocsf_ingest_urls_with(|k| match k {
            "NANO_OCSF_INGEST_URLS" => {
                Some("http://ingest-1:18080, http://ingest-2:18080/ingest http://ingest-1:18080/health".into())
            }
            "NANO_OCSF_INGEST_URL" => Some("http://ingest-3:18080/ingest".into()),
            _ => None,
        });
        assert_eq!(
            urls,
            vec![
                "http://ingest-1:18080/ingest".to_string(),
                "http://ingest-2:18080/ingest".to_string(),
                "http://ingest-3:18080/ingest".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn ws3_p1_6_audit_emitter_fails_over_to_second_ingest_node_when_primary_503() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let ch_server = MockServer::start().await;
        let primary = MockServer::start().await;
        let backup = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(ResponseTemplate::new(503).set_body_string("primary down"))
            .mount(&primary)
            .await;
        Mock::given(method("POST"))
            .and(path("/ingest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"{"text":"Success","code":0,"accepted":1}"#),
            )
            .mount(&backup)
            .await;

        let emitter = AuditEmitter::with_nano_ingest_urls(
            DualPool::for_mock_clickhouse_tests(&ch_server.uri()),
            vec![
                format!("{}/ingest", primary.uri()),
                format!("{}/ingest", backup.uri()),
            ],
        );
        let event = AuditEvent::builder(AuditSource::Settings, "retention_updated")
            .resource("settings", None, Some("nanostore".to_string()))
            .success(true)
            .build();

        emitter
            .emit_ocsf_durable(&[event])
            .await
            .expect("audit emitter must fail over from failing primary ingest node to healthy backup");
        assert_eq!(primary.received_requests().await.unwrap().len(), 1);
        assert_eq!(backup.received_requests().await.unwrap().len(), 1);
    }
}

/// Errors that can occur when emitting audit events
#[derive(Debug, thiserror::Error)]
pub enum AuditEmitError {
    #[error("Storage error: {0}")]
    Storage(String),
    /// A security-critical event reached neither PostgreSQL nor ClickHouse.
    #[error("security-critical audit event not persisted: PostgreSQL: {record_error}; ClickHouse: {clickhouse_error}")]
    NotDurable {
        record_error: String,
        clickhouse_error: String,
    },
}
