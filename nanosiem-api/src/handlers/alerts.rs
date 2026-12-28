// SPDX-License-Identifier: AGPL-3.0-or-later

//! Alert endpoint handlers
//!
//! Implements:
//! - GET /api/alerts with filtering
//! - POST /api/alerts/:id/acknowledge, /close
//! - POST /api/alerts/bulk

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderName, HeaderValue},
    response::{IntoResponse, Response},
    Extension, Json,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, ALERT_ACKNOWLEDGED, ALERT_ASSIGNED,
    ALERT_BULK_ACKNOWLEDGED, ALERT_BULK_ASSIGNED, ALERT_BULK_CLOSED, ALERT_CLOSED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_core::{Alert, AlertStatus, Disposition, Severity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::utils::BulkResponse;
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

/// NAN-1800: compose the caller's EFFECTIVE per-source deny scope for
/// detection-derived surfaces — the per-source RBAC deny set (NAN-1799)
/// unioned with the `audit` source unless the caller holds `audit:view`.
/// Mirrors the dashboards panel-query composition. An unrestricted caller
/// with `audit:view` yields an empty deny set, and every repository query
/// stays byte-identical to the pre-scoping SQL.
///
/// NAN-2055: the composition now lives on `AuthContext` so every log-reading
/// surface shares one definition; this stays as a local alias for the call
/// sites below.
fn effective_viewer_scope(auth: &AuthContext) -> nanosiem_core::auth::ScopeSet {
    auth.effective_viewer_scope()
}

/// Resolve the authenticated user into a stable display string for the
/// `acknowledged_by` / `closed_by` columns. Looks up the email from the
/// users table (JWT no longer carries PII — see `handlers/auth.rs:734`
/// for the same pattern). Falls back to the user UUID if the lookup
/// fails so we never block the action; the lookup only fails when the
/// caller's row is mid-delete, which is rare. NAN-1068.
async fn resolve_actor_display(state: &AppState, user_id: Uuid) -> String {
    state
        .user_repo
        .get_user_by_id(user_id)
        .await
        .map(|u| u.email)
        .unwrap_or_else(|_| user_id.to_string())
}

/// NAN-5314: the user id an `assigned_to` value names, if it is a user typeid
/// (`user_…`) or a bare UUID. Any other prefix is not a user reference.
fn assigned_user_id(assigned_to: &str) -> Option<Uuid> {
    let (prefix, uid) = nanosiem_core::typeid::parse_any(assigned_to).ok()?;
    (prefix.is_empty() || prefix == nanosiem_core::typeid::user::PREFIX).then_some(uid)
}

/// NAN-5774: how a deleted assignee reads, matching notebooks and cases
/// (NAN-5721). The raw `user_…` id never reaches the UI.
pub(crate) const DELETED_USER_LABEL: &str = "deleted user";

/// NAN-5774: the display name for an assignee lookup. A user row that no
/// longer exists reads "deleted user"; any other failure (a transient
/// database error) leaves it None, so the UI shows a neutral placeholder.
fn assignee_label(
    lookup: Result<nanosiem_core::auth::User, nanosiem_core::auth::UserRepositoryError>,
) -> Option<String> {
    use nanosiem_core::auth::UserRepositoryError;
    match lookup {
        Ok(u) => Some(if u.name.trim().is_empty() { u.email } else { u.name }),
        Err(UserRepositoryError::NotFound(_)) => Some(DELETED_USER_LABEL.to_string()),
        Err(error) => {
            tracing::warn!(%error, "could not resolve an alert assignee's name");
            None
        }
    }
}

/// NAN-5314: fill `assignee_name` from the `assigned_to` user typeid so the UI
/// shows a person, not `user_4ckt…`. One user lookup per DISTINCT assignee. A
/// deleted user reads "deleted user" (NAN-5774); a free-text legacy assignee
/// (not a user id) leaves it None and the UI shows the raw value.
async fn resolve_assignee_names(state: &AppState, alerts: &mut [Alert]) {
    let mut names: std::collections::HashMap<Uuid, Option<String>> =
        std::collections::HashMap::new();
    for alert in alerts.iter_mut() {
        let Some(uid) = alert.assigned_to.as_deref().and_then(assigned_user_id) else {
            continue;
        };
        if !names.contains_key(&uid) {
            let name = assignee_label(state.user_repo.get_user_by_id(uid).await);
            names.insert(uid, name);
        }
        alert.assignee_name = names.get(&uid).cloned().flatten();
    }
}

/// Inject the canonical `_match_*` envelope (event time, label, kind, entity)
/// on every stored matched event, the same envelope the detection-match
/// surfaces carry. With the rule's query the declared `| risk` subject wins
/// over the row heuristics; without one (deleted rule, non-detection alert)
/// each event is normalized on its own. Stored alerts predate the envelope or
/// were persisted by producers that never ran it, so this runs on read.
fn normalize_alert_events(alert: &mut Alert) {
    normalize_alert_events_cached(alert, &mut RiskEntityFieldCache::new());
}

/// Per-request memo of each rule query's `| risk` entity field (Fable rc15
/// P2-7): a page of 1,000 alerts from 3 rules parses 3 queries, not 1,000.
/// Keyed by the query text, so two rules (or two versions) never share an
/// entry by accident.
type RiskEntityFieldCache = std::collections::HashMap<String, Option<String>>;

fn normalize_alert_events_cached(alert: &mut Alert, cache: &mut RiskEntityFieldCache) {
    let Some(events) = alert.matched_events.as_array_mut() else {
        return;
    };
    let entity_field = match alert.rule_query.as_deref().filter(|q| !q.trim().is_empty()) {
        Some(query) => {
            if !cache.contains_key(query) {
                let field = nanosiem_core::detection::risk_entity_field_for_query(query);
                cache.insert(query.to_string(), field);
            }
            cache.get(query).and_then(|field| field.as_deref())
        }
        None => None,
    };
    nanosiem_core::detection::normalize_match_events_with_entity_field(events, entity_field);
}

/// [`normalize_alert_events`] over a page, parsing each distinct rule query
/// once. Returns how many distinct queries were parsed.
fn normalize_alert_page(alerts: &mut [Alert]) -> usize {
    let mut cache = RiskEntityFieldCache::new();
    for alert in alerts.iter_mut() {
        normalize_alert_events_cached(alert, &mut cache);
    }
    cache.len()
}

/// Fable rc15 P2-5: `Alert.rule_query` is the source rule's detection logic,
/// which `GET /api/rules/{id}` guards with `detections:view`. Alert reads only
/// require `alerts:view`, so the query is withheld from a caller without
/// `detections:view` (a custom role or API key). Call AFTER
/// [`normalize_alert_events`], which needs the query to pick the `| risk`
/// subject.
fn withhold_rule_query_without_detections_view(auth: &AuthContext, alerts: &mut [Alert]) {
    if !auth.has_permission(permissions::DETECTIONS_VIEW) {
        for alert in alerts {
            alert.rule_query = None;
        }
    }
}

/// Demo isolation: the rule ids a `demo_analyst` must not see (other demo
/// users' rules). Empty for every other caller.
async fn demo_excluded_rule_ids(state: &AppState, auth: &AuthContext) -> Vec<Uuid> {
    if !auth.claims.roles.iter().any(|r| r == "demo_analyst") {
        return Vec::new();
    }
    state
        .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
        .await
        .into_iter()
        .collect()
}

/// Maximum cumulative JSON payload budget for `list_alerts` and `stream_alerts`
/// responses (16 MiB). Always includes at least one alert so pagination advances
/// cleanly without OOMing 4 GiB API replicas on large `matched_events` pages.
const MAX_ALERTS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Response header set to `"true"` when `GET /api/alerts` caps a page at
/// `MAX_ALERTS_RESPONSE_BYTES` before reaching the caller's requested `limit`.
/// Keeping the signal in a response header preserves the `Vec<Alert>` JSON
/// array body for all existing API clients.
const ALERTS_TRUNCATED_HEADER: &str = "x-nano-truncated";

fn list_alerts_response_headers(truncated_by_budget: bool) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if truncated_by_budget {
        headers.insert(
            HeaderName::from_static(ALERTS_TRUNCATED_HEADER),
            HeaderValue::from_static("true"),
        );
    }
    headers
}

/// A page of alerts serialized once: `body` holds the caller's prefix followed
/// by the JSON array of the first `kept` alerts.
struct AlertPageJson {
    body: Vec<u8>,
    kept: usize,
    truncated: bool,
}

/// Append `alerts` as a JSON array to `body`, stopping before the alert that
/// would take the array past `max_bytes`. At least one alert is always kept so
/// cursor/offset pagination makes forward progress. The bytes written here are
/// the bytes sent: measuring a page and then serializing it again doubled the
/// JSON work of every list call (NAN-6182).
fn serialize_alert_page(
    mut body: Vec<u8>,
    alerts: &[Alert],
    max_bytes: usize,
) -> Result<AlertPageJson, ApiError> {
    body.push(b'[');
    let start = body.len();
    let mut kept = 0;
    for alert in alerts {
        let mark = body.len();
        if kept > 0 {
            body.push(b',');
        }
        serde_json::to_writer(&mut body, alert)
            .map_err(|e| ApiError::InternalError(format!("failed to serialize an alert: {e}")))?;
        // "[]" framing plus one separator per alert.
        if kept > 0 && body.len() - start + 3 > max_bytes {
            body.truncate(mark);
            break;
        }
        kept += 1;
    }
    body.push(b']');
    Ok(AlertPageJson { body, kept, truncated: kept < alerts.len() })
}

/// `AlertStreamResponse` around the alerts already serialized in `page`.
fn alert_stream_body(
    mut page: AlertPageJson,
    next_cursor: &Option<String>,
    has_more: bool,
) -> Vec<u8> {
    let tail = serde_json::json!({ "next_cursor": next_cursor });
    page.body
        .extend_from_slice(format!(",\"next_cursor\":{},\"has_more\":{has_more}}}", tail["next_cursor"]).as_bytes());
    page.body
}

const ALERT_STREAM_BODY_PREFIX: &[u8] = b"{\"alerts\":";

fn json_response(headers: HeaderMap, body: Vec<u8>) -> Response {
    let content_type = [(axum::http::header::CONTENT_TYPE, "application/json")];
    (headers, content_type, body).into_response()
}

/// Recursively remove null, empty strings, and empty arrays/objects from JSON
/// in place without cloning the `serde_json::Value` tree.
fn strip_empty_values_in_place(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            map.retain(|_, v| {
                strip_empty_values_in_place(v);
                !is_empty_value(v)
            });
        }
        serde_json::Value::Array(arr) => {
            for elem in arr.iter_mut() {
                strip_empty_values_in_place(elem);
            }
        }
        _ => {}
    }
}

/// Check if a JSON value should be considered "empty"
/// Note: Numbers (including 0) are never empty - 0 is a valid value in security data
/// (e.g., port 0, exit code 0, process ID 0, status codes)
fn is_empty_value(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Null => true,
        serde_json::Value::String(s) => s.is_empty(),
        serde_json::Value::Number(_) => false, // 0 is a valid value, not empty
        serde_json::Value::Array(arr) => arr.is_empty(),
        serde_json::Value::Object(map) => map.is_empty(),
        serde_json::Value::Bool(_) => false,
    }
}

/// Query parameters for listing alerts
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListAlertsQuery {
    pub status: Option<AlertStatus>,
    pub severity: Option<Severity>,
    #[serde(default, with = "nanosiem_core::typeid::rule::opt")]
    #[param(value_type = Option<String>)]
    pub rule_id: Option<Uuid>,
    /// NAN-1541: comma-separated alert-spine kinds to include
    /// (`detection`, `metric_monitor`, `slo`, `synthetic`). Omitted = all
    /// kinds. The SIEM Alerts view passes `detection`; the Observability
    /// Alerts view passes the monitor kinds.
    #[serde(default)]
    pub kinds: Option<String>,
    /// Only alerts created at or after this time (RFC 3339).
    #[serde(default)]
    #[param(value_type = Option<String>, format = DateTime)]
    pub created_after: Option<chrono::DateTime<chrono::Utc>>,
    /// Only alerts created before this time (RFC 3339).
    #[serde(default)]
    #[param(value_type = Option<String>, format = DateTime)]
    pub created_before: Option<chrono::DateTime<chrono::Utc>>,
    /// Free-text search over the rule name, the producer id and the matched
    /// event text; an alert id (`alert_…` or UUID) matches that alert.
    #[serde(default)]
    pub q: Option<String>,
    /// `newest` (default): newest first. `severity`: critical first, then
    /// newest first.
    #[serde(default)]
    pub sort: Option<AlertListSort>,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
}

/// Sort order of `GET /api/alerts`.
#[derive(Debug, Clone, Copy, Default, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AlertListSort {
    #[default]
    Newest,
    Severity,
}

impl From<AlertListSort> for nanosiem_core::db::repository::AlertSort {
    fn from(sort: AlertListSort) -> Self {
        match sort {
            AlertListSort::Newest => Self::Newest,
            AlertListSort::Severity => Self::Severity,
        }
    }
}

fn default_limit() -> i64 {
    100
}

/// Parse the comma-separated `kinds` query param into the slice form the
/// repository expects. Empty / whitespace-only entries are dropped; an
/// all-empty result yields `None` (= all kinds). NAN-1541.
fn parse_kinds(kinds: &Option<String>) -> Option<Vec<String>> {
    let raw = kinds.as_ref()?;
    let parsed: Vec<String> = raw
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();
    if parsed.is_empty() {
        None
    } else {
        Some(parsed)
    }
}

/// Query parameters for streaming alerts
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct StreamAlertsQuery {
    pub cursor: Option<String>,
    #[serde(default = "default_stream_limit")]
    pub limit: i64,
    /// Include `hunt_finding` alerts (the evidence carriers of cases the hunts
    /// pipeline opened). Off by default: they are not detections (NAN-5577).
    #[serde(default)]
    pub include_hunt_findings: bool,
}

fn default_stream_limit() -> i64 {
    100
}

/// A10 (NAN-1747): clamp a page limit into `[1, 1000]`. Both the list and the
/// stream funnel through this. `limit=0` on the stream path returns an empty
/// page with `has_more=true` and `next_cursor=None`, so a spec-following SOAR
/// client loops forever; a negative limit reaches Postgres as `LIMIT -1` and
/// 500s. The upper bound is the existing 1000 sanity cap.
fn clamp_page_limit(limit: i64) -> i64 {
    limit.clamp(1, 1000)
}

/// A10 (NAN-1747): a negative `OFFSET` is a Postgres error (500); clamp to 0.
fn clamp_offset(offset: i64) -> i64 {
    offset.max(0)
}

/// Response for alert stream
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AlertStreamResponse {
    pub alerts: Vec<Alert>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
}

/// Request for closing an alert. NAN-1068: the actor (`closed_by`) is
/// derived server-side from the JWT — only the disposition is supplied
/// by the client.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CloseRequest {
    pub disposition: Disposition,
}

/// Request for assigning an alert
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AssignRequest {
    pub assigned_to: String,
}

/// Request for bulk operations. NAN-1068: the actor is derived
/// server-side from the JWT.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct BulkRequest {
    #[serde(alias = "alert_ids", with = "nanosiem_core::typeid::alert::vec")]
    #[schema(value_type = Vec<String>)]
    pub ids: Vec<Uuid>,
    pub action: BulkAction,
    /// Required for `close`.
    #[serde(default)]
    pub disposition: Option<Disposition>,
    /// Required for `assign`: the assignee's user id (`user_…` or UUID).
    #[serde(default)]
    pub assigned_to: Option<String>,
}

/// Bulk action type
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BulkAction {
    Acknowledge,
    Close,
    Assign,
}

impl BulkAction {
    /// The permission a bulk action needs (same as its single-alert form).
    fn permission(self) -> &'static str {
        match self {
            BulkAction::Acknowledge => permissions::ALERTS_ACKNOWLEDGE,
            BulkAction::Close => permissions::ALERTS_CLOSE,
            BulkAction::Assign => permissions::ALERTS_ASSIGN,
        }
    }
}

/// A user an alert can be assigned to (`GET /api/alerts/assignees`).
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AlertAssignee {
    /// User typeid (`user_…`), the value `assigned_to` takes.
    pub id: String,
    /// The user's login (email).
    pub username: String,
    /// Display name; the email when the user has no name.
    pub display_name: String,
}

/// Alert counts by status
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AlertCounts {
    pub total: i64,
    pub new: i64,
    pub acknowledged: i64,
    pub closed: i64,
    /// Counts per severity (`critical`, `high`, `medium`, `low`,
    /// `informational`) under the same scoping as the status counts.
    pub by_severity: std::collections::HashMap<String, i64>,
}

/// List alerts with optional filters
#[utoipa::path(
    get,
    path = "/api/alerts",
    tag = "alerts",
    params(ListAlertsQuery),
    responses(
        (status = 200, description = "List of alerts", body = Vec<Alert>,
            headers(
                ("X-Nano-Truncated" = String, description = "Set to \"true\" when the page was capped at the response JSON byte budget before reaching the requested limit; fetch the next page at offset + returned_len")
            )
        ),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_alerts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListAlertsQuery>,
) -> Result<Response, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;

    let kinds = parse_kinds(&query.kinds);
    let limit = clamp_page_limit(query.limit);
    let offset = clamp_offset(query.offset);
    // NAN-1800: per-source viewer scope, enforced inside the repository SQL.
    let scope = effective_viewer_scope(&auth);
    // Demo isolation (other demo users' rules) is part of the SQL WHERE, so
    // LIMIT / OFFSET paging never loses rows to a filter applied after it.
    let exclude_rule_ids = demo_excluded_rule_ids(&state, &auth).await;
    // A4 (NAN-1747): one unified filtered list — status / severity / rule /
    // kinds / time range / search all apply with paging.
    let filter = nanosiem_core::db::repository::AlertListFilter {
        status: query.status,
        severity: query.severity,
        rule_id: query.rule_id,
        kinds: kinds.as_deref(),
        exclude_rule_ids: &exclude_rule_ids,
        created_after: query.created_after,
        created_before: query.created_before,
        q: query.q.as_deref(),
        sort: query.sort.unwrap_or_default().into(),
    };
    let mut alerts = state
        .detection_service
        .list_alerts_with(&filter, limit, offset, scope.deny_set())
        .await?;
    normalize_alert_page(&mut alerts);
    withhold_rule_query_without_detections_view(&auth, &mut alerts);
    resolve_assignee_names(&state, &mut alerts).await;
    let page = serialize_alert_page(Vec::new(), &alerts, MAX_ALERTS_RESPONSE_BYTES)?;
    if page.truncated {
        tracing::warn!(
            kept = page.kept,
            budget_bytes = MAX_ALERTS_RESPONSE_BYTES,
            "list_alerts response capped at JSON byte budget"
        );
    }

    Ok(json_response(list_alerts_response_headers(page.truncated), page.body))
}

/// Stream alerts using cursor-based pagination for external systems (SOAR)
#[utoipa::path(
    get,
    path = "/api/alerts/stream",
    tag = "alerts",
    params(StreamAlertsQuery),
    responses(
        (status = 200, description = "Paginated alert stream", body = AlertStreamResponse),
        (status = 400, description = "Invalid cursor", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn stream_alerts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<StreamAlertsQuery>,
) -> Result<Response, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;

    let (after_timestamp, after_id) = if let Some(cursor_str) = query.cursor {
        // Decode cursor: base64(rfc3339_timestamp|uuid)
        let decoded = BASE64.decode(cursor_str).map_err(|_| {
            ApiError::ValidationError("Invalid cursor: base64 decode failed".to_string())
        })?;
        let s = String::from_utf8(decoded).map_err(|_| {
            ApiError::ValidationError("Invalid cursor: utf8 decode failed".to_string())
        })?;

        let parts: Vec<&str> = s.split('|').collect();
        if parts.len() != 2 {
            return Err(ApiError::ValidationError(
                "Invalid cursor: expected timestamp|uuid".to_string(),
            ));
        }

        let ts = chrono::DateTime::parse_from_rfc3339(parts[0])
            .map_err(|_| {
                ApiError::ValidationError("Invalid cursor: invalid timestamp".to_string())
            })?
            .with_timezone(&chrono::Utc);
        let id = Uuid::parse_str(parts[1])
            .map_err(|_| ApiError::ValidationError("Invalid cursor: invalid uuid".to_string()))?;

        (ts, id)
    } else {
        // No cursor, start from Unix epoch (PostgreSQL can't handle MIN_UTC)
        (chrono::DateTime::UNIX_EPOCH, Uuid::nil())
    };

    // A10 (NAN-1747): clamp to [1, 1000]. `limit=0` previously returned an empty
    // page with `has_more=true`/`next_cursor=None` → an infinite SOAR poll loop;
    // a negative limit 500'd at the DB.
    let limit = clamp_page_limit(query.limit);
    // NAN-1800: per-source viewer scope — the SOAR stream must not leak
    // alerts derived from sources the caller can't see.
    let scope = effective_viewer_scope(&auth);
    // Demo isolation runs in SQL so `has_more` / `next_cursor` describe the
    // rows the caller actually receives.
    let exclude_rule_ids = demo_excluded_rule_ids(&state, &auth).await;
    let mut alerts = state
        .detection_service
        .list_alerts_after(
            after_timestamp,
            after_id,
            limit,
            scope.deny_set(),
            query.include_hunt_findings,
            &exclude_rule_ids,
        )
        .await?;

    let fetched_full_page = alerts.len() == limit as usize;

    // Strip empty values from matched_events in place to reduce payload size,
    // then add the canonical match envelope.
    for alert in &mut alerts {
        strip_empty_values_in_place(&mut alert.matched_events);
    }
    normalize_alert_page(&mut alerts);
    withhold_rule_query_without_detections_view(&auth, &mut alerts);

    // NAN-5774: the same assignee display as list / get ("deleted user").
    resolve_assignee_names(&state, &mut alerts).await;

    let page = serialize_alert_page(ALERT_STREAM_BODY_PREFIX.to_vec(), &alerts, MAX_ALERTS_RESPONSE_BYTES)?;
    if page.truncated {
        tracing::warn!(
            kept = page.kept,
            budget_bytes = MAX_ALERTS_RESPONSE_BYTES,
            "stream_alerts page capped at JSON byte budget; client will continue via next_cursor"
        );
    }

    let has_more = fetched_full_page || page.truncated;
    let next_cursor = alerts[..page.kept].last().map(|last| {
        let s = format!("{}|{}", last.created_at.to_rfc3339(), last.id);
        BASE64.encode(s)
    });

    Ok(json_response(HeaderMap::new(), alert_stream_body(page, &next_cursor, has_more)))
}

/// Get an alert by ID
#[utoipa::path(
    get,
    path = "/api/alerts/{id}",
    tag = "alerts",
    params(
        ("id" = String, Path, description = "Alert ID")
    ),
    responses(
        (status = 200, description = "Alert details", body = Alert),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Alert not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_alert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<Alert>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;

    // NAN-1800: a source-denied alert reads as 404, indistinguishable from
    // nonexistent.
    let scope = effective_viewer_scope(&auth);
    let alert = state
        .detection_service
        .get_alert(*id, scope.deny_set())
        .await?;

    // Demo isolation: block access to alerts from other demo users' rules
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let exclude_rule_ids = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if alert.rule_id.map_or(false, |rid| exclude_rule_ids.contains(&rid)) {
            return Err(ApiError::NotFound("Alert not found".to_string()));
        }
    }

    let mut alert = alert;
    normalize_alert_events(&mut alert);
    withhold_rule_query_without_detections_view(&auth, std::slice::from_mut(&mut alert));
    resolve_assignee_names(&state, std::slice::from_mut(&mut alert)).await;

    Ok(Json(alert))
}

/// Acknowledge an alert. The actor (`acknowledged_by`) is derived
/// server-side from the JWT — no request body is required (NAN-1068).
#[utoipa::path(
    post,
    path = "/api/alerts/{id}/acknowledge",
    tag = "alerts",
    params(
        ("id" = String, Path, description = "Alert ID")
    ),
    responses(
        (status = 200, description = "Alert acknowledged", body = Alert),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Alert not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn acknowledge_alert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<Alert>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_ACKNOWLEDGE)?;

    // NAN-1800: mutations are deny-scoped too — a source-denied alert 404s
    // BEFORE any state change.
    let scope = effective_viewer_scope(&auth);

    // Demo isolation: block access to alerts from other demo users' rules
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let alert = state
            .detection_service
            .get_alert(*id, scope.deny_set())
            .await?;
        let exclude_rule_ids = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if alert.rule_id.map_or(false, |rid| exclude_rule_ids.contains(&rid)) {
            return Err(ApiError::NotFound("Alert not found".to_string()));
        }
    }

    let actor = resolve_actor_display(&state, auth.user_id()).await;
    let mut alert = state
        .detection_service
        .acknowledge_alert(*id, &actor, scope.deny_set())
        .await?;
    normalize_alert_events(&mut alert);
    withhold_rule_query_without_detections_view(&auth, std::slice::from_mut(&mut alert));
    resolve_assignee_names(&state, std::slice::from_mut(&mut alert)).await;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Alert, ALERT_ACKNOWLEDGED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("alert", Some(*id), alert.rule_name.clone())
            .client_context(&client)
            .build(),
    );

    Ok(Json(alert))
}

/// Close an alert
#[utoipa::path(
    post,
    path = "/api/alerts/{id}/close",
    tag = "alerts",
    params(
        ("id" = String, Path, description = "Alert ID")
    ),
    request_body = CloseRequest,
    responses(
        (status = 200, description = "Alert closed", body = Alert),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Alert not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn close_alert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<CloseRequest>,
) -> Result<Json<Alert>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_CLOSE)?;

    // NAN-1800: deny-scoped mutation (see acknowledge_alert).
    let scope = effective_viewer_scope(&auth);

    // Demo isolation: block access to alerts from other demo users' rules
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let alert = state
            .detection_service
            .get_alert(*id, scope.deny_set())
            .await?;
        let exclude_rule_ids = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if alert.rule_id.map_or(false, |rid| exclude_rule_ids.contains(&rid)) {
            return Err(ApiError::NotFound("Alert not found".to_string()));
        }
    }

    let actor = resolve_actor_display(&state, auth.user_id()).await;
    let mut alert = state
        .detection_service
        .close_alert(*id, &actor, request.disposition, scope.deny_set())
        .await?;
    normalize_alert_events(&mut alert);
    withhold_rule_query_without_detections_view(&auth, std::slice::from_mut(&mut alert));
    resolve_assignee_names(&state, std::slice::from_mut(&mut alert)).await;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Alert, ALERT_CLOSED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("alert", Some(*id), alert.rule_name.clone())
            .client_context(&client)
            .details(serde_json::json!({ "disposition": format!("{:?}", request.disposition) }))
            .build(),
    );

    Ok(Json(alert))
}

/// Assign an alert
#[utoipa::path(
    post,
    path = "/api/alerts/{id}/assign",
    tag = "alerts",
    params(
        ("id" = String, Path, description = "Alert ID")
    ),
    request_body = AssignRequest,
    responses(
        (status = 200, description = "Alert assigned", body = Alert),
        (status = 400, description = "The assignee is a deleted or unknown user", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Alert not found", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn assign_alert(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<AssignRequest>,
) -> Result<Json<Alert>, ApiError> {
    use nanosiem_core::db::repository::NotificationRepository;
    use nanosiem_core::models::notification::{NewNotification, NotificationType};

    ensure_permission(&auth, permissions::ALERTS_ASSIGN)?;

    // NAN-1800: deny-scoped mutation (see acknowledge_alert).
    let scope = effective_viewer_scope(&auth);

    // Demo isolation: block access to alerts from other demo users' rules
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let alert = state
            .detection_service
            .get_alert(*id, scope.deny_set())
            .await?;
        let exclude_rule_ids = state
            .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await;
        if alert.rule_id.map_or(false, |rid| exclude_rule_ids.contains(&rid)) {
            return Err(ApiError::NotFound("Alert not found".to_string()));
        }
    }

    // NAN-5774: never (re)assign to a user account that no longer exists.
    if let Some(uid) = assigned_user_id(&request.assigned_to) {
        if let Err(nanosiem_core::auth::UserRepositoryError::NotFound(_)) =
            state.user_repo.get_user_by_id(uid).await
        {
            return Err(ApiError::BadRequest("Cannot assign to a deleted or unknown user".into()));
        }
    }

    // NAN-5314: record the assigner like acknowledge/close record their actor.
    let actor = resolve_actor_display(&state, auth.user_id()).await;
    let mut alert = state
        .detection_service
        .assign_alert(*id, &request.assigned_to, &actor, scope.deny_set())
        .await?;
    normalize_alert_events(&mut alert);
    withhold_rule_query_without_detections_view(&auth, std::slice::from_mut(&mut alert));
    resolve_assignee_names(&state, std::slice::from_mut(&mut alert)).await;

    // Send notification to assignee if assigned to someone other than self.
    // A3 (NAN-1747): the FE sends a typeid (`user_<base32>`), which
    // `Uuid::parse_str` always rejects — so the `if let Ok` silently skipped and
    // the assignee never got notified. `parse_any` accepts both the typeid and
    // the raw-UUID forms.
    // Only treat this as a user id when it's a `user_…` typeid or a bare UUID —
    // a mismatched prefix (e.g. `case_…`) whose decoded UUID happens to match a
    // real user must NOT trigger a notification to that user.
    if let Some(assigned_user_id) = assigned_user_id(&request.assigned_to) {
        if assigned_user_id != auth.user_id() {
            let notification_repo = NotificationRepository::new(state.pool.clone());
            // Fetch user name from database (JWT no longer contains PII)
            let assigner_name = state
                .user_repo
                .get_user_by_id(auth.user_id())
                .await
                .map(|u| u.name)
                .unwrap_or_else(|_| "Unknown User".to_string());

            // NAN-1754: the repository re-reads the assigned alert through
            // the joined SELECT, so `rule_name` is present here.
            let rule_display = alert
                .rule_name
                .clone()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| "an alert".to_string());

            let notification = NewNotification {
                user_id: assigned_user_id,
                notification_type: NotificationType::AlertAssigned,
                title: format!("Alert assigned to you: {}", rule_display),
                message: Some(format!(
                    "{} assigned you to a {:?} severity alert",
                    assigner_name, alert.severity
                )),
                // A3: canonical prefixed typeid (matches the webhook link-back
                // form); `id`'s Display renders a prefix-less base32.
                link: Some(format!(
                    "/alerts/{}",
                    nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, &id)
                )),
                metadata: serde_json::json!({
                    "alert_id": id.to_string(),
                    "rule_id": alert.rule_id.map(|r| r.to_string()),
                    "rule_name": alert.rule_name,
                    "severity": format!("{:?}", alert.severity),
                    "assigner_id": auth.user_id().to_string(),
                    "assigner_name": assigner_name,
                }),
            };

            if let Err(e) = notification_repo.create(&notification).await {
                tracing::warn!(
                    user_id = %assigned_user_id,
                    alert_id = %id,
                    error = %e,
                    "Failed to create alert assignment notification"
                );
            }
        }
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Alert, ALERT_ASSIGNED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("alert", Some(*id), alert.rule_name.clone())
            .client_context(&client)
            .details(serde_json::json!({ "assigned_to": request.assigned_to }))
            .build(),
    );

    Ok(Json(alert))
}

/// Bulk operations on alerts
#[utoipa::path(
    post,
    path = "/api/alerts/bulk",
    tag = "alerts",
    request_body = BulkRequest,
    responses(
        (status = 200, description = "Bulk operation completed", body = BulkResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn bulk_alerts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<BulkRequest>,
) -> Result<Json<BulkResponse>, ApiError> {
    if request.ids.is_empty() {
        return Err(ApiError::BadRequest("No alert IDs provided".to_string()));
    }
    if request.ids.len() > 100 {
        return Err(ApiError::BadRequest(
            "Cannot process more than 100 alerts at once".to_string(),
        ));
    }

    // Same permission as the single-alert form of the action.
    ensure_permission(&auth, request.action.permission())?;

    // Validate the action's argument before touching anything.
    let assignee = match request.action {
        BulkAction::Assign => {
            let assigned_to = request
                .assigned_to
                .as_deref()
                .map(str::trim)
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    ApiError::ValidationError("assigned_to required for assign action".to_string())
                })?;
            // NAN-5774: never assign to a user account that no longer exists.
            if let Some(uid) = assigned_user_id(assigned_to) {
                if let Err(nanosiem_core::auth::UserRepositoryError::NotFound(_)) =
                    state.user_repo.get_user_by_id(uid).await
                {
                    return Err(ApiError::BadRequest(
                        "Cannot assign to a deleted or unknown user".into(),
                    ));
                }
            }
            Some(assigned_to.to_string())
        }
        _ => None,
    };
    if request.action == BulkAction::Close && request.disposition.is_none() {
        return Err(ApiError::ValidationError(
            "Disposition required for close action".to_string(),
        ));
    }

    // NAN-1800: deny-scoped — the bulk UPDATE itself excludes source-denied
    // rows, so a restricted viewer can't mutate alerts they can't see.
    let scope = effective_viewer_scope(&auth);

    // Demo isolation: filter out alerts from other demo users' rules
    let exclude_rule_ids = demo_excluded_rule_ids(&state, &auth).await;
    let ids = if exclude_rule_ids.is_empty() {
        request.ids.clone()
    } else {
        let mut allowed = Vec::new();
        for id in &request.ids {
            // A14 (NAN-1747): distinguish "not found" (skip this id) from a
            // transient DB error (fail the whole bulk op). The old
            // `if let Ok(..)` swallowed every error, silently shrinking the
            // affected set with no signal to the caller.
            match state.detection_service.get_alert(*id, scope.deny_set()).await {
                Ok(alert) => {
                    if alert.rule_id.map_or(true, |rid| !exclude_rule_ids.contains(&rid)) {
                        allowed.push(*id);
                    }
                }
                Err(nanosiem_core::DetectionError::AlertNotFound(_)) => continue,
                Err(e) => return Err(e.into()),
            }
        }
        allowed
    };

    let actor = resolve_actor_display(&state, auth.user_id()).await;
    let affected = match request.action {
        BulkAction::Acknowledge => {
            state
                .detection_service
                .bulk_acknowledge_alerts(&ids, &actor, scope.deny_set())
                .await?
        }
        BulkAction::Close => {
            let disposition = request.disposition.ok_or_else(|| {
                ApiError::ValidationError("Disposition required for close action".to_string())
            })?;
            state
                .detection_service
                .bulk_close_alerts(&ids, &actor, disposition, scope.deny_set())
                .await?
        }
        BulkAction::Assign => {
            let assignee = assignee.as_deref().ok_or_else(|| {
                ApiError::ValidationError("assigned_to required for assign action".to_string())
            })?;
            state
                .detection_service
                .bulk_assign_alerts(&ids, assignee, &actor, scope.deny_set())
                .await?
        }
    };

    // One summary notification to the assignee (not one per alert).
    if let (BulkAction::Assign, Some(assignee)) = (request.action, assignee.as_deref()) {
        if let Some(assignee_id) = assigned_user_id(assignee).filter(|u| *u != auth.user_id()) {
            if affected > 0 {
                notify_bulk_assignment(&state, &auth, assignee_id, affected).await;
            }
        }
    }

    let audit_action = match request.action {
        BulkAction::Acknowledge => ALERT_BULK_ACKNOWLEDGED,
        BulkAction::Close => ALERT_BULK_CLOSED,
        BulkAction::Assign => ALERT_BULK_ASSIGNED,
    };
    // A7 (NAN-1747): record WHICH alerts were operated on (the post-demo-filter
    // set) plus the disposition, so a bulk close/ack is reconstructable from the
    // audit trail. `count` is the requested id count; `affected` is the number
    // of rows the UPDATE actually touched; `alert_ids` is the filtered target set.
    let affected_typeids: Vec<String> = ids
        .iter()
        .map(|id| nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, id))
        .collect();
    state.emit_audit(
        AuditEvent::builder(AuditSource::Alert, audit_action)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .client_context(&client)
            .details(serde_json::json!({
                "count": request.ids.len(),
                "affected": affected,
                "alert_ids": affected_typeids,
                "disposition": request.disposition.map(|d| format!("{:?}", d)),
                "assigned_to": assignee,
            }))
            .build(),
    );

    Ok(Json(BulkResponse { affected }))
}

/// Tell `assignee_id` that `count` alerts were assigned to them in one bulk
/// action. Best effort: a failed notification never fails the assignment.
async fn notify_bulk_assignment(state: &AppState, auth: &AuthContext, assignee_id: Uuid, count: usize) {
    use nanosiem_core::db::repository::NotificationRepository;
    use nanosiem_core::models::notification::{NewNotification, NotificationType};

    let assigner_name = state
        .user_repo
        .get_user_by_id(auth.user_id())
        .await
        .map(|u| u.name)
        .unwrap_or_else(|_| "Unknown User".to_string());
    let plural = if count == 1 { "alert" } else { "alerts" };
    let notification = NewNotification {
        user_id: assignee_id,
        notification_type: NotificationType::AlertAssigned,
        title: format!("{count} {plural} assigned to you"),
        message: Some(format!("{assigner_name} assigned you {count} {plural}")),
        link: Some("/alerts".to_string()),
        metadata: serde_json::json!({
            "count": count,
            "assigner_id": auth.user_id().to_string(),
            "assigner_name": assigner_name,
        }),
    };
    if let Err(e) = NotificationRepository::new(state.pool.clone()).create(&notification).await {
        tracing::warn!(user_id = %assignee_id, error = %e, "Failed to create bulk alert assignment notification");
    }
}

/// Users an alert can be assigned to
///
/// The Assign picker's source. Gated on `alerts:assign` (not `users:view`),
/// so an analyst who may assign alerts can pick an assignee. Active users
/// only. A `demo_analyst` sees only themself (demo isolation).
#[utoipa::path(
    get,
    path = "/api/alerts/assignees",
    tag = "alerts",
    responses(
        (status = 200, description = "Assignable users", body = Vec<AlertAssignee>),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_alert_assignees(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<AlertAssignee>>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_ASSIGN)?;

    let users = if auth.claims.roles.iter().any(|r| r == "demo_analyst") {
        state
            .user_repo
            .get_user_by_id(auth.user_id())
            .await
            .map(|u| vec![u])
            .map_err(|e| ApiError::DatabaseError(e.to_string()))?
    } else {
        state
            .user_repo
            .list_users(MAX_ASSIGNEES, 0)
            .await
            .map_err(|e| ApiError::DatabaseError(e.to_string()))?
    };
    Ok(Json(to_assignees(users)))
}

/// Upper bound on the assignee list (the users table is small; this only
/// keeps a pathological install from returning an unbounded payload).
const MAX_ASSIGNEES: i64 = 5000;

/// Active users → assignee picker entries, sorted by display name.
fn to_assignees(users: Vec<nanosiem_core::auth::User>) -> Vec<AlertAssignee> {
    let mut out: Vec<AlertAssignee> = users
        .into_iter()
        .filter(|u| u.status == "active")
        .map(|u| AlertAssignee {
            id: nanosiem_core::typeid::encode(nanosiem_core::typeid::user::PREFIX, &u.id),
            display_name: if u.name.trim().is_empty() { u.email.clone() } else { u.name.clone() },
            username: u.email,
        })
        .collect();
    out.sort_by(|a, b| {
        a.display_name
            .to_lowercase()
            .cmp(&b.display_name.to_lowercase())
            .then_with(|| a.username.cmp(&b.username))
    });
    out
}

/// Query parameters for alert counts (NAN-1541: optional kind filter).
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct AlertCountsQuery {
    /// Comma-separated alert-spine kinds to include. Omitted = all kinds.
    #[serde(default)]
    pub kinds: Option<String>,
}

/// Get alert counts by status
#[utoipa::path(
    get,
    path = "/api/alerts/counts",
    tag = "alerts",
    params(AlertCountsQuery),
    responses(
        (status = 200, description = "Alert counts by status", body = AlertCounts),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn alert_counts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<AlertCountsQuery>,
) -> Result<Json<AlertCounts>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;

    let kinds = parse_kinds(&query.kinds);
    // NAN-1800: counts must agree with the deny-scoped list.
    let scope = effective_viewer_scope(&auth);

    // Demo isolation: other demo users' rules are excluded in the SQL
    // aggregate itself (A12, NAN-1747: no 10k-row list counted in Rust). NULL
    // rule_id rows (observability alerts) are kept.
    let exclude_rule_ids = demo_excluded_rule_ids(&state, &auth).await;
    let totals = state
        .detection_service
        .get_alert_totals(kinds.as_deref(), &exclude_rule_ids, scope.deny_set())
        .await?;

    Ok(Json(build_alert_counts(totals.by_status, totals.by_severity)))
}

/// Fold the status and severity aggregates into the response. Every
/// severity key is present (zero when no alert has it).
fn build_alert_counts(
    counts: Vec<(AlertStatus, i64)>,
    severity_counts: Vec<(String, i64)>,
) -> AlertCounts {
    let mut total = 0i64;
    let mut new = 0i64;
    let mut acknowledged = 0i64;
    let mut closed = 0i64;
    for (status, count) in counts {
        total += count;
        match status {
            AlertStatus::New => new = count,
            AlertStatus::Acknowledged => acknowledged = count,
            AlertStatus::Closed => closed = count,
        }
    }
    let mut by_severity: std::collections::HashMap<String, i64> =
        ["critical", "high", "medium", "low", "informational"]
            .into_iter()
            .map(|k| (k.to_string(), 0))
            .collect();
    for (severity, count) in severity_counts {
        *by_severity.entry(severity.to_lowercase()).or_insert(0) += count;
    }
    AlertCounts {
        total,
        new,
        acknowledged,
        closed,
        by_severity,
    }
}

/// Velocity histogram point — one hourly bucket from /api/alerts/velocity.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VelocityBucket {
    /// Bucket start timestamp (UTC, ISO-8601).
    pub bucket_start: String,
    /// Alerts created in this hour.
    pub count: i64,
}

/// Query for /api/alerts/velocity. NAN-1019: powers the FIRING NOW
/// 24h sparkline on the Rules index. Hours is clamped to [1, 168]
/// (7 days) — long enough for weekly trend overlays without letting
/// callers DoS the DB with arbitrary windows.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct VelocityQuery {
    #[serde(default = "default_velocity_hours")]
    pub hours: u32,
    /// NAN-1541: comma-separated alert-spine kinds to include. Omitted = all
    /// kinds. The SIEM Rules sparkline passes `detection`.
    #[serde(default)]
    pub kinds: Option<String>,
}

fn default_velocity_hours() -> u32 {
    24
}

/// Get alert velocity (hourly histogram over the last N hours)
///
/// Returns one bucket per hour in the window, including hours with
/// zero alerts so the frontend can render a fixed-length sparkline
/// without filling gaps client-side. Buckets are ordered chronologically.
#[utoipa::path(
    get,
    path = "/api/alerts/velocity",
    tag = "alerts",
    params(VelocityQuery),
    responses(
        (status = 200, description = "Hourly velocity buckets", body = Vec<VelocityBucket>),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn alert_velocity(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<VelocityQuery>,
) -> Result<Json<Vec<VelocityBucket>>, ApiError> {
    ensure_permission(&auth, permissions::ALERTS_VIEW)?;

    let hours = query.hours.clamp(1, 168) as i64;
    let now = chrono::Utc::now();
    let start = now - chrono::Duration::hours(hours);

    // Bucket via date_trunc('hour', ...). LEFT JOIN against a generate_series
    // so every hour in the window is represented even when no alerts hit it
    // (otherwise the sparkline would have gaps + the frontend would have to
    // backfill).
    //
    // generate_series is inclusive on both ends, so the upper bound is `now -
    // 1h` rather than `now` — that gives exactly `hours` complete buckets
    // (the in-progress current hour is excluded; analysts see settled data).
    //
    // No demo-isolation filter (cf. `alert_counts`): a 24-bucket hourly
    // histogram doesn't expose per-rule attribution, so the aggregate is
    // safe to surface across demo_analyst boundaries.
    // NAN-1541: optional kind filter ($3::text[]; NULL = all kinds).
    let kinds = parse_kinds(&query.kinds);
    // NAN-1800: even an hourly histogram leaks existence/cadence of alerts
    // from denied sources — apply the same per-source deny filter as the list.
    // Empty deny set (unrestricted + audit:view) emits the pre-scoping SQL
    // byte-identically with no extra bind.
    // NAN-2155: the shared normalizer also denies the unresolved-provenance
    // sentinel for a restricted caller, so an unattributable alert does not
    // show up as a bar in their velocity histogram.
    let scope = effective_viewer_scope(&auth);
    let denied = nanosiem_core::auth::deny_bind_values(scope.deny_set());
    let deny_vec: Option<Vec<String>> = if denied.is_empty() {
        None
    } else {
        Some(denied)
    };
    let scope_sql = if deny_vec.is_some() {
        "\n              AND ($4::text[] = '{}' OR NOT (source_types && $4::text[]))"
    } else {
        ""
    };
    let kinds_sql = nanosiem_core::db::repository::alerts::kinds_filter_sql("kind", 3);
    let sql = format!(
        r#"
        SELECT
            bucket as bucket_start,
            COALESCE(c.count, 0) AS count
        FROM generate_series(
            date_trunc('hour', $1::timestamptz),
            date_trunc('hour', $2::timestamptz) - interval '1 hour',
            interval '1 hour'
        ) AS bucket
        LEFT JOIN (
            SELECT date_trunc('hour', created_at) AS bucket_start, COUNT(*) AS count
            FROM alerts
            WHERE created_at >= $1 AND created_at < $2
              AND {kinds_sql}{scope_sql}
            GROUP BY bucket_start
        ) c ON c.bucket_start = bucket
        ORDER BY bucket ASC
    "#
    );

    let mut velocity_query = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(start).bind(now).bind(kinds);
    if let Some(denied) = &deny_vec {
        velocity_query = velocity_query.bind(denied);
    }
    let rows = velocity_query
        .fetch_all(&state.pool)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    use sqlx::Row;
    let buckets: Vec<VelocityBucket> = rows
        .into_iter()
        .map(|row| {
            let bucket: chrono::DateTime<chrono::Utc> = row.get("bucket_start");
            let count: i64 = row.get("count");
            VelocityBucket {
                bucket_start: bucket.to_rfc3339(),
                count,
            }
        })
        .collect();

    Ok(Json(buckets))
}

// NAN-1747 pure-logic tests (limit clamp A10, typeid parse A3) in a sibling file.
#[cfg(test)]
#[path = "alerts_nan1747_tests.rs"]
mod alerts_nan1747_tests;

// Alerts OCSF audit: match-event normalization, counts, bulk assign.
#[cfg(test)]
#[path = "alerts_ocsf_audit_tests.rs"]
mod alerts_ocsf_audit_tests;

// NAN-5314: assignee typeid → user id resolution, in a sibling file.
#[cfg(test)]
#[path = "alerts_nan5314_tests.rs"]
mod alerts_nan5314_tests;

#[cfg(test)]
mod nano_alerts_tests {
    use super::*;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::{ScopeSet, TokenClaims};
    use nanosiem_core::db::repository::alerts::distinct_source_types_of;
    use serde_json::json;

    #[test]
    fn nanostore_matched_events_preserve_provenance_for_fail_closed_alert_rbac() {
        let matched = vec![json!({
            "class_uid": 1007,
            "source_type": "windows_sysmon",
            "device": { "hostname": "wkstn-01" },
            "process": { "name": "powershell.exe" },
            "_nano_source_types": ["windows_sysmon", "hr_payroll"]
        })];
        let sources = distinct_source_types_of(&matched);
        assert!(sources.contains(&"windows_sysmon".to_string()));
        assert!(sources.contains(&"hr_payroll".to_string()));

        // Restricted viewer without audit:view gets audit + denied sources composed fail-closed.
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["analyst".to_string()],
            permissions: vec![permissions::ALERTS_VIEW.to_string()],
            exp: chrono::Utc::now().timestamp() + 3600,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources =
            ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        let scope = effective_viewer_scope(&auth);
        assert!(scope.deny_set().contains("hr_payroll"));
        assert!(scope.deny_set().contains("audit"));
    }

    #[test]
    fn strip_empty_values_in_place_prunes_empty_fields_and_keeps_zeroes() {
        let mut val = json!({
            "keep_zero": 0,
            "keep_false": false,
            "drop_null": null,
            "drop_empty_str": "",
            "drop_empty_arr": [],
            "drop_empty_obj": { "nested_null": null, "nested_empty": "" },
            "arr": [
                { "a": "ok", "b": "", "c": null },
                { "d": 42 }
            ]
        });
        strip_empty_values_in_place(&mut val);
        assert_eq!(
            val,
            json!({
                "keep_zero": 0,
                "keep_false": false,
                "arr": [
                    { "a": "ok" },
                    { "d": 42 }
                ]
            })
        );
    }

    #[test]
    fn alert_response_byte_budget_caps_page_and_always_keeps_first_alert() {
        let make_alert = |payload_len: usize| -> Alert {
            serde_json::from_value(json!({
                "id": nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, &Uuid::now_v7()),
                "severity": "high",
                "status": "new",
                "matched_events": [{ "blob": "a".repeat(payload_len) }],
                "created_at": "2026-12-01T00:00:00Z",
                "case_id": null,
                "kind": "detection",
                "source_types": [],
            }))
            .expect("alert fixture")
        };

        let a1 = make_alert(1024);
        let a2 = make_alert(1024);
        let a3 = make_alert(1024);
        let one_size = serde_json::to_vec(&a1).unwrap().len();
        let page = |alerts: &[Alert], max| serialize_alert_page(Vec::new(), alerts, max).unwrap();

        // Budget allows 2 alerts, truncates 3rd. Two alerts cost their JSON
        // plus the "[]" framing and one separator each.
        let three = [a1, a2, a3];
        let two = page(&three, one_size * 2 + 4);
        assert_eq!((two.kept, two.truncated), (2, true));
        assert_eq!(two.body, serde_json::to_vec(&three[..2]).unwrap(), "the same bytes as before");
        assert_eq!(page(&three, one_size * 2 + 3).kept, 1);
        let all = page(&three, MAX_ALERTS_RESPONSE_BYTES);
        assert_eq!((all.kept, all.truncated), (3, false));
        assert_eq!(all.body, serde_json::to_vec(&three).unwrap());
        assert_eq!(page(&[], 64).body, b"[]");

        // Even if the first alert alone exceeds the budget, it is still kept for forward progress.
        let big1 = make_alert(2048);
        let big2 = make_alert(2048);
        let big = page(&[big1, big2], 64);
        assert_eq!((big.kept, big.truncated), (1, true));

        // The stream envelope is byte for byte the documented response.
        for (next_cursor, has_more) in [(None, false), (Some("a+/=\"".to_string()), true)] {
            let streamed =
                serialize_alert_page(ALERT_STREAM_BODY_PREFIX.to_vec(), &three, MAX_ALERTS_RESPONSE_BYTES).unwrap();
            let body = alert_stream_body(streamed, &next_cursor, has_more);
            let documented = AlertStreamResponse { alerts: three.to_vec(), next_cursor, has_more };
            assert_eq!(body, serde_json::to_vec(&documented).unwrap());
        }
    }

    #[test]
    fn list_alerts_truncated_header_set_only_when_budget_truncates() {
        let make_alert = |payload_len: usize| -> Alert {
            serde_json::from_value(json!({
                "id": nanosiem_core::typeid::encode(nanosiem_core::typeid::alert::PREFIX, &Uuid::now_v7()),
                "severity": "high",
                "status": "new",
                "matched_events": [{ "blob": "x".repeat(payload_len) }],
                "created_at": "2026-12-01T00:00:00Z",
                "case_id": null,
                "kind": "detection",
                "source_types": [],
            }))
            .expect("alert fixture")
        };

        let a1 = make_alert(1024);
        let a2 = make_alert(1024);
        let one_size = serde_json::to_vec(&a1).unwrap().len();

        // Truncated page sets `X-Nano-Truncated: true` while keeping the JSON array body.
        let both = [a1, a2];
        let page = serialize_alert_page(Vec::new(), &both, one_size + 16).unwrap();
        assert!(page.truncated);
        assert_eq!(page.kept, 1);
        let resp_trunc = json_response(list_alerts_response_headers(page.truncated), page.body);
        assert_eq!(resp_trunc.status(), axum::http::StatusCode::OK);
        assert_eq!(resp_trunc.headers().get("content-type").unwrap(), "application/json");
        assert_eq!(
            resp_trunc
                .headers()
                .get(ALERTS_TRUNCATED_HEADER)
                .and_then(|v| v.to_str().ok()),
            Some("true")
        );

        // Full non-truncated page omits `X-Nano-Truncated`.
        let page = serialize_alert_page(Vec::new(), &both, one_size * 4 + 64).unwrap();
        assert!(!page.truncated);
        assert_eq!(page.kept, 2);
        let resp_full = json_response(list_alerts_response_headers(page.truncated), page.body);
        assert_eq!(resp_full.status(), axum::http::StatusCode::OK);
        assert!(resp_full.headers().get(ALERTS_TRUNCATED_HEADER).is_none());
    }
}

/// OpenAPI documentation for alerts endpoints
pub struct AlertsApiDoc;

impl utoipa::OpenApi for AlertsApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use utoipa::OpenApi;

        #[derive(OpenApi)]
        #[openapi(
            paths(
                list_alerts,
                stream_alerts,
                list_alert_assignees,
                bulk_alerts,
                alert_counts,
                alert_velocity,
                get_alert,
                acknowledge_alert,
                close_alert,
                assign_alert,
            ),
            components(schemas(
                AlertStreamResponse,
                CloseRequest,
                AssignRequest,
                BulkRequest,
                BulkAction,
                AlertAssignee,
                AlertListSort,
                AlertCounts,
                VelocityBucket,
            ))
        )]
        struct ApiDoc;

        ApiDoc::openapi()
    }
}
