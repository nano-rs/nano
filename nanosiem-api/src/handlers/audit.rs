// SPDX-License-Identifier: AGPL-3.0-or-later

//! Audit Log API handlers
//!
//! Requirements: 9.5, 11.6
//!
//! This module provides handlers for:
//! - query_audit_logs() - Query audit logs with filtering (ClickHouse)
//! - export_audit_logs() - Export audit logs to CSV/JSON
//! - get_action_types() - Get distinct action types
//! - get_resource_types() - Get distinct resource types (now "sources")

use nanosiem_core::csv_safe::escape_field as escape_csv_field;
use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClickHouseAuditEntry, ClickHouseAuditQuery, ClientContext,
    AUDIT_LOGS_EXPORTED,
};
use nanosiem_core::auth::permissions;

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;

/// Error response for audit endpoints
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditApiError {
    pub error: String,
    pub message: String,
}

impl AuditApiError {
    pub fn new(error: &str, message: &str) -> Self {
        Self {
            error: error.to_string(),
            message: message.to_string(),
        }
    }
}

/// Query parameters for listing audit logs
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListAuditLogsQuery {
    #[serde(default, with = "nanosiem_core::typeid::user::opt")]
    #[param(value_type = Option<String>)]
    pub user_id: Option<Uuid>,
    pub action: Option<String>,
    pub resource_type: Option<String>,
    /// Filter by audit source subsystem (auth, detection, dashboard, etc.)
    pub source: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub end_time: Option<DateTime<Utc>>,
    pub success: Option<bool>,
    /// Case-insensitive free-text search over message, action, actor, IP and
    /// event metadata (resource, API key, details). Applied server-side, so
    /// `total` counts every matching row (NAN-5308).
    pub q: Option<String>,
    /// `true` leaves out routine rows: successful API-key authentications and
    /// session refreshes (`apikey_authenticated`, `auth_session_refreshed`,
    /// `token_refresh`). Their failures stay, and `total` counts what is left.
    pub exclude_routine: Option<bool>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Audit log list response (backward-compatible shape)
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct AuditLogListResponse {
    pub logs: Vec<AuditLogEntry>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    /// NAN-4954: true when ClickHouse could not answer and `logs` / `total`
    /// come from the PostgreSQL record of SECURITY-CRITICAL events only
    /// (logins, MFA, password, API-key and credential lifecycle). Routine audit
    /// events are not in that record, so a degraded page is partial.
    pub degraded: bool,
    /// Why the response is degraded (the ClickHouse error), when it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub degraded_reason: Option<String>,
    /// True when the underlying nanostore audit scan hit its hard scan cap (`total` is a lower bound).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Explicit non-pagination warnings from the audit store (e.g. scan-cap truncation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Audit log entry (sourced from the ClickHouse audit store)
///
/// `api_key_id` / `api_key_name` are populated when the action was performed
/// via an API key. `user_id` / `user_name` then identify the *owning* user of
/// that key — investigators must consult both pairs to see whether an action
/// was an interactive-session action or a delegated-credential action.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct AuditLogEntry {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    /// Acting user (`user_…` typeid, same form as `/api/auth/me`); non-user actors pass through.
    pub user_id: Option<String>,
    pub user_name: Option<String>,
    pub action: Option<String>,
    pub source: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub resource_name: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub success: bool,
    pub message: Option<String>,
    pub details: Option<serde_json::Value>,
    /// API key ID (`key_…` typeid) when the action was authenticated via an API key
    pub api_key_id: Option<String>,
    /// API key display name when the action was authenticated via an API key
    pub api_key_name: Option<String>,
}

impl From<ClickHouseAuditEntry> for AuditLogEntry {
    fn from(e: ClickHouseAuditEntry) -> Self {
        let success = e.status.as_deref() == Some("success");
        let resource_id = match resource_typeid_prefix(e.resource_type.as_deref()) {
            Some(prefix) => as_typeid(prefix, e.resource_id),
            None => e.resource_id,
        };
        Self {
            id: e.event_id,
            timestamp: e.timestamp,
            user_id: as_typeid(nanosiem_core::typeid::user::PREFIX, e.actor_id),
            user_name: e.user,
            action: e.action,
            source: e.source,
            resource_type: e.resource_type,
            resource_id,
            resource_name: e.resource_name,
            ip_address: e.src_ip,
            user_agent: e.user_agent,
            success,
            message: Some(e.message),
            details: e.metadata.get("details").cloned(),
            api_key_id: as_typeid(nanosiem_core::typeid::api_key::PREFIX, e.api_key_id),
            api_key_name: e.api_key_name,
        }
    }
}

/// NAN-5329: the audit store keeps actor / API-key ids as raw UUID strings,
/// while every other API (`/api/auth/me`, `/api/users`, `/api/api-keys`)
/// speaks typeids. Emit the typeid so audit rows and CSV exports join to those
/// APIs. Values that are not a UUID (`system`, an already-encoded typeid) pass
/// through unchanged.
pub(crate) fn as_typeid(prefix: &str, raw: Option<String>) -> Option<String> {
    raw.map(|s| match Uuid::parse_str(&s) {
        Ok(id) => nanosiem_core::typeid::encode(prefix, &id),
        Err(_) => s,
    })
}

/// NAN-5683: the TypeID prefix the rest of the API uses for an audited
/// resource, so `resource_id` joins to that resource's own endpoints (the
/// audit store keeps the raw UUID, as for actors — see [`as_typeid`]).
/// Resource types not listed here pass through unchanged.
fn resource_typeid_prefix(resource_type: Option<&str>) -> Option<&'static str> {
    match resource_type? {
        "log_source" => Some(nanosiem_core::typeid::log_source::PREFIX),
        _ => None,
    }
}

/// Carbon-15 P1-5: NEVER fall back to unscoped PG outbox if caller's ScopeSet denies
/// `"audit"` or caller is scoped to a specific tenant (PG outbox has no tenant filter).
pub(crate) fn allow_pg_outbox_fallback(
    scope: &nanosiem_core::auth::ScopeSet,
    caller_tenant: Option<&str>,
) -> bool {
    let audit_denied = scope.deny_set().iter().any(|s| {
        let lc = s.trim().to_ascii_lowercase();
        lc == "audit" || lc == "audit_ocsf"
    });
    !audit_denied && caller_tenant.is_none()
}

/// Filter `NanoAuditQueryResult.warnings` down to scan-cap / backend warnings
/// (normal multi-page pagination is already represented by `total > limit`).
pub(crate) fn filter_scan_warnings(scan_truncated: bool, warnings: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = warnings
        .into_iter()
        .filter(|w| !w.starts_with("audit log results capped at "))
        .collect();
    if scan_truncated && out.is_empty() {
        out.push(
            "Audit scan reached its maximum row cap; narrow the time range or filters to inspect all events."
                .to_string(),
        );
    }
    out
}

/// Merge `nanostore` audit entries with fresh PostgreSQL outbox entries, deduplicating
/// by `event_id` (preferring the `nanostore` copy), sorted newest-first and capped at `limit`.
pub(crate) fn merge_nanostore_and_outbox_entries(
    nano_logs: Vec<ClickHouseAuditEntry>,
    outbox_logs: Vec<ClickHouseAuditEntry>,
    limit: usize,
) -> Vec<ClickHouseAuditEntry> {
    if outbox_logs.is_empty() {
        return nano_logs.into_iter().take(limit).collect();
    }
    let mut seen_ids = std::collections::HashSet::with_capacity(nano_logs.len() + outbox_logs.len());
    let mut merged = Vec::with_capacity(nano_logs.len() + outbox_logs.len());
    for entry in nano_logs {
        if !entry.event_id.is_empty() {
            seen_ids.insert(entry.event_id.clone());
        }
        merged.push(entry);
    }
    for entry in outbox_logs {
        if !entry.event_id.is_empty() && !seen_ids.insert(entry.event_id.clone()) {
            continue;
        }
        merged.push(entry);
    }
    merged.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| b.event_id.cmp(&a.event_id))
    });
    merged.truncate(limit);
    merged
}

/// Query audit logs with filtering
///
/// Queries the ClickHouse audit store (`source_type='audit'`).
///
/// SECURITY: Non-admin users can only view their own audit logs.
/// Admin users (with settings:system permission) can view all audit logs.
///
/// GET /api/audit
#[utoipa::path(
    get,
    path = "/api/audit",
    tag = "audit",
    params(ListAuditLogsQuery),
    responses(
        (status = 200, description = "Successfully retrieved audit logs", body = AuditLogListResponse),
        (status = 403, description = "Permission denied", body = AuditApiError),
        (status = 503, description = "Neither ClickHouse nor the PostgreSQL fallback could answer", body = AuditApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn query_audit_logs(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Query(query): Query<ListAuditLogsQuery>,
) -> Result<Json<AuditLogListResponse>, (StatusCode, Json<AuditApiError>)> {
    check_permission(&auth, permissions::AUDIT_VIEW)
        .map_err(|(s, j)| (s, Json(AuditApiError::new(&j.error, &j.message))))?;

    // SECURITY: Check if user has admin access to view all audit logs
    let is_admin = check_permission(&auth, permissions::SETTINGS_SYSTEM).is_ok();
    let effective_user_id = if is_admin {
        query.user_id
    } else {
        Some(auth.user_id())
    };

    let (limit, offset) =
        nanosiem_api_lib::Pagination::new(query.limit, query.offset).resolved_capped(50, 1000);

    let ch_query = ClickHouseAuditQuery {
        actor_id: effective_user_id,
        action: query.action,
        source: query.source,
        resource_type: query.resource_type,
        start_time: query.start_time,
        end_time: query.end_time,
        success: query.success,
        search: query.q,
        exclude_routine: query.exclude_routine.unwrap_or(false),
        limit: Some(limit),
        offset: Some(offset),
    };

    let count_query = ClickHouseAuditQuery {
        limit: None,
        offset: None,
        ..ch_query.clone()
    };

    // NAN-6009: Zero-ClickHouse path on `nanostore` `source_type = "audit"` segments.
    if let Some(ref nano) = state.nano_ocsf {
        let scope = auth.effective_viewer_scope();
        let caller_tenant = auth.explicit_tenant_id();
        let scoped_nano = nano.for_tenant(caller_tenant.clone());
        let allow_fallback = allow_pg_outbox_fallback(&scope, caller_tenant.as_deref());
        match scoped_nano.query_audit_logs_with_meta(&ch_query, &scope).await {
            Ok(res) => {
                // If nanostore has not flushed its first audit segment yet, surface any
                // matching security-critical records from the PostgreSQL outbox cleanly
                // (degraded: false) so freshly-logged security actions appear immediately.
                if res.total == 0 && allow_fallback {
                    if let Ok((pg_logs, pg_total)) =
                        state.audit_emitter.outbox().query(&ch_query).await
                    {
                        if pg_total > 0 {
                            return Ok(Json(AuditLogListResponse {
                                logs: pg_logs.into_iter().map(AuditLogEntry::from).collect(),
                                total: pg_total,
                                limit,
                                offset,
                                degraded: false,
                                degraded_reason: None,
                                truncated: false,
                                warnings: Vec::new(),
                            }));
                        }
                    }
                }
                let warnings = filter_scan_warnings(res.scan_truncated, res.warnings);
                return Ok(Json(AuditLogListResponse {
                    logs: res.entries.into_iter().map(AuditLogEntry::from).collect(),
                    total: res.total.min(i64::MAX as u64) as i64,
                    limit,
                    offset,
                    degraded: false,
                    degraded_reason: None,
                    truncated: res.scan_truncated,
                    warnings,
                }));
            }
            Err(nano_error) => {
                if !allow_fallback {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(AuditApiError::new(
                            "audit_unavailable",
                            &format!("Audit store unavailable (nanostore: {nano_error})"),
                        )),
                    ));
                }
                tracing::warn!(
                    error = %nano_error,
                    "Audit query failed on nanostore; serving security-critical events from PostgreSQL"
                );
                let (logs, total) = state
                    .audit_emitter
                    .outbox()
                    .query(&ch_query)
                    .await
                    .map_err(|pg_error| {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(AuditApiError::new(
                                "audit_unavailable",
                                &format!(
                                    "Audit store unavailable (nanostore: {nano_error}; PostgreSQL fallback: {pg_error})"
                                ),
                            )),
                        )
                    })?;
                return Ok(Json(AuditLogListResponse {
                    logs: logs.into_iter().map(AuditLogEntry::from).collect(),
                    total,
                    limit,
                    offset,
                    degraded: true,
                    degraded_reason: Some(format!(
                        "Nanostore audit query failed ({nano_error}); showing security-critical events from PostgreSQL only"
                    )),
                    truncated: false,
                    warnings: Vec::new(),
                }));
            }
        }
    }

    let from_clickhouse = async {
        let logs = state.audit_query_service.query(&ch_query).await?;
        let total = state.audit_query_service.count(&count_query).await?;
        Ok::<_, nanosiem_core::audit::AuditQueryError>((logs, total as i64))
    }
    .await;

    match from_clickhouse {
        Ok((logs, total)) => Ok(Json(AuditLogListResponse {
            logs: logs.into_iter().map(AuditLogEntry::from).collect(),
            total,
            limit,
            offset,
            degraded: false,
            degraded_reason: None,
            truncated: false,
            warnings: Vec::new(),
        })),
        Err(ch_error) => {
            // NAN-4954: ClickHouse cannot answer (e.g. MEMORY_LIMIT_EXCEEDED).
            // Serve the PostgreSQL record of security-critical events — the
            // same filters, the same caller scoping (`actor_id` is already
            // pinned to the caller for non-admins) — flagged as partial,
            // instead of a bare 500 exactly when an investigator needs it.
            tracing::warn!(error = %ch_error,
                "Audit query failed on ClickHouse; serving security-critical events from PostgreSQL");
            let (logs, total) = state
                .audit_emitter
                .outbox()
                .query(&ch_query)
                .await
                .map_err(|pg_error| {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(AuditApiError::new(
                            "audit_unavailable",
                            &format!(
                                "Audit store unavailable (ClickHouse: {ch_error}; PostgreSQL fallback: {pg_error})"
                            ),
                        )),
                    )
                })?;
            Ok(Json(AuditLogListResponse {
                logs: logs.into_iter().map(AuditLogEntry::from).collect(),
                total,
                limit,
                offset,
                degraded: true,
                degraded_reason: Some(format!(
                    "ClickHouse audit store unavailable ({ch_error}); showing security-critical events from PostgreSQL only"
                )),
                truncated: false,
                warnings: Vec::new(),
            }))
        }
    }
}

/// Export format for audit logs
#[derive(Debug, Deserialize, Default, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    #[default]
    Json,
    Csv,
}

/// Query parameters for exporting audit logs
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ExportAuditLogsQuery {
    #[serde(default, with = "nanosiem_core::typeid::user::opt")]
    #[param(value_type = Option<String>)]
    pub user_id: Option<Uuid>,
    pub action: Option<String>,
    pub resource_type: Option<String>,
    pub source: Option<String>,
    pub start_time: Option<DateTime<Utc>>,
    pub end_time: Option<DateTime<Utc>>,
    pub success: Option<bool>,
    /// Same free-text search as `GET /api/audit?q=` (NAN-5308).
    pub q: Option<String>,
    pub format: Option<ExportFormat>,
    pub limit: Option<i64>,
}

/// Maximum serialized bytes allowed for a single audit log export response (25 MiB).
const AUDIT_EXPORT_MAX_BYTES: usize = 25 * 1024 * 1024;

/// Clamp an audit export `limit` to `[1, 100_000]` (default `10_000`) so
/// negative or zero limits never reach downstream SQL or underflow.
pub(crate) fn clamp_audit_export_limit(limit: Option<i64>) -> i64 {
    limit.unwrap_or(10_000).clamp(1, 100_000)
}

/// Process-global concurrency semaphore bounding simultaneous high-memory audit
/// exports so concurrent callers cannot OOM an API replica.
fn audit_export_semaphore() -> &'static std::sync::Arc<tokio::sync::Semaphore> {
    static SEM: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::env::var("AUDIT_EXPORT_MAX_CONCURRENT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(4)
            .max(1);
        std::sync::Arc::new(tokio::sync::Semaphore::new(permits))
    })
}

/// `std::io::Write` adapter that aborts with `WriteZero` once output exceeds `limit` bytes.
struct BoundedVecWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl BoundedVecWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }
}

impl std::io::Write for BoundedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "export byte limit exceeded",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialize_audit_json_bounded(
    entries: &[AuditLogEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, (StatusCode, Json<AuditApiError>)> {
    let mut writer = BoundedVecWriter::new(max_bytes);
    serde_json::to_writer_pretty(&mut writer, entries).map_err(|e| {
        if e.io_error_kind() == Some(std::io::ErrorKind::WriteZero) {
            (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(AuditApiError::new(
                    "export_too_large",
                    "Audit export exceeds the 25 MiB limit; narrow the time range or lower limit",
                )),
            )
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuditApiError::new("serialization_error", &e.to_string())),
            )
        }
    })?;
    Ok(writer.buf)
}

/// Export audit logs to CSV or JSON
///
/// SECURITY: Non-admin users can only export their own audit logs.
///
/// POST /api/audit/export
#[utoipa::path(
    post,
    path = "/api/audit/export",
    tag = "audit",
    params(ExportAuditLogsQuery),
    responses(
        (status = 200, description = "Successfully exported audit logs", content_type = "application/json", body = String),
        (status = 200, description = "Successfully exported audit logs", content_type = "text/csv", body = String),
        (status = 403, description = "Permission denied", body = AuditApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn export_audit_logs(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Query(query): Query<ExportAuditLogsQuery>,
) -> Result<Response, (StatusCode, Json<AuditApiError>)> {
    check_permission(&auth, permissions::AUDIT_VIEW)
        .map_err(|(s, j)| (s, Json(AuditApiError::new(&j.error, &j.message))))?;

    let _export_permit = audit_export_semaphore()
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(AuditApiError::new(
                    "too_many_exports",
                    "Too many audit exports in flight; try again shortly",
                )),
            )
        })?;

    let is_admin = check_permission(&auth, permissions::SETTINGS_SYSTEM).is_ok();
    let effective_user_id = if is_admin {
        query.user_id
    } else {
        Some(auth.user_id())
    };

    let limit = clamp_audit_export_limit(query.limit);
    let format = query.format.unwrap_or_default();

    let ch_query = ClickHouseAuditQuery {
        actor_id: effective_user_id,
        action: query.action,
        source: query.source,
        resource_type: query.resource_type,
        start_time: query.start_time,
        end_time: query.end_time,
        success: query.success,
        search: query.q.clone(),
        exclude_routine: false,
        limit: Some(limit),
        offset: Some(0),
    };

    let logs = if let Some(ref nano) = state.nano_ocsf {
        let scope = auth.effective_viewer_scope();
        let caller_tenant = auth.explicit_tenant_id();
        let scoped_nano = nano.for_tenant(caller_tenant.clone());
        let allow_fallback = allow_pg_outbox_fallback(&scope, caller_tenant.as_deref());
        match scoped_nano.export_audit_logs(&ch_query, &scope).await {
            Ok(nano_logs) => {
                if allow_fallback {
                    match state.audit_emitter.outbox().query(&ch_query).await {
                        Ok((pg_logs, _)) if !pg_logs.is_empty() => {
                            merge_nanostore_and_outbox_entries(
                                nano_logs,
                                pg_logs,
                                limit.max(0) as usize,
                            )
                        }
                        _ => nano_logs,
                    }
                } else {
                    nano_logs
                }
            }
            Err(nano_error) => {
                if !allow_fallback {
                    return Err((
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(AuditApiError::new(
                            "audit_unavailable",
                            &format!("Audit store unavailable (nanostore: {nano_error})"),
                        )),
                    ));
                }
                tracing::warn!(
                    error = %nano_error,
                    "Audit export failed on nanostore; serving security-critical events from PostgreSQL"
                );
                let (pg_logs, _) = state
                    .audit_emitter
                    .outbox()
                    .query(&ch_query)
                    .await
                    .map_err(|pg_error| {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(AuditApiError::new(
                                "audit_unavailable",
                                &format!(
                                    "Audit store unavailable (nanostore: {nano_error}; PostgreSQL fallback: {pg_error})"
                                ),
                            )),
                        )
                    })?;
                pg_logs
            }
        }
    } else {
        state.audit_query_service.query(&ch_query).await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuditApiError::new("query_error", &e.to_string())),
            )
        })?
    };

    let entries: Vec<AuditLogEntry> = logs.into_iter().map(AuditLogEntry::from).collect();

    // Exporting the audit trail is itself a defender-relevant exfil surface —
    // record who pulled how much, in what format, and whether an admin reached
    // across users, so the export is never invisible (NAN-1365).
    let format_label = match &format {
        ExportFormat::Json => "json",
        ExportFormat::Csv => "csv",
    };
    state.emit_audit(
        AuditEvent::builder(AuditSource::Audit, AUDIT_LOGS_EXPORTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .client_context(&client)
            .details(serde_json::json!({
                "format": format_label,
                "limit": limit,
                "exported": entries.len(),
                "admin_cross_user": is_admin && query.user_id != Some(auth.user_id()),
                "target_user_id": effective_user_id,
                "search": query.q,
            }))
            .build(),
    );

    match format {
        ExportFormat::Json => {
            let json_data = serialize_audit_json_bounded(&entries, AUDIT_EXPORT_MAX_BYTES)?;

            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "application/json"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit_logs.json\"",
                    ),
                ],
                json_data,
            )
                .into_response())
        }
        ExportFormat::Csv => {
            let csv_data = generate_csv_bounded(&entries, AUDIT_EXPORT_MAX_BYTES)?;

            Ok((
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, "text/csv"),
                    (
                        header::CONTENT_DISPOSITION,
                        "attachment; filename=\"audit_logs.csv\"",
                    ),
                ],
                csv_data,
            )
                .into_response())
        }
    }
}

/// Generate CSV from audit log entries with a hard byte ceiling to prevent OOM.
fn generate_csv_bounded(
    entries: &[AuditLogEntry],
    max_bytes: usize,
) -> Result<String, (StatusCode, Json<AuditApiError>)> {
    let mut csv = String::new();

    // Header row
    csv.push_str("id,timestamp,user_id,user_name,api_key_id,api_key_name,action,source,resource_type,resource_id,resource_name,ip_address,success,message,details\n");

    for entry in entries {
        // NAN-5324: keep the event details (scopes granted, old → new values,
        // denial reason) — without them the export loses what changed.
        let details = entry
            .details
            .as_ref()
            .filter(|d| !d.is_null())
            .map(|d| d.to_string())
            .unwrap_or_default();
        let row = format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            entry.id,
            entry.timestamp.to_rfc3339(),
            escape_csv_field(entry.user_id.as_deref().unwrap_or("")),
            escape_csv_field(entry.user_name.as_deref().unwrap_or("")),
            escape_csv_field(entry.api_key_id.as_deref().unwrap_or("")),
            escape_csv_field(entry.api_key_name.as_deref().unwrap_or("")),
            escape_csv_field(entry.action.as_deref().unwrap_or("")),
            escape_csv_field(entry.source.as_deref().unwrap_or("")),
            escape_csv_field(entry.resource_type.as_deref().unwrap_or("")),
            escape_csv_field(entry.resource_id.as_deref().unwrap_or("")),
            escape_csv_field(entry.resource_name.as_deref().unwrap_or("")),
            escape_csv_field(entry.ip_address.as_deref().unwrap_or("")),
            entry.success,
            escape_csv_field(entry.message.as_deref().unwrap_or("")),
            escape_csv_field(&details),
        );
        if csv.len().saturating_add(row.len()) > max_bytes {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(AuditApiError::new(
                    "export_too_large",
                    "Audit export exceeds the 25 MiB limit; narrow the time range or lower limit",
                )),
            ));
        }
        csv.push_str(&row);
    }

    Ok(csv)
}

#[cfg(test)]
fn generate_csv(entries: &[AuditLogEntry]) -> Result<String, String> {
    generate_csv_bounded(entries, AUDIT_EXPORT_MAX_BYTES).map_err(|(_, j)| j.message.clone())
}

/// Get available action types
///
/// Returns distinct actions from the ClickHouse audit store.
///
/// GET /api/audit/actions
#[utoipa::path(
    get,
    path = "/api/audit/actions",
    tag = "audit",
    responses(
        (status = 200, description = "Successfully retrieved action types", body = Vec<String>),
        (status = 403, description = "Permission denied", body = AuditApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_action_types(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
) -> Result<Json<Vec<String>>, (StatusCode, Json<AuditApiError>)> {
    check_permission(&auth, permissions::AUDIT_VIEW)
        .map_err(|(s, j)| (s, Json(AuditApiError::new(&j.error, &j.message))))?;

    let actions = if let Some(ref nano) = state.nano_ocsf {
        let scope = auth.effective_viewer_scope();
        nano.for_tenant(auth.explicit_tenant_id())
            .audit_action_types(&scope)
            .await
            .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuditApiError::new("query_error", &e.to_string())),
            )
        })?
    } else {
        state
            .audit_query_service
            .get_distinct_actions()
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(AuditApiError::new("query_error", &e.to_string())),
                )
            })?
    };

    Ok(Json(actions))
}

/// Get available source types (audit subsystems)
///
/// Returns distinct source values from the ClickHouse audit store.
///
/// GET /api/audit/resource-types
#[utoipa::path(
    get,
    path = "/api/audit/resource-types",
    tag = "audit",
    responses(
        (status = 200, description = "Successfully retrieved resource/source types", body = Vec<String>),
        (status = 403, description = "Permission denied", body = AuditApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_resource_types(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
) -> Result<Json<Vec<String>>, (StatusCode, Json<AuditApiError>)> {
    check_permission(&auth, permissions::AUDIT_VIEW)
        .map_err(|(s, j)| (s, Json(AuditApiError::new(&j.error, &j.message))))?;

    let sources = if let Some(ref nano) = state.nano_ocsf {
        let scope = auth.effective_viewer_scope();
        nano.for_tenant(auth.explicit_tenant_id())
            .audit_resource_types(&scope)
            .await
            .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(AuditApiError::new("query_error", &e.to_string())),
            )
        })?
    } else {
        state
            .audit_query_service
            .get_distinct_sources()
            .await
            .map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(AuditApiError::new("query_error", &e.to_string())),
                )
            })?
    };

    Ok(Json(sources))
}

/// OpenAPI documentation for audit log endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        query_audit_logs,
        export_audit_logs,
        get_action_types,
        get_resource_types,
    ),
    components(schemas(
        AuditApiError,
        AuditLogListResponse,
        AuditLogEntry,
        ExportFormat,
    )),
    tags(
        (name = "audit", description = "Audit log management API")
    )
)]
pub struct AuditApiDoc;

#[cfg(test)]
#[path = "audit_csv_details_tests.rs"]
mod csv_details_tests;

// NAN-5329: audit ids are typeids, like the rest of the API.
#[cfg(test)]
#[path = "audit_typeid_tests.rs"]
mod typeid_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ch_entry_with_metadata(metadata: serde_json::Value) -> ClickHouseAuditEntry {
        ClickHouseAuditEntry {
            event_id: "evt_1".to_string(),
            timestamp: Utc::now(),
            user: Some("Dan Lussier".to_string()),
            action: Some("apikey_disabled".to_string()),
            source: Some("apikey".to_string()),
            src_ip: None,
            user_agent: None,
            status: Some("success".to_string()),
            message: "[apikey] apikey_disabled on api_key 'foo' by Dan Lussier via API key 'ci-bot'"
                .to_string(),
            metadata: metadata.clone(),
            actor_id: metadata
                .get("actor_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            resource_type: None,
            resource_id: None,
            resource_name: None,
            api_key_id: metadata
                .get("api_key_id")
                .and_then(|v| v.as_str())
                .map(String::from),
            api_key_name: metadata
                .get("api_key_name")
                .and_then(|v| v.as_str())
                .map(String::from),
        }
    }

    #[test]
    fn from_ch_entry_propagates_api_key_actor() {
        let key_uuid = uuid::Uuid::now_v7();
        let key_id = nanosiem_core::typeid::encode(nanosiem_core::typeid::api_key::PREFIX, &key_uuid);
        let entry = ch_entry_with_metadata(json!({
            "api_key_id": key_uuid.to_string(),
            "api_key_name": "ci-bot",
        }));

        let mapped = AuditLogEntry::from(entry);

        assert_eq!(mapped.api_key_id.as_deref(), Some(key_id.as_str()));
        assert_eq!(mapped.api_key_name.as_deref(), Some("ci-bot"));
    }

    /// NAN-5683: a log source audit row carries the `lsrc_` TypeID the Log
    /// Sources API shows, not the stored UUID; other resource types pass
    /// through unchanged.
    #[test]
    fn from_ch_entry_renders_log_source_resource_id_as_typeid() {
        let id = Uuid::now_v7();
        let mut entry = ch_entry_with_metadata(json!({}));
        entry.resource_type = Some("log_source".to_string());
        entry.resource_id = Some(id.to_string());
        entry.resource_name = Some("fw-edge".to_string());

        let mapped = AuditLogEntry::from(entry);
        assert_eq!(
            mapped.resource_id.as_deref(),
            Some(nanosiem_core::typeid::encode(nanosiem_core::typeid::log_source::PREFIX, &id).as_str())
        );
        assert!(mapped.resource_id.as_deref().unwrap().starts_with("lsrc_"));
        assert_eq!(mapped.resource_name.as_deref(), Some("fw-edge"));

        let mut other = ch_entry_with_metadata(json!({}));
        other.resource_type = Some("settings".to_string());
        other.resource_id = Some(id.to_string());
        assert_eq!(AuditLogEntry::from(other).resource_id, Some(id.to_string()));
    }

    #[test]
    fn from_ch_entry_human_actor_has_no_api_key_fields() {
        let entry = ch_entry_with_metadata(json!({
            "api_key_id": null,
            "api_key_name": null,
        }));

        let mapped = AuditLogEntry::from(entry);

        assert!(mapped.api_key_id.is_none());
        assert!(mapped.api_key_name.is_none());
    }

    #[test]
    fn csv_export_includes_api_key_columns() {
        let entry = AuditLogEntry {
            id: "evt_1".to_string(),
            timestamp: Utc::now(),
            user_id: None,
            user_name: Some("Dan Lussier".to_string()),
            action: Some("apikey_disabled".to_string()),
            source: Some("apikey".to_string()),
            resource_type: None,
            resource_id: None,
            resource_name: None,
            ip_address: None,
            user_agent: None,
            success: true,
            message: None,
            details: None,
            api_key_id: Some("key_abc".to_string()),
            api_key_name: Some("ci-bot".to_string()),
        };

        let csv = generate_csv(&[entry]).expect("csv");
        let mut lines = csv.lines();
        let header = lines.next().expect("header");
        let row = lines.next().expect("row");

        assert!(header.contains("api_key_id,api_key_name"), "header: {header}");
        assert!(row.contains("key_abc,ci-bot"), "row: {row}");
    }

    #[test]
    fn audit_csv_export_neutralizes_spreadsheet_formulas() {
        // Audit text is user/attacker-influenced (display names, resource
        // names, messages); none may open as a live formula in Excel/Sheets.
        let entry = AuditLogEntry {
            id: "evt".into(),
            timestamp: Utc::now(),
            user_id: Some("=uid".into()),
            user_name: Some("=HYPERLINK(\"https://evil\",\"x\")".into()),
            action: Some("+act".into()),
            source: Some("@src".into()),
            resource_type: Some(" =rt".into()),
            resource_id: Some("-1+1".into()),
            resource_name: Some("=cmd|' /c calc'!A0".into()),
            ip_address: Some("@ip".into()),
            user_agent: None,
            success: true,
            message: Some("\t=1+1".into()),
            details: None,
            api_key_id: Some("=kid".into()),
            api_key_name: Some("=kname".into()),
        };
        let csv = generate_csv(&[entry]).unwrap();
        let row = csv.lines().nth(1).unwrap();
        for cell in row.split(',').skip(2) {
            let cell = cell.trim_start_matches('"');
            assert!(!cell.trim_start().starts_with(['=', '+', '-', '@', '\t']), "raw formula {cell:?} in {row}");
        }
        assert!(row.contains("'=cmd|' /c calc'!A0") && row.contains("'\t'=1+1"), "{row}");
    }

    fn sample_ch_entry(event_id: &str, ts_secs: i64, message: &str) -> ClickHouseAuditEntry {
        let mut entry = ch_entry_with_metadata(json!({}));
        entry.event_id = event_id.to_string();
        entry.timestamp = DateTime::<Utc>::from_timestamp(ts_secs, 0).unwrap();
        entry.message = message.to_string();
        entry
    }

    #[test]
    fn allow_pg_outbox_fallback_respects_audit_deny_and_tenant_scope() {
        let unrestricted = nanosiem_core::auth::ScopeSet::unrestricted();
        assert!(allow_pg_outbox_fallback(&unrestricted, None));
        assert!(!allow_pg_outbox_fallback(&unrestricted, Some("tenant-a")));

        let denied_audit = nanosiem_core::auth::ScopeSet::from_denied(
            ["audit".to_string()].into_iter().collect(),
        );
        assert!(!allow_pg_outbox_fallback(&denied_audit, None));

        let denied_audit_ocsf = nanosiem_core::auth::ScopeSet::from_denied(
            ["AUDIT_OCSF".to_string()].into_iter().collect(),
        );
        assert!(!allow_pg_outbox_fallback(&denied_audit_ocsf, None));

        let denied_other = nanosiem_core::auth::ScopeSet::from_denied(
            ["aws_cloudtrail".to_string()].into_iter().collect(),
        );
        assert!(allow_pg_outbox_fallback(&denied_other, None));
    }

    #[test]
    fn filter_scan_warnings_strips_pagination_cap_and_synthesizes_scan_cap_warning() {
        assert!(filter_scan_warnings(
            false,
            vec!["audit log results capped at 50 rows".to_string()]
        )
        .is_empty());

        let kept = filter_scan_warnings(
            true,
            vec![
                "audit log results capped at 50 rows".to_string(),
                "scan reached 100000 row cap".to_string(),
            ],
        );
        assert_eq!(kept, vec!["scan reached 100000 row cap".to_string()]);

        let synthetic = filter_scan_warnings(true, vec![]);
        assert_eq!(synthetic.len(), 1);
        assert!(synthetic[0].contains("maximum row cap"));
    }

    #[test]
    fn merge_nanostore_and_outbox_entries_dedups_sorts_newest_first_and_caps() {
        let nano = vec![
            sample_ch_entry("evt_shared", 1_700_000_200, "from-nano"),
            sample_ch_entry("evt_old", 1_700_000_100, "old-nano"),
        ];
        let outbox = vec![
            sample_ch_entry("evt_fresh", 1_700_000_300, "fresh-outbox"),
            sample_ch_entry("evt_shared", 1_700_000_200, "from-outbox-dup"),
        ];

        let merged = merge_nanostore_and_outbox_entries(nano, outbox, 10);
        let ids: Vec<&str> = merged.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(ids, vec!["evt_fresh", "evt_shared", "evt_old"]);
        // Nanostore entry wins on duplicate event_id.
        assert_eq!(merged[1].message, "from-nano");

        // Limit cap preserves the newest events.
        let capped = merge_nanostore_and_outbox_entries(
            vec![sample_ch_entry("evt_1", 100, "1")],
            vec![
                sample_ch_entry("evt_3", 300, "3"),
                sample_ch_entry("evt_2", 200, "2"),
            ],
            2,
        );
        let capped_ids: Vec<&str> = capped.iter().map(|e| e.event_id.as_str()).collect();
        assert_eq!(capped_ids, vec!["evt_3", "evt_2"]);
    }

    #[test]
    fn audit_export_limit_clamps_negative_zero_and_oversized_values() {
        assert_eq!(clamp_audit_export_limit(Some(-1)), 1);
        assert_eq!(clamp_audit_export_limit(Some(i64::MIN)), 1);
        assert_eq!(clamp_audit_export_limit(Some(0)), 1);
        assert_eq!(clamp_audit_export_limit(None), 10_000);
        assert_eq!(clamp_audit_export_limit(Some(42)), 42);
        assert_eq!(clamp_audit_export_limit(Some(500_000)), 100_000);
    }

    #[test]
    fn audit_export_bounded_serializers_reject_oversized_payloads_with_413() {
        let entry = AuditLogEntry::from(sample_ch_entry("evt_big", 1_700_000_000, &"x".repeat(512)));
        let entries = vec![entry.clone(), entry];

        let json_err = serialize_audit_json_bounded(&entries, 128).unwrap_err();
        assert_eq!(json_err.0, StatusCode::PAYLOAD_TOO_LARGE);

        let csv_err = generate_csv_bounded(&entries, 256).unwrap_err();
        assert_eq!(csv_err.0, StatusCode::PAYLOAD_TOO_LARGE);

        assert!(serialize_audit_json_bounded(&entries, 10_000).is_ok());
        assert!(generate_csv_bounded(&entries, 10_000).is_ok());
    }
}
