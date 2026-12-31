// SPDX-License-Identifier: AGPL-3.0-or-later

//! Identity Provider API handlers
//!
//! Endpoints for managing identity providers (Entra ID, Google Workspace, AD)
//! and browsing the unified user directory.
//!
//! Provider management:
//! - GET    /api/settings/identity-providers            — list providers
//! - POST   /api/settings/identity-providers            — create provider
//! - GET    /api/settings/identity-providers/{id}       — get provider
//! - PUT    /api/settings/identity-providers/{id}       — update provider
//! - DELETE /api/settings/identity-providers/{id}       — delete provider
//! - POST   /api/settings/identity-providers/{id}/credentials — update credentials
//! - POST   /api/settings/identity-providers/{id}/test  — test connection
//! - POST   /api/settings/identity-providers/{id}/sync  — trigger sync
//!
//! AD push:
//! - POST   /api/identity-providers/{id}/push           — push users (bearer token)
//!
//! User directory:
//! - GET    /api/identity/users                         — list users
//! - GET    /api/identity/users/{id}                    — get user
//! - GET    /api/identity/stats                         — identity stats

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, NaiveDateTime, Utc};
use nanosiem_core::audit::{actions as audit_actions, AuditEvent, AuditSource};
use nanosiem_core::auth::permissions;
use nanosiem_core::identity::types::ConnectionTestResult;
use nanosiem_core::identity::{
    CreateIdentityProvider, IdentityProviderSummary, IdentityStats, ListUsersParams,
    UpdateIdentityProvider, UserListResponse, UserRecord,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::handlers::AuditExt;
use crate::middleware::{AuthContext, ensure_permission};
use crate::{error::ApiError, state::AppState};

// Note: `From<IdentityServiceError> for ApiError` lifted to
// nanosiem-api-lib in NAN-752 (orphan rule — `ApiError` lives there now).

// ============================================================================
// Response Types
// ============================================================================

#[derive(Debug, Serialize, ToSchema)]
pub struct ListIdentityProvidersResponse {
    pub providers: Vec<IdentityProviderSummary>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct SyncTriggerResponse {
    pub message: String,
    pub provider_id: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityConnectionTestResponse {
    pub success: bool,
    pub response_time_ms: Option<u64>,
    pub error: Option<String>,
    pub user_count_sample: Option<u64>,
}

impl From<ConnectionTestResult> for IdentityConnectionTestResponse {
    fn from(r: ConnectionTestResult) -> Self {
        Self {
            success: r.success,
            response_time_ms: r.response_time_ms,
            error: r.error,
            user_count_sample: r.user_count_sample,
        }
    }
}

// ============================================================================
// Request Types
// ============================================================================

#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateIdentityProviderRequest {
    pub id: String,
    pub name: String,
    pub provider_type: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub config: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateIdentityProviderRequest {
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub config: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateIdentityCredentialsRequest {
    pub credentials: serde_json::Value,
}

// ============================================================================
// Provider Management Handlers
// ============================================================================

/// List all identity providers
#[utoipa::path(
    get,
    path = "/api/settings/identity-providers",
    tag = "identity",
    responses(
        (status = 200, description = "List of identity providers", body = ListIdentityProvidersResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_identity_providers(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<ListIdentityProvidersResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let providers = state.identity_service.list_providers().await?;
    let summaries: Vec<IdentityProviderSummary> = providers.into_iter().map(Into::into).collect();

    Ok(Json(ListIdentityProvidersResponse {
        providers: summaries,
    }))
}

/// Get a specific identity provider
#[utoipa::path(
    get,
    path = "/api/settings/identity-providers/{id}",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    responses(
        (status = 200, description = "Provider details", body = IdentityProviderSummary),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_identity_provider(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<IdentityProviderSummary>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let provider = state.identity_service.get_provider(&id).await?;
    Ok(Json(IdentityProviderSummary::from(provider)))
}

/// Create a new identity provider
#[utoipa::path(
    post,
    path = "/api/settings/identity-providers",
    tag = "identity",
    request_body = CreateIdentityProviderRequest,
    responses(
        (status = 200, description = "Provider created", body = IdentityProviderSummary),
        (status = 400, description = "Validation error"),
        (status = 403, description = "Forbidden"),
        (status = 409, description = "Already exists"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn create_identity_provider(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<CreateIdentityProviderRequest>,
) -> Result<Json<IdentityProviderSummary>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let create = CreateIdentityProvider {
        id: req.id,
        name: req.name,
        provider_type: req.provider_type,
        enabled: req.enabled,
        config: req.config,
    };

    let provider = state.identity_service.create_provider(&create).await?;

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Identity,
            audit_actions::IDENTITY_PROVIDER_CREATED,
        )
        .actor(Some(auth.user_id()), None)
        .resource(
            "identity_provider",
            None,
            Some(format!("{} ({})", provider.name, provider.id)),
        )
        .build(),
    );

    Ok(Json(IdentityProviderSummary::from(provider)))
}

/// Update an identity provider
#[utoipa::path(
    put,
    path = "/api/settings/identity-providers/{id}",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    request_body = UpdateIdentityProviderRequest,
    responses(
        (status = 200, description = "Provider updated", body = IdentityProviderSummary),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_identity_provider(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<UpdateIdentityProviderRequest>,
) -> Result<Json<IdentityProviderSummary>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let update = UpdateIdentityProvider {
        name: req.name,
        enabled: req.enabled,
        config: req.config,
    };

    let provider = state.identity_service.update_provider(&id, &update).await?;

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Identity,
            audit_actions::IDENTITY_PROVIDER_UPDATED,
        )
        .actor(Some(auth.user_id()), None)
        .resource(
            "identity_provider",
            None,
            Some(format!("{} ({})", provider.name, provider.id)),
        )
        .build(),
    );

    Ok(Json(IdentityProviderSummary::from(provider)))
}

/// Delete an identity provider
#[utoipa::path(
    delete,
    path = "/api/settings/identity-providers/{id}",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    responses(
        (status = 200, description = "Provider deleted"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn delete_identity_provider(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    state.identity_service.delete_provider(&id).await?;

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Identity,
            audit_actions::IDENTITY_PROVIDER_DELETED,
        )
        .actor(Some(auth.user_id()), None)
        .resource("identity_provider", None, Some(id.clone()))
        .build(),
    );

    Ok(Json(
        serde_json::json!({ "success": true, "message": format!("Provider {} deleted", id) }),
    ))
}

/// Update identity provider credentials
#[utoipa::path(
    post,
    path = "/api/settings/identity-providers/{id}/credentials",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    request_body = UpdateIdentityCredentialsRequest,
    responses(
        (status = 200, description = "Credentials updated"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_identity_credentials(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Json(req): Json<UpdateIdentityCredentialsRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    state
        .identity_service
        .update_credentials(&id, &req.credentials)
        .await?;

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Identity,
            audit_actions::IDENTITY_PROVIDER_CREDENTIALS_UPDATED,
        )
        .actor(Some(auth.user_id()), None)
        .resource("identity_provider", None, Some(id.clone()))
        .build(),
    );

    Ok(Json(
        serde_json::json!({ "success": true, "message": "Credentials updated" }),
    ))
}

/// Test identity provider connection
#[utoipa::path(
    post,
    path = "/api/settings/identity-providers/{id}/test",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    responses(
        (status = 200, description = "Connection test result", body = IdentityConnectionTestResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn test_identity_connection(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<IdentityConnectionTestResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;

    let result = state.identity_service.test_connection(&id).await?;
    Ok(Json(IdentityConnectionTestResponse::from(result)))
}

/// Trigger a manual sync for an identity provider
#[utoipa::path(
    post,
    path = "/api/settings/identity-providers/{id}/sync",
    tag = "identity",
    params(("id" = String, Path, description = "Provider ID")),
    responses(
        (status = 202, description = "Sync triggered", body = SyncTriggerResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Sync already in progress, or the provider is managed by a connector identity feed"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn trigger_identity_sync(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<SyncTriggerResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_CONFIGURE)?;
    // G22: a feed-managed provider syncs on its connector feed; refuse here
    // rather than answer "started" for a sync the service will refuse.
    if let Some(feed) = state.identity_service.get_provider(&id).await?.connector_feed_id {
        return Err(ApiError::Conflict(format!(
            "Provider {id} is managed by connector identity feed {}; run the feed instead",
            nanosiem_core::typeid::encode(nanosiem_core::typeid::connector_feed::PREFIX, &feed)
        )));
    }

    state.emit_audit(
        AuditEvent::builder(
            AuditSource::Identity,
            audit_actions::IDENTITY_SYNC_TRIGGERED,
        )
        .actor(Some(auth.user_id()), None)
        .resource("identity_provider", None, Some(id.clone()))
        .build(),
    );

    // Spawn the sync in the background so we can return 202 immediately
    let service = state.identity_service.clone();
    let provider_id = id.clone();
    let audit_state = state.clone();
    tokio::spawn(async move {
        match service.sync_provider(&provider_id).await {
            Ok(result) => {
                tracing::info!(
                    provider_id = %provider_id,
                    users_synced = result.users_synced,
                    "Manual sync completed"
                );
                audit_state.emit_audit(
                    AuditEvent::builder(
                        AuditSource::Identity,
                        audit_actions::IDENTITY_SYNC_COMPLETED,
                    )
                    .resource("identity_provider", None, Some(provider_id))
                    .build(),
                );
            }
            Err(e) => {
                tracing::error!(provider_id = %provider_id, error = %e, "Manual sync failed");
            }
        }
    });

    Ok(Json(SyncTriggerResponse {
        message: "Sync started".into(),
        provider_id: id,
    }))
}

// NAN-1151 (3d): the AD `/push` endpoint is retired. AD identity now flows
// through the nano_enrich lane like every other source — the external collector
// POSTs nano_enrich records (kind=identity, source=ad) to the Vector ingest
// endpoint, normalized by the repo-sourced enrichments/identity/ad parser. No
// in-app ingestion path or hard-coded mapping remains.

// ============================================================================
// User Lookup
// ============================================================================

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct LookupUserQuery {
    /// Username, UPN, or email to look up
    pub q: String,
}

#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ResolveIdentityQuery {
    /// IP address to resolve
    pub ip: String,
    /// Optional event timestamp for temporal resolution (RFC3339)
    pub timestamp: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityResolveMatchResponse {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub department: Option<String>,
    pub title: Option<String>,
    pub confidence: String,
    pub source: Option<String>,
    pub last_seen: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IdentityResolveResponse {
    pub ip: String,
    pub r#match: Option<IdentityResolveMatchResponse>,
}

fn normalize_identity_user_candidates(user: &str) -> Vec<String> {
    let trimmed = user.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    candidates.push(trimmed.to_string());

    if let Some((_, suffix)) = trimmed.rsplit_once('\\') {
        candidates.push(suffix.to_string());
    }

    if let Some((prefix, _)) = trimmed.split_once('@') {
        candidates.push(prefix.to_string());
    }

    candidates.sort();
    candidates.dedup();
    candidates
}

fn identity_confidence(reference_time: DateTime<Utc>, observed_at: DateTime<Utc>) -> &'static str {
    let age = reference_time.signed_duration_since(observed_at);
    if age.num_seconds() < 0 {
        "high"
    } else if age.num_hours() < 1 {
        "high"
    } else if age.num_hours() < 4 {
        "medium"
    } else if age.num_hours() < 24 {
        "low"
    } else {
        "stale"
    }
}

fn map_nano_identity_error(context: &str, err: nanosiem_search::error::SearchError) -> ApiError {
    use nanosiem_search::error::{SearchError, is_duckdb_resource_exhausted_message};

    match err {
        SearchError::ResourceExhausted(msg) | SearchError::ViewMemoryBusy(msg) => {
            ApiError::backpressure(format!("{context}: {msg}"))
        }
        SearchError::QueryTimeout(msg) => ApiError::ServiceUnavailable(format!("{context}: {msg}")),
        other => {
            let msg = other.to_string();
            if is_duckdb_resource_exhausted_message(&msg) {
                ApiError::backpressure(format!("{context}: {msg}"))
            } else {
                ApiError::InternalError(format!("{context}: {msg}"))
            }
        }
    }
}

/// Look up a user by username, UPN, or email
///
/// Performs an exact case-insensitive match against the user registry.
/// Returns the best match (prefers active accounts) or 404 if not found.
#[utoipa::path(
    get,
    path = "/api/identity/users/lookup",
    tag = "identity",
    params(LookupUserQuery),
    responses(
        (status = 200, description = "User found", body = UserRecord),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "No matching user found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn lookup_identity_user(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<LookupUserQuery>,
) -> Result<Json<UserRecord>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let user = nano
            .lookup_identity_user(&params.q, &auth.effective_viewer_scope())
            .await
            .map_err(|e| map_nano_identity_error("Identity lookup failed", e))?
            .ok_or_else(|| {
                ApiError::NotFound(format!("No user found for identifier: {}", params.q))
            })?;
        return Ok(Json(user));
    }

    let user = state
        .identity_service
        .lookup_user_by_identifier(&params.q)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("No user found for identifier: {}", params.q)))?;

    Ok(Json(user))
}

/// Load tenant-scoped GDPR Art. 17 tombstones + redaction salt (matching `nanosiem-search`).
async fn load_gdpr_redaction_context_for_tenant(
    tenant_id: Option<&str>,
) -> Option<(
    String,
    Vec<nanosiem_core::search::external_executor::GdprTombstone>,
    Option<String>,
)> {
    use nanosiem_core::search::external_executor::{
        current_gdpr_tenant, global_gdpr_redaction_cache, normalize_gdpr_tenant_id,
        resolve_default_gdpr_tenant_id,
    };

    let caller_tenant = tenant_id
        .map(normalize_gdpr_tenant_id)
        .or_else(current_gdpr_tenant)
        .unwrap_or_else(resolve_default_gdpr_tenant_id);
    let cache = global_gdpr_redaction_cache();
    let tombstones = cache.tombstones_for_tenant(&caller_tenant).await;
    if tombstones.is_empty() {
        return None;
    }
    Some((caller_tenant, tombstones, cache.salt()))
}

/// Fable R2-34: Apply whole-profile GDPR Art. 17 redaction to a nanostore
/// [`IdentityResolveResponse`] (matching `nanosiem-search/src/handlers/identity.rs`).
/// If ANY attribute (`ip`, `hostname`, `user`, `department`, `title`, or extra profile/candidate
/// strings such as `email` / `display_name` / candidates) matches an active tombstone, drop the
/// entire `r#match` binding so secondary attributes of an erased subject are never returned.
fn redact_identity_resolve_response_with_tombstones(
    resp: &mut IdentityResolveResponse,
    extra_subject_values: &[&str],
    tombstones: &[nanosiem_core::search::external_executor::GdprTombstone],
    salt: Option<&str>,
) {
    if tombstones.is_empty() {
        return;
    }
    let redactor = nanosiem_core::search::external_executor::GdprRedactor::new(tombstones, salt);
    let matches_tombstone = |val: &str| redactor.names_subject(val);
    let match_erased = resp.r#match.as_ref().is_some_and(|m| {
        m.hostname.as_deref().is_some_and(matches_tombstone)
            || m.user.as_deref().is_some_and(matches_tombstone)
            || m.department.as_deref().is_some_and(matches_tombstone)
            || m.title.as_deref().is_some_and(matches_tombstone)
    });
    let any_erased = matches_tombstone(&resp.ip)
        || match_erased
        || extra_subject_values.iter().copied().any(matches_tombstone);
    if any_erased {
        resp.r#match = None;
    }
    // A longer name with an erased one in it keeps its profile, but the name is masked.
    let mask = |val: &mut String| {
        if let Some(masked) = redactor.mask(val) {
            *val = masked;
        }
    };
    mask(&mut resp.ip);
    if let Some(found) = resp.r#match.as_mut() {
        for val in [&mut found.hostname, &mut found.user, &mut found.department, &mut found.title] {
            val.iter_mut().for_each(mask);
        }
    }
}

/// Resolve an IP address directly from nanostore OCSF observations (zero ClickHouse).
pub(crate) async fn resolve_identity_ip_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    ip: &str,
    reference_time: DateTime<Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<IdentityResolveResponse, ApiError> {
    let obs = nano
        .resolve_identity_ip(ip, reference_time, scope)
        .await
        .map_err(|e| map_nano_identity_error("Identity resolution failed", e))?;

    let gdpr_ctx = load_gdpr_redaction_context_for_tenant(nano.tenant_filter()).await;

    let Some(obs) = obs else {
        let mut resp = IdentityResolveResponse {
            ip: ip.to_string(),
            r#match: None,
        };
        if let Some((_, ref tombstones, ref salt)) = gdpr_ctx {
            redact_identity_resolve_response_with_tombstones(
                &mut resp,
                &[],
                tombstones,
                salt.as_deref(),
            );
        }
        return Ok(resp);
    };

    let mut extra_values: Vec<&str> = Vec::new();
    if let Some(ref dn) = obs.display_name {
        extra_values.push(dn.as_str());
    }
    if let Some(ref em) = obs.email {
        extra_values.push(em.as_str());
    }
    for cand in &obs.identity_candidates {
        if let Some(ref h) = cand.hostname {
            extra_values.push(h.as_str());
        }
        if let Some(ref u) = cand.user {
            extra_values.push(u.as_str());
        }
    }

    let mut resp = IdentityResolveResponse {
        ip: ip.to_string(),
        r#match: Some(IdentityResolveMatchResponse {
            hostname: obs.hostname,
            user: obs.user,
            department: obs.department,
            title: obs.title,
            confidence: identity_confidence(reference_time, obs.observed_at).to_string(),
            source: obs.source,
            last_seen: Some(obs.observed_at.to_rfc3339()),
        }),
    };
    if let Some((_, ref tombstones, ref salt)) = gdpr_ctx {
        redact_identity_resolve_response_with_tombstones(
            &mut resp,
            &extra_values,
            tombstones,
            salt.as_deref(),
        );
    }
    Ok(resp)
}

/// Resolve an IP address to the most recent observed identity mapping.
///
/// Uses ClickHouse identity observations to find the latest hostname/user
/// for an IP, optionally bounded to an event timestamp for temporal accuracy.
#[utoipa::path(
    get,
    path = "/api/identity/resolve",
    tag = "identity",
    params(ResolveIdentityQuery),
    responses(
        (status = 200, description = "Resolved identity match or null when unavailable", body = IdentityResolveResponse),
        (status = 403, description = "Forbidden"),
        (status = 400, description = "Invalid timestamp"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn resolve_identity_ip(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ResolveIdentityQuery>,
) -> Result<Json<IdentityResolveResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    let ip = params.ip.trim().to_string();
    if ip.is_empty() {
        return Ok(Json(IdentityResolveResponse { ip, r#match: None }));
    }

    let reference_time = match params.timestamp.as_deref() {
        Some(ts) => DateTime::parse_from_rfc3339(ts)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| ApiError::ValidationError("Invalid timestamp; expected RFC3339".into()))?,
        None => Utc::now(),
    };

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let resp = resolve_identity_ip_nano_ocsf(
            &nano,
            &ip,
            reference_time,
            &auth.effective_viewer_scope(),
        )
        .await?;
        return Ok(Json(resp));
    }

    let dual_pool = state.dual_pool();

    // NAN-1801 (P3 side-doors): this hand-built SELECT bypasses the nPL
    // search-path scope gate, so fold the caller's source-scope deny set in
    // directly — otherwise a viewer denied a source (or lacking `audit:view`)
    // could recover hostname/user/source values that only a denied source
    // observed. The predicate goes INSIDE the windowed scan (before
    // ROW_NUMBER) so a denied-source observation can never win `rn = 1` and
    // mask an allowed one, and never surfaces as a filtered-out empty result
    // when an allowed observation exists. An empty deny set (unrestricted
    // caller with `audit:view`) renders nothing — byte-identical SQL.
    // `source` is the identity_observations source_type column.
    let deny_set = auth.effective_source_deny_set();
    let scope_clause =
        nanosiem_core::search::service::source_scope_bound_predicate("source", &deny_set)
            .map(|pred| format!("\n              AND ({pred})"))
            .unwrap_or_default();

    let identity_table = dual_pool.table_names().read("identity_observations");
    let sql = format!(
        r#"
        SELECT hostname, fqdn, user, source, toString(observed_at) AS observed_at
        FROM (
            SELECT
                hostname,
                fqdn,
                user,
                source,
                observed_at,
                ROW_NUMBER() OVER (ORDER BY source_priority DESC, observed_at DESC) AS rn
            FROM {identity_table}
            WHERE ip = ?
              AND observed_at <= parseDateTime64BestEffort(?)
              AND (hostname != '' OR user != '' OR fqdn != ''){scope_clause}
        )
        WHERE rn = 1
        LIMIT 1
    "#
    );

    // NAN-5470: an event-data lookup on a user's behalf: the search identity.
    // NAN-5793: the scope clause references the bound deny parameter.
    let row = match nanosiem_core::search::service::bind_source_scope(
        dual_pool.clickhouse_search().query(&sql),
        &deny_set,
    )
        .bind(&ip)
        .bind(reference_time.to_rfc3339())
        .fetch_all::<(String, String, String, String, String)>()
        .await
    {
        Ok(rows) => rows.into_iter().next(),
        Err(err) => {
            tracing::warn!(ip = %ip, error = %err, "Identity resolution query failed");
            None
        }
    };

    let Some((hostname, fqdn, user, source, observed_at_str)) = row else {
        return Ok(Json(IdentityResolveResponse { ip, r#match: None }));
    };

    let observed_at = NaiveDateTime::parse_from_str(&observed_at_str, "%Y-%m-%d %H:%M:%S%.f")
        .map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
        .or_else(|_| {
            DateTime::parse_from_rfc3339(&observed_at_str).map(|dt| dt.with_timezone(&Utc))
        })
        .unwrap_or(reference_time);

    let mut department = None;
    let mut title = None;
    for candidate in normalize_identity_user_candidates(&user) {
        if let Some(record) = state
            .identity_service
            .lookup_user_by_identifier(&candidate)
            .await?
        {
            department = record.department;
            title = record.title;
            break;
        }
    }

    let resolved_hostname = if !fqdn.trim().is_empty() {
        Some(fqdn)
    } else if !hostname.trim().is_empty() {
        Some(hostname)
    } else {
        None
    };

    let resolved_user = if user.trim().is_empty() {
        None
    } else {
        Some(user)
    };

    Ok(Json(IdentityResolveResponse {
        ip,
        r#match: Some(IdentityResolveMatchResponse {
            hostname: resolved_hostname,
            user: resolved_user,
            department,
            title,
            confidence: identity_confidence(reference_time, observed_at).to_string(),
            source: if source.trim().is_empty() {
                None
            } else {
                Some(source)
            },
            last_seen: Some(observed_at.to_rfc3339()),
        }),
    }))
}

// ============================================================================
// User Directory Handlers
// ============================================================================

/// List users from the identity registry
#[utoipa::path(
    get,
    path = "/api/identity/users",
    tag = "identity",
    params(ListUsersParams),
    responses(
        (status = 200, description = "Paginated user list", body = UserListResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn list_identity_users(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ListUsersParams>,
) -> Result<Json<UserListResponse>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let result = nano
            .list_identity_users(&params, &auth.effective_viewer_scope())
            .await
            .map_err(|e| map_nano_identity_error("Identity user list failed", e))?;
        return Ok(Json(result));
    }

    let result = state.identity_service.list_users(&params).await?;
    Ok(Json(result))
}

/// Get a specific user from the identity registry
#[utoipa::path(
    get,
    path = "/api/identity/users/{id}",
    tag = "identity",
    params(("id" = String, Path, description = "Composite user id 'provider_id|external_id' (NAN-1117: replaced the legacy numeric id)")),
    responses(
        (status = 200, description = "User details", body = UserRecord),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "User not found"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_identity_user(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Result<Json<UserRecord>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let user = nano
            .get_identity_user(&id, &auth.effective_viewer_scope())
            .await
            .map_err(|e| map_nano_identity_error("Identity user lookup failed", e))?
            .ok_or_else(|| ApiError::NotFound(format!("User not found: {id}")))?;
        return Ok(Json(user));
    }

    let user = state.identity_service.get_user(&id).await?;
    Ok(Json(user))
}

/// Get identity provider statistics
#[utoipa::path(
    get,
    path = "/api/identity/stats",
    tag = "identity",
    responses(
        (status = 200, description = "Identity statistics", body = IdentityStats),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_identity_stats(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<IdentityStats>, ApiError> {
    ensure_permission(&auth, permissions::ENRICHMENTS_VIEW)?;

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(auth.explicit_tenant_id())) {
        let counts = nano
            .identity_user_counts(&auth.effective_viewer_scope())
            .await
            .map_err(|e| map_nano_identity_error("Identity stats failed", e))?;
        let providers = state
            .identity_service
            .list_providers()
            .await
            .unwrap_or_default()
            .into_iter()
            // Providers carry no tenant (NAN-6308).
            .filter(|_| !auth.is_limited_to_one_tenant())
            .map(|p| nanosiem_core::identity::ProviderStatsSummary {
                provider_id: p.id,
                provider_name: p.name,
                provider_type: p.provider_type,
                user_count: i64::from(p.user_count.unwrap_or(0)),
                last_sync_at: p.last_sync_at,
                sync_status: p.sync_status,
            })
            .collect();
        return Ok(Json(IdentityStats {
            total_users: counts.total_users,
            active_users: counts.active_users,
            disabled_users: counts.disabled_users,
            providers,
        }));
    }

    let stats = state.identity_service.get_stats().await?;
    Ok(Json(stats))
}

// ============================================================================
// OpenAPI Documentation
// ============================================================================

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_identity_providers,
        get_identity_provider,
        create_identity_provider,
        update_identity_provider,
        delete_identity_provider,
        update_identity_credentials,
        test_identity_connection,
        trigger_identity_sync,
        lookup_identity_user,
        resolve_identity_ip,
        list_identity_users,
        get_identity_user,
        get_identity_stats,
    ),
    components(schemas(
        ListIdentityProvidersResponse,
        CreateIdentityProviderRequest,
        UpdateIdentityProviderRequest,
        UpdateIdentityCredentialsRequest,
        IdentityConnectionTestResponse,
        SyncTriggerResponse,
        IdentityResolveMatchResponse,
        IdentityResolveResponse,
    ))
)]
pub struct IdentityApiDoc;

#[cfg(test)]
mod nano_ocsf_identity_tests {
    use super::*;
    use chrono::Duration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use nanosiem_core::auth::ScopeSet;
    use serde_json::json;
    use std::sync::Arc;
    use uuid::Uuid;

    #[tokio::test]
    async fn nano_ocsf_identity_resolve_and_directory_enforce_rbac() {
        let dir = std::env::temp_dir().join(format!("nano_identity_hdl_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(10)).timestamp_millis();

        let mk = |st: &str, payload: serde_json::Value, rand: u64| OcsfRecord {
            id: mint_uuidv8(ts, 3002, 1, rand),
            event_time_ms: ts,
            ingest_time_ms: ts + 3,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("id.seg"),
            vec![
                mk(
                    "okta",
                    json!({
                        "class_uid": 3002,
                        "src_endpoint": { "ip": "10.9.8.7", "hostname": "laptop-01" },
                        "user": { "name": "alice", "email_addr": "alice@corp.io" }
                    }),
                    1,
                ),
                mk(
                    "restricted_hr",
                    json!({
                        "class_uid": 3002,
                        "src_endpoint": { "ip": "10.9.8.7", "hostname": "hr-box" },
                        "user": { "name": "hr_boss", "email_addr": "boss@corp.io" }
                    }),
                    2,
                ),
            ],
            WriterConfig {
                segment_id: "id".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "id.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = ScopeSet::from_denied(["restricted_hr".to_string()].into_iter().collect());

        let resp = resolve_identity_ip_nano_ocsf(&nano, "10.9.8.7", now, &restricted)
            .await
            .unwrap();
        let m = resp.r#match.expect("resolved allowed identity");
        assert_eq!(m.hostname.as_deref(), Some("laptop-01"));
        assert_eq!(m.user.as_deref(), Some("alice"));
        assert_eq!(m.confidence, "high");
        assert_eq!(m.source.as_deref(), Some("okta"));

        let listed = nano
            .list_identity_users(
                &ListUsersParams {
                    provider_id: None,
                    search: None,
                    account_status: None,
                    page: 1,
                    page_size: 20,
                },
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(listed.total, 1);
        assert_eq!(listed.users[0].username.as_deref(), Some("alice"));

        assert!(nano
            .lookup_identity_user("hr_boss", &restricted)
            .await
            .unwrap()
            .is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn map_nano_identity_error_classifies_backpressure_timeout_and_internal() {
        use axum::http::StatusCode;
        use axum::response::IntoResponse;
        use nanosiem_search::error::SearchError;

        let exhausted = map_nano_identity_error(
            "Identity lookup failed",
            SearchError::ResourceExhausted("duckdb slot busy".to_string()),
        )
        .into_response();
        assert_eq!(exhausted.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            exhausted
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_some()
        );
        assert!(exhausted.headers().contains_key(axum::http::header::RETRY_AFTER));

        let view_busy = map_nano_identity_error(
            "Identity user list failed",
            SearchError::ViewMemoryBusy("view memory busy".to_string()),
        )
        .into_response();
        assert_eq!(view_busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            view_busy
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_some()
        );

        let slot_msg = map_nano_identity_error(
            "Identity lookup failed",
            SearchError::QueryError(
                "timed out after 15000ms waiting for DuckDB execution slot (max_concurrent=4)"
                    .to_string(),
            ),
        )
        .into_response();
        assert_eq!(slot_msg.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            slot_msg
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_some()
        );

        let timeout = map_nano_identity_error(
            "Identity stats failed",
            SearchError::QueryTimeout("query timed out (deadline exceeded)".to_string()),
        )
        .into_response();
        assert_eq!(timeout.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            timeout
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_none()
        );

        let internal = map_nano_identity_error(
            "Identity resolution failed",
            SearchError::InternalError("corrupt segment".to_string()),
        )
        .into_response();
        assert_eq!(internal.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            internal
                .extensions()
                .get::<nanosiem_api_lib::ExpectedServerError>()
                .is_none()
        );
    }

    #[tokio::test]
    async fn nano_ocsf_identity_resolve_surfaces_entity_directory_department_and_title() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            PgUserRegistryInput, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
        };
        use std::collections::BTreeMap;
        use std::net::{IpAddr, Ipv4Addr};

        let dir = std::env::temp_dir().join(format!("nano_identity_ed_meta_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let dhcp_id = deterministic_source_type_id("dhcp");
        let mut source_type_names = BTreeMap::new();
        source_type_names.insert(dhcp_id, "dhcp".to_string());

        let sidecar = SegmentIdentitySidecar {
            segment_id: "seg-ed-api".to_string(),
            tenant_id: "default".to_string(),
            min_event_time_ms: now_ms - 600_000,
            max_event_time_ms: now_ms,
            source_type_names,
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals: vec![IdentityIpIntervalObservation {
                ip: IpAddr::V4(Ipv4Addr::new(10, 77, 88, 99)),
                hostname: Some("ws-fin-01".to_string()),
                user: Some("carol".to_string()),
                priority: ENTITY_DIR_PRIORITY_DHCP,
                source_type_id: dhcp_id,
                valid_from_ms: now_ms - 600_000,
                valid_to_ms: now_ms,
            }],
        };

        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&sidecar);
        builder.apply_pg_user_registry(
            "default",
            vec![PgUserRegistryInput {
                external_id: Some("ext-carol".to_string()),
                username: "carol".to_string(),
                upn: Some("carol@corp.io".to_string()),
                email: Some("carol@corp.io".to_string()),
                display_name: Some("Carol Chen".to_string()),
                department: Some("Finance".to_string()),
                title: Some("VP Finance".to_string()),
            }],
            (1, 1),
            now_ms,
        );
        let ed_snap = builder.build_snapshot(now_ms, 1, "api-test-rev-1".to_string());
        save_entity_directory_snapshot(&dir, &ed_snap).unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let resp = resolve_identity_ip_nano_ocsf(
            &nano,
            "10.77.88.99",
            now,
            &ScopeSet::unrestricted(),
        )
        .await
        .unwrap();
        let m = resp.r#match.expect("resolved identity from entity directory");
        assert_eq!(m.hostname.as_deref(), Some("ws-fin-01"));
        assert_eq!(m.user.as_deref(), Some("carol"));
        assert_eq!(m.department.as_deref(), Some("Finance"));
        assert_eq!(m.title.as_deref(), Some("VP Finance"));
        assert_eq!(m.source.as_deref(), Some("dhcp"));
        assert_eq!(m.confidence, "high");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fable_r2_34_nanosiem_api_identity_resolve_applies_whole_profile_gdpr_redaction() {
        use nanosiem_core::search::external_executor::GdprTombstone;

        let mk_resp = || IdentityResolveResponse {
            ip: "10.77.88.99".to_string(),
            r#match: Some(IdentityResolveMatchResponse {
                hostname: Some("ws-fin-01".to_string()),
                user: Some("carol".to_string()),
                department: Some("Finance".to_string()),
                title: Some("VP Finance".to_string()),
                confidence: "high".to_string(),
                source: Some("dhcp".to_string()),
                last_seen: Some("2026-12-14T10:00:00Z".to_string()),
            }),
        };

        // Tombstone on `user` drops ENTIRE profile (hostname, department, title, source).
        let tombstones_user = vec![GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "carol".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: Uuid::nil(),
        }];
        let mut resp = mk_resp();
        redact_identity_resolve_response_with_tombstones(&mut resp, &[], &tombstones_user, None);
        assert!(
            resp.r#match.is_none(),
            "R2-34: erased user must drop entire identity resolve match: {resp:?}"
        );

        // Tombstone on secondary profile field (`email` passed via extra_subject_values) also drops entire profile!
        let tombstones_email = vec![GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "carol@corp.io".to_string(),
            subject_hash: None,
            subject_type: "email".to_string(),
            request_id: Uuid::nil(),
        }];
        let mut resp_email = mk_resp();
        redact_identity_resolve_response_with_tombstones(
            &mut resp_email,
            &["carol@corp.io"],
            &tombstones_email,
            None,
        );
        assert!(
            resp_email.r#match.is_none(),
            "R2-34: erased email must drop entire identity resolve match: {resp_email:?}"
        );

        // Non-matching tombstone leaves profile intact.
        let tombstones_other = vec![GdprTombstone {
            tenant_id: "default".to_string(),
            subject_identifier: "dave".to_string(),
            subject_hash: None,
            subject_type: "username".to_string(),
            request_id: Uuid::nil(),
        }];
        let mut resp_clean = mk_resp();
        redact_identity_resolve_response_with_tombstones(&mut resp_clean, &[], &tombstones_other, None);
        assert!(
            resp_clean.r#match.is_some(),
            "non-matching tombstone must keep clean identity profile intact"
        );

        // NAN-6331: a longer name with an erased one in it keeps its profile, with the name masked.
        let mut resp_longer = mk_resp();
        if let Some(found) = resp_longer.r#match.as_mut() {
            found.user = Some("dave.smith".to_string());
        }
        redact_identity_resolve_response_with_tombstones(&mut resp_longer, &[], &tombstones_other, None);
        let found = resp_longer.r#match.expect("the profile of dave.smith stays");
        assert_eq!(found.user.as_deref(), Some("[REDACTED:GDPR].smith"));
        assert_eq!(found.title.as_deref(), Some("VP Finance"));
    }
}
