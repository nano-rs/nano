// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log source dependents discovery endpoints (NAN-6186).
//!
//! - `GET /api/log-sources/{id}/dependents` — lists detection rules and saved
//!   searches that depend on a saved log source (powers Screen 5 "Used by" and
//!   revoke/pause impact warnings).
//! - `GET /api/log-sources/dependents-preview?source_type=<slug>` — previews
//!   which detections and saved searches in the library will activate once a
//!   source of `<slug>` starts sending events (powers Screen 4 "What going live
//!   gets you").
//!
//! Compiles identically in both open-core (`--no-default-features`) and
//! enterprise builds. Strictly enforces RBAC (`log_sources:view` /
//! `log_sources:create`, `detections:view`, `search:view`), viewer source scope
//! (`auth.effective_viewer_scope()`), saved-search ownership/group visibility
//! (keyed off `auth.claims.sub` per NAN-2145), and demo isolation.

use std::collections::{BTreeSet, HashSet};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
};
use nanosiem_core::auth::{ScopeSet, permissions};
use nanosiem_core::db::repository::SavedSearchRepository;
use nanosiem_core::query::{QueryFieldRefs, extract_query_field_refs};
use nanosiem_core::typeid::{self, TypeIdParam};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::etch_impact::scanner::{query_targets_logs_dataset, raw_text_contains_token};
use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{AuthContext, ensure_permission};
use crate::state::AppState;

/// Maximum comma-separated source types accepted by `dependents-preview`.
const MAX_PREVIEW_SOURCE_TYPES: usize = 20;
/// Maximum raw query parameter length for `source_type`.
const MAX_SOURCE_TYPE_PARAM_LEN: usize = 512;
/// Hard row cap when scanning active detection rules so pathological DBs stay bounded.
const MAX_DETECTION_RULES_SCAN: i64 = 5_000;

/// Generic transport names on `log_sources.source_type` that are not vendor slugs.
const GENERIC_TRANSPORT_SLUGS: &[&str] = &[
    "routed",
    "file",
    "syslog",
    "http",
    "kafka",
    "aws_s3",
    "aws_sqs",
    "gcp_pubsub",
    "azure_event_hubs",
    "azure_blob",
    "splunk_hec",
    "hec",
    "otlp",
    "tcp",
    "udp",
    "webhook",
    "vector",
    "unknown",
    "generic",
    "default",
    "raw",
];

fn is_generic_transport_slug(slug: &str) -> bool {
    let lower = slug.trim().to_ascii_lowercase();
    lower.is_empty() || GENERIC_TRANSPORT_SLUGS.contains(&lower.as_str())
}

fn is_valid_source_slug(slug: &str) -> bool {
    let trimmed = slug.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 100
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn push_normalized_slug(slugs: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return;
    }
    if let Some(stem) = trimmed.strip_suffix("_ocsf") {
        if !stem.is_empty() {
            slugs.insert(stem.to_string());
        }
    }
    slugs.insert(trimmed);
}

fn slug_denied_by_scope(slug: &str, scope: &ScopeSet) -> bool {
    if !scope.is_restricted() {
        return false;
    }
    let lc = slug.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
    scope.deny_set().iter().any(|d| {
        let d_lc = d.trim().to_ascii_lowercase();
        let d_base = d_lc.strip_suffix("_ocsf").unwrap_or(d_lc.as_str());
        !d_lc.is_empty() && (d_lc == lc || d_base == base)
    })
}

/// Case-insensitive wildcard matcher (`*` matches any sequence).
fn wildcard_match_ci(pattern: &str, value: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    let val = value.trim().to_ascii_lowercase();
    if pat.is_empty() || val.is_empty() {
        return false;
    }
    // Reject bare wildcard `*` so catch-all queries do not falsely claim every source.
    if pat.bytes().all(|b| b == b'*') {
        return false;
    }
    if !pat.contains('*') {
        return pat == val;
    }
    let parts: Vec<&str> = pat.split('*').collect();
    let mut rest = val.as_str();
    let starts_wild = pat.starts_with('*');
    let ends_wild = pat.ends_with('*');
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 && !starts_wild {
            if let Some(after) = rest.strip_prefix(part) {
                rest = after;
            } else {
                return false;
            }
        } else if idx + 1 == parts.len() && !ends_wild {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Returns `true` when any node in `refs` (including nested subsearches) explicitly
/// targets at least one slug in `target_slugs` without excluding all of them.
fn refs_match_any_source(refs: &QueryFieldRefs, target_slugs: &[String]) -> bool {
    let excluded_all = !target_slugs.is_empty()
        && !refs.excluded_source_types.is_empty()
        && target_slugs.iter().all(|slug| {
            refs.excluded_source_types
                .iter()
                .any(|pat| wildcard_match_ci(pat, slug))
        });
    if !excluded_all
        && !refs.source_types.is_empty()
        && target_slugs.iter().any(|slug| {
            refs.source_types
                .iter()
                .any(|pat| wildcard_match_ci(pat, slug))
        })
    {
        return true;
    }
    refs.subsearches
        .iter()
        .any(|sub| refs_match_any_source(sub, target_slugs))
}

/// Returns `true` if a query node explicitly targets any source denied by `scope`,
/// or targets `dataset=signals` while `scope.signals_denied()`, or `dataset=audit`
/// while `audit` is denied.
fn query_touches_denied_scope(query: &str, refs: &QueryFieldRefs, scope: &ScopeSet) -> bool {
    let trimmed = query.trim_start();
    if let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    {
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let ds = &rest[..name_len];
        if ds.eq_ignore_ascii_case("signals") && scope.signals_denied() {
            return true;
        }
    }
    if !scope.is_restricted() {
        return false;
    }
    fn node_touches_denied(node: &QueryFieldRefs, scope: &ScopeSet) -> bool {
        if node.source_types.iter().any(|st| {
            let trimmed = st.trim().to_ascii_lowercase();
            // Reject literal denied source, bare catch-all wildcard (`*`) under a
            // restricted scope, OR wildcard pattern matching a denied source.
            (!trimmed.is_empty() && trimmed.bytes().all(|b| b == b'*'))
                || slug_denied_by_scope(&trimmed, scope)
                || scope
                    .deny_set()
                    .iter()
                    .any(|denied| wildcard_match_ci(&trimmed, denied))
        }) {
            return true;
        }
        node.subsearches
            .iter()
            .any(|sub| node_touches_denied(sub, scope))
    }
    node_touches_denied(refs, scope)
}

/// Determine whether an nPL query depends on any slug in `target_slugs`, while
/// verifying it does not reference a scope-denied source.
pub(crate) fn query_depends_on_sources(
    query: &str,
    target_slugs: &[String],
    scope: &ScopeSet,
) -> bool {
    if target_slugs.is_empty() || query.trim().is_empty() || !query_targets_logs_dataset(query) {
        return false;
    }
    let refs = extract_query_field_refs(query);
    if query_touches_denied_scope(query, &refs, scope) {
        return false;
    }
    if refs.parsed_ok {
        return refs_match_any_source(&refs, target_slugs);
    }
    // Safe fallback for legacy/unparseable nPL: require BOTH a source field keyword
    // and a boundary-aware match for one of the target slugs, and never match if
    // the query mentions a denied source slug.
    if scope.is_restricted()
        && scope
            .deny_set()
            .iter()
            .any(|denied| raw_text_contains_token(query, denied, false))
    {
        return false;
    }
    let has_source_field = raw_text_contains_token(query, "source_type", false)
        || raw_text_contains_token(query, "metadata.log_source", false);
    has_source_field
        && target_slugs
            .iter()
            .any(|slug| raw_text_contains_token(query, slug, false))
}

/// Query parameters for `GET /api/log-sources/dependents-preview`.
#[derive(Debug, Deserialize, IntoParams)]
pub struct DependentsPreviewQuery {
    /// Target `source_type` slug (or comma-separated list of slugs, e.g. `okta` or `gws_login,gws_admin`).
    pub source_type: String,
}

/// One downstream detection rule or saved search that depends on a log source.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct DependentItem {
    /// TypeID (`rule_...` for detections, `search_...` for saved searches).
    pub id: String,
    pub name: String,
    /// `"detection_rule"` or `"saved_search"`.
    pub kind: String,
    /// Rule mode (`staging`, `live`, `alerting`, `paused`) or saved-search visibility (`public`, `group`, `private`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    /// Detection severity (`critical`, `high`, `medium`, `low`, `informational`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Whether the detection rule is enabled (omitted for saved searches).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

/// Response returned by `GET /api/log-sources/{id}/dependents` and
/// `GET /api/log-sources/dependents-preview`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LogSourceDependentsResponse {
    pub source_types: Vec<String>,
    pub detections: Vec<DependentItem>,
    pub saved_searches: Vec<DependentItem>,
    pub detection_count: usize,
    pub saved_search_count: usize,
}

/// List detections and saved searches that depend on a saved log source.
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/dependents",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID (lsrc_... or UUID)")
    ),
    responses(
        (status = 200, description = "Detections and saved searches depending on this log source", body = LogSourceDependentsResponse),
        (status = 403, description = "Missing permission: log_sources:view", body = ErrorResponse),
        (status = 404, description = "Log source not found (or denied by viewer source scope)", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_log_source_dependents(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSourceDependentsResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;

    let source = state.log_source_service.get(*id).await?;
    let scope = auth.effective_viewer_scope();
    if !super::parsers_forge::log_source_allowed_for_scope(&source, &scope) {
        return Err(ApiError::NotFound("Log source not found".to_string()));
    }

    let mut slugs = BTreeSet::new();
    if let Some(ref vals) = source.match_values {
        for v in vals {
            if !is_generic_transport_slug(v) {
                push_normalized_slug(&mut slugs, v);
            }
        }
    }
    let rk = nanosiem_parsers::log_sources::connect::source_route_key(&source);
    if !is_generic_transport_slug(&rk) {
        push_normalized_slug(&mut slugs, &rk);
    }
    if !is_generic_transport_slug(&source.name) {
        push_normalized_slug(&mut slugs, &source.name);
    }
    if !is_generic_transport_slug(&source.source_type) {
        push_normalized_slug(&mut slugs, &source.source_type);
    }

    let source_types: Vec<String> = slugs
        .into_iter()
        .filter(|s| !slug_denied_by_scope(s, &scope))
        .collect();

    let resp = scan_dependents(&state, &auth, &scope, source_types).await?;
    Ok(Json(resp))
}

/// Preview detections and saved searches that depend on a `source_type` slug
/// before a log source is created or connected.
#[utoipa::path(
    get,
    path = "/api/log-sources/dependents-preview",
    tag = "log_sources",
    params(DependentsPreviewQuery),
    responses(
        (status = 200, description = "Detections and saved searches matching the requested source_type(s) (scope-denied slugs are silently omitted)", body = LogSourceDependentsResponse),
        (status = 400, description = "Missing or invalid source_type parameter", body = ErrorResponse),
        (status = 403, description = "Requires log_sources:view or log_sources:create", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn preview_log_source_dependents(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<DependentsPreviewQuery>,
) -> Result<Json<LogSourceDependentsResponse>, ApiError> {
    if !auth.has_any_permission(&[permissions::LOG_SOURCES_VIEW, permissions::LOG_SOURCES_CREATE]) {
        return Err(ApiError::Forbidden(
            "Missing permission: log_sources:view or log_sources:create".to_string(),
        ));
    }

    let raw = query.source_type.trim();
    if raw.is_empty() || raw.len() > MAX_SOURCE_TYPE_PARAM_LEN {
        return Err(ApiError::BadRequest(
            "source_type must be a non-empty slug (max 512 chars)".to_string(),
        ));
    }

    let scope = auth.effective_viewer_scope();
    let mut slugs = BTreeSet::new();
    let mut raw_count = 0usize;
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        raw_count += 1;
        if raw_count > MAX_PREVIEW_SOURCE_TYPES {
            return Err(ApiError::BadRequest(format!(
                "At most {MAX_PREVIEW_SOURCE_TYPES} source_type slugs are allowed"
            )));
        }
        if !is_valid_source_slug(part) {
            return Err(ApiError::BadRequest(format!(
                "Invalid source_type slug `{part}`"
            )));
        }
        // Silently omit viewer-scope-denied slugs rather than returning 403 so the
        // preview endpoint cannot be used as an oracle for deny-list membership.
        if !slug_denied_by_scope(part, &scope) {
            push_normalized_slug(&mut slugs, part);
        }
    }

    if raw_count == 0 {
        return Err(ApiError::BadRequest(
            "source_type must contain at least one slug".to_string(),
        ));
    }

    let source_types: Vec<String> = slugs.into_iter().collect();
    let resp = scan_dependents(&state, &auth, &scope, source_types).await?;
    Ok(Json(resp))
}

async fn scan_dependents(
    state: &AppState,
    auth: &AuthContext,
    scope: &ScopeSet,
    source_types: Vec<String>,
) -> Result<LogSourceDependentsResponse, ApiError> {
    if source_types.is_empty() {
        return Ok(LogSourceDependentsResponse {
            source_types,
            detections: Vec::new(),
            saved_searches: Vec::new(),
            detection_count: 0,
            saved_search_count: 0,
        });
    }

    let is_demo = auth.claims.roles.iter().any(|r| r == "demo_analyst");

    // 1. Detections — ONLY scanned and returned when caller holds `detections:view`
    //    (and `!scope.signals_denied()`), preventing existence/name leaks to roles
    //    without detection visibility.
    let detections = if auth.has_permission(permissions::DETECTIONS_VIEW) && !scope.signals_denied()
    {
        let demo_exclude: HashSet<Uuid> = if is_demo {
            state
                .get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
                .await
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };

        let rows = sqlx::query(
            r#"
            SELECT id, name, query, mode, severity, COALESCE(tags, '{}'::text[]) AS tags
            FROM detection_rules
            WHERE archived = false
              AND COALESCE(dataset, 'logs') = 'logs'
            ORDER BY name ASC
            LIMIT $1
            "#,
        )
        .bind(MAX_DETECTION_RULES_SCAN)
        .fetch_all(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "failed scanning detection_rules dependents");
            ApiError::DatabaseError("Failed to scan detection rule dependents".to_string())
        })?;
        if rows.len() as i64 >= MAX_DETECTION_RULES_SCAN {
            tracing::warn!(
                limit = MAX_DETECTION_RULES_SCAN,
                "detection_rules dependents scan hit row limit"
            );
        }

        let read_scope = auth.rule_read_scope();
        let mut matched = Vec::new();
        for row in rows {
            let id: Uuid = row.get("id");
            if demo_exclude.contains(&id) || !read_scope.allows(&row.get::<Vec<String>, _>("tags")) {
                continue;
            }
            let name: String = row.get("name");
            let query: String = row.get("query");
            if !query_depends_on_sources(&query, &source_types, scope) {
                continue;
            }
            let mode: Option<String> = row.try_get("mode").ok().flatten();
            let severity: Option<String> = row.try_get("severity").ok().flatten();
            // Migration 102 dropped `detection_rules.enabled` in favor of `mode` (`paused` = disabled).
            let enabled: Option<bool> = mode.as_deref().map(|m| m != "paused");
            matched.push(DependentItem {
                id: typeid::encode(typeid::rule::PREFIX, &id),
                name,
                kind: "detection_rule".to_string(),
                status: mode,
                severity,
                enabled,
            });
        }
        matched
    } else {
        Vec::new()
    };

    // 2. Saved searches — ONLY scanned and returned when caller holds `search:view`,
    //    strictly respecting per-record ownership & group visibility via
    //    `SavedSearchRepository::list_for_principal` (NAN-2145 + NAN-6425: API keys
    //    use their key principal, never inheriting the key creator's UI/group searches!).
    let saved_searches = if auth.has_permission(permissions::SEARCH_VIEW) {
        let demo_exclude: HashSet<Uuid> = if is_demo {
            state
                .get_demo_exclude_ids(
                    auth.user_id(),
                    nanosiem_core::demo::DemoResourceType::SavedSearch,
                )
                .await
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };

        let repo = SavedSearchRepository::new(state.pool.clone());
        let principal = nanosiem_core::db::repository::SavedSearchPrincipal::from_parts(
            auth.claims.sub,
            auth.is_api_key,
            auth.api_key_id,
        );
        let visible = repo.list_for_principal(principal).await.map_err(|e| {
            tracing::error!(error = %e, "failed listing saved_searches dependents");
            ApiError::DatabaseError("Failed to scan saved search dependents".to_string())
        })?;

        // NAN-6308: one shared with everyone is still another tenant's.
        let accounts = auth.readable_accounts(&state.pool).await?;
        let mut matched = Vec::new();
        for ss in visible {
            if accounts.as_ref().is_some_and(|accounts| {
                !ss.is_owner && !ss.user_id.is_some_and(|owner| accounts.contains(&owner))
            }) {
                continue;
            }
            if demo_exclude.contains(&ss.id) {
                continue;
            }
            if !query_depends_on_sources(&ss.query, &source_types, scope) {
                continue;
            }
            matched.push(DependentItem {
                id: typeid::encode(typeid::saved_search::PREFIX, &ss.id),
                name: ss.name,
                kind: "saved_search".to_string(),
                status: Some(ss.visibility),
                severity: None,
                enabled: None,
            });
        }
        matched.sort_by(|a, b| a.name.cmp(&b.name));
        matched
    } else {
        Vec::new()
    };

    let detection_count = detections.len();
    let saved_search_count = saved_searches.len();

    Ok(LogSourceDependentsResponse {
        source_types,
        detections,
        saved_searches,
        detection_count,
        saved_search_count,
    })
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(get_log_source_dependents, preview_log_source_dependents),
    components(schemas(DependentItem, LogSourceDependentsResponse))
)]
pub struct LogSourceDependentsApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_depends_on_sources_matches_explicit_ocsf_and_wildcard_predicates() {
        let unrestricted = ScopeSet::default();
        let okta = vec!["okta".to_string()];
        let gws = vec!["gws_login".to_string()];

        assert!(query_depends_on_sources(
            r#"metadata.log_source="okta" status_id=2 | stats count by user.name"#,
            &okta,
            &unrestricted
        ));
        assert!(query_depends_on_sources(
            r#"source_type="okta" class_uid=3002"#,
            &okta,
            &unrestricted
        ));
        assert!(query_depends_on_sources(
            r#"metadata.log_source IN ("okta", "entra") status_id=2"#,
            &okta,
            &unrestricted
        ));
        assert!(query_depends_on_sources(
            r#"metadata.log_source="gws_*" class_uid=3002"#,
            &gws,
            &unrestricted
        ));
        // Unscoped class-only query must NOT falsely claim every source.
        assert!(!query_depends_on_sources(
            r#"class_uid=3002 status_id=2"#,
            &okta,
            &unrestricted
        ));
        // Catch-all wildcard must NOT claim every source.
        assert!(!query_depends_on_sources(
            r#"metadata.log_source="*" status_id=2"#,
            &okta,
            &unrestricted
        ));
        // Negated exclusion must NOT match.
        assert!(!query_depends_on_sources(
            r#"metadata.log_source!="okta" status_id=2"#,
            &okta,
            &unrestricted
        ));
        // Non-logs datasets (`signals`, `metrics`, `traces`) must NOT match log sources.
        assert!(!query_depends_on_sources(
            r#"dataset=signals metadata.log_source="okta""#,
            &okta,
            &unrestricted
        ));
        assert!(!query_depends_on_sources(
            r#"dataset=metrics metadata.log_source="okta""#,
            &okta,
            &unrestricted
        ));
    }

    #[test]
    fn query_depends_on_sources_enforces_viewer_scope_and_blocks_denied_sources() {
        let denied = ScopeSet::from_denied(["restricted_hr".to_string()].into());
        let okta = vec!["okta".to_string()];

        // Query targeting only allowed `okta` is permitted.
        assert!(query_depends_on_sources(
            r#"metadata.log_source="okta" status_id=2"#,
            &okta,
            &denied
        ));
        // Query joining or combining with a denied source is filtered out.
        assert!(!query_depends_on_sources(
            r#"metadata.log_source IN ("okta", "restricted_hr") status_id=2"#,
            &okta,
            &denied
        ));
        // Wildcard that overlaps a denied source is filtered out.
        assert!(!query_depends_on_sources(
            r#"metadata.log_source="restricted_*" status_id=2"#,
            &["restricted_other".to_string()],
            &denied
        ));
        // Subsearch with catch-all wildcard under restricted viewer scope fails closed.
        assert!(!query_depends_on_sources(
            r#"metadata.log_source="okta" | join user.name [ search metadata.log_source="*" ]"#,
            &okta,
            &denied
        ));
    }

    #[test]
    fn slug_denied_by_scope_matches_exact_and_ocsf_stem() {
        let denied =
            ScopeSet::from_denied(["okta_ocsf".to_string(), "hr_logs".to_string()].into());
        assert!(slug_denied_by_scope("okta", &denied));
        assert!(slug_denied_by_scope("okta_ocsf", &denied));
        assert!(slug_denied_by_scope("hr_logs", &denied));
        assert!(slug_denied_by_scope("hr_logs_ocsf", &denied));
        assert!(!slug_denied_by_scope("cloudflare", &denied));
    }

    #[test]
    fn slug_validation_rejects_injection_and_empty() {
        assert!(is_valid_source_slug("okta"));
        assert!(is_valid_source_slug("gws_login"));
        assert!(is_valid_source_slug("aws:cloudtrail"));
        assert!(!is_valid_source_slug(""));
        assert!(!is_valid_source_slug("okta; DROP TABLE users"));
        assert!(!is_valid_source_slug("../etc/passwd"));
    }
}
