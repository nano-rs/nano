// SPDX-License-Identifier: AGPL-3.0-or-later

//! HTTP handlers and OpenAPI documentation for `nano/etch` parser change
//! proposals, downstream impact previews, verified query migrations, and
//! atomic parser+query rollbacks.

use std::collections::BTreeSet;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use nanosiem_api_lib::ai_request::prefers_async;
use nanosiem_core::async_jobs::{
    AsyncJobGuard, AsyncJobPermissionCheck, AsyncJobStartResponse, AsyncJobStatus,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_core::db::repository::{DashboardRepository, SavedSearchRepository};
use nanosiem_core::reports::ReportService;
use ocsf_forge::cegis::parse_parser_yaml;
use serde_json::{json, Value};
use utoipa::OpenApi;
use uuid::Uuid;

use super::diff::compute_parser_field_diff;
use crate::handlers::principal_admission::principal_key;
use super::migrator::{
    apply_validated_migrations, generate_and_validate_item_migration, is_pivt_migration_ready,
    item_needs_rollback, raw_sha256_hex, rollback_claimed_proposal_and_items,
    snapshot_live_item_state, validate_rewritten_query_inner,
    verify_parser_matches_promoted_revision, RollbackMode,
};
use super::repo;
use super::scanner::scan_downstream_impact_with_context;
use super::types::{
    ApproveProposalRequest, ApproveProposalResponse, EtchChangeProposal, EtchClassChange,
    EtchFieldDiff, EtchImpactItem, EtchMovedField, EtchTypeChange, EtchValidationReport,
    HuntLeftUnchanged, ListProposalsQuery, ListProposalsResponse, MigrateProposalRequest, MigrateProposalResponse,
    PreviewImpactRequest, PreviewImpactResponse, ProposalDetailResponse, RejectProposalRequest,
    RejectProposalResponse, RollbackProposalRequest, RollbackProposalResponse,
    UpdateImpactItemQueryRequest, UpdateImpactItemQueryResponse,
};
use crate::error::{ApiError, ErrorResponse};
use crate::handlers::parsers_forge::{
    accepted_async_job_response, api_error_to_job_failure, async_job_owner,
    build_forge_audit_event, canonical_forged_parser_name, ensure_parser_name_in_scope,
    forge_promote_inner_with_stores_and_backparse_guarded, map_async_job_error,
    resolve_auto_parsers_dirs, resolve_builtin_parsers_dirs, resolve_existing_parser_yaml_in_dirs,
    resolve_forge_ingest_base_urls_dynamic, resolve_internal_control_token,
    sanitize_safe_path_segment, try_derive_tenant_id, ExpectedForgeRowState,
    ForgePromoteGuardOptions, ForgeRegistryStore, ParsersForgePromoteRequest,
    PgForgeRegistryStore, ServiceLogSourceStore, FORGE_ASYNC_JOB_NAMESPACE, PARSER_FORGE_PROMOTED,
};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Maximum accepted YAML payload size for impact preview requests (2 MiB; NAN-6205).
const MAX_PREVIEW_YAML_BYTES: usize = 2 * 1024 * 1024;
/// Maximum extra samples accepted in a preview request.
const MAX_PREVIEW_SAMPLES: usize = 64;
/// Maximum impact items returned in a single preview response (`P1-2`).
pub(crate) const MAX_PREVIEW_ITEMS: usize = 500;
/// Maximum byte length accepted for a manually edited `proposed_query` (`P3`, 32 KiB).
pub(crate) const MAX_PROPOSED_QUERY_BYTES: usize = 32 * 1024;
/// Maximum byte length accepted for an operator reject/rollback `reason` (`P3`, 2 KiB).
pub(crate) const MAX_REASON_BYTES: usize = 2 * 1024;
/// Maximum number of entries in `proposed_required_fields` (`P3`).
const MAX_PROPOSED_REQUIRED_FIELDS: usize = 128;

fn ensure_proposal_view_permission(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.has_permission(permissions::PARSERS_VIEW)
        || auth.has_permission(permissions::SETTINGS_VIEW)
        || auth.has_permission(permissions::SETTINGS_SYSTEM)
    {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "Missing required permission: parsers:view or settings:view".to_string(),
        ))
    }
}

fn ensure_proposal_in_scope(
    proposal: &EtchChangeProposal,
    auth: &AuthContext,
) -> Result<(), ApiError> {
    let scope = auth.effective_viewer_scope();
    ensure_parser_name_in_scope(&proposal.parser_name, &scope)?;
    if !proposal.source_type.trim().is_empty()
        && !proposal
            .source_type
            .eq_ignore_ascii_case(&proposal.parser_name)
    {
        ensure_parser_name_in_scope(&proposal.source_type, &scope)?;
    }
    Ok(())
}

/// Build the normalized denied source/parser terms for SQL pre-filtering (`P3`).
fn denied_source_terms_for_scope(scope: &nanosiem_core::auth::ScopeSet) -> Vec<String> {
    let mut terms = BTreeSet::new();
    for raw in scope.deny_set() {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        let stem = norm.strip_suffix("_ocsf").unwrap_or(&norm);
        if !stem.is_empty() {
            terms.insert(stem.to_string());
            terms.insert(format!("{stem}_ocsf"));
        }
        terms.insert(norm);
    }
    terms.into_iter().collect()
}

/// Validate `reason` byte length bound (`<= 2 KiB`, `P3`).
pub(crate) fn validate_reason_length(reason: Option<&str>) -> Result<(), ApiError> {
    if let Some(r) = reason {
        if r.len() > MAX_REASON_BYTES {
            return Err(ApiError::BadRequest(format!(
                "reason exceeds maximum allowed size of {MAX_REASON_BYTES} bytes"
            )));
        }
    }
    Ok(())
}

/// Validate `proposed_query` and optional `proposed_required_fields` bounds (`P3`).
pub(crate) fn validate_proposed_query_bounds(
    proposed_query: &str,
    proposed_required_fields: Option<&[String]>,
) -> Result<(), ApiError> {
    if proposed_query.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "proposed_query must not be empty".to_string(),
        ));
    }
    if proposed_query.len() > MAX_PROPOSED_QUERY_BYTES {
        return Err(ApiError::BadRequest(format!(
            "proposed_query exceeds maximum allowed size of {MAX_PROPOSED_QUERY_BYTES} bytes"
        )));
    }
    if let Some(fields) = proposed_required_fields {
        if fields.len() > MAX_PROPOSED_REQUIRED_FIELDS {
            return Err(ApiError::BadRequest(format!(
                "proposed_required_fields exceeds maximum allowed count of {MAX_PROPOSED_REQUIRED_FIELDS}"
            )));
        }
        for f in fields {
            if f.len() > 256 {
                return Err(ApiError::BadRequest(
                    "each entry in proposed_required_fields must be at most 256 bytes".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Pure per-surface mutation authorization check (`P1-1`), ensuring `parsers:edit`
/// alone can NEVER edit, migrate, or roll back detection rules, hunts, dashboards,
/// saved searches, or reports belonging to other surfaces/owners.
pub(crate) fn check_surface_mutation_permission(
    auth: &AuthContext,
    object_type: &str,
    owner_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if object_type == "hunt" {
        crate::handlers::repository_target_authz::ensure_may_write_hunts(auth)?;
    }
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        return match object_type {
            "detection_rule" | "hunt" | "dashboard" | "dashboard_panel" | "saved_search"
            | "report" => Ok(()),
            other => Err(ApiError::Forbidden(format!(
                "Unsupported impact surface `{other}`"
            ))),
        };
    }

    match object_type {
        "detection_rule" => {
            if auth.has_permission(permissions::DETECTIONS_EDIT) {
                Ok(())
            } else {
                Err(ApiError::Forbidden(
                    "Missing required permission: detections:edit (or settings:system) to modify detection rules"
                        .to_string(),
                ))
            }
        }
        "hunt" => {
            if auth.has_permission(permissions::HUNTS_MANAGE) {
                Ok(())
            } else {
                Err(ApiError::Forbidden(
                    "Missing required permission: hunts:manage (or settings:system) to modify hunts"
                        .to_string(),
                ))
            }
        }
        "dashboard" | "dashboard_panel" => {
            if auth.has_permission(permissions::DASHBOARDS_EDIT)
                && owner_id == Some(auth.user_id())
            {
                Ok(())
            } else if !auth.has_permission(permissions::DASHBOARDS_EDIT) {
                Err(ApiError::Forbidden(
                    "Missing required permission: dashboards:edit (or settings:system) to modify dashboards"
                        .to_string(),
                ))
            } else {
                Err(ApiError::Forbidden(
                    "Missing required permission: settings:system or dashboard ownership to modify another user's dashboard"
                        .to_string(),
                ))
            }
        }
        "saved_search" => {
            if auth.has_permission(permissions::SEARCH_SAVE) && owner_id == Some(auth.user_id()) {
                Ok(())
            } else if !auth.has_permission(permissions::SEARCH_SAVE) {
                Err(ApiError::Forbidden(
                    "Missing required permission: search:save (or settings:system) to modify saved searches"
                        .to_string(),
                ))
            } else {
                Err(ApiError::Forbidden(
                    "Missing required permission: settings:system or saved search ownership to modify another user's saved search"
                        .to_string(),
                ))
            }
        }
        "report" => {
            if auth.has_permission(permissions::SEARCH_EXECUTE)
                && owner_id == Some(auth.user_id())
            {
                Ok(())
            } else if !auth.has_permission(permissions::SEARCH_EXECUTE) {
                Err(ApiError::Forbidden(
                    "Missing required permission: search:execute (or settings:system) to modify reports"
                        .to_string(),
                ))
            } else {
                Err(ApiError::Forbidden(
                    "Missing required permission: settings:system or report ownership to modify another user's report"
                        .to_string(),
                ))
            }
        }
        other => Err(ApiError::Forbidden(format!(
            "Missing required permission to modify surface `{other}`"
        ))),
    }
}

/// Why a hunt was left alone, for the item row and the response.
pub(crate) const HUNT_NEEDS_FULL_SOURCE_ACCESS: &str =
    "This hunt still uses the old fields. Someone with access to every log source needs to update it.";

/// The same after a rollback: the parser is back on the old fields.
pub(crate) const HUNT_ROLLBACK_NEEDS_FULL_SOURCE_ACCESS: &str =
    "This hunt still uses the new fields. Someone with access to every log source needs to run the rollback again.";

/// NAN-6318: a parser editor whose roles hide some log sources may change the
/// parser but not a hunt, so the hunts it breaks are skipped and reported
/// instead of blocking the change. Only the source restriction is skipped:
/// a caller without `hunts:manage` is refused as before.
pub(crate) fn leaves_hunt_unchanged(auth: &AuthContext, item: &EtchImpactItem) -> bool {
    item.object_type == "hunt"
        && item.impact_severity == "breaking"
        && crate::handlers::repository_target_authz::is_source_restricted(auth)
        && (auth.has_permission(permissions::SETTINGS_SYSTEM) || auth.has_permission(permissions::HUNTS_MANAGE))
}

/// The skipped hunts among `items`, once each.
pub(crate) fn hunts_left_unchanged(auth: &AuthContext, items: &[EtchImpactItem]) -> Vec<HuntLeftUnchanged> {
    let mut hunts: Vec<HuntLeftUnchanged> = Vec::new();
    for item in items.iter().filter(|i| leaves_hunt_unchanged(auth, i)) {
        // On its original query (rolled back) or already rewritten: nothing left to do.
        if matches!(item.apply_status.as_str(), "applied" | "rolled_back")
            || hunts.iter().any(|h| h.hunt_id == item.object_id)
        {
            continue;
        }
        hunts.push(HuntLeftUnchanged {
            hunt_id: item.object_id,
            name: item.object_name.clone(),
            reason: if item.apply_status == "rollback_failed" {
                HUNT_ROLLBACK_NEEDS_FULL_SOURCE_ACCESS
            } else {
                HUNT_NEEDS_FULL_SOURCE_ACCESS
            }
            .to_string(),
        });
    }
    hunts
}

/// Breaking items that stop a promotion because their rewrite has not passed.
pub(crate) fn unvalidated_breaking_items(auth: &AuthContext, items: &[EtchImpactItem]) -> Vec<Uuid> {
    items
        .iter()
        .filter(|i| i.impact_severity == "breaking" && i.validation_status != "passed")
        .filter(|i| !leaves_hunt_unchanged(auth, i))
        .map(|i| i.id)
        .collect()
}

/// Pure saved-search mutation authorization check enforcing NAN-2145 / NAN-6425
/// API-key isolation (an API key without `settings:system` may mutate only saved
/// searches it created, never its human owner's UI searches or sibling keys' searches).
pub(crate) fn check_saved_search_mutation_permission(
    auth: &AuthContext,
    user_id: Option<Uuid>,
    created_by_api_key_id: Option<Uuid>,
) -> Result<(), ApiError> {
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        return Ok(());
    }
    if !auth.has_permission(permissions::SEARCH_SAVE) {
        return Err(ApiError::Forbidden(
            "Missing required permission: search:save (or settings:system) to modify saved searches"
                .to_string(),
        ));
    }
    let principal = nanosiem_core::db::repository::SavedSearchPrincipal::from_parts(
        auth.claims.sub,
        auth.is_api_key,
        auth.api_key_id,
    );
    if principal.owns_row(user_id, created_by_api_key_id) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "Missing required permission: settings:system or saved search ownership to modify another user's saved search"
                .to_string(),
        ))
    }
}

/// Enforce per-surface mutation authorization against live DB ownership (`P1-1`).
async fn ensure_item_mutation_permission(
    state: &AppState,
    auth: &AuthContext,
    item: &EtchImpactItem,
) -> Result<(), ApiError> {
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        return check_surface_mutation_permission(auth, &item.object_type, item.owner_id);
    }

    if item.object_type == "saved_search" {
        let repo = SavedSearchRepository::new(state.pool.clone());
        return match repo.find_by_id(item.object_id).await {
            Ok(s) => {
                check_saved_search_mutation_permission(auth, s.user_id, s.created_by_api_key_id)
            }
            Err(_) if auth.is_api_key || auth.api_key_id.is_some() => {
                // Fail closed: proposal snapshot lacks `created_by_api_key_id`, so an API
                // key must never pass ownership via fallback `item.owner_id`.
                check_saved_search_mutation_permission(auth, None, None)
            }
            Err(_) => check_saved_search_mutation_permission(auth, item.owner_id, None),
        };
    }

    // Resolve live owner_id from DB for owner-scoped surfaces so transferred
    // ownership cannot be bypassed with a stale proposal snapshot.
    let live_owner = match item.object_type.as_str() {
        "dashboard" | "dashboard_panel" => {
            let repo = DashboardRepository::new(state.pool.clone());
            match repo.find_by_id(item.object_id).await {
                Ok(d) => d.owner_id,
                Err(_) => item.owner_id,
            }
        }
        "report" => {
            let svc = ReportService::with_node_id(
                state.pool.clone(),
                state.event_search_service().clone(),
                state.node_id.clone(),
            );
            match svc.get_definition(item.object_id).await {
                Ok(r) => Some(r.owner_id),
                Err(_) => item.owner_id,
            }
        }
        _ => item.owner_id,
    };

    check_surface_mutation_permission(auth, &item.object_type, live_owner)
}

/// Pure coarse-grained surface view permission check (`P1-2`).
pub(crate) fn caller_has_surface_view_permission(auth: &AuthContext, object_type: &str) -> bool {
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        return true;
    }
    match object_type {
        "detection_rule" => auth.has_permission(permissions::DETECTIONS_VIEW),
        "hunt" => auth.has_permission(permissions::HUNTS_VIEW),
        "dashboard" | "dashboard_panel" => auth.has_permission(permissions::DASHBOARDS_VIEW),
        "saved_search" => auth.has_permission(permissions::SEARCH_VIEW),
        "report" => auth.has_permission(permissions::SEARCH_VIEW),
        _ => false,
    }
}

/// Redact private/unauthorized item fields while preserving count, surface type,
/// severity, and validation/apply status (`P1-2`).
pub(crate) fn redact_impact_item(item: &mut EtchImpactItem) {
    item.object_name = "[redacted]".to_string();
    item.original_query = "[redacted]".to_string();
    item.proposed_query = None;
    item.rewrite_rationale = None;
    item.validation_report = None;
    item.apply_error = None;
    item.owner_id = None;
}

/// Filter/redact impact items per caller surface view permissions AND object-level
/// visibility (private dashboards, private saved searches, owner-scoped reports)
/// so `parsers:view` / `settings:view` can never read private queries (`P1-2`).
async fn redact_impact_items_for_viewer(
    state: &AppState,
    auth: &AuthContext,
    mut items: Vec<EtchImpactItem>,
) -> Vec<EtchImpactItem> {
    // NAN-6308: a tenant-scoped caller, administrator or not, sees only its own
    // tenant's rules. Fail closed when they cannot be loaded.
    let visible_rules = auth
        .rule_read_scope()
        .visible_rule_ids(&state.pool)
        .await
        .unwrap_or_else(|error| {
            tracing::error!(%error, "visible rule lookup failed; redacting rule impact items");
            Some(Vec::new())
        });
    if let Some(visible) = &visible_rules {
        for item in &mut items {
            if item.object_type == "detection_rule" && !visible.contains(&item.object_id) {
                redact_impact_item(item);
            }
        }
    }
    if auth.has_permission(permissions::SETTINGS_SYSTEM) {
        return items;
    }

    let dash_repo = DashboardRepository::new(state.pool.clone());
    let saved_repo = SavedSearchRepository::new(state.pool.clone());
    let readable_accounts = auth
        .readable_accounts(&state.pool)
        .await
        .unwrap_or_else(|error| {
            tracing::error!(%error, "readable accounts lookup failed; redacting saved search impact items");
            Some(Vec::new())
        });
    let report_svc = ReportService::with_node_id(
        state.pool.clone(),
        state.event_search_service().clone(),
        state.node_id.clone(),
    );

    for item in &mut items {
        if !caller_has_surface_view_permission(auth, &item.object_type) {
            redact_impact_item(item);
            continue;
        }
        let visible = match item.object_type.as_str() {
            "detection_rule" | "hunt" => true,
            "dashboard" | "dashboard_panel" => match dash_repo.find_by_id(item.object_id).await {
                Ok(dash) => dash_repo
                    .check_user_access(&dash, auth.user_id())
                    .await
                    .unwrap_or(false),
                Err(_) => false,
            },
            "saved_search" => {
                let principal = nanosiem_core::db::repository::SavedSearchPrincipal::from_parts(
                    auth.claims.sub,
                    auth.is_api_key,
                    auth.api_key_id,
                );
                match saved_repo.find_by_id_for_principal(item.object_id, principal).await {
                    Ok(ss) => readable_accounts.as_ref().is_none_or(|accounts| {
                        ss.is_owner || ss.user_id.is_some_and(|owner| accounts.contains(&owner))
                    }),
                    Err(_) => false,
                }
            }
            "report" => match report_svc.get_definition(item.object_id).await {
                Ok(def) => def.owner_id == auth.user_id(),
                Err(_) => item.owner_id == Some(auth.user_id()),
            },
            _ => false,
        };
        if !visible {
            redact_impact_item(item);
        }
    }

    items
}

/// List `nano/etch` parser change proposals for the caller's tenant.
///
/// GET /api/parsers/forge/proposals
#[utoipa::path(
    get,
    path = "/api/parsers/forge/proposals",
    tag = "parsers_forge",
    params(ListProposalsQuery),
    responses(
        (status = 200, description = "Paginated parser change proposals", body = ListProposalsResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 500, description = "Internal error", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_etch_proposals(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListProposalsQuery>,
) -> Result<Json<ListProposalsResponse>, ApiError> {
    ensure_proposal_view_permission(&auth)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let scope = auth.effective_viewer_scope();

    let status_filter = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let parser_filter = query
        .parser_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(parser_name) = parser_filter {
        ensure_parser_name_in_scope(parser_name, &scope)?;
    }

    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    if !scope.is_restricted() {
        let (proposals, total, pending_review_count) = repo::list_proposals(
            &state.pool,
            &tenant_id,
            status_filter,
            parser_filter,
            limit,
            offset,
        )
        .await?;
        return Ok(Json(ListProposalsResponse {
            proposals,
            total,
            pending_review_count,
        }));
    }

    // P3: For source-restricted viewers, filter denied sources in SQL BEFORE
    // LIMIT/OFFSET and COUNT so pagination and badge counts are never skewed
    // and denied sources are never leaked.
    let denied_terms = denied_source_terms_for_scope(&scope);
    let (proposals, total, pending_review_count) = repo::list_proposals_excluding_sources(
        &state.pool,
        &tenant_id,
        status_filter,
        parser_filter,
        &denied_terms,
        limit,
        offset,
    )
    .await?;
    let proposals: Vec<EtchChangeProposal> = proposals
        .into_iter()
        .filter(|p| ensure_proposal_in_scope(p, &auth).is_ok())
        .collect();

    Ok(Json(ListProposalsResponse {
        proposals,
        total,
        pending_review_count,
    }))
}

/// Get a single `nano/etch` parser change proposal and its downstream impact items.
///
/// GET /api/parsers/forge/proposals/{id}
#[utoipa::path(
    get,
    path = "/api/parsers/forge/proposals/{id}",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID")
    ),
    responses(
        (status = 200, description = "Proposal detail with impacted items", body = ProposalDetailResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal not found", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_etch_proposal(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<ProposalDetailResponse>, ApiError> {
    ensure_proposal_view_permission(&auth)?;
    let tenant_id = try_derive_tenant_id(&auth)?;

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;

    ensure_proposal_in_scope(&proposal, &auth)?;
    // P1-2: Redact queries/names on surfaces or private objects the caller cannot view.
    let items = redact_impact_items_for_viewer(&state, &auth, items).await;
    Ok(Json(ProposalDetailResponse { proposal, items }))
}

/// Preview the field diff and downstream query impact of a candidate `parser.yaml`
/// without persisting a proposal or modifying any live parser/query.
///
/// POST /api/parsers/forge/proposals/preview
#[utoipa::path(
    post,
    path = "/api/parsers/forge/proposals/preview",
    tag = "parsers_forge",
    request_body = PreviewImpactRequest,
    responses(
        (status = 200, description = "Computed field diff and downstream impact items", body = PreviewImpactResponse),
        (status = 400, description = "Invalid parser YAML or name", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 503, description = "The parser could not be checked now; try again", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn preview_etch_proposal_impact(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(req): Json<PreviewImpactRequest>,
) -> Result<Json<PreviewImpactResponse>, ApiError> {
    // P1-2: Preview executes VRL + cross-surface query scanning and must require
    // `parsers:edit` (never view-only `parsers:view`).
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let scope = auth.effective_viewer_scope();

    let raw_safe_name = sanitize_safe_path_segment(&req.parser_name).ok_or_else(|| {
        ApiError::BadRequest(format!("invalid parser_name `{}`", req.parser_name))
    })?;
    let safe_name = canonical_forged_parser_name(&raw_safe_name).ok_or_else(|| {
        ApiError::BadRequest(format!("invalid canonical parser_name `{}`", req.parser_name))
    })?;
    ensure_parser_name_in_scope(&safe_name, &scope)?;

    if req.candidate_yaml.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "candidate_yaml must not be empty".to_string(),
        ));
    }
    if req.candidate_yaml.len() > MAX_PREVIEW_YAML_BYTES {
        return Err(ApiError::PayloadTooLarge(format!(
            "candidate_yaml exceeds maximum allowed size of {MAX_PREVIEW_YAML_BYTES} bytes"
        )));
    }
    if req.samples.len() > MAX_PREVIEW_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "too many samples ({}); maximum allowed is {MAX_PREVIEW_SAMPLES}",
            req.samples.len()
        )));
    }

    let source_type = req
        .source_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| {
            parse_parser_yaml(&req.candidate_yaml)
                .ok()
                .and_then(|p| p.source_type)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| {
            safe_name
                .strip_suffix("_ocsf")
                .unwrap_or(&safe_name)
                .to_string()
        });
    ensure_parser_name_in_scope(&source_type, &scope)?;

    // Resolve prior YAML (and any persisted `source_hint`) from Postgres forged_parsers
    // first, then auto/built-in dirs.
    let store = PgForgeRegistryStore::new(&state.pool);
    let existing_record = store.get_parser(&tenant_id, &safe_name).await?;
    let existing_source_hint = existing_record
        .as_ref()
        .and_then(|r| r.source_hint.clone());
    let prior_yaml = match existing_record {
        Some(existing) if !existing.yaml_body.trim().is_empty() => Some(existing.yaml_body),
        _ => resolve_existing_parser_yaml_in_dirs(
            &safe_name,
            &tenant_id,
            &resolve_auto_parsers_dirs(),
            &resolve_builtin_parsers_dirs(),
        ),
    };

    let (field_diff, _outputs) =
        compute_parser_field_diff(&principal_key(&auth), prior_yaml.as_deref(), &req.candidate_yaml, &req.samples)
            .await?;
    let drafts = scan_downstream_impact_with_context(
        &state,
        &tenant_id,
        Some(&safe_name),
        &source_type,
        existing_source_hint.as_deref(),
        &field_diff,
    )
    .await?;

    let mut items: Vec<EtchImpactItem> = drafts
        .into_iter()
        .map(|d| d.into_preview_item(Uuid::nil(), &tenant_id))
        .collect();
    let breaking_count = items
        .iter()
        .filter(|i| i.impact_severity == "breaking")
        .count();
    let beneficial_count = items
        .iter()
        .filter(|i| i.impact_severity == "beneficial")
        .count();

    // P1-2: Bound response size and redact queries/names the caller is not permitted to view.
    items.truncate(MAX_PREVIEW_ITEMS);
    let items = redact_impact_items_for_viewer(&state, &auth, items).await;

    Ok(Json(PreviewImpactResponse {
        field_diff,
        items,
        breaking_count,
        beneficial_count,
    }))
}

/// Generate and run 4-gate validation on query migrations for a pending proposal
/// (either for all breaking items or one targeted `item_id`).
///
/// POST /api/parsers/forge/proposals/{id}/migrate
#[utoipa::path(
    post,
    path = "/api/parsers/forge/proposals/{id}/migrate",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID"),
        ("Prefer" = Option<String>, Header, description = "respond-async returns 202 + job_id to poll at /api/parsers/forge/jobs/{job_id}; omitted preserves the synchronous response")
    ),
    request_body = MigrateProposalRequest,
    responses(
        (status = 200, description = "Updated proposal and validated impact items. Hunts a source-restricted caller may not change are skipped and listed in hunts_left_unchanged", body = MigrateProposalResponse),
        (status = 202, description = "Prefer: respond-async accepted; poll GET /api/parsers/forge/jobs/{job_id}", body = AsyncJobStartResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal or item not found", body = ErrorResponse),
        (status = 409, description = "Proposal is not in pending_review state", body = ErrorResponse),
        (status = 429, description = "Too many concurrent forge jobs in flight for this tenant", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn migrate_etch_proposal(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    body: Option<Json<MigrateProposalRequest>>,
) -> Result<Response, ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;
    ensure_proposal_in_scope(&proposal, &auth)?;

    // P1-3: Only `pending_review` proposals may be migrated via the human endpoint;
    // never race with background `auto_migrating` or `promoting` transitions.
    if proposal.status != "pending_review" {
        return Err(ApiError::Conflict(format!(
            "proposal {id} is in status `{}` and cannot be migrated",
            proposal.status
        )));
    }

    if let Some(target_id) = req.item_id {
        let Some(target) = items.iter().find(|i| i.id == target_id) else {
            return Err(ApiError::NotFound(format!(
                "impact item {target_id} not found on proposal {id}"
            )));
        };
        // P1-1: Verify caller has permission on the targeted surface before generating rewrites.
        ensure_item_mutation_permission(&state, &auth, target).await?;
    } else {
        // P1-1: Verify caller has permission for every breaking item that will be migrated.
        for item in items
            .iter()
            .filter(|i| i.impact_severity == "breaking" && !leaves_hunt_unchanged(&auth, i))
        {
            ensure_item_mutation_permission(&state, &auth, item).await?;
        }
    }

    if prefers_async(&headers) {
        let owner = async_job_owner(&auth)?;
        let target_count = match req.item_id {
            Some(_) => 1usize,
            None => items
                .iter()
                .filter(|i| i.impact_severity == "breaking")
                .count(),
        };
        let initial_progress = if target_count > 0 {
            format!("Preparing query migration for {target_count} impacted item(s)...")
        } else {
            "Validating proposal impact items...".to_string()
        };
        let mut required_sources = vec![proposal.parser_name.clone()];
        if !proposal.source_type.trim().is_empty()
            && proposal.source_type != proposal.parser_name
        {
            required_sources.push(proposal.source_type.clone());
        }
        let (record, permit) = state
            .async_jobs
            .try_create_job(
                FORGE_ASYNC_JOB_NAMESPACE,
                "proposal_migrate",
                owner,
                AsyncJobPermissionCheck::AllOf(vec![permissions::PARSERS_EDIT.to_string()]),
                required_sources,
                Some(initial_progress.clone()),
            )
            .await
            .map_err(map_async_job_error)?;
        let response = accepted_async_job_response(&record);
        let job_id = record.job_id.clone();
        let guard = AsyncJobGuard::new(
            std::sync::Arc::clone(&state.async_jobs),
            FORGE_ASYNC_JOB_NAMESPACE,
            job_id.clone(),
            permit,
        );
        tokio::spawn(async move {
            guard.set_running(Some(initial_progress)).await;
            let progress_ctx = (std::sync::Arc::clone(&state.async_jobs), job_id);
            match execute_etch_proposal_migration(
                &state,
                &auth,
                &client,
                &tenant_id,
                proposal,
                items,
                req,
                Some(progress_ctx),
            )
            .await
            {
                Ok(resp) => match serde_json::to_value(&resp) {
                    Ok(val) => {
                        guard
                            .complete(
                                StatusCode::OK.as_u16(),
                                val,
                                Some("Migration validation complete".to_string()),
                            )
                            .await;
                    }
                    Err(err) => {
                        guard
                            .fail(
                                StatusCode::INTERNAL_SERVER_ERROR.as_u16(),
                                format!("failed serializing migration result: {err}"),
                            )
                            .await;
                    }
                },
                Err(err) => {
                    let (code, msg) = api_error_to_job_failure(&err);
                    guard.fail(code, msg).await;
                }
            }
        });
        return Ok(response);
    }

    let resp = execute_etch_proposal_migration(
        &state,
        &auth,
        &client,
        &tenant_id,
        proposal,
        items,
        req,
        None,
    )
    .await?;
    Ok(Json(resp).into_response())
}

#[allow(clippy::too_many_arguments)]
async fn execute_etch_proposal_migration(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    tenant_id: &str,
    proposal: EtchChangeProposal,
    items: Vec<EtchImpactItem>,
    req: MigrateProposalRequest,
    async_progress: Option<(std::sync::Arc<nanosiem_core::async_jobs::AsyncJobStore>, String)>,
) -> Result<MigrateProposalResponse, ApiError> {
    let scope = auth.effective_viewer_scope();
    let allow_pivt = req.use_pivt.unwrap_or(true) && is_pivt_migration_ready(state).await.0;

    // Extract candidate VRL outputs for sanitized schema context (keys + types only).
    let candidate_outputs = compute_parser_field_diff(
        &principal_key(auth),
        proposal.prior_yaml.as_deref(),
        &proposal.candidate_yaml,
        &[],
    )
    .await
    .map(|(_, outputs)| outputs)
    .unwrap_or_default();

    let total_targets = match req.item_id {
        Some(_) => 1usize,
        None => items
            .iter()
            .filter(|i| i.impact_severity == "breaking")
            .count(),
    };
    let mut migrated_index = 0usize;
    let mut refreshed_items = Vec::with_capacity(items.len());
    for item in &items {
        let should_migrate = match req.item_id {
            Some(target_id) => item.id == target_id,
            None => item.impact_severity == "breaking" && !leaves_hunt_unchanged(auth, item),
        };
        if !should_migrate {
            refreshed_items.push(item.clone());
            continue;
        }
        migrated_index += 1;
        if let Some((ref store, ref job_id)) = async_progress {
            store
                .update_progress(
                    FORGE_ASYNC_JOB_NAMESPACE,
                    job_id,
                    AsyncJobStatus::Running,
                    Some(format!(
                        "Migrating impacted query {migrated_index}/{total_targets}..."
                    )),
                )
                .await;
        }

        // R2-P1-3: When an item is currently `modified_since`, re-snapshot
        // `original_query` / `original_meta_json` from the live artifact before
        // generating a fresh migration and atomically reset `apply_status = 'pending'`.
        let (working_item, refreshed_snapshot) = if item.apply_status == "modified_since" {
            let (live_query, live_meta) = snapshot_live_item_state(state, item).await?;
            let mut next = item.clone();
            next.original_query = live_query;
            next.original_meta_json = live_meta;
            (next, true)
        } else {
            (item.clone(), false)
        };

        let outcome = generate_and_validate_item_migration(
            state,
            tenant_id,
            &scope,
            &working_item,
            &proposal.field_diff,
            &candidate_outputs,
            allow_pivt,
        )
        .await?;

        let refreshed_orig = if refreshed_snapshot {
            Some((
                working_item.original_query.as_str(),
                working_item.original_meta_json.as_ref(),
            ))
        } else {
            None
        };
        let updated_item = repo::update_impact_item_migration_with_snapshot(
            &state.pool,
            tenant_id,
            proposal.id,
            item.id,
            &["pending_review"],
            refreshed_orig,
            outcome.proposed_query.as_deref(),
            outcome.proposed_meta_json.as_ref(),
            outcome.rewrite_source.as_deref(),
            outcome.rewrite_rationale.as_deref(),
            &outcome.validation_status,
            Some(&outcome.validation_report),
        )
        .await?;
        refreshed_items.push(updated_item);
    }

    let left = hunts_left_unchanged(auth, &refreshed_items);
    let breaking_total = refreshed_items
        .iter()
        .filter(|i| i.impact_severity == "breaking" && !leaves_hunt_unchanged(auth, i))
        .count();
    let breaking_passed = refreshed_items
        .iter()
        .filter(|i| i.impact_severity == "breaking" && !leaves_hunt_unchanged(auth, i))
        .filter(|i| i.validation_status == "passed")
        .count();
    let all_breaking_validated = breaking_passed == breaking_total;

    let mut summary = if all_breaking_validated {
        format!(
            "All {breaking_total} breaking downstream item(s) passed 4-gate validation and are ready to promote."
        )
    } else {
        format!(
            "{breaking_passed}/{breaking_total} breaking downstream item(s) passed validation; {} still need review or manual editing.",
            breaking_total.saturating_sub(breaking_passed)
        )
    };

    if !left.is_empty() {
        summary.push_str(&format!(
            " {} hunt(s) were left out and need someone with access to every log source.",
            left.len()
        ));
    }

    // P1-3: Never overwrite `status`; only update `pivt_summary` while row is STILL `pending_review`.
    let updated_proposal = repo::update_proposal_summary_if_pending(
        &state.pool,
        tenant_id,
        proposal.id,
        &summary,
    )
    .await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, "etch_proposal_migrated")
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "etch_proposal",
                Some(proposal.id),
                Some(proposal.parser_name.clone()),
            )
            .client_context(client)
            .details(json!({
                "item_id": req.item_id,
                "use_pivt": allow_pivt,
                "breaking_total": breaking_total,
                "breaking_passed": breaking_passed,
                "all_breaking_validated": all_breaking_validated,
            }))
            .build(),
    );

    let visible_items = redact_impact_items_for_viewer(state, auth, refreshed_items).await;
    Ok(MigrateProposalResponse {
        proposal: updated_proposal,
        hunts_left_unchanged: hunts_left_unchanged(auth, &visible_items),
        items: visible_items,
        all_breaking_validated,
    })
}

/// Manually edit and immediately re-validate an impact item's proposed query.
///
/// PUT /api/parsers/forge/proposals/{id}/items/{item_id}
#[utoipa::path(
    put,
    path = "/api/parsers/forge/proposals/{id}/items/{item_id}",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID"),
        ("item_id" = Uuid, Path, description = "Impact item UUID")
    ),
    request_body = UpdateImpactItemQueryRequest,
    responses(
        (status = 200, description = "Updated and re-validated impact item", body = UpdateImpactItemQueryResponse),
        (status = 400, description = "Empty or oversized query", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal or item not found", body = ErrorResponse),
        (status = 409, description = "Proposal is not in pending_review state", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_etch_impact_item(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((id, item_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateImpactItemQueryRequest>,
) -> Result<Json<UpdateImpactItemQueryResponse>, ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let scope = auth.effective_viewer_scope();

    // P3: Enforce query length (<= 32 KiB) and required_fields bounds.
    validate_proposed_query_bounds(&req.proposed_query, req.proposed_required_fields.as_deref())?;
    let trimmed_query = req.proposed_query.trim();

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;
    ensure_proposal_in_scope(&proposal, &auth)?;

    if proposal.status != "pending_review" {
        return Err(ApiError::Conflict(format!(
            "proposal {id} is in status `{}` and its impact items cannot be edited",
            proposal.status
        )));
    }

    let item = items
        .iter()
        .find(|i| i.id == item_id)
        .ok_or_else(|| ApiError::NotFound(format!("impact item {item_id} not found")))?;

    // P1-1: Confused-deputy defense — verify caller has edit permission for THIS
    // item's surface & owner (never allow `parsers:edit` alone to rewrite alerting
    // rules, hunts, dashboards, saved searches, or reports).
    ensure_item_mutation_permission(&state, &auth, item).await?;

    // R2-P1-3: When an item is currently `modified_since`, re-snapshot
    // `original_query` / `original_meta_json` from the live artifact and reset
    // `apply_status = 'pending'` so the operator can cleanly resolve conflicts
    // and retry approve.
    let (effective_original_query, effective_original_meta, refreshed_snapshot) =
        if item.apply_status == "modified_since" {
            let (live_query, live_meta) = snapshot_live_item_state(&state, item).await?;
            (live_query, live_meta, true)
        } else {
            (
                item.original_query.clone(),
                item.original_meta_json.clone(),
                false,
            )
        };

    let is_realtime = item.object_type == "detection_rule"
        && effective_original_meta
            .as_ref()
            .and_then(|m| m.get("detection_mode"))
            .and_then(Value::as_str)
            .is_some_and(|m| m.eq_ignore_ascii_case("real-time"));
    let is_req_fields_only = item.object_type == "hunt"
        && (item.sub_object_id == "required_fields"
            || effective_original_meta
                .as_ref()
                .and_then(|m| m.get("kind"))
                .and_then(Value::as_str)
                == Some("hunt_required_fields"));

    let report = validate_rewritten_query_inner(
        &state,
        &tenant_id,
        &scope,
        &item.object_type,
        &effective_original_query,
        trimmed_query,
        req.proposed_required_fields.as_deref(),
        &proposal.field_diff,
        is_realtime,
        is_req_fields_only,
    )
    .await;

    let proposed_meta = req.proposed_required_fields.as_ref().map(|fields| {
        json!({
            "kind": effective_original_meta.as_ref().and_then(|m| m.get("kind")).and_then(Value::as_str).unwrap_or("pivot"),
            "required_fields": fields,
        })
    });
    let validation_status = if report.is_passed() {
        "passed"
    } else {
        "failed"
    };

    let refreshed_orig = if refreshed_snapshot {
        Some((
            effective_original_query.as_str(),
            effective_original_meta.as_ref(),
        ))
    } else {
        None
    };
    let updated = repo::update_impact_item_migration_with_snapshot(
        &state.pool,
        &tenant_id,
        proposal.id,
        item.id,
        &["pending_review"],
        refreshed_orig,
        Some(trimmed_query),
        proposed_meta.as_ref(),
        Some("manual"),
        Some("Edited and re-validated manually by operator."),
        validation_status,
        Some(&report),
    )
    .await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, "etch_impact_item_updated")
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(&item.object_type, Some(item.object_id), Some(item.object_name.clone()))
            .client_context(&client)
            .details(json!({
                "proposal_id": proposal.id,
                "item_id": item.id,
                "validation_status": validation_status,
            }))
            .build(),
    );

    Ok(Json(UpdateImpactItemQueryResponse { item: updated }))
}

/// Approve and promote a pending parser change proposal, optionally applying
/// all validated downstream query migrations atomically.
///
/// Refuses with `422 Unprocessable Entity` if any breaking impact item has not
/// passed validation unless `force_promote_without_migrations == true`.
///
/// POST /api/parsers/forge/proposals/{id}/approve
#[utoipa::path(
    post,
    path = "/api/parsers/forge/proposals/{id}/approve",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID")
    ),
    request_body = ApproveProposalRequest,
    responses(
        (status = 200, description = "Proposal promoted and validated migrations applied. Hunts a source-restricted caller may not change are skipped and listed in hunts_left_unchanged", body = ApproveProposalResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal not found", body = ErrorResponse),
        (status = 409, description = "Proposal is not pending review", body = ErrorResponse),
        (status = 422, description = "Unvalidated breaking items or parser 5-gate failure", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn approve_etch_proposal(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
    body: Option<Json<ApproveProposalRequest>>,
) -> Result<Json<ApproveProposalResponse>, ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;
    ensure_proposal_in_scope(&proposal, &auth)?;

    if proposal.status != "pending_review" {
        return Err(ApiError::Conflict(format!(
            "proposal {id} is in status `{}` and cannot be approved",
            proposal.status
        )));
    }

    let force = req.force_promote_without_migrations.unwrap_or(false);
    let apply_migrations = req.apply_migrations.unwrap_or(!force);

    let unvalidated_breaking = unvalidated_breaking_items(&auth, &items);
    if !unvalidated_breaking.is_empty() && !force {
        return Err(ApiError::UnprocessableWithDetails {
            code: "UNVALIDATED_BREAKING_ITEMS",
            message: format!(
                "Cannot promote `{}`: {} breaking downstream item(s) have not passed validation. Run Generate & Validate first or override with force_promote_without_migrations=true.",
                proposal.parser_name,
                unvalidated_breaking.len()
            ),
            details: json!({
                "unvalidated_count": unvalidated_breaking.len(),
                "unvalidated_item_ids": unvalidated_breaking,
            }),
        });
    }

    // P1-1: Confused-deputy defense — when applying downstream migrations, check
    // per-surface + owner edit permission for EVERY item to be mutated BEFORE
    // claiming the proposal or mutating the parser or any downstream surface.
    if apply_migrations {
        for item in items.iter().filter(|i| {
            i.impact_severity == "breaking"
                && i.apply_status != "applied"
                && (!force || (i.validation_status == "passed" && i.proposed_query.is_some()))
                && !leaves_hunt_unchanged(&auth, i)
        }) {
            ensure_item_mutation_permission(&state, &auth, item).await?;
        }
    }

    // P1-3: Atomically claim `pending_review -> promoting` BEFORE any side effects.
    let claimed_proposal = repo::cas_update_proposal_status(
        &state.pool,
        &tenant_id,
        proposal.id,
        &["pending_review"],
        "promoting",
        None,
        false,
        Some(auth.user_id()),
        None,
        None,
        false,
        false,
        false,
    )
    .await?;

    // R2-P2: Re-read all items from DB AFTER acquiring the `promoting` claim
    // and re-verify validation gates + per-surface mutation permissions on the
    // fresh claimed snapshot before calling promote/apply. Release the claim
    // (`promoting -> pending_review`) if any pre-promote check fails.
    let (claimed_proposal, items) = match repo::get_proposal_with_items(
        &state.pool,
        &tenant_id,
        claimed_proposal.id,
    )
    .await
    {
        Ok(Some((fresh_prop, fresh_items))) => (fresh_prop, fresh_items),
        Ok(None) => {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["promoting"],
                "pending_review",
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(ApiError::NotFound(format!("proposal {id} not found")));
        }
        Err(err) => {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["promoting"],
                "pending_review",
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(err);
        }
    };

    let fresh_unvalidated = unvalidated_breaking_items(&auth, &items);
    if !fresh_unvalidated.is_empty() && !force {
        let _ = repo::cas_update_proposal_status(
            &state.pool,
            &tenant_id,
            claimed_proposal.id,
            &["promoting"],
            "pending_review",
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            false,
        )
        .await;
        return Err(ApiError::UnprocessableWithDetails {
            code: "UNVALIDATED_BREAKING_ITEMS",
            message: format!(
                "Cannot promote `{}`: {} breaking downstream item(s) have not passed validation. Run Generate & Validate first or override with force_promote_without_migrations=true.",
                claimed_proposal.parser_name,
                fresh_unvalidated.len()
            ),
            details: json!({
                "unvalidated_count": fresh_unvalidated.len(),
                "unvalidated_item_ids": fresh_unvalidated,
            }),
        });
    }

    if apply_migrations {
        for item in items.iter().filter(|i| {
            i.impact_severity == "breaking"
                && i.apply_status != "applied"
                && i.apply_status != "skipped"
                && (!force || (i.validation_status == "passed" && i.proposed_query.is_some()))
                && !leaves_hunt_unchanged(&auth, i)
        }) {
            if let Err(err) = ensure_item_mutation_permission(&state, &auth, item).await {
                let _ = repo::cas_update_proposal_status(
                    &state.pool,
                    &tenant_id,
                    claimed_proposal.id,
                    &["promoting"],
                    "pending_review",
                    None,
                    false,
                    None,
                    None,
                    None,
                    false,
                    false,
                    false,
                )
                .await;
                return Err(err);
            }
        }
    }

    // P1-6: Build parser revision-drift CAS guard from proposal's `prior_revision` + `prior_yaml`.
    let store = PgForgeRegistryStore::new(&state.pool);
    let expected_state = match claimed_proposal.prior_revision {
        Some(prior_rev) => {
            if let Some(ref prior_yaml) = claimed_proposal.prior_yaml {
                Some(ExpectedForgeRowState::MustMatch {
                    expected_revision: prior_rev,
                    expected_status: "active".to_string(),
                    expected_yaml_sha256: raw_sha256_hex(prior_yaml),
                })
            } else {
                match store
                    .get_parser(&tenant_id, &claimed_proposal.parser_name)
                    .await
                {
                    Ok(Some(cur))
                        if cur.current_revision == prior_rev
                            && cur.status.eq_ignore_ascii_case("active") =>
                    {
                        Some(ExpectedForgeRowState::MustMatch {
                            expected_revision: prior_rev,
                            expected_status: cur.status,
                            expected_yaml_sha256: raw_sha256_hex(&cur.yaml_body),
                        })
                    }
                    Ok(cur_opt) => {
                        let detail = match cur_opt {
                            Some(cur) => format!(
                                "proposal {} is stale: parser `{}` is now at rev v{} (status `{}`), expected prior rev v{}",
                                claimed_proposal.id,
                                claimed_proposal.parser_name,
                                cur.current_revision,
                                cur.status,
                                prior_rev
                            ),
                            None => format!(
                                "proposal {} is stale: parser `{}` was deleted concurrently (expected prior rev v{})",
                                claimed_proposal.id, claimed_proposal.parser_name, prior_rev
                            ),
                        };
                        let _ = repo::cas_update_proposal_status(
                            &state.pool,
                            &tenant_id,
                            claimed_proposal.id,
                            &["promoting"],
                            "superseded",
                            None,
                            false,
                            Some(auth.user_id()),
                            Some(&detail),
                            None,
                            false,
                            false,
                            false,
                        )
                        .await;
                        return Err(ApiError::Conflict(detail));
                    }
                    Err(err) => {
                        let _ = repo::cas_update_proposal_status(
                            &state.pool,
                            &tenant_id,
                            claimed_proposal.id,
                            &["promoting"],
                            "pending_review",
                            None,
                            false,
                            None,
                            None,
                            None,
                            false,
                            false,
                            false,
                        )
                        .await;
                        return Err(err);
                    }
                }
            }
        }
        None => Some(ExpectedForgeRowState::MustNotExist),
    };

    // 1. Promote candidate YAML via the canonical forge promotion path with revision CAS.
    let base_urls = resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();
    let log_source_store = ServiceLogSourceStore::new(&state.log_source_service);

    let promote_req = ParsersForgePromoteRequest {
        yaml: claimed_proposal.candidate_yaml.clone(),
        source_hint: claimed_proposal.source_hint.clone(),
        fingerprint: claimed_proposal.candidate_fingerprints.first().cloned(),
        change_reason: Some(format!(
            "approved etch proposal {}: {}",
            claimed_proposal.id, claimed_proposal.change_reason
        )),
        samples: Vec::new(),
        min_entity_coverage: None,
        log_source_id: None,
        allow_raw_vrl: false,
        backparse_recent: true,
        backparse_all_historical: false,
    };

    let promote_result = forge_promote_inner_with_stores_and_backparse_guarded(
        &auth,
        promote_req,
        &base_urls,
        token.as_deref(),
        Some(&store),
        Some(&log_source_store),
        Some(&state.backparse_jobs),
        ForgePromoteGuardOptions {
            expected_state,
            is_builtin_override: claimed_proposal.is_builtin_override,
            is_repair: matches!(
                claimed_proposal.trigger_kind.as_str(),
                "auto_heal_drift" | "manual_repair"
            ),
            extra_fingerprints: claimed_proposal.candidate_fingerprints.clone(),
            parser_name_override: Some(claimed_proposal.parser_name.clone()),
        },
    )
    .await;

    let (status, Json(payload)) = match promote_result {
        Ok(ok) => ok,
        Err(ApiError::Conflict(msg)) => {
            // P1-6: Live parser drifted since proposal was created -> supersede stale proposal.
            let summary = format!("Superseded due to concurrent parser drift: {msg}");
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["promoting"],
                "superseded",
                None,
                false,
                Some(auth.user_id()),
                Some(&summary),
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(ApiError::Conflict(msg));
        }
        Err(err) => {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["promoting"],
                "pending_review",
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(err);
        }
    };

    let promoted = status == StatusCode::OK
        && (payload.get("promoted").and_then(Value::as_bool) == Some(true)
            || payload.get("persisted").and_then(Value::as_bool) == Some(true));
    if !promoted {
        let _ = repo::cas_update_proposal_status(
            &state.pool,
            &tenant_id,
            claimed_proposal.id,
            &["promoting"],
            "pending_review",
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            false,
        )
        .await;
        let rejection = payload
            .get("rejection_reason")
            .and_then(Value::as_str)
            .unwrap_or("parser candidate failed 5-gate verification during promotion");
        return Err(ApiError::ValidationError(format!(
            "Parser promotion rejected: {rejection}"
        )));
    }

    let promoted_revision = payload
        .get("revision")
        .and_then(Value::as_i64)
        .map(|r| r as i32);

    // Record `promoted_revision` immediately while still in `promoting` so even a
    // process crash or timeout during downstream apply remains rollbackable (`P1-7`).
    let promoting_proposal = repo::cas_update_proposal_status(
        &state.pool,
        &tenant_id,
        claimed_proposal.id,
        &["promoting"],
        "promoting",
        promoted_revision,
        false,
        Some(auth.user_id()),
        None,
        None,
        false,
        false,
        false,
    )
    .await?;

    state.emit_audit(build_forge_audit_event(
        &auth,
        &client,
        PARSER_FORGE_PROMOTED,
        &payload,
    ));

    // 2. Apply validated downstream migrations fail-closed (`P1-4`), or mark skipped if forced.
    // Hunts the caller may not change stay out of the apply, and are marked
    // skipped only once it succeeded: a failed approval must leave them pending.
    let (left_hunts, items): (Vec<EtchImpactItem>, Vec<EtchImpactItem>) = if apply_migrations {
        items.into_iter().partition(|i| {
            leaves_hunt_unchanged(&auth, i)
                && matches!(i.apply_status.as_str(), "pending" | "failed" | "modified_since")
        })
    } else {
        (Vec::new(), items)
    };
    let mut final_items = if apply_migrations {
        let applied_res = apply_validated_migrations(
            &state,
            &promoting_proposal,
            &items,
            Some(&auth),
            Some(&client),
        )
        .await;

        match applied_res {
            Ok(applied_items) => {
                let failed_items: Vec<&EtchImpactItem> = applied_items
                    .iter()
                    .filter(|i| {
                        i.apply_status == "failed" || i.apply_status == "modified_since"
                    })
                    .collect();
                if !failed_items.is_empty() {
                    let rb = rollback_claimed_proposal_and_items(
                        &state,
                        &auth,
                        Some(&auth),
                        Some(&client),
                        &promoting_proposal,
                        &applied_items,
                        Some("fail-closed rollback: downstream migration apply failed"),
                        RollbackMode::FailClosedAbort {
                            claimed_status: "promoting".to_string(),
                        },
                    )
                    .await?;

                    let modified_since_count = failed_items
                        .iter()
                        .filter(|i| i.apply_status == "modified_since")
                        .count();
                    let per_item_errors: Vec<Value> = failed_items
                        .iter()
                        .map(|i| {
                            json!({
                                "item_id": i.id,
                                "object_type": i.object_type,
                                "object_name": i.object_name,
                                "apply_status": i.apply_status,
                                "error": i.apply_error.as_deref().unwrap_or("migration apply failed"),
                            })
                        })
                        .collect();

                    let rollback_clean = rb.parser_rolled_back && rb.failed_items == 0;
                    if rollback_clean {
                        let summary = format!(
                            "Approval aborted fail-closed: {} downstream item(s) failed to apply ({} modified concurrently); parser and {} applied item(s) were rolled back cleanly.",
                            failed_items.len(),
                            modified_since_count,
                            rb.rolled_back_items
                        );
                        let _ = repo::cas_update_proposal_status(
                            &state.pool,
                            &tenant_id,
                            promoting_proposal.id,
                            &["promoting"],
                            "pending_review",
                            None,
                            true,
                            Some(auth.user_id()),
                            Some(&summary),
                            None,
                            false,
                            false,
                            false,
                        )
                        .await;
                        return Err(ApiError::UnprocessableWithDetails {
                            code: "MIGRATION_APPLY_FAILED",
                            message: summary,
                            details: json!({
                                "rolled_back": true,
                                "rolled_back_items": rb.rolled_back_items,
                                "modified_since_count": modified_since_count,
                                "failed_items": per_item_errors,
                            }),
                        });
                    } else {
                        let summary = format!(
                            "Approval aborted after {} downstream item(s) failed, and fail-closed rollback was incomplete (parser_rolled_back={}, rollback_failed_items={}); retry POST /rollback to finish recovery.",
                            failed_items.len(),
                            rb.parser_rolled_back,
                            rb.failed_items
                        );
                        let _ = repo::cas_update_proposal_status(
                            &state.pool,
                            &tenant_id,
                            promoting_proposal.id,
                            &["promoting"],
                            "rollback_failed",
                            None,
                            false,
                            Some(auth.user_id()),
                            Some(&summary),
                            None,
                            false,
                            false,
                            rb.parser_rolled_back,
                        )
                        .await;
                        return Err(ApiError::Conflict(summary));
                    }
                }
                applied_items
            }
            Err(err) => {
                tracing::error!(
                    proposal_id = %promoting_proposal.id,
                    error = %err,
                    "unexpected error during downstream migration apply; triggering fail-closed rollback"
                );
                let latest_items = repo::get_proposal_with_items(
                    &state.pool,
                    &tenant_id,
                    promoting_proposal.id,
                )
                .await
                .ok()
                .flatten()
                .map(|(_, its)| its)
                .unwrap_or_else(|| items.clone());
                let rb = rollback_claimed_proposal_and_items(
                    &state,
                    &auth,
                    Some(&auth),
                    Some(&client),
                    &promoting_proposal,
                    &latest_items,
                    Some("fail-closed rollback: unexpected error during migration apply"),
                    RollbackMode::FailClosedAbort {
                        claimed_status: "promoting".to_string(),
                    },
                )
                .await;
                let (next_status, clear_rev, mark_rb, msg) = match rb {
                    Ok(outcome) if outcome.parser_rolled_back && outcome.failed_items == 0 => (
                        "pending_review",
                        true,
                        false,
                        "Approval aborted fail-closed due to an internal migration apply error; parser and applied queries were rolled back cleanly.",
                    ),
                    Ok(outcome) => (
                        "rollback_failed",
                        false,
                        outcome.parser_rolled_back,
                        "Approval aborted due to a migration apply error and rollback was incomplete; retry POST /rollback.",
                    ),
                    Err(_) => (
                        "rollback_failed",
                        false,
                        false,
                        "Approval aborted due to a migration apply error and rollback failed; retry POST /rollback.",
                    ),
                };
                let _ = repo::cas_update_proposal_status(
                    &state.pool,
                    &tenant_id,
                    promoting_proposal.id,
                    &["promoting"],
                    next_status,
                    None,
                    clear_rev,
                    Some(auth.user_id()),
                    Some(msg),
                    None,
                    false,
                    false,
                    mark_rb,
                )
                .await;
                return Err(ApiError::Conflict(msg.to_string()));
            }
        }
    } else {
        let mut skipped_items = Vec::with_capacity(items.len());
        for item in &items {
            if item.impact_severity == "breaking"
                && matches!(
                    item.apply_status.as_str(),
                    "pending" | "failed" | "modified_since"
                )
            {
                let updated = repo::cas_update_impact_item_apply_status(
                    &state.pool,
                    &tenant_id,
                    item.id,
                    &["pending", "failed", "modified_since"],
                    "skipped",
                    None,
                    None,
                )
                .await?;
                skipped_items.push(updated);
            } else {
                skipped_items.push(item.clone());
            }
        }
        skipped_items
    };
    for item in left_hunts {
        // The parser and the other queries are live by now, so a failed label
        // must not strand the proposal in `promoting`: the hunt stays pending.
        let marked = repo::cas_update_impact_item_apply_status(
            &state.pool,
            &tenant_id,
            item.id,
            &["pending", "failed", "modified_since"],
            "skipped",
            Some(HUNT_NEEDS_FULL_SOURCE_ACCESS),
            None,
        )
        .await;
        final_items.push(marked.unwrap_or_else(|err| {
            tracing::warn!(proposal_id = %promoting_proposal.id, item_id = %item.id, error = %err, "could not mark a left-out hunt as skipped");
            item
        }));
    }
    let left_count = hunts_left_unchanged(&auth, &final_items).len();

    // 3. Finalize proposal status `promoting -> promoted_after_review` and supersede older pending proposals.
    let updated_proposal = repo::cas_update_proposal_status(
        &state.pool,
        &tenant_id,
        promoting_proposal.id,
        &["promoting"],
        "promoted_after_review",
        promoted_revision,
        false,
        Some(auth.user_id()),
        None,
        None,
        true,
        true,
        false,
    )
    .await?;

    let _ = repo::supersede_older_pending_for_parser(
        &state.pool,
        &tenant_id,
        &updated_proposal.parser_name,
        updated_proposal.id,
    )
    .await;

    let applied_count = final_items
        .iter()
        .filter(|i| i.apply_status == "applied")
        .count();

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, "etch_proposal_approved")
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "etch_proposal",
                Some(updated_proposal.id),
                Some(updated_proposal.parser_name.clone()),
            )
            .client_context(&client)
            .details(json!({
                "promoted_revision": promoted_revision,
                "apply_migrations": apply_migrations,
                "force_promote_without_migrations": force,
                "applied_migrations": applied_count,
                "hunts_left_unchanged": left_count,
            }))
            .build(),
    );

    repo::notify_proposal_event(
        &state.pool,
        &updated_proposal,
        &final_items,
        "proposal_promoted_after_review",
        format!("Parser `{}` promoted", updated_proposal.parser_name),
        format!(
            "Parser `{}` promoted{} ({} downstream migration(s) applied).{}",
            updated_proposal.parser_name,
            promoted_revision
                .map(|r| format!(" to rev {r}"))
                .unwrap_or_default(),
            applied_count,
            if left_count > 0 {
                format!(" {left_count} hunt(s) still use the old fields and need someone with access to every log source.")
            } else {
                String::new()
            }
        ),
    )
    .await;

    let visible_items = redact_impact_items_for_viewer(&state, &auth, final_items).await;
    Ok(Json(ApproveProposalResponse {
        proposal: updated_proposal,
        hunts_left_unchanged: hunts_left_unchanged(&auth, &visible_items),
        items: visible_items,
        promoted: true,
        promoted_revision,
    }))
}

/// Reject a pending parser change proposal, leaving the current live parser untouched.
///
/// POST /api/parsers/forge/proposals/{id}/reject
#[utoipa::path(
    post,
    path = "/api/parsers/forge/proposals/{id}/reject",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID")
    ),
    request_body = RejectProposalRequest,
    responses(
        (status = 200, description = "Proposal rejected", body = RejectProposalResponse),
        (status = 400, description = "Invalid or oversized reason", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal not found", body = ErrorResponse),
        (status = 409, description = "Proposal is not pending review", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn reject_etch_proposal(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
    body: Option<Json<RejectProposalRequest>>,
) -> Result<Json<RejectProposalResponse>, ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    validate_reason_length(req.reason.as_deref())?;

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;
    ensure_proposal_in_scope(&proposal, &auth)?;

    if proposal.status != "pending_review" {
        return Err(ApiError::Conflict(format!(
            "proposal {id} is in status `{}` and cannot be rejected",
            proposal.status
        )));
    }

    let reason_trimmed = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let next_reason = reason_trimmed.map(|r| {
        if proposal.change_reason.trim().is_empty() {
            format!("Rejected: {r}")
        } else {
            format!("{} (Rejected: {r})", proposal.change_reason)
        }
    });

    // P1-3: Atomic CAS `pending_review -> rejected`.
    let updated = repo::cas_update_proposal_status(
        &state.pool,
        &tenant_id,
        proposal.id,
        &["pending_review"],
        "rejected",
        None,
        false,
        Some(auth.user_id()),
        None,
        next_reason.as_deref(),
        true,
        false,
        false,
    )
    .await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, "etch_proposal_rejected")
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("etch_proposal", Some(proposal.id), Some(proposal.parser_name.clone()))
            .client_context(&client)
            .details(json!({ "reason": reason_trimmed }))
            .build(),
    );

    repo::notify_proposal_event(
        &state.pool,
        &updated,
        &items,
        "proposal_rejected",
        format!("Parser change rejected for `{}`", updated.parser_name),
        format!(
            "Candidate parser update for `{}` was rejected; prior parser remains live.",
            updated.parser_name
        ),
    )
    .await;

    Ok(Json(RejectProposalResponse { proposal: updated }))
}

/// Pure check for whether `proposal` is eligible for rollback at `now` given
/// `stale_secs` (`R2-P1-4`, `R2-P2`):
/// - `promoted_*` and `rollback_failed`: always rollbackable.
/// - `auto_migrating` / `promoting`: ONLY when `promoted_revision.is_some()`
///   AND stale (`updated_at <= now - stale_secs`), never hijacking an active approve.
/// - `rolling_back`: ONLY when stale (`updated_at <= now - stale_secs`), giving
///   interrupted rollbacks a clean retry exit.
pub(crate) fn is_proposal_rollbackable_at(
    proposal: &EtchChangeProposal,
    now: DateTime<Utc>,
    stale_secs: i64,
) -> bool {
    let is_stale = (now - proposal.updated_at).num_seconds() >= stale_secs;
    matches!(
        proposal.status.as_str(),
        "promoted_pivt_auto" | "promoted_after_review" | "promoted_auto" | "rollback_failed"
    ) || (matches!(proposal.status.as_str(), "auto_migrating" | "promoting")
        && proposal.promoted_revision.is_some()
        && is_stale)
        || (proposal.status == "rolling_back" && is_stale)
}

/// Roll back a promoted parser change proposal, reverting both migrated
/// downstream queries and the parser revision in PostgreSQL + ingest nodes.
///
/// POST /api/parsers/forge/proposals/{id}/rollback
#[utoipa::path(
    post,
    path = "/api/parsers/forge/proposals/{id}/rollback",
    tag = "parsers_forge",
    params(
        ("id" = Uuid, Path, description = "Parser change proposal UUID")
    ),
    request_body = RollbackProposalRequest,
    responses(
        (status = 200, description = "Proposal and migrated items rolled back. Hunts a source-restricted caller may not change are skipped and listed in hunts_left_unchanged", body = RollbackProposalResponse),
        (status = 400, description = "Invalid or oversized reason", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "Proposal not found", body = ErrorResponse),
        (status = 409, description = "Proposal status is not rollbackable or parser revision drifted", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn rollback_etch_proposal(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<Uuid>,
    body: Option<Json<RollbackProposalRequest>>,
) -> Result<Json<RollbackProposalResponse>, ApiError> {
    ensure_permission(&auth, permissions::PARSERS_EDIT)?;
    let tenant_id = try_derive_tenant_id(&auth)?;
    let req = body.map(|Json(b)| b).unwrap_or_default();
    validate_reason_length(req.reason.as_deref())?;

    let (proposal, items) = repo::get_proposal_with_items(&state.pool, &tenant_id, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {id} not found")))?;
    ensure_proposal_in_scope(&proposal, &auth)?;

    if !is_proposal_rollbackable_at(&proposal, Utc::now(), repo::STALE_IN_FLIGHT_PROPOSAL_SECS) {
        return Err(ApiError::Conflict(format!(
            "proposal {id} is in status `{}` and cannot be rolled back",
            proposal.status
        )));
    }

    // P1-1: Fast pre-claim check verifying caller has per-surface + owner edit
    // permission for every migrated or mid-apply item before claiming.
    for item in items
        .iter()
        .filter(|i| item_needs_rollback(&i.apply_status) && !leaves_hunt_unchanged(&auth, i))
    {
        ensure_item_mutation_permission(&state, &auth, item).await?;
    }

    // P1-6: Fast pre-claim check verifying active forged parser revision still
    // equals `proposal.promoted_revision` (also re-verified post-claim and under `lock_forge_key`).
    verify_parser_matches_promoted_revision(&state.pool, &proposal).await?;

    // P1-3 / R2-P1-4 / R2-P2: Atomically claim proposal into `rolling_back`
    // (enforcing stale age check on `promoting` / `auto_migrating` / `rolling_back`).
    let (prior_status, claimed_proposal) = repo::cas_claim_proposal_for_rollback(
        &state.pool,
        &tenant_id,
        proposal.id,
        repo::STALE_IN_FLIGHT_PROPOSAL_SECS,
    )
    .await?;

    let restore_status = if prior_status == "rolling_back" {
        "rollback_failed".to_string()
    } else {
        prior_status.clone()
    };

    // R2-P2: Re-read proposal & items from DB AFTER the rollback claim succeeds
    // and re-verify permissions + parser revision on the fresh snapshot!
    let (fresh_proposal, fresh_items) = match repo::get_proposal_with_items(
        &state.pool,
        &tenant_id,
        claimed_proposal.id,
    )
    .await
    {
        Ok(Some((p, its))) => (p, its),
        Ok(None) => {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["rolling_back"],
                &restore_status,
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(ApiError::NotFound(format!("proposal {id} not found")));
        }
        Err(err) => {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["rolling_back"],
                &restore_status,
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(err);
        }
    };

    for item in fresh_items
        .iter()
        .filter(|i| item_needs_rollback(&i.apply_status) && !leaves_hunt_unchanged(&auth, i))
    {
        if let Err(err) = ensure_item_mutation_permission(&state, &auth, item).await {
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &tenant_id,
                claimed_proposal.id,
                &["rolling_back"],
                &restore_status,
                None,
                false,
                None,
                None,
                None,
                false,
                false,
                false,
            )
            .await;
            return Err(err);
        }
    }

    if let Err(err) = verify_parser_matches_promoted_revision(&state.pool, &fresh_proposal).await {
        let _ = repo::cas_update_proposal_status(
            &state.pool,
            &tenant_id,
            claimed_proposal.id,
            &["rolling_back"],
            &restore_status,
            None,
            false,
            None,
            None,
            None,
            false,
            false,
            false,
        )
        .await;
        return Err(err);
    }

    let outcome = match rollback_claimed_proposal_and_items(
        &state,
        &auth,
        Some(&auth),
        Some(&client),
        &fresh_proposal,
        &fresh_items,
        req.reason.as_deref(),
        RollbackMode::ExplicitRollback { prior_status },
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(err) => {
            if !matches!(err, ApiError::Conflict(_)) {
                let summary =
                    "Rollback encountered an unexpected error; retry POST /rollback to complete recovery.";
                let _ = repo::cas_update_proposal_status(
                    &state.pool,
                    &tenant_id,
                    claimed_proposal.id,
                    &["rolling_back"],
                    "rollback_failed",
                    None,
                    false,
                    Some(auth.user_id()),
                    Some(summary),
                    None,
                    false,
                    false,
                    false,
                )
                .await;
            }
            return Err(err);
        }
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, "etch_proposal_rolled_back")
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "etch_proposal",
                Some(proposal.id),
                Some(proposal.parser_name.clone()),
            )
            .client_context(&client)
            .details(json!({
                "reason": req.reason,
                "final_status": outcome.proposal.status,
                "rolled_back_items": outcome.rolled_back_items,
                "failed_items": outcome.failed_items,
                "modified_since_items": outcome.modified_since_items,
                "parser_rolled_back": outcome.parser_rolled_back,
            }))
            .build(),
    );

    let (notif_kind, notif_title, notif_msg) = if outcome.proposal.status == "rolled_back" {
        (
            "proposal_rolled_back",
            format!("Parser change rolled back for `{}`", outcome.proposal.parser_name),
            format!(
                "Rolled back `{}` ({} migrated query item(s) restored, {} preserved due to post-promotion edits, parser reverted: {}).",
                outcome.proposal.parser_name,
                outcome.rolled_back_items,
                outcome.modified_since_items,
                outcome.parser_rolled_back
            ),
        )
    } else {
        (
            "proposal_rollback_incomplete",
            format!("Rollback incomplete for `{}`", outcome.proposal.parser_name),
            format!(
                "Rollback for `{}` did not finish cleanly ({} restored, {} failed, parser reverted: {}); retry rollback to complete recovery.",
                outcome.proposal.parser_name,
                outcome.rolled_back_items,
                outcome.failed_items,
                outcome.parser_rolled_back
            ),
        )
    };
    repo::notify_proposal_event(
        &state.pool,
        &outcome.proposal,
        &outcome.items,
        notif_kind,
        notif_title,
        notif_msg,
    )
    .await;

    let visible_items = redact_impact_items_for_viewer(&state, &auth, outcome.items).await;
    Ok(Json(RollbackProposalResponse {
        proposal: outcome.proposal,
        // Only hunts this rollback had to restore: one that was never
        // rewritten matches the restored parser again.
        hunts_left_unchanged: hunts_left_unchanged(
            &auth,
            &visible_items
                .iter()
                .filter(|i| item_needs_rollback(&i.apply_status))
                .cloned()
                .collect::<Vec<_>>(),
        ),
        items: visible_items,
        rolled_back_items: outcome.rolled_back_items,
        parser_rolled_back: outcome.parser_rolled_back,
    }))
}

/// OpenAPI sub-document for `nano/etch` parser change proposal and impact analysis endpoints.
#[derive(OpenApi)]
#[openapi(
    paths(
        list_etch_proposals,
        get_etch_proposal,
        preview_etch_proposal_impact,
        migrate_etch_proposal,
        update_etch_impact_item,
        approve_etch_proposal,
        reject_etch_proposal,
        rollback_etch_proposal,
    ),
    components(schemas(
        EtchMovedField,
        EtchTypeChange,
        EtchClassChange,
        EtchFieldDiff,
        EtchValidationReport,
        EtchChangeProposal,
        EtchImpactItem,
        HuntLeftUnchanged,
        ListProposalsResponse,
        ProposalDetailResponse,
        PreviewImpactRequest,
        PreviewImpactResponse,
        MigrateProposalRequest,
        MigrateProposalResponse,
        UpdateImpactItemQueryRequest,
        UpdateImpactItemQueryResponse,
        ApproveProposalRequest,
        ApproveProposalResponse,
        RejectProposalRequest,
        RejectProposalResponse,
        RollbackProposalRequest,
        RollbackProposalResponse,
        nanosiem_core::async_jobs::AsyncJobStatus,
        nanosiem_core::async_jobs::AsyncJobStartResponse,
    ))
)]
pub struct EtchImpactApiDoc;
