// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, RULE_CREATED, RULE_IMPORTED, RULE_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_rules::{
    ImportOutcome, ImportPreview, ImportRequest, RepositoryRule, RepositoryRuleFilter,
};
use uuid::Uuid;

use super::{
    get_rule_repo_service,
    types::{
        ImportRuleRequest, ImportRuleResponse, ListFoldersResponse, ListRulesQuery,
        RepositoryRuleResponse, RepositoryRulesView,
    },
    AuditExt,
};
use crate::handlers::repository_target_authz::{ensure_target_effects, held_target_grants};
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// List top-level folders in a repository (for folder selection before sync)
#[utoipa::path(
    get,
    path = "/api/rule-repositories/{id}/folders",
    tag = "rule_repositories",
    params(
        ("id" = String, Path, description = "Repository ID")
    ),
    responses(
        (status = 200, description = "Folders retrieved successfully", body = ListFoldersResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn list_folders(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<ListFoldersResponse>, ApiError> {
    ensure_permission(&auth, permissions::RULE_REPOSITORIES_VIEW)?;

    let service = get_rule_repo_service(&state)?;
    let folders = service.list_folders(*id).await?;

    Ok(Json(ListFoldersResponse { folders }))
}

/// List rules in a repository
#[utoipa::path(
    get,
    path = "/api/rule-repositories/{id}/rules",
    tag = "rule_repositories",
    params(
        ("id" = String, Path, description = "Repository ID"),
        ListRulesQuery
    ),
    responses(
        (status = 200, description = "Rules retrieved successfully", body = Vec<RepositoryRuleResponse>),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn list_repository_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Query(query): Query<ListRulesQuery>,
) -> Result<Json<Vec<RepositoryRuleResponse>>, ApiError> {
    ensure_permission(&auth, permissions::RULE_REPOSITORIES_VIEW)?;

    let service = get_rule_repo_service(&state)?;

    let filter = RepositoryRuleFilter {
        path_prefix: query.path_prefix,
        severity: query.severity,
        conversion_status: query.conversion_status,
        coverage_status: query.coverage_status,
        search: query.search,
        has_npl: query.has_npl,
        without_bodies: query.view == Some(RepositoryRulesView::Summary),
        limit: query.limit,
        offset: query.offset,
    };

    let rules = service.list_rules(*id, filter).await?;

    // Get import status for all rules in this repository. A link to a deleted
    // (archived) rule is not "imported" (NAN-5672).
    let imports = service.get_active_imports_for_repository(*id).await?;
    let visible = auth.rule_read_scope().visible_rule_ids(&state.pool).await?;
    let import_map: std::collections::HashMap<Uuid, (Uuid, bool)> = imports
        .into_iter()
        .filter(|i| visible.as_ref().is_none_or(|v| v.contains(&i.detection_rule_id)))
        .map(|i| (i.repository_rule_id, (i.detection_rule_id, i.local_drift)))
        .collect();

    // Enrich rules with import status
    let response: Vec<RepositoryRuleResponse> = rules
        .into_iter()
        .map(|rule| {
            let link = import_map.get(&rule.id).copied();
            RepositoryRuleResponse {
                rule,
                is_imported: link.is_some(),
                linked_detection_rule_id: link.map(|(id, _)| id),
                local_drift: link.is_some_and(|(_, drift)| drift),
            }
        })
        .collect();

    Ok(Json(response))
}

/// Get a specific rule from a repository
#[utoipa::path(
    get,
    path = "/api/rule-repositories/{id}/rules/by-path/{path}",
    tag = "rule_repositories",
    params(
        ("id" = String, Path, description = "Repository ID"),
        ("path" = String, Path, description = "File path")
    ),
    responses(
        (status = 200, description = "Rule retrieved successfully", body = RepositoryRule),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_repository_rule(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path((id, path)): Path<(TypeIdParam, String)>,
) -> Result<Json<RepositoryRule>, ApiError> {
    ensure_permission(&auth, permissions::RULE_REPOSITORIES_VIEW)?;

    let service = get_rule_repo_service(&state)?;
    let rule = service.get_rule(*id, &path).await?;

    Ok(Json(rule))
}

/// Preview importing a rule
#[utoipa::path(
    get,
    path = "/api/rule-repositories/{id}/rules/preview/{path}",
    tag = "rule_repositories",
    params(
        ("id" = String, Path, description = "Repository ID"),
        ("path" = String, Path, description = "File path")
    ),
    responses(
        (status = 200, description = "Preview generated successfully", body = ImportPreview),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn preview_import(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path((id, path)): Path<(TypeIdParam, String)>,
) -> Result<Json<ImportPreview>, ApiError> {
    ensure_permission(&auth, permissions::RULE_REPOSITORIES_VIEW)?;

    // NAN-2081: the preview's `available_source_types` and coverage decision come
    // from an all-time scan of live telemetry — the same inventory
    // `GET /api/source-types` gates, further narrowed by per-source RBAC. Both
    // bars apply: without the live-data capability the preview returns its
    // catalog half only, and with it the inventory is still filtered by the
    // caller's effective deny set (per-source RBAC ∪ implicit `audit` without
    // `audit:view`).
    let scope = auth.effective_viewer_scope();
    let access = live_inventory_access(&auth, &scope);

    let service = get_rule_repo_service(&state)?;
    if let Some(ref nano) = state.nano_ocsf {
        if access.permits_live_data() {
            let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
            let inventory_res = if let Some(cached) =
                super::try_get_cached_nanostore_coverage_inventory(&scoped_nano)
            {
                Ok((*cached).clone())
            } else {
                // Fable R1 P3-2: reject missing or legacy Sigma repositories before triggering
                // any cold NanoStore scan; `service.preview_import` returns the canonical 404/400.
                let repo_supported = service
                    .get_repository(*id)
                    .await
                    .is_ok_and(|repo| repo.rule_format == "nanosiem");
                if !repo_supported {
                    Ok(std::collections::HashMap::new())
                } else {
                    match service.get_rule(*id, &path).await {
                        Ok(rule) => {
                            let (required_sources, required_classes) =
                                super::extract_preview_rule_hints(&rule);
                            super::load_nanostore_coverage_inventory_for_preview(
                                &scoped_nano,
                                &rule,
                                &required_sources,
                                required_classes.as_ref(),
                                &access,
                            )
                            .await
                        }
                        Err(_) => {
                            // Missing rule: let `service.preview_import` return canonical 404.
                            Ok(std::collections::HashMap::new())
                        }
                    }
                }
            };
            match inventory_res {
                Ok(inventory) => service.set_coverage_inventory(inventory).await,
                Err(e) => {
                    tracing::warn!(error = %e, "Failed to load nanostore coverage inventory for preview");
                    service
                        .set_coverage_inventory(std::collections::HashMap::new())
                        .await;
                }
            }
        }
    }
    let mut preview = service.preview_import(*id, &path, &access).await?;
    if let Some(rule_id) = preview.existing_detection_rule_id {
        if !auth.rule_read_scope().allows_rule(&state.pool, rule_id).await? {
            preview.already_imported = false;
            preview.existing_import_type = None;
            preview.existing_detection_rule_id = None;
        }
    }

    Ok(Json(preview))
}

/// Resolve how much of the live telemetry inventory this caller may observe.
///
/// NAN-2081: repository visibility is not a live-data capability — without an
/// inventory capability a repository viewer gets no inventory at all, and with
/// one the inventory is still filtered by their per-source RBAC scope.
///
/// NAN-2159: the admission policy is `nanosiem_api_lib::source_inventory`, the
/// same one `GET /api/source-types` applies. This function previously carried
/// its own copy that still admitted `search:view` — the gate that predated
/// NAN-2055 — which made preview an alternate route around that fix (a
/// `search:view` key refused by `/api/source-types` still got the full all-time
/// inventory here) while refusing a legitimate `search:execute` holder. Do not
/// reintroduce a local capability check: preview and `/api/source-types` must
/// never disagree about whether a principal may enumerate live sources.
pub(crate) fn live_inventory_access<'a>(
    auth: &AuthContext,
    scope: &'a nanosiem_core::auth::ScopeSet,
) -> nanosiem_rules::rule_repository::LiveInventoryAccess<'a> {
    if nanosiem_api_lib::permits_source_inventory(auth) {
        nanosiem_rules::rule_repository::LiveInventoryAccess::Scoped(scope)
    } else {
        nanosiem_rules::rule_repository::LiveInventoryAccess::Denied
    }
}

/// Import a rule from a repository
#[utoipa::path(
    post,
    path = "/api/rule-repositories/{id}/rules/import/{path}",
    tag = "rule_repositories",
    params(
        ("id" = String, Path, description = "Repository ID"),
        ("path" = String, Path, description = "File path")
    ),
    request_body = ImportRuleRequest,
    responses(
        (status = 200, description = "Rule imported successfully", body = ImportRuleResponse),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden — missing rule_repositories:import, or the detections:create / detections:edit / detections:promote capability the import consumes"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn import_rule(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((id, path)): Path<(TypeIdParam, String)>,
    Json(req): Json<ImportRuleRequest>,
) -> Result<Json<ImportRuleResponse>, ApiError> {
    ensure_permission(&auth, permissions::RULE_REPOSITORIES_IMPORT)?;

    let service = get_rule_repo_service(&state)?;

    let import_type = match req.import_type.as_str() {
        "forked" => nanosiem_rules::ImportType::Forked,
        _ => nanosiem_rules::ImportType::Linked,
    };

    // NAN-2118: `rule_repositories:import` authorizes reading the catalog — it is
    // NOT a substitute for the capabilities governing the detection this import
    // materializes or rewrites. Preflight the target outcome and enforce the
    // complete policy HERE, before materialized-view work or any database
    // mutation. `plan_import` also refuses a legacy Sigma-format repository
    // (NAN-5272) before anything else happens.
    let import_request = ImportRequest {
        import_type,
        folder: req.folder.clone(),
        name: req.name.clone(),
        severity: req.severity.clone(),
        mode: req.mode.clone(),
        custom_npl: req.custom_npl.clone(),
        source_type_mappings: req.source_type_mappings.clone(),
        merge_to_single_source_type: req.merge_to_single_source_type.clone(),
    };
    let grants = held_target_grants(&auth);
    let plan = service.plan_import(*id, &path, &import_request, &grants).await?;
    ensure_target_effects(&auth, &plan.required_effects())?;
    // `grants` is re-checked inside the service at the exact create/update branch
    // so a concurrent import that flips the outcome cannot launder a missing cap.

    let mv_gen = state.materialized_view_generator.as_ref();

    let (detection_rule_id, outcome) = service
        .import_rule(
            *id,
            &path,
            import_request,
            Some(auth.user_id()),
            &grants,
            mv_gen,
        )
        .await?;

    if state.nano_ocsf.is_some() {
        state.spawn_nano_tier0_rules_sync();
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, RULE_IMPORTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("rule", None, Some(path.clone()))
            .client_context(&client)
            .build(),
    );

    // NAN-2118: also emit the TARGET-resource record. `rule_imported` alone left
    // an audit blind spot — a detection appeared (or was rewritten) with no
    // rule_created/rule_updated entry naming it. Uses the canonical
    // `detection_rule` resource type + the target's own name, so repository
    // imports show up in the same audit filters as `POST /api/rules`.
    let target_action = match outcome {
        ImportOutcome::Created => RULE_CREATED,
        ImportOutcome::Updated => RULE_UPDATED,
    };
    state.emit_audit(
        AuditEvent::builder(AuditSource::RuleRepo, target_action)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "detection_rule",
                Some(detection_rule_id),
                Some(plan.resolved_name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "source": "rule_repository_import",
                "repository_id": id.to_string(),
                "repository_path": path.clone(),
            }))
            .build(),
    );

    Ok(Json(ImportRuleResponse {
        detection_rule_id,
        import_type: req.import_type,
    }))
}
