// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rule import operations.
//!
//! Handles importing rules from external repositories into NanoSIEM's
//! detection engine, including format conversion and metadata mapping.

use tracing::{info, warn};
use uuid::Uuid;

use nanosiem_core::auth::{RuleReadScope, TargetEffect, TargetGrants};
use nanosiem_core::models::{NewDetectionRule, RuleMode, Severity};

use super::super::error::RuleRepositoryError;
use super::super::models::{ImportOutcome, ImportRequest, ImportType, RuleImport};
use nanosiem_core::npl_parser::parse_npl;
use super::helpers::{convert_mitre_tactic_to_id, parse_lookback_to_minutes, to_snake_case};
use super::RuleRepositoryService;

/// What a repository import will do to the *detection* it targets.
///
/// Preflighted by [`RuleRepositoryService::plan_import`] so a handler can
/// enforce the complete capability policy (and reject a whole batch) before any
/// AI conversion, credit charge, materialized-view work, or database write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleImportAction {
    /// Mints a brand-new detection rule (`detections:create`).
    Create,
    /// Rewrites the linked/duplicate detection rule in place (`detections:edit`).
    Update,
    /// Already imported with no upstream change — `import_rule` will return
    /// `AlreadyImported` and write nothing, so no target capability is consumed.
    Skip,
}

/// Outcome-aware authorization plan for one rule import (NAN-2118).
#[derive(Debug, Clone)]
pub struct RuleImportPlan {
    pub action: RuleImportAction,
    /// True when the import would cross the `detections:promote` boundary:
    /// for a create, landing outside Staging or provisioning real-time
    /// execution (`requires_promote_for_create`); for an update, changing the
    /// schedule, downgrading severity, or shortening/introducing the lookback
    /// (`requires_promote_for_update`).
    pub requires_promote: bool,
    /// snake_case detection-rule name this import resolves to. Batch callers use
    /// it to detect two paths converging on the same target within one request.
    pub resolved_name: String,
}

impl RuleImportPlan {
    /// The target-resource capabilities this import will consume, in the order a
    /// handler should enforce them.
    pub fn required_effects(&self) -> Vec<TargetEffect> {
        let mut effects = match self.action {
            RuleImportAction::Create => vec![TargetEffect::DetectionCreate],
            RuleImportAction::Update => vec![TargetEffect::DetectionEdit],
            RuleImportAction::Skip => Vec::new(),
        };
        // A skipped import writes nothing, so it never crosses the promotion
        // boundary either.
        if self.requires_promote && !matches!(self.action, RuleImportAction::Skip) {
            effects.push(TargetEffect::DetectionPromote);
        }
        effects
    }
}

/// Resolve the detection-rule name an import will land on.
///
/// Shared by [`RuleRepositoryService::plan_import`] and
/// [`RuleRepositoryService::import_rule`] so the preflight's create-vs-update
/// decision keys off the byte-identical name the write path uses.
pub(crate) fn resolve_import_name(
    requested: Option<&str>,
    repo_rule_title: Option<&str>,
    path: &str,
) -> String {
    let raw = requested
        .map(str::to_string)
        .or_else(|| repo_rule_title.map(str::to_string))
        .unwrap_or_else(|| path.split('/').next_back().unwrap_or(path).to_string());
    to_snake_case(&raw)
}

/// Every lifecycle-bearing field the resulting detection will carry.
///
/// Derived ONCE from `(req, repo_rule, npl)` and consumed by both
/// [`RuleRepositoryService::plan_import`] and
/// [`RuleRepositoryService::import_rule`], so the authorization preflight and
/// the write path can never disagree about what the import produces.
pub(crate) struct ImportLifecycle {
    pub(crate) mode: RuleMode,
    pub(crate) realtime: bool,
    pub(crate) severity: Severity,
    pub(crate) detection_mode: nanosiem_core::models::DetectionMode,
    pub(crate) schedule_cron: Option<String>,
    pub(crate) lookback_minutes: Option<i32>,
}

impl ImportLifecycle {
    pub(crate) fn resolve(
        req: &ImportRequest,
        repo_rule_severity: Option<&str>,
        npl: Option<&crate::rule_repository::NplRule>,
    ) -> Self {
        let mode = if let Some(mode_str) = req.mode.as_deref() {
            match mode_str {
                "live" => RuleMode::Live,
                "alerting" => RuleMode::Alerting,
                _ => RuleMode::Staging,
            }
        } else {
            match npl.and_then(|n| n.mode.as_deref()) {
                Some("live") => RuleMode::Live,
                Some("alerting") => RuleMode::Alerting,
                _ => RuleMode::Staging,
            }
        };

        let severity_str = req
            .severity
            .clone()
            .or_else(|| npl.and_then(|n| n.severity.clone()))
            .or_else(|| repo_rule_severity.map(str::to_string))
            .unwrap_or_else(|| "medium".to_string());
        let severity = parse_severity(&severity_str);

        let (detection_mode, schedule_cron, lookback_minutes) = if let Some(npl) = npl {
            let det_mode = parse_rule_file_detection_mode(npl.detection_mode.as_deref());
            // NAN-5826: a blank `schedule:` is a missing one, never an
            // empty cron written to the rule (which the scheduler cannot parse).
            let schedule = npl
                .schedule
                .clone()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| Some("*/30 * * * *".to_string()));
            let lookback = npl
                .lookback
                .as_ref()
                .and_then(|l| parse_lookback_to_minutes(l));
            (det_mode, schedule, lookback)
        } else {
            (
                nanosiem_core::models::DetectionMode::Scheduled,
                Some("*/30 * * * *".to_string()),
                None,
            )
        };

        Self {
            mode,
            realtime: detection_mode == nanosiem_core::models::DetectionMode::RealTime,
            severity,
            detection_mode,
            schedule_cron,
            lookback_minutes,
        }
    }

    /// The `detections:promote` predicate for the CREATE branch, mirroring
    /// `nanosiem-api::handlers::detections::crud::requires_promote_for_create`:
    /// creating outside Staging, or provisioning a real-time materialized view,
    /// skips the Staging → Live → Alerting boundary.
    pub(crate) fn requires_promote_for_create(&self) -> bool {
        self.mode != RuleMode::Staging || self.realtime
    }

    /// The `detections:promote` predicate for the UPDATE branch, mirroring the
    /// reachable arms of
    /// `nanosiem-api::handlers::detections::crud::requires_promote_for_update`.
    ///
    /// The repository update rewrites `severity`, `schedule_cron` and
    /// `lookback_minutes` on a possibly-live detection, and the canonical
    /// `PUT /api/rules/{id}` gates a schedule change, a severity DOWNGRADE, and a
    /// shortened/newly-introduced lookback behind `detections:promote`. Without
    /// this, `rule_repositories:import` + `detections:edit` would be a cheaper
    /// route to those production changes.
    ///
    /// The create-branch predicate deliberately does NOT apply here: the update
    /// SQL writes neither `mode` nor `detection_mode` nor `realtime_enabled`, so
    /// re-importing an nPL rule whose frontmatter says `mode: live` promotes
    /// nothing — the target keeps whatever lifecycle state it already had. Gating
    /// it on the requested mode would make a plain content refresh cost more than
    /// the equivalent `PUT /api/rules/{id}`, which requires only `detections:edit`
    /// when no protected field actually changes.
    pub(crate) fn requires_promote_for_update(&self, existing: &ExistingImportTarget) -> bool {
        // Unparseable stored severity → assume the worst and demand promote.
        let Some(old_severity) = existing.severity.as_deref().and_then(try_parse_severity) else {
            return true;
        };
        if severity_rank(self.severity) < severity_rank(old_severity) {
            return true;
        }
        if self.schedule_cron.as_deref() != existing.schedule_cron.as_deref() {
            return true;
        }
        match (self.lookback_minutes, existing.lookback_minutes) {
            (Some(new_lookback), Some(old_lookback)) if new_lookback < old_lookback => true,
            (Some(_), None) => true,
            _ => false,
        }
    }
}

/// The columns of an existing repository-imported detection that the update
/// branch overwrites and that the promotion policy compares against.
#[derive(sqlx::FromRow)]
pub(crate) struct ExistingImportTarget {
    pub(crate) id: Uuid,
    pub(crate) name: String,
    pub(crate) dataset: Option<String>,
    pub(crate) risk_score: Option<i32>,
    pub(crate) severity: Option<String>,
    pub(crate) schedule_cron: Option<String>,
    pub(crate) lookback_minutes: Option<i32>,
}

impl ExistingImportTarget {
    pub(crate) fn from_detection_rule(rule: &nanosiem_core::models::DetectionRule) -> Self {
        Self {
            id: rule.id,
            name: rule.name.clone(),
            dataset: rule.dataset.clone(),
            risk_score: rule.risk_score,
            severity: Some(format!("{:?}", rule.severity).to_lowercase()),
            schedule_cron: rule.schedule_cron.clone(),
            lookback_minutes: rule.lookback_minutes,
        }
    }
}

fn name_in_use(name: &str) -> RuleRepositoryError {
    RuleRepositoryError::ConversionFailed(format!(
        "the name '{name}' is already in use here; import it under another name"
    ))
}

/// Validate the freshly loaded rule under `acquire_rule_runtime_lock` before a
/// repository-sync `UPDATE` (P2-3): refuses deleted or concurrently archived rules
/// with `RuleNotFound`, re-checks promotion capabilities against the locked row,
/// and re-runs risk-dataset invariants. The rule must still come from this
/// repository (`source_repository_id`) and must not have become a tenant's rule
/// when the import is for the deployment.
pub(crate) fn validate_locked_import_update_target<'a>(
    previous_rule: Option<&'a nanosiem_core::models::DetectionRule>,
    source_repository_id: Option<Uuid>,
    repo_id: Uuid,
    path: &str,
    lifecycle: &ImportLifecycle,
    grants: &TargetGrants,
    new_query: &str,
) -> Result<&'a nanosiem_core::models::DetectionRule, RuleRepositoryError> {
    let prev = match previous_rule {
        Some(r) if !r.archived && source_repository_id == Some(repo_id) => r,
        _ => {
            return Err(RuleRepositoryError::RuleNotFound {
                repo_id,
                path: path.to_string(),
            });
        }
    };
    if !RuleReadScope::for_caller(grants.caller_tenant()).is_limited()
        && nanosiem_core::search::tenant_findings::is_tenant_rule(&prev.tags)
    {
        return Err(name_in_use(&prev.name));
    }
    let locked_target = ExistingImportTarget::from_detection_rule(prev);
    if lifecycle.requires_promote_for_update(&locked_target) {
        grants
            .ensure(TargetEffect::DetectionPromote)
            .map_err(|effect| RuleRepositoryError::Forbidden(effect.permission().to_string()))?;
    }
    crate::detection::DetectionService::refuse_findings_in_tenant_rule(
        &prev.tags,
        prev.dataset.as_deref(),
        new_query,
    )
    .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
    crate::detection::DetectionService::validate_risk_dataset_rule(
        prev.dataset.as_deref(),
        new_query,
        prev.risk_score,
        true, // imported updates never write risk_modifiers
    )
    .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
    Ok(prev)
}

/// Validate and canonicalize repository-imported rule tags on CREATE so external
/// rule repositories can never smuggle reserved `tenant:*` / `tenant=*` tags
/// (including whitespace-before-delimiter variants like `"tenant :victim"`) past
/// caller tenant boundaries.
pub(crate) fn reconcile_repo_import_tags_for_create(
    tags: Option<Vec<String>>,
    grants: &TargetGrants,
) -> Result<Option<Vec<String>>, RuleRepositoryError> {
    nanosiem_core::auth::reconcile_rule_tags_for_create(
        tags,
        grants.caller_tenant(),
        grants.can_manage_rule_tenant_tags(),
    )
    .map_err(|e| RuleRepositoryError::Forbidden(e.to_string()))
}

/// Validate and reconcile repository-imported rule tags on UPDATE.
///
/// - Enforces [`nanosiem_core::auth::check_caller_can_mutate_rule_scope`] first so a
///   tenant-scoped caller can ONLY update rules already pinned to its own tenant
///   (rejecting BOTH foreign-pinned AND unpinned default-tenant rules with
///   `Forbidden`), and an unscoped non-`settings:system` caller can ONLY update
///   unpinned rules.
/// - Any reserved `tenant:*` / `tenant=*` tag present in the upstream rule is
///   validated via [`nanosiem_core::auth::reconcile_rule_tags_for_update`] (rejecting
///   foreign, spoofed, or malformed tags with `Forbidden`).
/// - When the upstream rule carries NO reserved tenant tags (the normal curated
///   feed case), any existing valid local tenant pin on the target rule is
///   preserved so a repository sync can never silently strip tenant isolation
///   (even when run by a platform admin / system sync).
pub(crate) fn reconcile_repo_import_tags_for_update(
    existing_tags: &[String],
    upstream_tags: Option<Vec<String>>,
    grants: &TargetGrants,
) -> Result<Option<Vec<String>>, RuleRepositoryError> {
    nanosiem_core::auth::check_caller_can_mutate_rule_scope(
        existing_tags,
        grants.caller_tenant(),
        grants.can_manage_rule_tenant_tags(),
    )
    .map_err(|e| RuleRepositoryError::Forbidden(e.to_string()))?;

    let Some(mut incoming) = upstream_tags else {
        return Ok(None);
    };

    let upstream_has_reserved = incoming
        .iter()
        .any(|t| nanosiem_core::auth::is_reserved_tenant_tag(t));
    if upstream_has_reserved {
        return nanosiem_core::auth::reconcile_rule_tags_for_update(
            existing_tags,
            Some(incoming),
            grants.caller_tenant(),
            grants.can_manage_rule_tenant_tags(),
        )
        .map_err(|e| RuleRepositoryError::Forbidden(e.to_string()));
    }

    let existing_scope = nanosiem_core::auth::rule_tenant_scope_from_tags(existing_tags);
    match existing_scope.as_deref() {
        None => Ok(Some(incoming)),
        Some(tid) if tid == nanosiem_core::auth::INVALID_TENANT_SENTINEL => {
            Err(RuleRepositoryError::Forbidden(
                nanosiem_core::auth::RuleTenantTagError::MalformedRuleTenantTag.to_string(),
            ))
        }
        Some(existing_tid) => {
            incoming.push(format!("tenant:{existing_tid}"));
            Ok(Some(incoming))
        }
    }
}

/// Severity ordering, mirroring
/// `nanosiem-api::handlers::detections::crud::severity_rank`.
pub(crate) fn severity_rank(severity: Severity) -> u8 {
    match severity {
        Severity::Critical => 4,
        Severity::High => 3,
        Severity::Medium => 2,
        Severity::Low => 1,
        Severity::Informational => 0,
    }
}

/// Parse a severity string, defaulting unknown values to `Informational` (the
/// pre-existing import behavior).
pub(crate) fn parse_severity(value: &str) -> Severity {
    try_parse_severity(value).unwrap_or(Severity::Informational)
}

/// Strict severity parse — `None` for a value this code does not recognize, so
/// authorization decisions can fail closed rather than assume the lowest rank.
pub(crate) fn try_parse_severity(value: &str) -> Option<Severity> {
    match value {
        "critical" => Some(Severity::Critical),
        "high" => Some(Severity::High),
        "medium" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "informational" | "info" => Some(Severity::Informational),
        _ => None,
    }
}

impl RuleRepositoryService {
    // =========================================================================
    // Import Rules
    // =========================================================================

    /// Preflight what [`Self::import_rule`] would do to the target detection,
    /// **without writing anything** (NAN-2118).
    ///
    /// Performs a strict subset of `import_rule`'s reads (repository, catalog
    /// rule, existing import, existing same-name rule from this repo) so a
    /// handler can enforce the composite capability policy — and reject an
    /// entire batch — before the first mutation. Errors raised here are raised
    /// identically by `import_rule` at the same point, before any write, so a
    /// batch caller may safely defer them to the execution loop.
    ///
    /// `grants` says whose rules the import may touch, as for `import_rule`.
    pub async fn plan_import(
        &self,
        repo_id: Uuid,
        path: &str,
        req: &ImportRequest,
        grants: &TargetGrants,
    ) -> Result<RuleImportPlan, RuleRepositoryError> {
        let repo = self.get_repository(repo_id).await?;
        Self::ensure_supported_format(&repo)?;
        let repo_rule = self.get_rule(repo_id, path).await?;

        let scope = RuleReadScope::for_caller(grants.caller_tenant());
        let existing_import = self.find_own_import(repo_rule.id, &scope).await?;

        let name = resolve_import_name(req.name.as_deref(), repo_rule.title.as_deref(), path);

        // Same short-circuit `import_rule` takes: already imported and upstream
        // unchanged writes nothing at all.
        if let Some(ref existing) = existing_import {
            if !existing.upstream_changed {
                return Ok(RuleImportPlan {
                    action: RuleImportAction::Skip,
                    requires_promote: false,
                    resolved_name: name,
                });
            }
        }

        let npl_parsed = parse_npl(&repo_rule.raw_content).ok();
        let lifecycle =
            ImportLifecycle::resolve(req, repo_rule.severity.as_deref(), npl_parsed.as_ref());

        let (name, target) =
            self.find_import_target(existing_import.as_ref(), req, name, repo_id, &scope).await?;

        let (action, requires_promote) = match target {
            Some(existing) => (
                RuleImportAction::Update,
                lifecycle.requires_promote_for_update(&existing),
            ),
            None => (
                RuleImportAction::Create,
                lifecycle.requires_promote_for_create(),
            ),
        };

        Ok(RuleImportPlan {
            action,
            requires_promote,
            resolved_name: name,
        })
    }

    /// The import of this catalog rule that the caller may see. Another tenant's
    /// import of the same rule neither blocks this one nor is changed by it. For a
    /// caller who sees every tenant, only an import of the deployment itself counts.
    pub(super) async fn find_own_import(
        &self,
        repository_rule_id: Uuid,
        scope: &RuleReadScope,
    ) -> Result<Option<RuleImport>, RuleRepositoryError> {
        let imports = self
            .imports_repository
            .find_by_repository_rule(repository_rule_id)
            .await
            .map_err(RuleRepositoryError::from_repo_error)?;
        for import in imports {
            if scope.allows_rule(&self.pg_pool, import.detection_rule_id).await? {
                if scope.is_limited() || !self.is_rule_of_one_tenant(import.detection_rule_id).await? {
                    return Ok(Some(import));
                }
            }
        }
        Ok(None)
    }

    async fn is_rule_of_one_tenant(&self, rule_id: Uuid) -> Result<bool, RuleRepositoryError> {
        let tags: Option<Vec<String>> = sqlx::query_scalar(
            "SELECT COALESCE(tags, '{}'::text[]) FROM detection_rules WHERE id = $1",
        )
        .bind(rule_id)
        .fetch_optional(&self.pg_pool)
        .await
        .map_err(RuleRepositoryError::Database)?;
        Ok(tags.is_some_and(|tags| nanosiem_core::search::tenant_findings::is_tenant_rule(&tags)))
    }

    /// The detection an import would overwrite, and the name the rule has
    /// afterwards. Without a name in the request, the caller's own import says
    /// which rule it is, also after a rename; the name decides only when there is
    /// no such rule. Shared by the preflight and the write path.
    pub(super) async fn find_import_target(
        &self,
        own_import: Option<&RuleImport>,
        req: &ImportRequest,
        name: String,
        repo_id: Uuid,
        scope: &RuleReadScope,
    ) -> Result<(String, Option<ExistingImportTarget>), RuleRepositoryError> {
        if let Some(import) = own_import.filter(|_| req.name.is_none()) {
            let target: Option<ExistingImportTarget> = sqlx::query_as(
                "SELECT id, name, dataset, risk_score, severity, schedule_cron, lookback_minutes \
                 FROM detection_rules \
                 WHERE id = $1 AND source_repository_id = $2 AND archived = FALSE",
            )
            .bind(import.detection_rule_id)
            .bind(repo_id)
            .fetch_optional(&self.pg_pool)
            .await
            .map_err(RuleRepositoryError::Database)?;
            if let Some(target) = target {
                return Ok((target.name.clone(), Some(target)));
            }
        }
        let target = self.find_existing_import_target(&name, repo_id, scope).await?;
        Ok((name, target))
    }

    /// Load the detection an import would overwrite, if one already exists from
    /// this repository under the same name. Shared by the preflight and the
    /// write path so both evaluate the promotion policy against the same row.
    ///
    /// Archived rows are deleted rules (NAN-3816) and never a target: matching
    /// one made a re-import rewrite the archived row in place and report
    /// `Updated` while no rule came back (NAN-5672). Migration 287 already
    /// scopes the per-repo name guard to non-archived rows for this reason.
    ///
    /// That guard spans tenants, so a name held by a rule that is not the caller's
    /// is refused here, before anything is written. A caller who sees every tenant
    /// imports for the deployment: a tenant's rule is not theirs to update.
    async fn find_existing_import_target(
        &self,
        name: &str,
        repo_id: Uuid,
        scope: &RuleReadScope,
    ) -> Result<Option<ExistingImportTarget>, RuleRepositoryError> {
        let target: Option<ExistingImportTarget> =
            sqlx::query_as(
                "SELECT id, name, dataset, risk_score, severity, schedule_cron, lookback_minutes \
                 FROM detection_rules \
                 WHERE name = $1 AND source_repository_id = $2 AND archived = FALSE LIMIT 1",
            )
            .bind(name)
            .bind(repo_id)
            .fetch_optional(&self.pg_pool)
            .await
            .map_err(RuleRepositoryError::Database)?;

        if let Some(target) = &target {
            let own = scope.allows_rule(&self.pg_pool, target.id).await?
                && (scope.is_limited() || !self.is_rule_of_one_tenant(target.id).await?);
            if !own {
                return Err(name_in_use(name));
            }
        }

        Ok(target)
    }

    /// Import a rule from a repository into detection rules.
    ///
    /// Returns the detection-rule ID alongside an [`ImportOutcome`] so the
    /// caller can distinguish a fresh import (`Created`) from re-importing an
    /// existing rule against newer upstream content (`Updated`). When an
    /// import already exists and `upstream_changed` is false, returns
    /// `AlreadyImported` so batch callers can count it as skipped (NAN-673).
    ///
    /// `grants` carries the target-resource capabilities the caller was verified
    /// to hold (NAN-2118). It is re-checked at the exact create/update branch,
    /// so a concurrent import that flips the outcome from create to update
    /// cannot launder a missing `detections:edit`. Internal SYSTEM callers pass
    /// [`TargetGrants::system`]; anything else must pass a principal-derived set.
    pub async fn import_rule(
        &self,
        repo_id: Uuid,
        path: &str,
        req: ImportRequest,
        user_id: Option<Uuid>,
        grants: &TargetGrants,
        materialized_view_generator: &crate::detection::materialized_view::MaterializedViewGenerator,
    ) -> Result<(Uuid, ImportOutcome), RuleRepositoryError> {
        let detection_service = self.detection_service.as_ref().ok_or_else(|| {
            RuleRepositoryError::Internal("Detection service not configured".to_string())
        })?;

        let repo = self.get_repository(repo_id).await?;
        Self::ensure_supported_format(&repo)?;
        let repo_rule = self.get_rule(repo_id, path).await?;

        // Existing import bookkeeping: skip if already imported AND nothing
        // changed upstream; otherwise fall through to the update path so
        // re-imports refresh the linked detection rule with new content.
        let scope = RuleReadScope::for_caller(grants.caller_tenant());
        let existing_import = self.find_own_import(repo_rule.id, &scope).await?;

        if let Some(ref existing) = existing_import {
            if !existing.upstream_changed {
                return Err(RuleRepositoryError::AlreadyImported {
                    import_type: existing.import_type.clone(),
                });
            }
        }

        let reference_url = format!("{}/blob/{}/{}", repo.url, repo.branch, path);

        // Repository rules are native nPL (`ensure_supported_format` above).
        let (npl_parsed, npl_parse_error) = match parse_npl(&repo_rule.raw_content) {
            Ok(npl) => (Some(npl), None),
            Err(e) => (None, Some(e.to_string())),
        };

        // Determine the query to use. `req` stays intact (cloned, not moved out
        // of) so the lifecycle derivation below can borrow it whole — the same
        // one `plan_import` authorized against.
        let query = if let Some(custom) = req.custom_npl.clone() {
            custom
        } else if let Some(ref npl) = npl_parsed {
            // For nPL rules, use the query directly from the parsed rule
            npl.query.clone()
        } else {
            let detail = format!(
                "Failed to parse nPL rule: {}",
                npl_parse_error.unwrap_or_default()
            );
            return Err(RuleRepositoryError::ConversionFailed(detail));
        };

        // Build the detection rule. Name derivation is shared with
        // `plan_import` so the preflight's create-vs-update decision keys off
        // the exact name written here.
        let name = resolve_import_name(req.name.as_deref(), repo_rule.title.as_deref(), path);

        // Clean description - remove escaped quotes
        let description = repo_rule.description.as_ref().map(|d| {
            d.replace("\\\"", "\"")
                .replace("\\'", "'")
                .trim()
                .to_string()
        });

        let author = npl_parsed.as_ref().and_then(|npl| npl.author.clone());

        // AI triage hints come straight from the nPL rule's frontmatter.
        let ai_triage_hints = npl_parsed.as_ref().and_then(|npl| {
            npl.ai_triage_hints
                .as_ref()
                .map(|hints| nanosiem_core::models::AiTriageHints {
                    ignore_when: hints.ignore_when.clone(),
                    suspicious_when: hints.suspicious_when.clone(),
                    context: hints.context.clone(),
                })
        });

        // Canary attack fixtures come straight from nPL frontmatter when declared (NAN-6444).
        // `None` (key omitted) preserves existing DB canaries on sync; `Some(vec![])`
        // (explicit `canary_events: []`) clears them.
        let canary_events = match npl_parsed
            .as_ref()
            .and_then(|npl| npl.canary_events.as_ref())
        {
            Some(fixtures) => {
                nanosiem_core::models::validate_canary_events(fixtures).map_err(|e| {
                    RuleRepositoryError::ConversionFailed(format!("Invalid canary_events: {e}"))
                })?;
                Some(fixtures.clone())
            }
            None => None,
        };

        // Severity, mode, real-time flag, detection mode, schedule and lookback
        // all come from the ONE derivation `plan_import` preflighted against, so
        // the promotion gate below cannot drift from the authorization decision.
        let lifecycle =
            ImportLifecycle::resolve(&req, repo_rule.severity.as_deref(), npl_parsed.as_ref());
        let mode = lifecycle.mode;
        let severity = lifecycle.severity;
        let detection_mode = lifecycle.detection_mode;
        let schedule_cron = lifecycle.schedule_cron.clone();
        let lookback_minutes = lifecycle.lookback_minutes;

        // Convert MITRE tactics from names to IDs (e.g., "credential-access" -> "TA0006")
        let mitre_tactics = repo_rule.mitre_tactics.as_ref().map(|tactics| {
            tactics
                .iter()
                .map(|t| convert_mitre_tactic_to_id(t))
                .collect()
        });

        // Use tags from the nPL rule if it carries any, otherwise "nano".
        let tags = match npl_parsed.as_ref() {
            Some(npl) if !npl.tags.is_empty() => Some(npl.tags.clone()),
            _ => Some(vec!["nano".to_string()]),
        };

        let mut new_rule = NewDetectionRule {
            name,
            description,
            query,
            severity,
            mitre_tactics,
            mitre_techniques: repo_rule.mitre_techniques.clone(),
            schedule_cron,
            mode: Some(mode),
            narrative: None,
            reference_url: Some(reference_url),
            author,
            tags,
            ai_generated: Some(false),
            realtime_enabled: Some(detection_mode == nanosiem_core::models::DetectionMode::RealTime),
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: None,
            detection_mode: Some(detection_mode),
            lookback_minutes,
            auto_tuning_enabled: Some(true),
            auto_tuning_min_confidence: Some(0.8),
            auto_tuning_critical: Some(false),
            ai_triage_hints,
            canary_events,
            folder: req
                .folder
                .clone()
                .or_else(|| npl_parsed.as_ref().and_then(|n| n.folder.clone()))
                .map(|f| f.to_lowercase()),
            case_visibility: None,
            case_group_ids: None,
            case_assigned_group: None,
            alert_mode: None,
            // Repository-imported rules default to no playbook. Analysts can
            // opt into specific/adaptive selection via the rule editor after
            // import; we don't plumb playbook_id through frontmatter today
            // because the repo playbooks UUIDs are local-only.
            playbook_selector_mode: None,
            playbook_id: None,
            // Repository-imported rules default to the logs dataset (NAN-1561);
            // spans/metrics rules are authored via the editor today.
            dataset: None,
            // Curated pull-feed rules carry NO DaC provenance (NAN-1764): this is
            // nano's outbound curated repo, not the customer's inbound DaC push
            // target, so a tuning PR must not be steered at a curated-feed path.
            source_path: None,
            source_repo_url: None,
            alert_cooldown_minutes: None,
            baseline_version: None,
        };

        // Check if this import, or a detection rule with this name from this repo, already exists.
        // This catches duplicates that slip past the rule_imports check (e.g., race
        // conditions from concurrent batch imports, or re-imports after DB cleanup).
        // The existing rule's dataset/risk_score ride along for the NAN-1805
        // feedback-loop guard below.
        let (name, target) = self
            .find_import_target(existing_import.as_ref(), &req, new_rule.name, repo_id, &scope)
            .await?;
        new_rule.name = name;

        if let Some(existing) = target {
            let ExistingImportTarget {
                id: existing_id,
                dataset: existing_dataset,
                risk_score: existing_risk_score,
                ..
            } = &existing;
            let (existing_id, existing_dataset, existing_risk_score) =
                (*existing_id, existing_dataset.clone(), *existing_risk_score);

            // NAN-2118: this branch rewrites a live detection in place, so it
            // consumes `detections:edit` — not `detections:create`. Checked HERE
            // rather than only in the handler preflight so a concurrent import
            // that flips the outcome from create to update cannot slip past a
            // caller who only holds create.
            grants
                .ensure(TargetEffect::DetectionEdit)
                .map_err(|effect| RuleRepositoryError::Forbidden(effect.permission().to_string()))?;

            // ...and the update branch rewrites severity / schedule_cron /
            // lookback_minutes on a possibly-live rule, which the canonical
            // `PUT /api/rules/{id}` gates behind `detections:promote` for a
            // schedule change, a severity downgrade, or a shortened lookback.
            // Same predicate `plan_import` preflighted, re-evaluated against the
            // row we actually found.
            if lifecycle.requires_promote_for_update(&existing) {
                grants.ensure(TargetEffect::DetectionPromote).map_err(|effect| {
                    RuleRepositoryError::Forbidden(effect.permission().to_string())
                })?;
            }

            info!(
                "Rule '{}' already exists from this repo (id={}), updating instead of creating",
                new_rule.name, existing_id
            );

            // NAN-1805 feedback-loop guard: this UPDATE writes the query
            // directly (bypassing DetectionService::update_rule), so enforce
            // the dataset=risk invariants here too — a re-import must not
            // persist `| risk` (or ride a nonzero score) onto a rule the user
            // has since moved to the risk dataset. (Execution refuses such
            // rules as belt-and-suspenders, but save paths should never
            // manufacture a permanently-failing rule.)
            crate::detection::DetectionService::validate_risk_dataset_rule(
                existing_dataset.as_deref(),
                &new_rule.query,
                existing_risk_score,
                true, // imported updates never write risk_modifiers
            )
            .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
            // NAN-5348: the same save-time field check the API save paths run.
            detection_service
                .validate_rule_query(&new_rule.query, existing_dataset.as_deref())
                .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
            // NAN-5826: this UPDATE writes schedule_cron directly too, so run
            // the save-time cron check the API save paths run.
            if let Some(cron) = new_rule.schedule_cron.as_deref() {
                crate::detection::scheduler::validate_cron_expression(cron)
                    .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
            }

            // Serialize read -> update -> version write per rule to prevent concurrent
            // TOCTOU races on baseline snapshotting with edits, tuning, archive, or reverts.
            let _runtime_lock = detection_service
                .acquire_rule_runtime_lock(existing_id)
                .await
                .map_err(|e| RuleRepositoryError::DetectionService(e.to_string()))?;

            // Reload and re-validate the target rule under the lock so a concurrent
            // archive, delete, severity/schedule change, or dataset switch cannot slip
            // past pre-lock checks or corrupt version history (P2-3).
            let locked_rule = match detection_service.get_rule(existing_id).await {
                Ok(rule) => Some(rule),
                Err(nanosiem_core::detection::DetectionError::RuleNotFound(_)) => None,
                Err(e) => return Err(RuleRepositoryError::DetectionService(e.to_string())),
            };
            let source_repository_id: Option<Uuid> =
                sqlx::query_scalar("SELECT source_repository_id FROM detection_rules WHERE id = $1")
                    .bind(existing_id)
                    .fetch_optional(&self.pg_pool)
                    .await
                    .map_err(RuleRepositoryError::Database)?
                    .flatten();
            let previous_rule = validate_locked_import_update_target(
                locked_rule.as_ref(),
                source_repository_id,
                repo_id,
                path,
                &lifecycle,
                &grants,
                &new_rule.query,
            )?;
            detection_service
                .validate_rule_query(&new_rule.query, previous_rule.dataset.as_deref())
                .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;
            let reconciled_tags = reconcile_repo_import_tags_for_update(
                &previous_rule.tags,
                new_rule.tags.clone(),
                grants,
            )?;
            crate::detection::DetectionService::refuse_findings_in_tenant_rule(
                reconciled_tags.as_ref().unwrap_or(&previous_rule.tags),
                previous_rule.dataset.as_deref(),
                &new_rule.query,
            )
            .map_err(|e| RuleRepositoryError::ConversionFailed(e.to_string()))?;

            // Update the existing active rule's query, severity, and metadata
            let update_res = sqlx::query(
                r#"
                UPDATE detection_rules
                SET query = $2, description = $3, severity = $4,
                    mitre_tactics = $5, mitre_techniques = $6,
                    schedule_cron = $7, lookback_minutes = $8,
                    tags = $9, source_rule_path = $10,
                    canary_events = COALESCE($12, canary_events),
                    updated_at = NOW()
                WHERE id = $1 AND archived = FALSE AND source_repository_id = $11
                "#,
            )
            .bind(existing_id)
            .bind(&new_rule.query)
            .bind(&new_rule.description)
            .bind(format!("{:?}", new_rule.severity).to_lowercase())
            .bind(new_rule.mitre_tactics.as_deref())
            .bind(new_rule.mitre_techniques.as_deref())
            .bind(&new_rule.schedule_cron)
            .bind(new_rule.lookback_minutes)
            .bind(reconciled_tags.as_deref())
            .bind(path)
            .bind(repo_id)
            .bind(new_rule.canary_events.as_ref().map(|c| sqlx::types::Json(c)))
            .execute(&self.pg_pool)
            .await
            .map_err(map_rule_mitre_write_error)?;

            // Treat 0 rows affected as stale/archived — skip version history and sync mark.
            if update_res.rows_affected() == 0 {
                warn!(
                    rule_id = %existing_id,
                    repo_id = %repo_id,
                    path = %path,
                    "Repository sync UPDATE affected 0 active rows; skipping version write"
                );
                return Err(RuleRepositoryError::RuleNotFound {
                    repo_id,
                    path: path.to_string(),
                });
            }

            // Sync next_run_at and record version history (seeding v1 baseline if missing)
            if let Ok(rule) = detection_service.get_rule(existing_id).await {
                detection_service.sync_next_run_at(&rule).await;
                self.record_repo_sync_version(Some(previous_rule), &rule, user_id)
                    .await;
            }

            // Mark the import record as synced so the row drops out of the
            // "updates available" view immediately — without this, the rule
            // stays UPDATED until the next repo sync rediscovers parity.
            // Only that of the updated rule: another import of the same catalog
            // rule keeps its flag.
            let synced = self
                .imports_repository
                .find_by_repository_rule(repo_rule.id)
                .await
                .map_err(RuleRepositoryError::from_repo_error)?
                .into_iter()
                .find(|import| import.detection_rule_id == existing_id);
            if let (Some(existing), Some(commit)) = (synced, repo.last_sync_commit.as_deref()) {
                self.imports_repository
                    .update_sync(existing.id, commit)
                    .await
                    .map_err(|e| RuleRepositoryError::from_repo_error(e))?;
            }

            return Ok((existing_id, ImportOutcome::Updated));
        }

        // NAN-2118: minting a first-class detection consumes `detections:create`,
        // exactly like `POST /api/rules`. `rule_repositories:import` authorizes
        // the catalog read, never the target creation.
        grants
            .ensure(TargetEffect::DetectionCreate)
            .map_err(|effect| RuleRepositoryError::Forbidden(effect.permission().to_string()))?;

        // ...and creating outside Staging or provisioning a real-time
        // materialized view additionally consumes `detections:promote`, exactly
        // as `requires_promote_for_create` enforces on `POST /api/rules`.
        if lifecycle.requires_promote_for_create() {
            grants
                .ensure(TargetEffect::DetectionPromote)
                .map_err(|effect| RuleRepositoryError::Forbidden(effect.permission().to_string()))?;
        }

        new_rule.tags = reconcile_repo_import_tags_for_create(new_rule.tags, grants)?;

        // Create the detection rule. In zero-ClickHouse `nano/spool` mode
        // (`skip_materialized_views`), skip ClickHouse MV DDL for `RealTime`
        // rules — Tier-0 hot-swap compiles and evaluates them natively.
        let detection_rule = if self.skip_materialized_views {
            detection_service.create_rule(new_rule).await
        } else {
            detection_service
                .create_rule_with_mode(new_rule, materialized_view_generator)
                .await
        }
        .map_err(|error| match error {
            nanosiem_core::detection::DetectionError::InvalidMitreMapping(message) => {
                RuleRepositoryError::ConversionFailed(message)
            }
            error => RuleRepositoryError::DetectionService(error.to_string()),
        })?;

        // Ensure an initial v1 (`initial_creation`) snapshot exists for the
        // newly imported rule (no-op if `create_rule*` already seeded it).
        self.ensure_imported_initial_version(&detection_rule, user_id)
            .await;

        // Set next_run_at so the distributed scheduler picks up the rule immediately
        detection_service.sync_next_run_at(&detection_rule).await;

        // Update detection_rules with source info
        sqlx::query(
            r#"
            UPDATE detection_rules
            SET source_repository_id = $2, source_rule_path = $3, source_linked = $4, requires_fields = $5
            WHERE id = $1
            "#
        )
        .bind(detection_rule.id)
        .bind(repo_id)
        .bind(path)
        .bind(matches!(req.import_type, ImportType::Linked))
        .bind(&repo_rule.requires_fields)
        .execute(&self.pg_pool)
        .await
        .map_err(|e| RuleRepositoryError::Database(e))?;

        // Build customizations JSON to track source_type overrides for diff reapplication
        let customizations = {
            let mut cust = serde_json::Map::new();

            if let Some(ref mappings) = req.source_type_mappings {
                let filtered: std::collections::HashMap<&String, &String> = mappings
                    .iter()
                    .filter(|(_, v)| !v.is_empty() && *v != "__skip__")
                    .collect();
                if !filtered.is_empty() {
                    cust.insert(
                        "source_type_mappings".to_string(),
                        serde_json::to_value(&filtered).unwrap_or_default(),
                    );
                }
            }

            if let Some(ref merged) = req.merge_to_single_source_type {
                if !merged.is_empty() {
                    cust.insert(
                        "merge_to_single_source_type".to_string(),
                        serde_json::Value::String(merged.clone()),
                    );
                }
            }

            if let Some(ref sev) = req.severity {
                cust.insert(
                    "severity_override".to_string(),
                    serde_json::Value::String(sev.clone()),
                );
            }

            if cust.is_empty() {
                None
            } else {
                Some(serde_json::Value::Object(cust))
            }
        };

        // Create the import record
        self.imports_repository
            .create(
                repo_rule.id,
                detection_rule.id,
                &req.import_type.to_string(),
                user_id,
                repo.last_sync_commit.as_deref(),
                customizations,
            )
            .await
            .map_err(|e| RuleRepositoryError::from_repo_error(e))?;

        info!(
            "Imported rule {} from {}/{} as {:?}",
            detection_rule.id, repo.name, path, req.import_type
        );

        Ok((detection_rule.id, ImportOutcome::Created))
    }

    /// Sync a signed, air-gapped rule bundle into the synthetic air-gap rule
    /// repository's catalog (NAN-1226).
    ///
    /// The bundle has already been verified upstream (Ed25519 signature +
    /// per-file SHA-256 checksums via `nanosiem_core::airgap::verify_bundle`);
    /// this method takes the already-verified `(file_path, raw_content)` pairs
    /// and upserts each into `repository_rules` — the *exact same* catalog
    /// upsert performed by the nPL branch of `run_sync` for GitHub-synced
    /// repos. This is the offline equivalent of a repo *sync*: the rules land
    /// as available-to-import (a `repository_rules` row with no
    /// `rule_imports` row), and the operator selectively imports them from the
    /// repositories page afterward.
    ///
    /// Nothing is imported or activated here — no detection rule is created.
    /// The bundle's rules are upserted into a synthetic, always-present air-gap
    /// rule repository (created on first use via `AIRGAP_RULE_REPOSITORY_SLUG`,
    /// `rule_format = "nanosiem"`). Returns the number of rules synced
    /// (successfully upserted) into the catalog.
    pub async fn sync_rule_bundle(
        &self,
        content_version: &str,
        rules: &[(String, String)],
        user_id: Option<Uuid>,
    ) -> Result<crate::rule_repository::models::RuleBundleImportResult, RuleRepositoryError> {
        use nanosiem_core::npl_parser::parse_npl;

        let repo = self.find_or_create_airgap_rule_repository(user_id).await?;

        let mut synced = 0usize;

        for (path, raw_content) in rules {
            // Parse the nano-native nPL rule for metadata and upsert it into
            // repository_rules so the rule shows up as available-to-import on
            // the repositories page. Mirrors the nPL branch of `run_sync`.
            let (
                title,
                description,
                severity,
                mitre_tactics,
                mitre_techniques,
                tags,
                requires_fields,
                requires_source_types,
                conversion_status,
            ) = match parse_npl(raw_content) {
                Ok(npl) => (
                    Some(npl.title),
                    npl.description,
                    npl.severity,
                    (!npl.mitre_tactics.is_empty()).then_some(npl.mitre_tactics),
                    (!npl.mitre_techniques.is_empty()).then_some(npl.mitre_techniques),
                    (!npl.tags.is_empty()).then_some(npl.tags),
                    (!npl.required_fields.is_empty()).then_some(npl.required_fields),
                    (!npl.source_types.is_empty()).then_some(npl.source_types),
                    Some("success"),
                ),
                // Store unparseable rules with minimal metadata + a failed
                // conversion status, exactly as `run_sync` does, so they remain
                // visible in the catalog rather than silently dropped.
                Err(e) => {
                    warn!(repo_id = %repo.id, path = %path, error = %e, "Failed to parse nPL rule in air-gap bundle");
                    (None, None, None, None, None, None, None, None, Some("failed"))
                }
            };

            if let Err(e) = self
                .rules_repository
                .upsert(
                    repo.id,
                    path,
                    None,
                    raw_content,
                    title.as_deref(),
                    description.as_deref(),
                    severity.as_deref(),
                    mitre_tactics.as_deref(),
                    mitre_techniques.as_deref(),
                    tags.as_deref(),
                    requires_fields.as_deref(),
                    requires_source_types.as_deref(),
                    conversion_status,
                )
                .await
            {
                warn!(repo_id = %repo.id, path = %path, error = %e, "Failed to upsert air-gap rule into catalog");
                continue;
            }

            synced += 1;
        }

        info!(
            repo_id = %repo.id,
            content_version = %content_version,
            synced,
            "Air-gapped rule bundle synced into catalog"
        );

        Ok(crate::rule_repository::models::RuleBundleImportResult {
            repository_id: repo.id,
            content_version: content_version.to_string(),
            synced,
        })
    }

    /// Find (or lazily create) the synthetic repository that air-gapped rule
    /// bundles are imported into. A normal `rule_repositories` row (so it shows
    /// up in the rule-repo browser) with auto-sync disabled, a non-GitHub
    /// sentinel URL, and `rule_format = "nanosiem"` — air-gap rule bundles ship
    /// the native nPL format.
    async fn find_or_create_airgap_rule_repository(
        &self,
        user_id: Option<Uuid>,
    ) -> Result<crate::rule_repository::models::RuleRepository, RuleRepositoryError> {
        use crate::rule_repository::models::NewRuleRepository;

        const AIRGAP_RULE_REPOSITORY_SLUG: &str = "airgap-rules";
        const AIRGAP_RULE_REPOSITORY_NAME: &str = "Air-gapped Rule Bundles";

        if let Ok(existing) = self
            .repo_repository
            .find_by_slug(AIRGAP_RULE_REPOSITORY_SLUG)
            .await
        {
            return Ok(existing);
        }

        let new_repo = NewRuleRepository {
            name: AIRGAP_RULE_REPOSITORY_NAME.to_string(),
            slug: Some(AIRGAP_RULE_REPOSITORY_SLUG.to_string()),
            description: Some(
                "Rules imported from offline air-gapped bundles (NAN-1220).".to_string(),
            ),
            // Sentinel, never-fetched URL — air-gap bundles are uploaded, not synced.
            url: "airgap://rules".to_string(),
            branch: None,
            rules_path: None,
            rule_format: Some("nanosiem".to_string()),
            auto_sync_enabled: Some(false),
            sync_interval_hours: None,
        };

        match self.repo_repository.create(&new_repo, user_id).await {
            Ok(repo) => Ok(repo),
            // Lost a create race with a concurrent bundle upload — re-fetch.
            Err(crate::rule_repository::repository::RuleRepositoryRepositoryError::AlreadyExists(_)) => {
                self.repo_repository
                    .find_by_slug(AIRGAP_RULE_REPOSITORY_SLUG)
                    .await
                    .map_err(|e| RuleRepositoryError::Internal(e.to_string()))
            }
            Err(e) => Err(RuleRepositoryError::Internal(e.to_string())),
        }
    }

    /// Best-effort seed of `v1` (`initial_creation`) for a newly imported rule.
    /// No-op when `detection_service.create_rule*` already inserted `v1`.
    async fn ensure_imported_initial_version(
        &self,
        rule: &nanosiem_core::models::DetectionRule,
        user_id: Option<Uuid>,
    ) {
        use crate::tuning::types::{RuleVersion, VersionChangeReason};
        use crate::tuning::versions::RuleVersionManager;

        let mut initial = RuleVersion::from_rule(
            rule,
            user_id,
            VersionChangeReason::InitialCreation.to_string(),
            true,
            None,
        );
        initial.created_at = rule.created_at;
        if let Err(e) = RuleVersionManager::new(self.pg_pool.clone())
            .ensure_initial_version(initial)
            .await
        {
            warn!(
                rule_id = %rule.id,
                rule_name = %rule.name,
                error = %e,
                "Failed to ensure initial v1 version for imported rule"
            );
        }
    }

    /// Best-effort version history recording when a repository sync updates an
    /// existing rule: if query or synced metadata changed, snapshots `previous`
    /// as inactive `v1` (`initial_creation`) when missing and inserts a new
    /// active `repo_sync` version. If nothing changed, ensures `v1` exists.
    async fn record_repo_sync_version(
        &self,
        previous: Option<&nanosiem_core::models::DetectionRule>,
        updated: &nanosiem_core::models::DetectionRule,
        user_id: Option<Uuid>,
    ) {
        use crate::tuning::types::{RuleVersion, VersionChangeReason};
        use crate::tuning::versions::RuleVersionManager;

        let manager = RuleVersionManager::new(self.pg_pool.clone());
        let changed = previous.is_none_or(|prev| repo_sync_changed_rule(prev, updated));

        if !changed {
            let mut initial = RuleVersion::from_rule(
                updated,
                user_id,
                VersionChangeReason::InitialCreation.to_string(),
                true,
                None,
            );
            initial.created_at = previous.map_or(updated.created_at, |prev| prev.created_at);
            if let Err(e) = manager.ensure_initial_version(initial).await {
                warn!(
                    rule_id = %updated.id,
                    rule_name = %updated.name,
                    error = %e,
                    "Failed to ensure initial v1 version on unchanged repo sync"
                );
            }
            return;
        }

        let baseline = previous.map(RuleVersion::baseline_from_rule);
        let version = RuleVersion::from_rule(updated, user_id, "repo_sync", true, None);
        if let Err(e) = manager.create_version_with_baseline(baseline, version).await {
            warn!(
                rule_id = %updated.id,
                rule_name = %updated.name,
                error = %e,
                "Failed to record repo_sync version for updated rule"
            );
        }
    }
}

/// Whether a repository sync update modified the rule's query or synced metadata.
pub(crate) fn repo_sync_changed_rule(
    previous: &nanosiem_core::models::DetectionRule,
    updated: &nanosiem_core::models::DetectionRule,
) -> bool {
    previous.query != updated.query
        || previous.description != updated.description
        || previous.severity != updated.severity
        || previous.mitre_tactics != updated.mitre_tactics
        || previous.mitre_techniques != updated.mitre_techniques
        || previous.schedule_cron != updated.schedule_cron
        || previous.lookback_minutes != updated.lookback_minutes
        || previous.tags != updated.tags
}

fn map_rule_mitre_write_error(error: sqlx::Error) -> RuleRepositoryError {
    match nanosiem_core::engine_support::database_mapping_violation(&error) {
        Some(message) => RuleRepositoryError::ConversionFailed(message),
        None => RuleRepositoryError::Database(error),
    }
}

/// `detection_mode` in a rule file. The API and the detection-as-code exporter
/// write `real-time`; older rule files and the docs used `realtime`. Accept both
/// (any case, `_` too) so an exported real-time rule never re-imports as
/// scheduled; anything else stays scheduled, as before.
pub(crate) fn parse_rule_file_detection_mode(value: Option<&str>) -> nanosiem_core::models::DetectionMode {
    match value.map(|v| v.trim().to_ascii_lowercase().replace(['-', '_'], "")) {
        Some(v) if v == "realtime" => nanosiem_core::models::DetectionMode::RealTime,
        _ => nanosiem_core::models::DetectionMode::Scheduled,
    }
}

#[cfg(test)]
mod version_sync_tests {
    use super::*;
    use nanosiem_core::models::detection_rule::{AlertMode, DetectionMode, DetectionRule};
    use chrono::Utc;

    fn sample_rule() -> DetectionRule {
        DetectionRule {
            id: Uuid::now_v7(),
            name: "suspicious_powershell".into(),
            description: Some("Detects encoded powershell".into()),
            query: r#"class_uid=1007 process.name="powershell.exe""#.into(),
            severity: Severity::High,
            mitre_tactics: vec!["TA0002".into()],
            mitre_techniques: vec!["T1059.001".into()],
            schedule_cron: Some("*/5 * * * *".into()),
            mode: RuleMode::Alerting,
            narrative: None,
            reference_url: None,
            author: None,
            tags: vec!["nano".into()],
            ai_generated: false,
            realtime_enabled: false,
            detection_mode: DetectionMode::Scheduled,
            materialized_view_name: None,
            risk_score: None,
            risk_entity_field: None,
            risk_modifiers: sqlx::types::Json(vec![]),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            last_run_at: None,
            last_match_at: None,
            match_count: 0,
            live_match_count: 0,
            archived: false,
            folder: None,
            ai_triage_hints: sqlx::types::Json(Default::default()),
            lookback_minutes: Some(15),
            dataset: None,
            auto_tuning_enabled: true,
            auto_tuning_min_confidence: 0.8,
            auto_tuning_critical: false,
            auto_tuning_disabled_until: None,
            case_visibility: "public".into(),
            case_assigned_group: None,
            alert_mode: AlertMode::Grouped,
            next_run_at: None,
            claimed_by: None,
            claimed_at: None,
            playbook_selector_mode: "none".into(),
            playbook_id: None,
            source_path: None,
            source_repo_url: None,
            kind: "standard".into(),
            alert_cooldown_minutes: None,
            baseline_version: None,
            consecutive_failures: 0,
            failing_since: None,
            last_error: None,
            last_error_at: None,
            canary_events: sqlx::types::Json(vec![]),
        }
    }

    #[test]
    fn repo_sync_changed_rule_detects_query_and_metadata_changes() {
        let base = sample_rule();
        assert!(!repo_sync_changed_rule(&base, &base));

        let mut query_changed = base.clone();
        query_changed.query = r#"class_uid=1007 process.name="pwsh.exe""#.into();
        assert!(repo_sync_changed_rule(&base, &query_changed));

        let mut severity_changed = base.clone();
        severity_changed.severity = Severity::Critical;
        assert!(repo_sync_changed_rule(&base, &severity_changed));

        let mut desc_changed = base.clone();
        desc_changed.description = Some("Updated description".into());
        assert!(repo_sync_changed_rule(&base, &desc_changed));

        let mut tags_changed = base.clone();
        tags_changed.tags.push("windows".into());
        assert!(repo_sync_changed_rule(&base, &tags_changed));

        let mut cron_changed = base.clone();
        cron_changed.schedule_cron = Some("*/15 * * * *".into());
        assert!(repo_sync_changed_rule(&base, &cron_changed));

        let mut lookback_changed = base.clone();
        lookback_changed.lookback_minutes = Some(30);
        assert!(repo_sync_changed_rule(&base, &lookback_changed));

        // Non-synced runtime stats alone do not create a spurious repo_sync version.
        let mut stats_only = base.clone();
        stats_only.match_count = 42;
        assert!(!repo_sync_changed_rule(&base, &stats_only));
    }

    #[test]
    fn locked_import_update_guard_rejects_archived_missing_and_rechecks_promote_and_risk() {
        let repo_id = Uuid::now_v7();
        let path = "rules/powershell.yml";
        let base = sample_rule();
        let lifecycle = ImportLifecycle {
            mode: RuleMode::Alerting,
            realtime: false,
            detection_mode: DetectionMode::Scheduled,
            severity: Severity::High,
            schedule_cron: base.schedule_cron.clone(),
            lookback_minutes: base.lookback_minutes,
        };
        let edit_only = TargetGrants::from_effects([TargetEffect::DetectionEdit]);
        let edit_and_promote =
            TargetGrants::from_effects([TargetEffect::DetectionEdit, TargetEffect::DetectionPromote]);

        // 1. Missing rule (concurrently deleted) -> RuleNotFound
        assert!(matches!(
            validate_locked_import_update_target(
                None,
                None,
                repo_id,
                path,
                &lifecycle,
                &edit_only,
                &base.query,
            ),
            Err(RuleRepositoryError::RuleNotFound { .. })
        ));

        // 2. Concurrently archived rule -> RuleNotFound (must never update or version archived rows!)
        let mut archived = base.clone();
        archived.archived = true;
        assert!(matches!(
            validate_locked_import_update_target(
                Some(&archived),
                Some(repo_id),
                repo_id,
                path,
                &lifecycle,
                &edit_and_promote,
                &base.query,
            ),
            Err(RuleRepositoryError::RuleNotFound { .. })
        ));

        // 3. Rule upgraded to Critical concurrently -> import to High is now a downgrade requiring promote!
        let mut upgraded = base.clone();
        upgraded.severity = Severity::Critical;
        assert!(matches!(
            validate_locked_import_update_target(
                Some(&upgraded),
                Some(repo_id),
                repo_id,
                path,
                &lifecycle,
                &edit_only,
                &base.query,
            ),
            Err(RuleRepositoryError::Forbidden(_))
        ));
        assert!(validate_locked_import_update_target(
            Some(&upgraded),
            Some(repo_id),
            repo_id,
            path,
            &lifecycle,
            &edit_and_promote,
            &base.query,
        )
        .is_ok());

        // 4. Rule moved to `dataset = risk` concurrently while import query has `| risk` -> rejected!
        let mut risk_rule = base.clone();
        risk_rule.dataset = Some("risk".into());
        assert!(matches!(
            validate_locked_import_update_target(
                Some(&risk_rule),
                Some(repo_id),
                repo_id,
                path,
                &lifecycle,
                &edit_and_promote,
                "class_uid=1007 | risk score=50 entity=actor.user.name",
            ),
            Err(RuleRepositoryError::ConversionFailed(_))
        ));

        // 5. The rule no longer comes from this repository -> never overwritten.
        for source in [None, Some(Uuid::now_v7())] {
            assert!(matches!(
                validate_locked_import_update_target(
                    Some(&base),
                    source,
                    repo_id,
                    path,
                    &lifecycle,
                    &edit_and_promote,
                    &base.query,
                ),
                Err(RuleRepositoryError::RuleNotFound { .. })
            ));
        }

        // 6. Pinned to a tenant since the lookup: only that tenant may still update it.
        let mut pinned = base.clone();
        pinned.tags = vec!["tenant:acme".into()];
        let check = |grants: &TargetGrants| {
            validate_locked_import_update_target(
                Some(&pinned),
                Some(repo_id),
                repo_id,
                path,
                &lifecycle,
                grants,
                &base.query,
            )
            .map(|_| ())
        };
        let refused = check(&edit_and_promote).unwrap_err().to_string();
        assert!(refused.contains("already in use"), "{refused}");
        check(&edit_and_promote.clone().with_caller_tenant(Some("acme".into()))).unwrap();
    }

    #[test]
    fn repo_import_rejects_reserved_tenant_tags_for_non_platform_callers_and_preserves_pins() {
        let non_platform = TargetGrants::from_effects([
            TargetEffect::DetectionCreate,
            TargetEffect::DetectionEdit,
        ]);
        let acme_scoped = TargetGrants::from_effects([
            TargetEffect::DetectionCreate,
            TargetEffect::DetectionEdit,
        ])
        .with_caller_tenant(Some("acme".to_string()));
        let bad_tenant_caller = TargetGrants::from_effects([
            TargetEffect::DetectionCreate,
            TargetEffect::DetectionEdit,
        ])
        .with_caller_tenant(Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL.to_string()));
        let platform_admin = TargetGrants::system();

        // 1. Non-platform callers CANNOT import rules carrying any reserved tenant tag
        //    (including whitespace-before-delimiter variants like `"tenant :victim"`).
        for spoof in [
            "tenant:victim",
            "tenant=victim",
            "tenant :victim",
            "tenant\t=victim",
            "TENANT  :victim",
            "tenant:",
        ] {
            let tags = Some(vec!["nano".to_string(), spoof.to_string()]);
            assert!(
                matches!(
                    reconcile_repo_import_tags_for_create(tags.clone(), &non_platform),
                    Err(RuleRepositoryError::Forbidden(_))
                ),
                "non-platform create must reject {spoof:?}"
            );
            assert!(
                matches!(
                    reconcile_repo_import_tags_for_update(&["nano".into()], tags.clone(), &non_platform),
                    Err(RuleRepositoryError::Forbidden(_))
                ),
                "non-platform update must reject {spoof:?}"
            );
            assert!(
                matches!(
                    reconcile_repo_import_tags_for_create(tags.clone(), &acme_scoped),
                    Err(RuleRepositoryError::Forbidden(_))
                ),
                "acme-scoped create must reject {spoof:?}"
            );
            assert!(
                matches!(
                    reconcile_repo_import_tags_for_update(
                        &["nano".into(), "tenant:acme".into()],
                        tags,
                        &acme_scoped
                    ),
                    Err(RuleRepositoryError::Forbidden(_))
                ),
                "acme-scoped update must reject {spoof:?}"
            );
        }

        // 2. Scoped author creating an untagged repo rule gets server-stamped with own tenant.
        let created = reconcile_repo_import_tags_for_create(
            Some(vec!["nano".into(), "windows".into()]),
            &acme_scoped,
        )
        .expect("acme-scoped create of untagged repo rule must succeed")
        .expect("tags present");
        assert_eq!(
            nanosiem_core::auth::rule_tenant_scope_from_tags(&created).as_deref(),
            Some("acme")
        );

        // 3. Upstream repo sync with NO tenant tags preserves existing local `tenant:acme` pin
        //    for `acme`-scoped callers AND platform admin/system syncs, while rejecting unscoped
        //    non-platform operators on tenant-pinned rules!
        let existing_acme = vec!["nano".to_string(), "tenant:acme".to_string()];
        let existing_unpinned = vec!["nano".to_string()];
        let upstream_clean = Some(vec!["nano".to_string(), "updated".to_string()]);
        for grants in [&acme_scoped, &platform_admin] {
            let synced = reconcile_repo_import_tags_for_update(
                &existing_acme,
                upstream_clean.clone(),
                grants,
            )
            .expect("clean upstream sync must preserve existing tenant pin")
            .expect("tags present");
            assert_eq!(
                nanosiem_core::auth::rule_tenant_scope_from_tags(&synced).as_deref(),
                Some("acme")
            );
            assert!(synced.iter().any(|t| t == "updated"));
        }
        assert!(
            matches!(
                reconcile_repo_import_tags_for_update(
                    &existing_acme,
                    upstream_clean.clone(),
                    &non_platform
                ),
                Err(RuleRepositoryError::Forbidden(_))
            ),
            "unscoped non-platform operator must NOT mutate tenant-pinned rule on repo sync"
        );
        // Unscoped non-platform operator CAN still sync an unpinned rule with clean tags.
        let synced_unpinned = reconcile_repo_import_tags_for_update(
            &existing_unpinned,
            upstream_clean.clone(),
            &non_platform,
        )
        .expect("unscoped non-platform operator may sync unpinned rule")
        .unwrap();
        assert_eq!(nanosiem_core::auth::rule_tenant_scope_from_tags(&synced_unpinned), None);

        // 4. Scoped `acme` caller cannot sync/update a rule pinned to `globex` OR an unpinned
        //    default-tenant rule!
        let existing_globex = vec!["nano".to_string(), "tenant:globex".to_string()];
        assert!(matches!(
            reconcile_repo_import_tags_for_update(&existing_globex, upstream_clean.clone(), &acme_scoped),
            Err(RuleRepositoryError::Forbidden(_))
        ));
        assert!(
            matches!(
                reconcile_repo_import_tags_for_update(
                    &existing_unpinned,
                    upstream_clean.clone(),
                    &acme_scoped
                ),
                Err(RuleRepositoryError::Forbidden(_))
            ),
            "acme-scoped caller must NOT overwrite unpinned default-tenant rule on repo sync"
        );

        // 5. Platform admin may import valid explicit tenant tags, but malformed/conflicting fail closed.
        let admin_ok = reconcile_repo_import_tags_for_create(
            Some(vec!["nano".into(), "tenant:acme".into()]),
            &platform_admin,
        )
        .expect("platform admin valid tenant tag allowed")
        .unwrap();
        assert_eq!(
            nanosiem_core::auth::rule_tenant_scope_from_tags(&admin_ok).as_deref(),
            Some("acme")
        );
        assert!(matches!(
            reconcile_repo_import_tags_for_create(
                Some(vec!["tenant:acme".into(), "tenant:globex".into()]),
                &platform_admin
            ),
            Err(RuleRepositoryError::Forbidden(_))
        ));
        assert!(matches!(
            reconcile_repo_import_tags_for_create(Some(vec!["tenant :".into()]), &platform_admin),
            Err(RuleRepositoryError::Forbidden(_))
        ));

        // 6. Malformed/conflicting caller tenant always fails closed.
        assert!(matches!(
            reconcile_repo_import_tags_for_create(upstream_clean.clone(), &bad_tenant_caller),
            Err(RuleRepositoryError::Forbidden(_))
        ));
        assert!(matches!(
            reconcile_repo_import_tags_for_update(&existing_acme, upstream_clean, &bad_tenant_caller),
            Err(RuleRepositoryError::Forbidden(_))
        ));
    }
}
