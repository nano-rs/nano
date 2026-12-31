// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano/etch` parser impact analysis, pending review queue, verified `pivt`
//! auto-migrator, and rollback orchestration.

pub mod diff;
pub mod handlers;
pub mod migrator;
pub mod repo;
pub mod scanner;
pub mod types;

pub use diff::compute_parser_field_diff;
pub use handlers::{
    approve_etch_proposal, get_etch_proposal, list_etch_proposals, migrate_etch_proposal,
    preview_etch_proposal_impact, reject_etch_proposal, rollback_etch_proposal,
    update_etch_impact_item, EtchImpactApiDoc,
};
pub use migrator::{
    apply_validated_migrations, generate_and_validate_item_migration, is_pivt_migration_ready,
    rollback_proposal_and_items, validate_rewritten_query, ItemMigrationOutcome, RollbackOutcome,
};
pub use scanner::scan_downstream_impact;
pub use types::*;

use std::collections::HashSet;
use std::time::Duration;

use nanosiem_core::auth::ScopeSet;
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::settings::etch_auto_heal::load_etch_auto_heal_state;
use crate::state::AppState;

use self::repo::NewChangeProposal;

/// Maximum breaking downstream items allowed for unattended `pivt_auto_migrate`
/// within a single auto-heal cycle (`P1-7`). Proposals with more breaking items
/// cleanly stage for human review instead of risking mid-flight cycle timeout.
pub(crate) const MAX_AUTO_MIGRATE_ITEMS: usize = 25;

/// Minimum remaining auto-heal cycle time budget (seconds) required before
/// starting parser promotion and downstream migration apply (`P1-7`).
pub(crate) const MIN_PROMOTE_AND_APPLY_BUDGET_SECS: u64 = 45;

/// Returns `true` when enough cycle time budget remains (at least
/// [`MIN_PROMOTE_AND_APPLY_BUDGET_SECS`]) to safely run promote + apply without
/// getting cancelled mid-flight by the outer auto-heal timeout (`P1-7`).
pub(crate) fn has_promote_and_apply_budget(
    now: tokio::time::Instant,
    deadline: Option<tokio::time::Instant>,
) -> bool {
    deadline.is_none_or(|d| {
        d.saturating_duration_since(now) >= Duration::from_secs(MIN_PROMOTE_AND_APPLY_BUDGET_SECS)
    })
}

/// Candidate parser metadata passed by `parsers_forge_auto_heal` into the
/// impact gate before live parser promotion.
#[derive(Debug, Clone)]
pub(crate) struct AutoHealCandidateInput {
    pub tenant_id: String,
    pub parser_name: String,
    pub source_type: String,
    /// Must match migration 429's `trigger_kind` CHECK constraint
    /// (`auto_heal_drift`, `auto_heal_quarantine`, `manual_repair`, `manual_promote`).
    pub trigger_kind: String,
    pub prior_revision: Option<i32>,
    pub prior_yaml: Option<String>,
    pub candidate_yaml: String,
    pub candidate_fingerprints: Vec<String>,
    pub source_hint: Option<String>,
    pub is_builtin_override: bool,
    pub change_reason: String,
    pub extra_samples: Vec<String>,
    /// Optional auto-heal cycle deadline used to reserve promote+apply time
    /// budget before starting mutations (`P1-7`).
    pub deadline: Option<tokio::time::Instant>,
}

/// Gate decision returned to `parsers_forge_auto_heal` before promoting a repaired
/// or synthesized parser candidate.
#[derive(Debug, Clone)]
pub(crate) enum AutoHealGateDecision {
    /// Zero breaking downstream impact, OR operator selected `auto_promote_notify`.
    ProceedAutoPromote {
        proposal_id: Uuid,
        field_diff: EtchFieldDiff,
        beneficial_count: usize,
    },
    /// Breaking downstream impact detected and held in `pending_review` (either because
    /// policy is `review_required`, or because `pivt_auto_migrate` failed closed).
    StagedForReview {
        proposal_id: Uuid,
        breaking_count: usize,
        failed_migrations: usize,
        reason: String,
    },
    /// `impact_policy == "pivt_auto_migrate"` AND `pivt_auto_migrate == true` AND
    /// ALL breaking items belong to configured `migrate_surfaces` AND 100% of
    /// breaking items passed all 4 validation gates!
    ReadyPivtAutoPromote {
        proposal_id: Uuid,
        field_diff: EtchFieldDiff,
        validated_items: Vec<EtchImpactItem>,
    },
}

/// Pure pre-persistence policy decision for an auto-heal candidate given its
/// impact scan counts, configured `impact_policy`, and eligible surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AutoHealPolicyRoute {
    /// Zero breaking impact, or operator selected `auto_promote_notify`.
    AutoPromote,
    /// `pivt_auto_migrate` policy is active and all breaking surfaces are eligible.
    AttemptPivtAutoMigrate,
    /// Breaking impact detected and held for human review (either `review_required`
    /// policy, or breaking items exist on surfaces excluded from `migrate_surfaces`).
    StageForReview { excluded_surface_count: usize },
}

/// Evaluate which branch of the two-tier impact gate applies to a scanned candidate.
pub(crate) fn decide_auto_heal_policy_route(
    impact_policy: &str,
    pivt_auto_migrate: bool,
    migrate_surfaces: &[String],
    breaking_object_types: &[&str],
) -> AutoHealPolicyRoute {
    if breaking_object_types.is_empty() || impact_policy == "auto_promote_notify" {
        return AutoHealPolicyRoute::AutoPromote;
    }
    if impact_policy == "pivt_auto_migrate" && pivt_auto_migrate {
        let allowed_surfaces: HashSet<String> = migrate_surfaces
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        let excluded_surface_count = breaking_object_types
            .iter()
            .filter(|ty| !allowed_surfaces.contains(&ty.to_ascii_lowercase()))
            .count();
        if excluded_surface_count == 0 {
            return AutoHealPolicyRoute::AttemptPivtAutoMigrate;
        }
        return AutoHealPolicyRoute::StageForReview {
            excluded_surface_count,
        };
    }
    AutoHealPolicyRoute::StageForReview {
        excluded_surface_count: 0,
    }
}

/// Safety-guarded policy decision layering incomplete-diff (`P1-10`),
/// unparseable/SQL query (`P1-8`), per-cycle item cap, and promote-budget
/// checks (`P1-7`) over [`decide_auto_heal_policy_route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GuardedAutoHealRoute {
    AutoPromote,
    AttemptPivtAutoMigrate,
    StageForReview {
        excluded_surface_count: usize,
        forced_reason: Option<String>,
    },
}

/// Evaluate the auto-heal gate route with fail-closed soundness and budget guards.
pub(crate) fn decide_auto_heal_policy_route_guarded(
    impact_policy: &str,
    pivt_auto_migrate: bool,
    migrate_surfaces: &[String],
    breaking_object_types: &[&str],
    diff_incomplete_reason: Option<&str>,
    needs_review_count: usize,
    has_promote_budget: bool,
) -> GuardedAutoHealRoute {
    // P1-10: Never treat an incomplete diff (missing/uncompilable prior YAML or
    // 0 test samples) as purely additive — ALWAYS stage for human review.
    if let Some(incomplete) = diff_incomplete_reason {
        return GuardedAutoHealRoute::StageForReview {
            excluded_surface_count: 0,
            forced_reason: Some(format!(
                "Parser field diff was incomplete ({incomplete}); staged for human review instead of auto-promoting."
            )),
        };
    }

    // P1-8 / R2-P2: Never silently auto-promote when any impacted downstream
    // query failed static nPL parsing (hitting a breaking field/class or parser
    // slug), uses SQL mode referencing breaking fields, or has malformed hunt
    // pivots. Unrelated broken queries / dashboard `$var` panels are NOT counted.
    if needs_review_count > 0 {
        return GuardedAutoHealRoute::StageForReview {
            excluded_surface_count: 0,
            forced_reason: Some(format!(
                "{needs_review_count} impacted downstream query item(s) could not be statically verified (unparseable query, SQL mode, or malformed hunt pivots); staged for human review."
            )),
        };
    }

    match decide_auto_heal_policy_route(
        impact_policy,
        pivt_auto_migrate,
        migrate_surfaces,
        breaking_object_types,
    ) {
        AutoHealPolicyRoute::AutoPromote => {
            if !has_promote_budget {
                GuardedAutoHealRoute::StageForReview {
                    excluded_surface_count: 0,
                    forced_reason: Some(
                        "Insufficient auto-heal cycle time budget remaining to promote safely; staged for human review."
                            .to_string(),
                    ),
                }
            } else {
                GuardedAutoHealRoute::AutoPromote
            }
        }
        AutoHealPolicyRoute::AttemptPivtAutoMigrate => {
            // P1-7: Bound the number of items auto-migrated in one cycle.
            if breaking_object_types.len() > MAX_AUTO_MIGRATE_ITEMS {
                return GuardedAutoHealRoute::StageForReview {
                    excluded_surface_count: 0,
                    forced_reason: Some(format!(
                        "Proposal affects {} breaking downstream items, exceeding the per-cycle auto-migration cap of {MAX_AUTO_MIGRATE_ITEMS}; staged for human review.",
                        breaking_object_types.len()
                    )),
                };
            }
            if !has_promote_budget {
                return GuardedAutoHealRoute::StageForReview {
                    excluded_surface_count: 0,
                    forced_reason: Some(
                        "Insufficient auto-heal cycle time budget remaining for pivt auto-migration and promotion; staged for human review."
                            .to_string(),
                    ),
                };
            }
            GuardedAutoHealRoute::AttemptPivtAutoMigrate
        }
        AutoHealPolicyRoute::StageForReview {
            excluded_surface_count,
        } => GuardedAutoHealRoute::StageForReview {
            excluded_surface_count,
            forced_reason: None,
        },
    }
}

/// Evaluate downstream impact for a candidate auto-heal parser change, persist
/// its proposal + impact items, enforce the configured `impact_policy` (failing
/// closed to `pending_review` whenever any breaking item cannot be verified),
/// and return the gate decision to `parsers_forge_auto_heal`.
pub(crate) async fn evaluate_and_gate_auto_heal_candidate(
    state: &AppState,
    input: AutoHealCandidateInput,
) -> Result<AutoHealGateDecision, ApiError> {
    let settings = load_etch_auto_heal_state(&state.pool).await?;

    // P2: Check for an existing identical pending proposal OR an operator-rejected
    // proposal from the last 7 days BEFORE running diffs/LLM calls or auto-promoting.
    let existing_match = repo::find_matching_pending_or_recent_rejected_proposal(
        &state.pool,
        &input.tenant_id,
        &input.parser_name,
        &input.candidate_yaml,
    )
    .await?;
    if let Some(ref existing) = existing_match {
        if existing.status == "rejected" {
            let reason = format!(
                "Identical candidate YAML for `{}` was rejected by an operator within the last {} days (proposal {}); suppressing automatic re-proposal.",
                input.parser_name,
                repo::REJECTED_CANDIDATE_SUPPRESSION_DAYS,
                existing.id
            );
            return Ok(AutoHealGateDecision::StagedForReview {
                proposal_id: existing.id,
                breaking_count: existing.breaking_count.max(0) as usize,
                failed_migrations: 0,
                reason,
            });
        }
    }

    let (field_diff, candidate_outputs) = compute_parser_field_diff(
        crate::handlers::parsers_forge_auto_heal::AUTO_HEAL,
        input.prior_yaml.as_deref(),
        &input.candidate_yaml,
        &input.extra_samples,
    )
    .await?;

    let draft_items = scanner::scan_downstream_impact_with_context(
        state,
        &input.tenant_id,
        Some(&input.parser_name),
        &input.source_type,
        input.source_hint.as_deref(),
        &field_diff,
    )
    .await?;
    let breaking_types: Vec<&str> = draft_items
        .iter()
        .filter(|i| i.impact_severity == "breaking")
        .map(|i| i.object_type.as_str())
        .collect();
    let breaking_count = breaking_types.len();
    let beneficial_count = draft_items
        .iter()
        .filter(|i| i.impact_severity == "beneficial")
        .count();
    let needs_review_count = draft_items.iter().filter(|i| i.needs_review).count();

    let has_budget = has_promote_and_apply_budget(tokio::time::Instant::now(), input.deadline);
    let route = decide_auto_heal_policy_route_guarded(
        &settings.impact_policy,
        settings.pivt_auto_migrate,
        &settings.migrate_surfaces,
        &breaking_types,
        field_diff.diff_incomplete_reason.as_deref(),
        needs_review_count,
        has_budget,
    );

    // 1. Safe path: zero breaking impact (and complete diff + zero needs_review), OR policy is `auto_promote_notify`.
    if matches!(route, GuardedAutoHealRoute::AutoPromote) {
        let summary = if breaking_count > 0 {
            Some(format!(
                "Auto-promoted under auto_promote_notify policy with {breaking_count} breaking and {beneficial_count} unblocked downstream item(s)."
            ))
        } else if beneficial_count > 0 {
            Some(format!(
                "Auto-promoted with zero breaking impact ({beneficial_count} downstream item(s) unblocked)."
            ))
        } else {
            None
        };

        let (proposal, _items) = repo::insert_proposal_with_items(
            &state.pool,
            &NewChangeProposal {
                tenant_id: input.tenant_id.clone(),
                parser_name: input.parser_name.clone(),
                source_type: input.source_type.clone(),
                trigger_kind: input.trigger_kind,
                status: "auto_migrating".to_string(),
                prior_revision: input.prior_revision,
                promoted_revision: None,
                prior_yaml: input.prior_yaml,
                candidate_yaml: input.candidate_yaml,
                candidate_fingerprints: input.candidate_fingerprints,
                source_hint: input.source_hint,
                is_builtin_override: input.is_builtin_override,
                change_reason: input.change_reason,
                field_diff: field_diff.clone(),
                breaking_count: breaking_count as i32,
                beneficial_count: beneficial_count as i32,
                pivt_summary: summary,
                created_by: None,
            },
            &draft_items,
        )
        .await?;

        return Ok(AutoHealGateDecision::ProceedAutoPromote {
            proposal_id: proposal.id,
            field_diff,
            beneficial_count,
        });
    }

    // 2. Verified `pivt_auto_migrate` path (strict fail-closed).
    //    Zero-impact non-AI guard: if no AI / pivt provider is configured in this
    //    deployment, skip AI auto-migration cleanly and fall through to human
    //    `pending_review` staging identically to `review_required`.
    if matches!(route, GuardedAutoHealRoute::AttemptPivtAutoMigrate) {
        let (pivt_ready, pivt_reason) = is_pivt_migration_ready(state).await;
        if pivt_ready {
        // Deduplicate against an identical pending_review proposal that already failed
        // closed under pivt auto-migration so repeated ticks don't spam proposals or burn LLM calls.
        if let Some(ref existing) = existing_match {
            if existing.status == "pending_review"
                && existing
                    .pivt_summary
                    .as_deref()
                    .is_some_and(|s| s.starts_with("Auto-migration failed closed"))
            {
                let reason = format!(
                    "Identical pending review proposal {} already failed closed for `{}`; awaiting human review.",
                    existing.id, input.parser_name
                );
                return Ok(AutoHealGateDecision::StagedForReview {
                    proposal_id: existing.id,
                    breaking_count: existing.breaking_count.max(0) as usize,
                    failed_migrations: breaking_count,
                    reason,
                });
            }
        }

        let (proposal, items) = repo::insert_proposal_with_items(
            &state.pool,
            &NewChangeProposal {
                tenant_id: input.tenant_id.clone(),
                parser_name: input.parser_name.clone(),
                source_type: input.source_type.clone(),
                trigger_kind: input.trigger_kind,
                status: "auto_migrating".to_string(),
                prior_revision: input.prior_revision,
                promoted_revision: None,
                prior_yaml: input.prior_yaml,
                candidate_yaml: input.candidate_yaml,
                candidate_fingerprints: input.candidate_fingerprints,
                source_hint: input.source_hint,
                is_builtin_override: input.is_builtin_override,
                change_reason: input.change_reason,
                field_diff: field_diff.clone(),
                breaking_count: breaking_count as i32,
                beneficial_count: beneficial_count as i32,
                pivt_summary: None,
                created_by: None,
            },
            &draft_items,
        )
        .await?;

        let system_scope = ScopeSet::unrestricted();
        let mut migrated_items = Vec::with_capacity(items.len());
        let mut failed_migrations = 0usize;
        let mut budget_exhausted = false;

        for item in &items {
            if item.impact_severity != "breaking" {
                migrated_items.push(item.clone());
                continue;
            }
            // P1-7: Stop before starving the promote+apply reserve budget.
            if !has_promote_and_apply_budget(tokio::time::Instant::now(), input.deadline) {
                budget_exhausted = true;
                failed_migrations += 1;
                migrated_items.push(item.clone());
                continue;
            }
            let outcome = generate_and_validate_item_migration(
                state,
                &input.tenant_id,
                &system_scope,
                item,
                &field_diff,
                &candidate_outputs,
                pivt_ready,
            )
            .await?;

            let persisted = repo::update_impact_item_migration(
                &state.pool,
                &input.tenant_id,
                proposal.id,
                item.id,
                &["auto_migrating"],
                outcome.proposed_query.as_deref(),
                outcome.proposed_meta_json.as_ref(),
                outcome.rewrite_source.as_deref(),
                outcome.rewrite_rationale.as_deref(),
                &outcome.validation_status,
                Some(&outcome.validation_report),
            )
            .await?;

            if persisted.validation_status != "passed" {
                failed_migrations += 1;
            }
            migrated_items.push(persisted);
        }

        if failed_migrations == 0
            && !has_promote_and_apply_budget(tokio::time::Instant::now(), input.deadline)
        {
            budget_exhausted = true;
        }

        if failed_migrations == 0 && !budget_exhausted {
            let summary = format!(
                "All {breaking_count} breaking downstream item(s) passed 4-gate validation and are ready for verified auto-promotion."
            );
            let _ = repo::cas_update_proposal_status(
                &state.pool,
                &input.tenant_id,
                proposal.id,
                &["auto_migrating"],
                "auto_migrating",
                None,
                false,
                None,
                Some(&summary),
                None,
                false,
                false,
                false,
            )
            .await?;

            let validated_breaking: Vec<EtchImpactItem> = migrated_items
                .into_iter()
                .filter(|i| i.impact_severity == "breaking")
                .collect();

            return Ok(AutoHealGateDecision::ReadyPivtAutoPromote {
                proposal_id: proposal.id,
                field_diff,
                validated_items: validated_breaking,
            });
        }

        // Fail closed: downgrade from `auto_migrating` to `pending_review`.
        let reason = if budget_exhausted {
            format!(
                "Auto-migration paused: remaining auto-heal cycle time budget dropped below the {MIN_PROMOTE_AND_APPLY_BUDGET_SECS}s promote+apply safety reserve. Staged for human review."
            )
        } else if !pivt_ready {
            format!(
                "Auto-migration failed closed on {failed_migrations}/{breaking_count} breaking item(s) ({}). Staged for human review.",
                pivt_reason.as_deref().unwrap_or("pivt unavailable")
            )
        } else {
            format!(
                "Auto-migration failed closed: {failed_migrations}/{breaking_count} breaking item(s) did not pass 4-gate validation. Staged for human review."
            )
        };

        let staged_proposal = repo::cas_update_proposal_status(
            &state.pool,
            &input.tenant_id,
            proposal.id,
            &["auto_migrating"],
            "pending_review",
            None,
            false,
            None,
            Some(&reason),
            None,
            false,
            false,
            false,
        )
        .await?;

        let _ = repo::supersede_older_pending_for_parser(
            &state.pool,
            &input.tenant_id,
            &input.parser_name,
            staged_proposal.id,
        )
        .await;

        repo::notify_proposal_event(
            &state.pool,
            &staged_proposal,
            &migrated_items,
            "proposal_pending_review",
            format!("Review required for `{}`", staged_proposal.parser_name),
            reason.clone(),
        )
        .await;

        return Ok(AutoHealGateDecision::StagedForReview {
            proposal_id: staged_proposal.id,
            breaking_count,
            failed_migrations,
            reason,
        });
        }
    }

    // 3. Stage-for-review path (`review_required`, incomplete diff, unparseable/SQL items,
    //    over item cap, insufficient cycle budget, or excluded surfaces).
    let (excluded_surface_count, forced_reason) = match route {
        GuardedAutoHealRoute::StageForReview {
            excluded_surface_count,
            forced_reason,
        } => (excluded_surface_count, forced_reason),
        _ => (0, None),
    };

    // Deduplicate: if an identical `pending_review` proposal (same tenant, parser_name,
    // and candidate_yaml SHA-256) already exists, skip creating a duplicate proposal or notification.
    if let Some(existing) = existing_match.filter(|p| p.status == "pending_review") {
        let reason = format!(
            "Identical pending review proposal {} already exists for `{}`; skipping duplicate.",
            existing.id, input.parser_name
        );
        return Ok(AutoHealGateDecision::StagedForReview {
            proposal_id: existing.id,
            breaking_count: existing.breaking_count.max(0) as usize,
            failed_migrations: excluded_surface_count,
            reason,
        });
    }

    let reason = if let Some(forced) = forced_reason {
        forced
    } else if excluded_surface_count > 0 {
        format!(
            "{excluded_surface_count} breaking item(s) belong to surface(s) excluded from auto-migration; held for human review."
        )
    } else {
        format!(
            "Parser change affects {breaking_count} breaking downstream query item(s) and requires operator review before promotion."
        )
    };
    let (proposal, items) = repo::insert_proposal_with_items(
        &state.pool,
        &NewChangeProposal {
            tenant_id: input.tenant_id.clone(),
            parser_name: input.parser_name.clone(),
            source_type: input.source_type.clone(),
            trigger_kind: input.trigger_kind,
            status: "pending_review".to_string(),
            prior_revision: input.prior_revision,
            promoted_revision: None,
            prior_yaml: input.prior_yaml,
            candidate_yaml: input.candidate_yaml,
            candidate_fingerprints: input.candidate_fingerprints,
            source_hint: input.source_hint,
            is_builtin_override: input.is_builtin_override,
            change_reason: input.change_reason,
            field_diff: field_diff.clone(),
            breaking_count: breaking_count as i32,
            beneficial_count: beneficial_count as i32,
            pivt_summary: Some(reason.clone()),
            created_by: None,
        },
        &draft_items,
    )
    .await?;

    let _ = repo::supersede_older_pending_for_parser(
        &state.pool,
        &input.tenant_id,
        &input.parser_name,
        proposal.id,
    )
    .await;

    // R2-P2: Emit the `pending_review` notification BEFORE running the best-effort
    // deterministic preview loop so notifications are NEVER lost if the cycle
    // deadline cancels preview validation mid-loop.
    repo::notify_proposal_event(
        &state.pool,
        &proposal,
        &items,
        "proposal_pending_review",
        format!("Review required for `{}`", proposal.parser_name),
        reason.clone(),
    )
    .await;

    // Best-effort offline deterministic AST preview ($0 AI cost) so the review sheet
    // already shows verified candidate rewrites for clean field moves, strictly
    // bounded by `input.deadline`.
    let system_scope = ScopeSet::unrestricted();
    for item in &items {
        if item.impact_severity != "breaking" {
            continue;
        }
        let outcome_opt = if let Some(deadline) = input.deadline {
            let now = tokio::time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining < Duration::from_secs(2) {
                break;
            }
            match tokio::time::timeout(
                remaining,
                generate_and_validate_item_migration(
                    state,
                    &input.tenant_id,
                    &system_scope,
                    item,
                    &field_diff,
                    &candidate_outputs,
                    false,
                ),
            )
            .await
            {
                Ok(Ok(outcome)) => Some(outcome),
                Ok(Err(_)) => None,
                Err(_) => break,
            }
        } else {
            generate_and_validate_item_migration(
                state,
                &input.tenant_id,
                &system_scope,
                item,
                &field_diff,
                &candidate_outputs,
                false,
            )
            .await
            .ok()
        };

        if let Some(outcome) = outcome_opt {
            if outcome.proposed_query.is_some() {
                let _ = repo::update_impact_item_migration(
                    &state.pool,
                    &input.tenant_id,
                    proposal.id,
                    item.id,
                    &["pending_review"],
                    outcome.proposed_query.as_deref(),
                    outcome.proposed_meta_json.as_ref(),
                    outcome.rewrite_source.as_deref(),
                    outcome.rewrite_rationale.as_deref(),
                    &outcome.validation_status,
                    Some(&outcome.validation_report),
                )
                .await;
            }
        }
    }

    Ok(AutoHealGateDecision::StagedForReview {
        proposal_id: proposal.id,
        breaking_count,
        failed_migrations: excluded_surface_count,
        reason,
    })
}

/// Finalize a [`AutoHealGateDecision::ProceedAutoPromote`] proposal after
/// `parsers_forge_auto_heal` finishes promoting the candidate: mark it
/// `promoted_auto`, supersede any older pending proposals for this parser,
/// and notify admins + content owners when downstream impact exists.
pub(crate) async fn finalize_auto_promoted_proposal(
    state: &AppState,
    tenant_id: &str,
    proposal_id: Uuid,
    promoted_revision: Option<i32>,
) -> Result<(), ApiError> {
    let updated = repo::cas_update_proposal_status(
        &state.pool,
        tenant_id,
        proposal_id,
        &["auto_migrating"],
        "promoted_auto",
        promoted_revision,
        false,
        None,
        None,
        None,
        false,
        true,
        false,
    )
    .await?;

    let _ = repo::supersede_older_pending_for_parser(
        &state.pool,
        tenant_id,
        &updated.parser_name,
        updated.id,
    )
    .await;

    let items = if updated.breaking_count > 0 || updated.beneficial_count > 0 {
        repo::get_proposal_with_items(&state.pool, tenant_id, proposal_id)
            .await
            .ok()
            .flatten()
            .map(|(_, items)| items)
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let rev_suffix = promoted_revision
        .map(|r| format!(" (rev {r})"))
        .unwrap_or_default();
    let (kind, title, message) = if updated.breaking_count > 0 {
        (
            "proposal_auto_promoted_with_impact",
            format!(
                "Parser `{}` auto-promoted ({} impacted)",
                updated.parser_name, updated.breaking_count
            ),
            format!(
                "Auto-heal promoted `{}`{} under auto_promote_notify with {} breaking downstream query item(s) requiring follow-up.",
                updated.parser_name, rev_suffix, updated.breaking_count
            ),
        )
    } else if updated.beneficial_count > 0 {
        (
            "proposal_auto_promoted_beneficial",
            format!(
                "Parser `{}` updated ({} unblocked)",
                updated.parser_name, updated.beneficial_count
            ),
            format!(
                "Auto-heal updated `{}`{} with zero breaking changes, unblocking {} downstream query item(s).",
                updated.parser_name, rev_suffix, updated.beneficial_count
            ),
        )
    } else {
        (
            "proposal_auto_promoted_clean",
            format!("Parser `{}` auto-updated by Etch", updated.parser_name),
            format!(
                "Etch auto-healed and promoted `{}`{} with zero breaking downstream impact.",
                updated.parser_name, rev_suffix
            ),
        )
    };
    repo::notify_proposal_event(&state.pool, &updated, &items, kind, title, message).await;

    Ok(())
}

/// Finalize a [`AutoHealGateDecision::ReadyPivtAutoPromote`] proposal after the
/// parser has been promoted AND all validated downstream migrations have been
/// applied cleanly (zero `apply_status == "failed"` / `"modified_since"`).
pub(crate) async fn finalize_pivt_auto_promoted_proposal(
    state: &AppState,
    tenant_id: &str,
    proposal_id: Uuid,
    promoted_revision: Option<i32>,
) -> Result<(EtchChangeProposal, Vec<EtchImpactItem>), ApiError> {
    let (proposal, items) = repo::get_proposal_with_items(&state.pool, tenant_id, proposal_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("proposal {proposal_id} not found")))?;

    let applied_count = items
        .iter()
        .filter(|i| i.apply_status == "applied")
        .count();
    let summary = format!(
        "Auto-migrated and promoted with pivt ({applied_count} downstream query item(s) updated and verified)."
    );

    let updated = repo::cas_update_proposal_status(
        &state.pool,
        tenant_id,
        proposal.id,
        &["auto_migrating"],
        "promoted_pivt_auto",
        promoted_revision,
        false,
        None,
        Some(&summary),
        None,
        false,
        true,
        false,
    )
    .await?;

    let _ = repo::supersede_older_pending_for_parser(
        &state.pool,
        tenant_id,
        &updated.parser_name,
        updated.id,
    )
    .await;

    repo::notify_proposal_event(
        &state.pool,
        &updated,
        &items,
        "proposal_pivt_auto_migrated",
        format!("Parser `{}` auto-migrated with pivt", updated.parser_name),
        summary,
    )
    .await;

    Ok((updated, items))
}

/// Mark a transient `auto_migrating` proposal `rejected` (without setting
/// `reviewed_at`, so it does NOT trigger 7-day operator-rejection suppression)
/// if live parser promotion failed or aborted due to a CAS conflict before commit.
pub(crate) async fn abort_auto_promote_proposal(
    state: &AppState,
    tenant_id: &str,
    proposal_id: Uuid,
    reason: &str,
) {
    if let Err(err) = repo::cas_update_proposal_status(
        &state.pool,
        tenant_id,
        proposal_id,
        &["auto_migrating"],
        "rejected",
        None,
        false,
        None,
        Some(reason),
        None,
        false,
        false,
        false,
    )
    .await
    {
        tracing::warn!(
            tenant_id,
            proposal_id = %proposal_id,
            error = %err,
            "failed marking aborted auto-heal proposal rejected"
        );
    }
}

/// Update proposal status and notify admins + content owners after a failed
/// `pivt` auto-migration apply triggered a fail-closed rollback.
///
/// Only transitions back to `pending_review` (clearing `promoted_revision`) when
/// BOTH `parser_rolled_back` AND `all_items_reverted` are `true`; otherwise
/// transitions to retryable `rollback_failed` so an operator can retry `POST /rollback` (`P1-3`).
pub(crate) async fn downgrade_failed_pivt_apply_proposal(
    state: &AppState,
    tenant_id: &str,
    proposal_id: Uuid,
    summary: &str,
    parser_rolled_back: bool,
    all_items_reverted: bool,
) {
    let fully_reverted = parser_rolled_back && all_items_reverted;
    let target_status = if fully_reverted {
        "pending_review"
    } else {
        "rollback_failed"
    };
    let updated = match repo::cas_update_proposal_status(
        &state.pool,
        tenant_id,
        proposal_id,
        &["auto_migrating"],
        target_status,
        None,
        fully_reverted,
        None,
        Some(summary),
        None,
        false,
        false,
        !fully_reverted && parser_rolled_back,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!(
                tenant_id,
                proposal_id = %proposal_id,
                error = %err,
                "failed updating proposal status after pivt auto-apply rollback"
            );
            return;
        }
    };

    if fully_reverted {
        let _ = repo::supersede_older_pending_for_parser(
            &state.pool,
            tenant_id,
            &updated.parser_name,
            updated.id,
        )
        .await;
    }

    let items = repo::get_proposal_with_items(&state.pool, tenant_id, proposal_id)
        .await
        .ok()
        .flatten()
        .map(|(_, items)| items)
        .unwrap_or_default();
    let (kind, title) = if fully_reverted {
        (
            "proposal_pending_review",
            format!("Review required for `{}` (pivt apply rolled back)", updated.parser_name),
        )
    } else {
        (
            "proposal_rollback_incomplete",
            format!("Action required: rollback incomplete for `{}`", updated.parser_name),
        )
    };
    repo::notify_proposal_event(
        &state.pool,
        &updated,
        &items,
        kind,
        title,
        summary.to_string(),
    )
    .await;
}

#[cfg(test)]
mod tests;
