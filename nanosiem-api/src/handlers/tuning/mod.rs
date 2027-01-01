// SPDX-License-Identifier: AGPL-3.0-or-later

//! AI Detection Auto-Tuning API Handlers
//!
//! Split into focused submodules by domain:
//! - `types` — request/response types
//! - `baselines` — baseline statistics, metrics, threshold breaches
//! - `proposals` — proposal listing, approval, rejection
//! - `versions` — version history, activation, revert
//! - `logs` — tuning audit logs
//! - `notifications` — tuning notification management
//! - `settings` — per-rule tuning configuration

#[cfg(feature = "enterprise")]
mod baselines;
#[cfg(feature = "enterprise")]
mod exceptions;
#[cfg(feature = "enterprise")]
mod logs;
#[cfg(feature = "enterprise")]
mod notifications;
#[cfg(feature = "enterprise")]
mod proposals;
#[cfg(feature = "enterprise")]
mod scorecard;
#[cfg(feature = "enterprise")]
mod settings;
mod types;
mod versions;

#[cfg(feature = "enterprise")]
pub use baselines::*;
#[cfg(feature = "enterprise")]
pub use exceptions::*;
#[cfg(feature = "enterprise")]
pub use logs::*;
#[cfg(feature = "enterprise")]
pub use notifications::*;
#[cfg(feature = "enterprise")]
pub use proposals::*;
#[cfg(feature = "enterprise")]
pub use scorecard::*;
#[cfg(feature = "enterprise")]
pub use settings::*;
pub use types::*;
pub use versions::*;

// =============================================================================
// SHARED HELPERS
// =============================================================================

/// NAN-2085 / NAN-2088: the reader's effective per-source deny scope for AI
/// tuning artifacts, from the canonical
/// `AuthContext::effective_viewer_scope()`.
///
/// Every route that can surface source-derived tuning data resolves the scope
/// through this single helper: metrics, baselines, breach history, proposal
/// list/detail/mutations, and logs that nest a proposal. That keeps current
/// source restrictions authoritative for every persisted artifact.
/// Background/system callers — the orchestrator, PR recovery, and scheduler —
/// instead use `TuningScope::system()`; their execution scope is never a
/// viewer's authorization.
///
/// NAN-2219: `TuningScope` IS `ArtifactScope`, and tuning proposals/baselines/
/// breaches are gated on `source_types_complete`. `from_scope` therefore reads
/// the scope's per-source RBAC half only. Folding the `audit:view` gate in here
/// made every non-Admin "restricted" and blanked `/api/tuning/*` on tenants
/// with no source scoping configured, because that column ships `DEFAULT FALSE`
/// and was never backfilled.
// The scope composition is open (and unit-tested there); only the AI tuning
// routes that call it are enterprise.
#[cfg(any(test, feature = "enterprise"))]
pub(crate) fn effective_tuning_scope(
    auth: &crate::middleware::AuthContext,
) -> nanosiem_rules::tuning::scope::TuningScope {
    nanosiem_rules::tuning::scope::TuningScope::from_scope(&auth.effective_viewer_scope())
}

// =============================================================================
// OPENAPI DOCUMENTATION
// =============================================================================

/// OpenAPI documentation for tuning endpoints
pub struct TuningApiDoc;

impl utoipa::OpenApi for TuningApiDoc {
    fn openapi() -> utoipa::openapi::OpenApi {
        use utoipa::OpenApi;

        // Rule-version history and rollback use only the open detection schema.
        #[derive(OpenApi)]
        #[openapi(
            paths(
                list_versions,
                get_version,
                activate_version,
                get_rule_versions,
                revert_to_version,
            ),
            components(schemas(
                ApprovalResponse,
                RuleVersionResponse,
            )),
            tags(
                (name = "tuning", description = "AI Detection Auto-Tuning API")
            )
        )]
        struct ApiDoc;

        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
        let mut document = ApiDoc::openapi();

        // AI tuning (baselines, proposals, logs, notifications, settings) reads
        // the enterprise-only tuning tables.
        #[cfg(feature = "enterprise")]
        {
            #[derive(OpenApi)]
            #[openapi(
                paths(
                    get_baseline,
                    get_metrics,
                    get_breaches,
                    list_proposals,
                    get_proposal,
                    approve_proposal,
                    reject_proposal,
                    get_crystallization_scorecard,
                    list_logs,
                    get_log,
                    revert_tuning,
                    list_tuning_notifications,
                    mark_tuning_notification_read,
                    mark_all_tuning_notifications_read,
                    get_tuning_settings,
                    update_tuning_settings,
                    list_rule_exceptions,
                    renew_rule_exception,
                    keep_rule_exception_permanent,
                    remove_rule_exception,
                ),
                components(schemas(
                    ApproveProposalRequest,
                    RejectProposalRequest,
                    RevertRequest,
                    MarkReadRequest,
                    TuningSettings,
                    ApprovalOutcome,
                    RejectionResponse,
                    RenewExceptionRequest,
                    RemoveExceptionRequest,
                    RuleExceptionActionResponse,
                    nanosiem_rules::tuning::RuleExceptionStatus,
                    nanosiem_rules::tuning::RuleExceptionFilter,
                    nanosiem_rules::tuning::RuleExceptionLease,
                    nanosiem_rules::tuning::RuleExceptionListResult,
                    nanosiem_rules::tuning::ExceptionRemovalStrategy,
                    CrystallizationScorecard,
                    CrystallizationClassRow,
                    CrystallizationClassKind,
                    AvgTier2TokensSource,
                ))
            )]
            struct EnterpriseApiDoc;

            document.merge(EnterpriseApiDoc::openapi());
        }

        document
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_and_rollback_routes_publish_complete_failure_contracts() {
        let document = serde_json::to_value(<TuningApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        #[cfg_attr(not(feature = "enterprise"), allow(unused_mut))]
        let mut expected = vec![
            (
                "/api/tuning/versions/{rule_id}/{version_id}/activate",
                &["200", "403", "404", "409", "422", "503", "500"][..],
            ),
            (
                "/api/rules/{id}/versions/{version_id}/revert",
                &["200", "403", "404", "409", "422", "503", "500"][..],
            ),
        ];
        #[cfg(feature = "enterprise")]
        expected.extend([
            (
                "/api/tuning/proposals/{id}/approve",
                &["200", "403", "404", "409", "422", "500"][..],
            ),
            (
                "/api/tuning/logs/{id}/revert",
                &["200", "400", "403", "404", "409", "422", "503", "500"][..],
            ),
            (
                "/api/tuning/exceptions/{id}/renew",
                &["200", "400", "403", "404", "409", "500"][..],
            ),
            (
                "/api/tuning/exceptions/{id}/keep-permanent",
                &["200", "403", "404", "409", "500"][..],
            ),
            (
                "/api/tuning/exceptions/{id}/remove",
                &["200", "403", "404", "409", "422", "500"][..],
            ),
        ]);

        for (path, statuses) in expected {
            let responses = &document["paths"][path]["post"]["responses"];
            assert!(responses.is_object(), "missing POST operation for {path}");
            for status in statuses {
                assert!(
                    responses.get(status).is_some(),
                    "{path} does not document response {status}"
                );
            }
        }
    }
}
