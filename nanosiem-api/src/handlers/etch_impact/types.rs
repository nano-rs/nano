// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wire DTOs and domain models for `nano/etch` parser impact analysis,
//! change proposals, and verified downstream query migrations.
//!
//! Field names match `nanosiem-web/src/lib/api/parsers-forge.ts` byte-for-byte.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// A field path detected as moved from an old parser output path to a new path
/// (for example `unmapped.actor_email -> actor.user.email_addr`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EtchMovedField {
    pub old_path: String,
    pub new_path: String,
    pub confidence: f64,
    pub sample_matches: usize,
}

/// A field whose dominant JSON output type changed between parser revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EtchTypeChange {
    pub path: String,
    pub old_type: String,
    pub new_type: String,
}

/// A `class_uid` transition observed across paired parser samples.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EtchClassChange {
    pub old_class_uid: u32,
    pub new_class_uid: u32,
    pub is_base_event_recovery: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Structured field- and class-level diff between prior and candidate parser outputs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EtchFieldDiff {
    #[serde(default)]
    pub added_fields: Vec<String>,
    #[serde(default)]
    pub removed_fields: Vec<String>,
    #[serde(default)]
    pub moved_fields: Vec<EtchMovedField>,
    #[serde(default)]
    pub type_changes: Vec<EtchTypeChange>,
    #[serde(default)]
    pub class_uid_changes: Vec<EtchClassChange>,
    #[serde(default)]
    pub samples_compared: usize,
    /// Full set of `class_uid` values emitted across prior and candidate parser
    /// sample outputs AND literal VRL assignments (`P0-1`, `R2-P1-2`) so
    /// class-scoped queries without a source filter are matched even when no
    /// `class_uid` flip occurred.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(ignore)]
    pub emitted_class_uids: Vec<u32>,
    /// `true` when prior or candidate VRL contains a non-literal / dynamic
    /// `class_uid` assignment, indicating static literal extraction cannot
    /// guarantee `emitted_class_uids` is exhaustive (`R2-P1-2`).
    #[serde(default, skip_serializing_if = "is_false")]
    #[schema(ignore)]
    pub has_dynamic_class_uid: bool,
    /// Full set of source slugs stamped or routed by this parser (YAML `name`,
    /// `source_type`, `match_values`, and VRL-emitted `metadata.log_source` /
    /// `source_type` across prior and candidate outputs, P1-9).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schema(ignore)]
    pub emitted_source_types: Vec<String>,
    /// Set when the diff could not compare prior vs candidate cleanly (missing
    /// or uncompilable prior YAML, or zero comparable samples), forcing
    /// `StageForReview` fail-closed instead of assuming purely additive (P1-10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(ignore)]
    pub diff_incomplete_reason: Option<String>,
}

/// 4-gate verification report for a proposed downstream query migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct EtchValidationReport {
    pub parse_ok: bool,
    pub removed_fields_cleared: bool,
    pub live_exec_ok: bool,
    pub live_exec_ms: u64,
    pub live_row_count: Option<usize>,
    pub sample_check_ok: bool,
    pub realtime_compat_ok: bool,
    pub projection_ok: bool,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

impl EtchValidationReport {
    /// Strict gate invariant: a rewrite may only be marked `passed` when syntax,
    /// removed-field clearance, live bounded execution, and real-time compatibility
    /// all succeeded with zero blocking errors.
    pub fn is_passed(&self) -> bool {
        self.parse_ok
            && self.removed_fields_cleared
            && self.live_exec_ok
            && self.realtime_compat_ok
            && self.sample_check_ok
            && self.projection_ok
            && self.errors.is_empty()
    }
}

/// Persisted parser change proposal gated before live promotion when breaking impact exists.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EtchChangeProposal {
    pub id: Uuid,
    pub tenant_id: String,
    pub parser_name: String,
    pub source_type: String,
    pub trigger_kind: String,
    pub status: String,
    pub prior_revision: Option<i32>,
    pub promoted_revision: Option<i32>,
    pub change_reason: String,
    pub field_diff: EtchFieldDiff,
    pub breaking_count: i32,
    pub beneficial_count: i32,
    pub pivt_summary: Option<String>,
    pub reviewed_by: Option<Uuid>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub rolled_back_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,

    // Internal persisted fields retained in-memory for promotion / rollback orchestration
    // without polluting the frontend JSON wire shape.
    #[serde(skip)]
    pub prior_yaml: Option<String>,
    #[serde(skip)]
    pub candidate_yaml: String,
    #[serde(skip)]
    pub candidate_fingerprints: Vec<String>,
    #[serde(skip)]
    pub source_hint: Option<String>,
    #[serde(skip)]
    pub is_builtin_override: bool,
    #[serde(skip)]
    pub created_by: Option<Uuid>,
}

/// Per-object downstream impact item associated with an [`EtchChangeProposal`].
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EtchImpactItem {
    pub id: Uuid,
    pub proposal_id: Uuid,
    pub object_type: String,
    pub object_id: Uuid,
    pub sub_object_id: String,
    pub object_name: String,
    pub owner_id: Option<Uuid>,
    pub impact_severity: String,
    pub affected_fields: Vec<String>,
    pub original_query: String,
    pub proposed_query: Option<String>,
    pub rewrite_source: Option<String>,
    pub rewrite_rationale: Option<String>,
    pub validation_status: String,
    pub validation_report: Option<EtchValidationReport>,
    pub apply_status: String,
    pub applied_at: Option<DateTime<Utc>>,
    pub apply_error: Option<String>,

    // Internal metadata snapshots for optimistic concurrency and structured surface updates
    // (e.g., hunt required_fields / scorer.field, dashboard updated_at, rule detection_mode).
    #[serde(skip)]
    pub tenant_id: String,
    #[serde(skip)]
    pub original_meta_json: Option<serde_json::Value>,
    #[serde(skip)]
    pub proposed_meta_json: Option<serde_json::Value>,
}

/// Unpersisted impact item produced by [`super::scanner::scan_downstream_impact`].
#[derive(Debug, Clone)]
pub struct DraftImpactItem {
    pub object_type: String,
    pub object_id: Uuid,
    pub sub_object_id: String,
    pub object_name: String,
    pub owner_id: Option<Uuid>,
    pub impact_severity: String,
    pub affected_fields: Vec<String>,
    pub original_query: String,
    pub original_meta_json: Option<serde_json::Value>,
    /// `true` when the artifact could not be safely parsed/verified (e.g. nPL
    /// syntax failure or SQL-mode query referencing removed fields), forcing
    /// `StageForReview` (P1-8).
    pub needs_review: bool,
}

impl DraftImpactItem {
    pub fn into_preview_item(self, proposal_id: Uuid, tenant_id: &str) -> EtchImpactItem {
        EtchImpactItem {
            id: Uuid::new_v4(),
            proposal_id,
            object_type: self.object_type,
            object_id: self.object_id,
            sub_object_id: self.sub_object_id,
            object_name: self.object_name,
            owner_id: self.owner_id,
            impact_severity: self.impact_severity,
            affected_fields: self.affected_fields,
            original_query: self.original_query,
            proposed_query: None,
            rewrite_source: None,
            rewrite_rationale: None,
            validation_status: "unvalidated".to_string(),
            validation_report: None,
            apply_status: "pending".to_string(),
            applied_at: None,
            apply_error: None,
            tenant_id: tenant_id.to_string(),
            original_meta_json: self.original_meta_json,
            proposed_meta_json: None,
        }
    }
}

/// Query parameters for `GET /api/parsers/forge/proposals`.
#[derive(Debug, Default, Deserialize, IntoParams)]
pub struct ListProposalsQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub parser_name: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
}

/// Response for `GET /api/parsers/forge/proposals`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ListProposalsResponse {
    pub proposals: Vec<EtchChangeProposal>,
    pub total: i64,
    pub pending_review_count: i64,
}

/// Response for `GET /api/parsers/forge/proposals/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ProposalDetailResponse {
    pub proposal: EtchChangeProposal,
    pub items: Vec<EtchImpactItem>,
}

/// Request body for `POST /api/parsers/forge/proposals/preview`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreviewImpactRequest {
    pub parser_name: String,
    #[serde(default)]
    pub source_type: Option<String>,
    pub candidate_yaml: String,
    #[serde(default)]
    pub samples: Vec<String>,
}

/// Response body for `POST /api/parsers/forge/proposals/preview`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PreviewImpactResponse {
    pub field_diff: EtchFieldDiff,
    pub items: Vec<EtchImpactItem>,
    pub breaking_count: usize,
    pub beneficial_count: usize,
}

/// Request body for `POST /api/parsers/forge/proposals/{id}/migrate`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct MigrateProposalRequest {
    #[serde(default)]
    pub item_id: Option<Uuid>,
    #[serde(default)]
    pub use_pivt: Option<bool>,
}

/// A hunt a parser change did not touch, because the caller's roles hide some
/// log sources and only someone with access to every source may change hunts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct HuntLeftUnchanged {
    pub hunt_id: Uuid,
    /// `[redacted]` when the caller may not view hunts.
    pub name: String,
    pub reason: String,
}

/// Response body for `POST /api/parsers/forge/proposals/{id}/migrate`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MigrateProposalResponse {
    pub proposal: EtchChangeProposal,
    pub items: Vec<EtchImpactItem>,
    /// Hunts left out of the count above are listed in `hunts_left_unchanged`.
    pub all_breaking_validated: bool,
    /// Hunts that use the changed fields and still need someone with access to
    /// every log source.
    #[serde(default)]
    pub hunts_left_unchanged: Vec<HuntLeftUnchanged>,
}

/// Request body for `PUT /api/parsers/forge/proposals/{id}/items/{item_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateImpactItemQueryRequest {
    pub proposed_query: String,
    #[serde(default)]
    pub proposed_required_fields: Option<Vec<String>>,
}

/// Response body for `PUT /api/parsers/forge/proposals/{id}/items/{item_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UpdateImpactItemQueryResponse {
    pub item: EtchImpactItem,
}

/// Request body for `POST /api/parsers/forge/proposals/{id}/approve`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
// Schema renamed for OpenAPI spec uniqueness (NAN-2270): tuning/hunts also defines
// ApproveProposalRequest in enterprise builds. The Rust type name stays untouched.
#[schema(as = EtchApproveProposalRequest)]
pub struct ApproveProposalRequest {
    #[serde(default)]
    pub apply_migrations: Option<bool>,
    #[serde(default)]
    pub force_promote_without_migrations: Option<bool>,
}

/// Response body for `POST /api/parsers/forge/proposals/{id}/approve`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApproveProposalResponse {
    pub proposal: EtchChangeProposal,
    pub items: Vec<EtchImpactItem>,
    pub promoted: bool,
    pub promoted_revision: Option<i32>,
    /// Hunts that use the changed fields and still need someone with access to
    /// every log source. The parser change itself went through.
    #[serde(default)]
    pub hunts_left_unchanged: Vec<HuntLeftUnchanged>,
}

/// Request body for `POST /api/parsers/forge/proposals/{id}/reject`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
// Schema renamed for OpenAPI spec uniqueness (NAN-2270): tuning/hunts also defines
// RejectProposalRequest in enterprise builds. The Rust type name stays untouched.
#[schema(as = EtchRejectProposalRequest)]
pub struct RejectProposalRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `POST /api/parsers/forge/proposals/{id}/reject`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RejectProposalResponse {
    pub proposal: EtchChangeProposal,
}

/// Request body for `POST /api/parsers/forge/proposals/{id}/rollback`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RollbackProposalRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response body for `POST /api/parsers/forge/proposals/{id}/rollback`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RollbackProposalResponse {
    pub proposal: EtchChangeProposal,
    pub items: Vec<EtchImpactItem>,
    pub rolled_back_items: usize,
    pub parser_rolled_back: bool,
    /// Hunts still on the rewritten query. Someone with access to every log
    /// source finishes them by running the rollback again.
    #[serde(default)]
    pub hunts_left_unchanged: Vec<HuntLeftUnchanged>,
}
