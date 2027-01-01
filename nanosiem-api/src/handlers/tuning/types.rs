// SPDX-License-Identifier: AGPL-3.0-or-later

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_rules::tuning::{
    ExceptionRemovalStrategy, ProposalType, RuleExceptionFilter, RuleExceptionLease, TuningStatus,
};

/// Query parameters for listing proposals
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListProposalsQuery {
    /// Filter by rule ID
    #[serde(default, with = "nanosiem_core::typeid::rule::opt")]
    #[param(value_type = Option<String>)]
    pub rule_id: Option<Uuid>,
    /// Filter by status
    pub status: Option<TuningStatus>,
    /// Filter by proposal type (query_tuning or hint_update)
    pub proposal_type: Option<ProposalType>,
    /// Limit number of results
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Offset for pagination
    #[serde(default)]
    pub offset: i64,
}

/// Query parameters for listing metrics
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListMetricsQuery {
    /// Limit number of results
    pub limit: Option<i64>,
}

/// Query parameters for listing breaches
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListBreachesQuery {
    /// Limit number of results
    pub limit: Option<i64>,
}

pub(crate) fn default_limit() -> i64 {
    50
}

/// Largest page `GET /api/tuning/proposals` and `GET /api/tuning/logs` serve.
pub(crate) const MAX_PAGE_LIMIT: i64 = 200;

/// Clamp a caller-supplied page to `limit` in `1..=max` and a non-negative
/// `offset`, so `limit=0`, `limit=-5` or `offset=-1` never reach SQL (Postgres
/// rejects a negative LIMIT/OFFSET) and a huge limit cannot dump the table.
pub(crate) fn clamp_page(limit: i64, offset: i64, max: i64) -> (i64, i64) {
    (limit.clamp(1, max), offset.max(0))
}

/// Clamp an optional `limit` to `1..=max`, using `default` when it is absent.
pub(crate) fn clamp_optional_limit(limit: Option<i64>, default: i64, max: i64) -> i64 {
    limit.unwrap_or(default).clamp(1, max)
}

/// Query parameters for listing logs
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListLogsQuery {
    /// Filter by rule ID
    #[serde(default, with = "nanosiem_core::typeid::rule::opt")]
    #[param(value_type = Option<String>)]
    pub rule_id: Option<Uuid>,
    /// Filter by status
    pub status: Option<TuningStatus>,
    /// Limit number of results
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Offset for pagination
    #[serde(default)]
    pub offset: i64,
}

/// Request to approve a tuning proposal
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ApproveProposalRequest {
    /// Optional comment from approver
    pub comment: Option<String>,
    /// Optional modified query — if provided, overrides the AI-proposed query.
    /// Allows analysts to tweak the proposal before approving.
    pub modified_query: Option<String>,
    /// Skip syntax validation (default: false). Requires detections:promote and a non-empty comment.
    #[serde(default)]
    pub skip_validation: bool,
    /// Optional time-to-live in days (`1..=365`; omit or `null` for permanent).
    /// Common presets: 30, 90. When set on a query-tuning approval, records an
    /// expiring rule exception lease for scheduled re-review (NAN-6447).
    #[serde(default)]
    pub ttl_days: Option<u32>,
}

/// Request to reject a tuning proposal
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RejectProposalRequest {
    /// Reason for rejection
    pub reason: String,
}

/// Request to revert a tuning
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RevertRequest {
    /// Version ID to revert to
    pub version_id: i32,
    /// Reason for revert
    pub reason: String,
}

/// Request to mark notification as read
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MarkReadRequest {
    /// Optional timestamp (defaults to now)
    pub read_at: Option<DateTime<Utc>>,
}

/// Rule-level tuning settings
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct TuningSettings {
    /// Whether auto-tuning is enabled for this rule
    pub auto_tuning_enabled: bool,
    /// Minimum confidence threshold (0.0 - 1.0)
    pub auto_tuning_min_confidence: f64,
    /// Whether this rule is marked as critical (no auto-tuning)
    pub auto_tuning_critical: bool,
    /// Timestamp until which auto-tuning is disabled (cooldown)
    pub auto_tuning_disabled_until: Option<DateTime<Utc>>,
    /// Whether to automatically apply high-confidence proposals without manual review
    pub auto_apply_enabled: bool,
}

/// Response for proposal approval
#[derive(Debug, Clone, Copy, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalOutcome {
    Applied,
    PrOpened,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ApprovalResponse {
    pub success: bool,
    pub message: String,
    pub version_id: Option<i32>,
    pub outcome: Option<ApprovalOutcome>,
    pub status: Option<TuningStatus>,
    pub pr_url: Option<String>,
    pub effective_query: Option<String>,
    /// True when PostgreSQL committed but real-time ClickHouse DDL will retry.
    pub runtime_sync_pending: bool,
    pub runtime_sync_error: Option<String>,
    /// Rule exception lease ID created when approved with `ttl_days` (NAN-6447).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_lease_id: Option<Uuid>,
    /// Expiration timestamp of the created exception lease (NAN-6447).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exception_expires_at: Option<DateTime<Utc>>,
}

/// Query parameters for listing rule exception leases (`GET /api/tuning/exceptions`)
#[derive(Debug, Deserialize, Default, utoipa::IntoParams)]
pub struct ListExceptionsQuery {
    /// Filter by status: `review_due`, `active`, or `all` (default: `all`)
    pub status: Option<RuleExceptionFilter>,
    /// Limit number of results (1..=200, default: 50)
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Offset for pagination
    #[serde(default)]
    pub offset: i64,
}

/// Request to renew an expiring/expired rule exception lease (`POST /api/tuning/exceptions/{id}/renew`)
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RenewExceptionRequest {
    /// New TTL in days from now (`1..=365`; common presets: 30, 90)
    pub ttl_days: u32,
}

/// Optional request body for removing a rule exception (`POST /api/tuning/exceptions/{id}/remove`)
#[derive(Debug, Deserialize, Default, utoipa::ToSchema)]
pub struct RemoveExceptionRequest {
    /// Optional audit reason recorded on the new detection rule version
    #[serde(default)]
    pub reason: Option<String>,
}

/// Response for rule exception lease review actions (renew, keep-permanent, remove)
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RuleExceptionActionResponse {
    pub success: bool,
    pub message: String,
    pub exception: RuleExceptionLease,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_id: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removal_strategy: Option<ExceptionRemovalStrategy>,
    pub runtime_sync_pending: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_sync_error: Option<String>,
}

/// Response for proposal rejection
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RejectionResponse {
    pub success: bool,
    pub message: String,
}

/// Response for rule version
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RuleVersionResponse {
    pub id: i32,
    #[serde(with = "nanosiem_core::typeid::rule")]
    #[schema(value_type = String)]
    pub rule_id: Uuid,
    pub version_number: i32,
    pub query: String,
    pub name: String,
    pub description: Option<String>,
    pub severity: String,
    pub enabled: bool,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    #[serde(with = "nanosiem_core::typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub created_by: Option<Uuid>,
    pub created_by_name: Option<String>,
    pub change_reason: String,
    pub tuning_proposal_id: Option<Uuid>,
    pub reverted_from_version: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_snapshot: Option<serde_json::Value>,
}

#[cfg(test)]
mod pagination_tests {
    use super::*;

    #[test]
    fn clamp_page_bounds_limit_and_offset() {
        assert_eq!(clamp_page(50, 0, MAX_PAGE_LIMIT), (50, 0));
        assert_eq!(clamp_page(0, 0, MAX_PAGE_LIMIT), (1, 0));
        assert_eq!(clamp_page(-5, -10, MAX_PAGE_LIMIT), (1, 0));
        assert_eq!(clamp_page(10_000, 7, MAX_PAGE_LIMIT), (MAX_PAGE_LIMIT, 7));
    }

    #[test]
    fn clamp_optional_limit_applies_default_and_bounds() {
        assert_eq!(clamp_optional_limit(None, 100, 1000), 100);
        assert_eq!(clamp_optional_limit(Some(0), 100, 1000), 1);
        assert_eq!(clamp_optional_limit(Some(-3), 20, 100), 1);
        assert_eq!(clamp_optional_limit(Some(5000), 100, 1000), 1000);
    }
}
