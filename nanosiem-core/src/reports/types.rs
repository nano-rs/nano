// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scheduled report types (NAN-1793).
//!
//! Domain models for report definitions, run history, and artifact metadata.
//! Mirrors the scheduler's `types.rs` split: a `*Row` (sqlx::FromRow) mirrors the
//! table; the public model carries typeid serde and hides internal claim state.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::typeid;

/// What a report runs over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportSourceType {
    /// A saved nPL search run over a relative time window → CSV + HTML.
    Search,
    /// A dashboard whose panels are executed server-side → one HTML report.
    Dashboard,
}

impl ReportSourceType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Search => "search",
            Self::Dashboard => "dashboard",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "search" => Some(Self::Search),
            "dashboard" => Some(Self::Dashboard),
            _ => None,
        }
    }
}

/// Whether a stored run/artifact must be protected by `search:sql`.
///
/// Successful runs created after NAN-2066 carry a complete true/false stamp.
/// Pre-feature dashboard runs are incomplete and therefore require
/// `search:sql` fail-closed; search reports never enter the raw-SQL panel path.
pub fn report_run_requires_search_sql(
    source_type: ReportSourceType,
    requires_search_sql: bool,
    requirement_complete: bool,
) -> bool {
    source_type == ReportSourceType::Dashboard && (requires_search_sql || !requirement_complete)
}

/// Whether a stored run/artifact must be protected by `enrichments:view` (P2-4 / R2-14).
///
/// Successful runs created after migration 431 stamp `Some(true|false)` from the exact
/// authorized report/dashboard snapshot that produced the artifacts. Legacy rows have
/// `None` and fail closed (`true`). Combining with `live_requires` also protects against
/// newly added identity-enrichment panels/queries.
pub fn report_run_requires_enrichments_view(
    frozen_requires_enrichments_view: Option<bool>,
    live_requires_enrichments_view: bool,
) -> bool {
    frozen_requires_enrichments_view.unwrap_or(true) || live_requires_enrichments_view
}

#[cfg(test)]
mod search_sql_requirement_tests {
    use super::{
        report_run_requires_enrichments_view, report_run_requires_search_sql, ReportSourceType,
    };

    #[test]
    fn dashboard_artifact_requirement_is_frozen_and_incomplete_history_fails_closed() {
        assert!(report_run_requires_search_sql(
            ReportSourceType::Dashboard,
            true,
            true,
        ));
        assert!(!report_run_requires_search_sql(
            ReportSourceType::Dashboard,
            false,
            true,
        ));
        assert!(report_run_requires_search_sql(
            ReportSourceType::Dashboard,
            false,
            false,
        ));
    }

    #[test]
    fn search_reports_never_inherit_the_dashboard_sql_gate() {
        for (requires_search_sql, requirement_complete) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            assert!(!report_run_requires_search_sql(
                ReportSourceType::Search,
                requires_search_sql,
                requirement_complete,
            ));
        }
    }

    #[test]
    fn enrichments_view_artifact_requirement_is_frozen_and_legacy_null_fails_closed() {
        // Frozen true denies even after the live report/dashboard template is edited plain.
        assert!(report_run_requires_enrichments_view(Some(true), false));
        assert!(report_run_requires_enrichments_view(Some(true), true));
        // Legacy NULL rows (pre-migration 431) always fail closed.
        assert!(report_run_requires_enrichments_view(None, false));
        assert!(report_run_requires_enrichments_view(None, true));
        // Frozen false allows plain live templates, and still respects a live identity query.
        assert!(!report_run_requires_enrichments_view(Some(false), false));
        assert!(report_run_requires_enrichments_view(Some(false), true));
    }
}

/// Terminal (and in-flight) run status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReportRunStatus {
    Running,
    Success,
    Failed,
}

impl ReportRunStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Success => "success",
            Self::Failed => "failed",
        }
    }
}

/// A scheduled report definition.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ReportDefinition {
    #[serde(with = "typeid::report")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub source_type: ReportSourceType,
    /// nPL query snapshot (search reports only).
    pub source_query: Option<String>,
    /// Provenance link to the query_library entry (search reports only).
    pub saved_query_id: Option<i32>,
    /// Dashboard the panels are executed from (dashboard reports only).
    #[serde(default, with = "typeid::dashboard::opt")]
    #[schema(value_type = Option<String>)]
    pub source_dashboard_id: Option<Uuid>,
    /// Relative lookback window applied as [now - N, now] at run time.
    pub time_range_seconds: i64,
    pub cron_expression: String,
    /// Execution identity captured at definition time.
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub owner_id: Uuid,
    /// Owner display name (joined for listing); `None` outside list/get.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_name: Option<String>,
    /// Execution tenant scope captured at definition creation (migration 422).
    /// Internal — never serialized into OpenAPI/JSON payloads; `None` for legacy
    /// rows created before migration 422 (resolved from the owner's `tenant:*`
    /// roles or deployment default at execution time).
    #[serde(skip)]
    #[schema(ignore)]
    pub tenant_id: Option<String>,
    pub enabled: bool,
    /// Keep at most this many most-recent runs per definition.
    pub retention_runs: i32,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_run_status: Option<String>,
    pub last_run_error: Option<String>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Database row for a report definition. Includes internal claim state that the
/// public [`ReportDefinition`] never exposes.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportDefinitionRow {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub source_type: String,
    pub source_query: Option<String>,
    pub saved_query_id: Option<i32>,
    pub source_dashboard_id: Option<Uuid>,
    pub time_range_seconds: i64,
    pub cron_expression: String,
    pub owner_id: Uuid,
    #[sqlx(default)]
    pub owner_name: Option<String>,
    #[sqlx(default)]
    pub tenant_id: Option<String>,
    pub enabled: bool,
    pub retention_runs: i32,
    pub last_run_at: Option<DateTime<Utc>>,
    pub last_run_status: Option<String>,
    pub last_run_error: Option<String>,
    pub next_run_at: Option<DateTime<Utc>>,
    pub claim_generation: i64,
    pub claim_run_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl TryFrom<ReportDefinitionRow> for ReportDefinition {
    type Error = String;

    fn try_from(row: ReportDefinitionRow) -> Result<Self, Self::Error> {
        let source_type = ReportSourceType::from_str(&row.source_type)
            .ok_or_else(|| format!("unknown report source_type '{}'", row.source_type))?;
        Ok(Self {
            id: row.id,
            name: row.name,
            description: row.description,
            source_type,
            source_query: row.source_query,
            saved_query_id: row.saved_query_id,
            source_dashboard_id: row.source_dashboard_id,
            time_range_seconds: row.time_range_seconds,
            cron_expression: row.cron_expression,
            owner_id: row.owner_id,
            owner_name: row.owner_name,
            tenant_id: row.tenant_id,
            enabled: row.enabled,
            retention_runs: row.retention_runs,
            last_run_at: row.last_run_at,
            last_run_status: row.last_run_status,
            last_run_error: row.last_run_error,
            next_run_at: row.next_run_at,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })
    }
}

/// A "due" definition claimed by a scheduler node, carrying the claim state the
/// executor needs to fence and release it.
#[derive(Debug, Clone)]
pub struct ClaimedReportDefinition {
    pub definition: ReportDefinition,
    pub claim_generation: i64,
    pub claim_run_id: Uuid,
}

/// One execution of a report definition.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ReportRun {
    #[serde(with = "typeid::report_run")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::report")]
    #[schema(value_type = String)]
    pub definition_id: Uuid,
    pub status: String,
    pub triggered_by: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<i64>,
    pub row_count: Option<i64>,
    pub truncated: bool,
    pub artifact_truncated: bool,
    pub error: Option<String>,
    /// Artifact metadata (never bytes); populated on run-detail reads.
    #[serde(default)]
    pub artifacts: Vec<ReportArtifactMeta>,
    /// F-31: DISTINCT `source_type` manifest of this run's artifacts. Internal —
    /// the download/metadata authorization predicate reads it; never serialized
    /// (would leak restricted-source names to a scoped viewer).
    #[serde(skip)]
    #[schema(ignore)]
    pub source_types: Vec<String>,
    /// F-31: whether [`source_types`](Self::source_types) is a complete,
    /// trustworthy account of the artifact's provenance. Internal (see above).
    #[serde(skip)]
    #[schema(ignore)]
    pub source_types_complete: bool,
    /// NAN-2066: frozen positive-capability requirement of this run's artifacts.
    #[serde(skip)]
    #[schema(ignore)]
    pub requires_search_sql: bool,
    /// Whether [`requires_search_sql`](Self::requires_search_sql) is a complete
    /// decision from the exact dashboard snapshot that produced the artifacts.
    #[serde(skip)]
    #[schema(ignore)]
    pub search_sql_requirement_complete: bool,
    /// P2-4 (R2-14): frozen `enrichments:view` requirement from the exact
    /// template/dashboard snapshot that produced this run's artifacts.
    /// `None` on pre-431 legacy rows (fail-closed at read/download time).
    #[serde(skip)]
    #[schema(ignore)]
    pub requires_enrichments_view: Option<bool>,
}

/// Database row for a run (no artifacts joined).
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportRunRow {
    pub id: Uuid,
    pub definition_id: Uuid,
    pub status: String,
    pub triggered_by: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub duration_ms: Option<i64>,
    pub row_count: Option<i64>,
    pub truncated: bool,
    pub artifact_truncated: bool,
    pub error: Option<String>,
    /// F-31: source_type manifest columns (migration 252). Default `'{}'` /
    /// `false` on every pre-feature run (deny-by-default for restricted viewers).
    #[sqlx(default)]
    pub source_types: Vec<String>,
    #[sqlx(default)]
    pub source_types_complete: bool,
    #[sqlx(default)]
    pub requires_search_sql: bool,
    #[sqlx(default)]
    pub search_sql_requirement_complete: bool,
    #[sqlx(default)]
    pub requires_enrichments_view: Option<bool>,
}

impl From<ReportRunRow> for ReportRun {
    fn from(row: ReportRunRow) -> Self {
        Self {
            id: row.id,
            definition_id: row.definition_id,
            status: row.status,
            triggered_by: row.triggered_by,
            started_at: row.started_at,
            finished_at: row.finished_at,
            duration_ms: row.duration_ms,
            row_count: row.row_count,
            truncated: row.truncated,
            artifact_truncated: row.artifact_truncated,
            error: row.error,
            artifacts: Vec::new(),
            source_types: row.source_types,
            source_types_complete: row.source_types_complete,
            requires_search_sql: row.requires_search_sql,
            search_sql_requirement_complete: row.search_sql_requirement_complete,
            requires_enrichments_view: row.requires_enrichments_view,
        }
    }
}

/// Minimal authorization facts loaded before a run's artifact metadata.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ReportRunAuthorizationScope {
    pub definition_id: Uuid,
    pub has_artifacts: bool,
    #[sqlx(default)]
    pub requires_search_sql: bool,
    #[sqlx(default)]
    pub search_sql_requirement_complete: bool,
    #[sqlx(default)]
    pub requires_enrichments_view: Option<bool>,
}

/// F-31: the download-authorization facts about the run that owns an artifact.
///
/// Loaded separately before the bytes so the handler can apply
/// [`crate::reports::report_artifact_download_allowed`] and all current
/// capability/object gates without materializing protected BYTEA first.
#[derive(Debug, Clone)]
pub struct ArtifactScope {
    /// The definition that owns the artifact's run (for the ownership check).
    pub definition_id: Uuid,
    /// The owning run's stored source_type manifest.
    pub source_types: Vec<String>,
    /// Whether the manifest is complete/trustworthy.
    pub source_types_complete: bool,
    /// NAN-2066: whether the frozen artifact was produced through raw SQL.
    pub requires_search_sql: bool,
    /// Whether the SQL requirement is complete/trustworthy. `false` is
    /// fail-closed for dashboard artifacts created before migration 274.
    pub search_sql_requirement_complete: bool,
    /// P2-4 (R2-14): whether the frozen artifact was produced using identity
    /// enrichment (`None` for pre-431 rows, which fails closed at read time).
    pub requires_enrichments_view: Option<bool>,
}

/// Artifact metadata (excludes the `content` bytea).
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct ReportArtifactMeta {
    #[serde(with = "typeid::report_artifact")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::report_run")]
    #[schema(value_type = String)]
    pub run_id: Uuid,
    pub kind: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub created_at: DateTime<Utc>,
}

/// Artifact bytes for download (metadata + content).
#[derive(Debug, Clone)]
pub struct ReportArtifactContent {
    pub filename: String,
    pub content_type: String,
    pub content: Vec<u8>,
}

/// A rendered artifact produced by the renderer, ready to persist.
#[derive(Debug, Clone)]
pub struct RenderedArtifact {
    pub kind: String,
    pub filename: String,
    pub content_type: String,
    pub content: Vec<u8>,
}

/// Input for creating a report definition. `owner_id` is set from the
/// authenticated caller in the handler (execution identity).
#[derive(Debug, Clone)]
pub struct NewReportDefinition {
    pub name: String,
    pub description: Option<String>,
    pub source_type: ReportSourceType,
    pub source_query: Option<String>,
    pub saved_query_id: Option<i32>,
    pub source_dashboard_id: Option<Uuid>,
    pub time_range_seconds: i64,
    pub cron_expression: String,
    pub owner_id: Uuid,
    /// Creator's authoritative tenant identifier (captured from `AuthContext` at
    /// creation; `None` defaults to owner-role / deployment-default resolution).
    pub tenant_id: Option<String>,
    pub enabled: bool,
    pub retention_runs: i32,
}

/// Partial update for a report definition. Every field is optional; `None`
/// leaves the stored value unchanged.
#[derive(Debug, Clone, Default)]
pub struct UpdateReportDefinition {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    /// Replacement nPL query (search reports only). `None` keeps the stored
    /// query; the service rejects empty/whitespace values and dashboard reports.
    pub source_query: Option<String>,
    pub time_range_seconds: Option<i64>,
    pub cron_expression: Option<String>,
    pub enabled: Option<bool>,
    pub retention_runs: Option<i32>,
}
