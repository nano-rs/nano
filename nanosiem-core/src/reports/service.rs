// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scheduled report service (NAN-1793).
//!
//! Orchestrates report definitions and their execution: runs a saved search or a
//! dashboard's panels server-side, renders bounded CSV/HTML artifacts, persists a
//! run record + artifacts, notifies the owner (in-app bell + `report_ready`
//! webhook), and prunes to the retention window.
//!
//! Distributed execution reuses the scheduled-jobs SKIP LOCKED claiming pattern:
//! one replica claims a due definition; the stale-claim timeout is floored at
//! 3× the per-run timeout so a running report can never have its claim reclaimed
//! mid-execution, and a pre-store claim renewal fences the durable write as a
//! backstop. Every execution is run inside a spawned task so a panic becomes a
//! recorded `failed` run rather than aborting the scheduler (NAN-1102).
//!
//! Execution identity: report queries execute AS THE REPORT OWNER's per-source
//! scope (NAN-1809). The owner's denied source set is resolved ONCE per run and
//! threaded through every search/panel execution — FAIL-CLOSED: if the scope
//! cannot be resolved (PG error), the run is recorded as `failed`; it never
//! falls back to an unrestricted (system) execution. Independently of source
//! scope, queries are stripped of audit-log access exactly as they would be
//! for a user WITHOUT `audit:view`, so a report can never surface audit data
//! regardless of the owner's scope.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};
use sqlx::PgPool;
use thiserror::Error;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{info, warn};
use uuid::Uuid;

use crate::auth::ScopeSet;
use crate::db::repository::SourceScopeRepository;
use crate::models::{NewNotification, NotificationType};
use crate::query::{parse_query, Command, PrettyPrint, Query};
use crate::scheduler::{calculate_next_run, calculate_next_runs, validate_cron};
use crate::search::query_processing::enforce_non_audit_query;
use crate::shutdown::ShutdownToken;
use crate::webhooks::{WebhookRepository, WebhookService};
use crate::{Dashboard, RawSqlRequest, SearchRequest, SearchService, TimeRangeInput};

use super::render::{self, PanelOutput};
use super::repository::{ReportRepository, ReportRepositoryError};
use super::types::*;
use super::authz::MAX_DASHBOARD_PANELS;
use super::{
    dashboard_panel_executes_search_sql, ReportAuthorizationError, ReportAuthorizer,
    ReportExecutionAuthorization,
};

tokio::task_local! {
    /// Fail-closed task-local flag governing whether raw SQL (`entity_directory_*` views)
    /// and piped identity enrichment (`| resolve_identity`, `| asset`) may read
    /// `EntityDirectorySnapshot` inside the current async task (Fable R1 P1-1 / P1-2 / P2-9).
    static ENRICHMENT_VIEWS_ALLOWED: bool;

    /// Task-local flag indicating whether the active report execution was triggered by the
    /// background scheduler (`true`) vs. an interactive manual run (`false`), so `nano/spool`
    /// routes scheduled report queries to the `Background` query lane without starving
    /// interactive analysts.
    static SCHEDULED_REPORT_EXECUTION: bool;
}

/// Bind whether the active report run is scheduled (`true`) or manual (`false`).
async fn with_scheduled_report_execution<F, T>(is_scheduled: bool, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    SCHEDULED_REPORT_EXECUTION.scope(is_scheduled, fut).await
}

fn current_report_is_scheduled() -> bool {
    SCHEDULED_REPORT_EXECUTION.try_with(|v| *v).unwrap_or(false)
}

/// Bind an explicit `enrichments:view` grant for the duration of `fut`.
pub async fn with_enrichment_views_access<F, T>(allowed: bool, fut: F) -> T
where
    F: std::future::Future<Output = T>,
{
    ENRICHMENT_VIEWS_ALLOWED.scope(allowed, fut).await
}

/// Return whether the active async task explicitly holds `enrichments:view`.
///
/// Always fails closed (`false`) outside a [`with_enrichment_views_access`] scope.
pub fn current_enrichment_views_access() -> bool {
    ENRICHMENT_VIEWS_ALLOWED.try_with(|v| *v).unwrap_or(false)
}

/// R2-14: compute effective `enrichments:view` access for one report execution.
///
/// - Scheduled runs (`requester_can_view_enrichments == None`): strictly bound to
///   the live owner/editor DB check (`owner_allows`), never ambient `true`.
/// - Manual runs (`requester_can_view_enrichments == Some(req)`): requires BOTH the
///   report owner/editor AND the authenticated manual requester to hold `enrichments:view`.
pub(crate) fn effective_report_enrichment_views_access(
    owner_allows: bool,
    requester_can_view_enrichments: Option<bool>,
) -> bool {
    owner_allows && requester_can_view_enrichments.unwrap_or(true)
}

/// Max result rows fetched for a SEARCH report on large (>5 GiB) hosts.
/// Bounds ClickHouse/NanoStore work and artifact size; the byte cap bounds the
/// rest. A search returning exactly this many rows with more matching flags the
/// run `truncated`. The CSV artifact is the consumer of this depth (the HTML
/// table shows far fewer).
const REPORT_RESULT_ROW_CAP: usize = 50_000;

/// Reduced search-report row cap for constrained (`<= 5_120 MiB`) containers so
/// in-memory `serde_json::Value` result vectors + rendered CSV/HTML artifacts
/// stay safely inside 4 GiB cgroup limits.
const REPORT_RESULT_ROW_CAP_SMALL: usize = 20_000;

fn detect_effective_container_memory_mib() -> Option<u64> {
    const MIB: u64 = 1024 * 1024;
    let cgroup_bytes = crate::system_health::read_local_process_memory().cgroup_limit_bytes;
    let host_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|raw| {
            raw.lines().find_map(|line| {
                let rest = line.strip_prefix("MemTotal:")?;
                let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
                Some(kb.saturating_mul(1024))
            })
        });
    let effective = match (cgroup_bytes, host_bytes) {
        (Some(cg), Some(host)) => Some(cg.min(host)),
        (Some(cg), None) => Some(cg),
        (None, Some(host)) => Some(host),
        (None, None) => None,
    }?;
    Some((effective / MIB).max(1))
}

fn effective_container_memory_mib() -> Option<u64> {
    static EFFECTIVE_MEM_MIB: OnceLock<Option<u64>> = OnceLock::new();
    *EFFECTIVE_MEM_MIB.get_or_init(detect_effective_container_memory_mib)
}

fn default_max_concurrent_runs_for_mem_mib(mem_mib: Option<u64>) -> usize {
    match mem_mib {
        Some(mib) if mib <= 5_120 => 1,
        _ => 2,
    }
}

/// Dynamic scheduled/manual report concurrency ceiling on `nano/spool`, scaled
/// from cgroup/host RAM and CPU via [`nano_budget::RuntimeResourceBudget`].
///
/// ClickHouse deployments continue using [`default_max_concurrent_runs_for_mem_mib`]
/// and the 1-at-a-time scheduler loop so ClickHouse memory/concurrency budgets
/// stay 100% unchanged.
fn nano_max_concurrent_report_runs(budget: &nano_budget::RuntimeResourceBudget) -> usize {
    let mem_mib = budget.memory_mib();
    let cpus = budget.effective_cpus.max(1);
    let by_mem = if mem_mib <= 2_560 {
        1
    } else if mem_mib <= 5_120 {
        2
    } else if mem_mib <= 10_240 {
        4
    } else if mem_mib <= 20_480 {
        6
    } else if mem_mib <= 40_960 {
        8
    } else {
        ((mem_mib / 8_192) as usize).clamp(8, 12)
    };
    by_mem.min(cpus).max(1)
}

/// Bounded in-flight dashboard panel concurrency inside `produce_dashboard` on
/// `nano/spool`, scaled from RAM and CPU (`2..=8`). ClickHouse deployments keep
/// `1` (serial) to preserve existing ClickHouse query pressure limits.
fn nano_dashboard_panel_concurrency(budget: &nano_budget::RuntimeResourceBudget) -> usize {
    let mem_mib = budget.memory_mib();
    let cpus = budget.effective_cpus.max(1);
    let by_mem = if mem_mib <= 2_560 {
        2
    } else if mem_mib <= 5_120 {
        4
    } else if mem_mib <= 10_240 {
        6
    } else {
        8
    };
    by_mem.min(cpus.saturating_mul(2).max(2)).clamp(2, 8)
}

fn dashboard_panel_concurrency_for_backend(is_nanostore: bool) -> usize {
    if !is_nanostore {
        return 1;
    }
    std::env::var("REPORT_DASHBOARD_PANEL_CONCURRENCY")
        .ok()
        .filter(|v| !nano_budget::is_auto_or_empty(v))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.clamp(1, 16))
        .unwrap_or_else(|| {
            nano_dashboard_panel_concurrency(nano_budget::RuntimeResourceBudget::detect())
        })
}

fn default_result_row_cap_for_mem_mib(mem_mib: Option<u64>) -> usize {
    match mem_mib {
        Some(mib) if mib <= 5_120 => REPORT_RESULT_ROW_CAP_SMALL,
        _ => REPORT_RESULT_ROW_CAP,
    }
}

fn report_result_row_cap() -> usize {
    std::env::var("REPORT_RESULT_ROW_CAP")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .map(|n| n.min(REPORT_RESULT_ROW_CAP))
        .unwrap_or_else(|| default_result_row_cap_for_mem_mib(effective_container_memory_mib()))
}

/// Max result rows fetched PER DASHBOARD PANEL — deliberately far lower than the
/// search cap. A dashboard report executes up to `MAX_DASHBOARD_PANELS` panels
/// and holds every panel's rows in memory at once before rendering; at the search
/// cap that would be 50 × 50k = 2.5M `serde_json::Value` rows (an OOM risk). The
/// renderer only ever shows `HTML_DISPLAY_ROW_CAP` (500) rows per table and
/// `SVG_MAX_POINTS` (200) chart points, so a deeper fetch buys nothing.
const REPORT_PANEL_ROW_CAP: usize = 2_000;

/// Hard per-artifact byte cap (5 MiB). Content beyond this is truncated by the
/// renderer and flagged `artifact_truncated` — never silently cut.
const REPORT_ARTIFACT_BYTE_CAP: usize = 5 * 1024 * 1024;

/// Default per-run execution timeout. Overridable via REPORT_RUN_TIMEOUT_SECS.
const DEFAULT_RUN_TIMEOUT_SECS: u64 = 300;

/// Default stale-claim reclaim timeout. Floored at 3× the run timeout so a live
/// run's claim can't be reclaimed mid-execution.
const DEFAULT_STALE_TIMEOUT_SECS: i64 = 900;

/// Minimum gap between two consecutive scheduled runs of one definition. A
/// `* * * * *` cron would otherwise queue a fresh (potentially 50k-row) report
/// every minute — faster than a run can finish — so the schedule is rejected at
/// definition time rather than melting the cluster at run time.
const MIN_CRON_INTERVAL_SECS: i64 = 300;

/// Reject cron expressions that fire more often than [`MIN_CRON_INTERVAL_SECS`],
/// measured as the gap between the next two occurrences.
pub(super) fn validate_cron_interval(expression: &str) -> Result<(), ReportError> {
    let upcoming = calculate_next_runs(expression, 2)
        .map_err(|e| ReportError::InvalidCron(e.to_string()))?;
    if upcoming.len() == 2 {
        let gap = (upcoming[1] - upcoming[0]).num_seconds();
        if gap < MIN_CRON_INTERVAL_SECS {
            return Err(ReportError::InvalidCron(format!(
                "schedule fires every {gap}s; reports require at least {MIN_CRON_INTERVAL_SECS}s between runs"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("Repository error: {0}")]
    Repository(#[from] ReportRepositoryError),
    #[error("Invalid cron expression: {0}")]
    InvalidCron(String),
    #[error("Report definition not found: {0}")]
    NotFound(Uuid),
    #[error("Invalid report definition: {0}")]
    InvalidDefinition(String),
    #[error("Query execution failed: {0}")]
    Execution(String),
    #[error("Report run timed out")]
    Timeout,
    #[error("Distributed claim was lost")]
    ClaimLost,
    #[error("Too many report runs in flight; try again shortly")]
    Busy,
    #[error("Report authorization denied: {0}")]
    AuthorizationDenied(String),
    #[error("Report authorization could not be resolved: {0}")]
    AuthorizationResolution(String),
}

impl From<ReportAuthorizationError> for ReportError {
    fn from(error: ReportAuthorizationError) -> Self {
        match error {
            ReportAuthorizationError::Denied(message) => Self::AuthorizationDenied(message),
            ReportAuthorizationError::Resolution(message) => {
                Self::AuthorizationResolution(message)
            }
        }
    }
}

/// Concurrent report executions allowed PER PROCESS.
///
/// Each in-flight run can hold up to `REPORT_RESULT_ROW_CAP` rows plus multi-MiB
/// artifacts in memory, so unbounded concurrency is a memory-exhaustion vector: a
/// user spamming "Run now" would otherwise pile up arbitrarily many 50k-row
/// executions. Both the scheduler and manual triggers draw from this ONE pool —
/// manual triggers SHED (fail fast with `Busy`) rather than queue.
///
/// It is a process-global (not a `ReportService` field) precisely because the API
/// handlers construct a fresh `ReportService` per request; a per-instance
/// semaphore would bound nothing.
fn exec_semaphore() -> &'static Arc<Semaphore> {
    static SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        let default_permits =
            default_max_concurrent_runs_for_mem_mib(effective_container_memory_mib());
        let permits = std::env::var("REPORT_MAX_CONCURRENT_RUNS")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(default_permits)
            .max(1);
        Arc::new(Semaphore::new(permits))
    })
}

fn nano_exec_max_permits() -> usize {
    static NANO_MAX: OnceLock<usize> = OnceLock::new();
    *NANO_MAX.get_or_init(|| {
        let default_permits =
            nano_max_concurrent_report_runs(nano_budget::RuntimeResourceBudget::detect());
        std::env::var("REPORT_MAX_CONCURRENT_RUNS")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(default_permits)
            .max(1)
    })
}

/// Maximum permits the background report scheduler may hold concurrently out of
/// `total_permits`. When `total_permits >= 2`, reserves 1 permit for interactive
/// manual `trigger_now` runs so idle scheduler polls never cause spurious `429 Busy`.
fn scheduled_run_cap(total_permits: usize) -> usize {
    if total_permits >= 2 {
        total_permits - 1
    } else {
        1
    }
}

fn nano_exec_semaphore() -> &'static Arc<Semaphore> {
    static NANO_SEM: OnceLock<Arc<Semaphore>> = OnceLock::new();
    NANO_SEM.get_or_init(|| Arc::new(Semaphore::new(nano_exec_max_permits())))
}

fn exec_semaphore_for_backend(is_nanostore: bool) -> &'static Arc<Semaphore> {
    if is_nanostore {
        nano_exec_semaphore()
    } else {
        exec_semaphore()
    }
}

/// Terminal decision from an isolated execution.
enum ExecOutcome {
    Success,
    Failed(String),
    ClaimLost,
}

/// Everything a completed execution produced, ready to persist.
struct ExecutionOutput {
    artifacts: Vec<RenderedArtifact>,
    row_count: Option<i64>,
    result_truncated: bool,
    artifact_truncated: bool,
    /// F-31: the DISTINCT `source_type` manifest of the rendered artifacts —
    /// what a later source-access revocation is checked against at download.
    source_types: Vec<String>,
    /// F-31: whether `source_types` is a COMPLETE, trustworthy account of the
    /// artifact's provenance. `false` (aggregate/projection/SQL/dashboard rows
    /// that dropped `source_type`, or a companion that could not resolve) makes
    /// the download gate deny every source-restricted requester.
    source_types_complete: bool,
    /// NAN-2066: whether the authorized source snapshot executed raw SQL.
    requires_search_sql: bool,
    /// P2-4 (R2-14): whether the authorized source snapshot required `enrichments:view`.
    requires_enrichments_view: bool,
}

/// Decide whether a zero-I/O metadata provenance result may replace the companion scan.
///
/// - Exact-for-filters (`*` and/or exact `class_uid`/`source_type` predicates): always accepted.
/// - Selective filters (`exact_for_filters == false`): accepted when `source_types` is disjoint
///   from the restricted-source registry (zero risk of false 403 download denial); falls back
///   to the exact companion scan whenever it intersects a restricted source or the registry
///   could not be read.
fn metadata_provenance_acceptable(
    meta: &crate::search::external_executor::MetadataProvenanceResolution,
    restricted: Option<&BTreeSet<String>>,
) -> bool {
    if meta.source_types.is_empty() {
        return false;
    }
    if meta.exact_for_filters {
        return true;
    }
    match restricted {
        Some(reg) => meta.source_types.is_disjoint(reg),
        None => false,
    }
}

/// F-31: authorization predicate for downloading (or seeing the artifact
/// metadata of) a stored report run, given the requester's per-source deny set
/// `denied` and the run's stored `source_types` manifest + completeness flag.
///
/// OWNERSHIP IS NOT AN EXEMPTION — this is applied to the owner and admins alike
/// (a source-scoped admin downloading someone else's report is exactly the leak
/// F-31 closes). Rules:
///
/// - `denied` empty (unrestricted requester) → allow.
/// - else if the manifest is COMPLETE and disjoint from `denied` → allow.
/// - else → deny. In particular an incomplete manifest (`complete == false`,
///   which every pre-feature run carries) denies any restricted requester,
///   because the frozen bytes may contain anything.
///
/// Pure so the matrix is unit-testable without a database.
pub fn report_artifact_download_allowed(
    denied: &BTreeSet<String>,
    run_source_types: &[String],
    complete: bool,
) -> bool {
    crate::auth::ArtifactScope::from_denied(denied).allows(run_source_types, complete)
}

/// Report service: definition CRUD + execution + the distributed scheduler loop.
#[derive(Clone)]
pub struct ReportService {
    pool: PgPool,
    repository: ReportRepository,
    search_service: SearchService,
    node_id: Option<String>,
    /// NAN-3222: where an owner-scoped run that names a source the owner
    /// cannot see is audited. `None` = not audited (tests, callers that
    /// never wired it).
    denied_source_audit: Option<Arc<dyn crate::search::denied_source_audit::DeniedSourceAuditSink>>,
}

impl ReportService {
    pub fn new(pool: PgPool, search_service: SearchService) -> Self {
        Self {
            repository: ReportRepository::new(pool.clone()),
            pool,
            search_service,
            node_id: None,
            denied_source_audit: None,
        }
    }

    pub fn with_node_id(pool: PgPool, search_service: SearchService, node_id: String) -> Self {
        Self {
            repository: ReportRepository::new(pool.clone()),
            pool,
            search_service,
            node_id: Some(node_id),
            denied_source_audit: None,
        }
    }

    /// NAN-3222: audit owner-scoped runs whose queries name a source the
    /// owner cannot see. The run itself is unchanged.
    pub fn with_denied_source_audit(
        mut self,
        sink: Arc<dyn crate::search::denied_source_audit::DeniedSourceAuditSink>,
    ) -> Self {
        self.denied_source_audit = Some(sink);
        self
    }

    pub fn repository(&self) -> &ReportRepository {
        &self.repository
    }

    fn is_nanostore(&self) -> bool {
        self.search_service.has_external_executor()
    }

    /// Route scheduled `nano/spool` report panel and companion queries to the
    /// `Background` query lane so unattended reports never starve interactive
    /// analysts. ClickHouse keeps `None` (exact legacy behavior).
    fn panel_query_priority(&self, is_scheduled: bool) -> Option<String> {
        if self.is_nanostore() && is_scheduled {
            Some("background".to_string())
        } else {
            None
        }
    }

    // ==================== DEFINITION CRUD ====================

    pub async fn create_definition(
        &self,
        new: NewReportDefinition,
    ) -> Result<ReportDefinition, ReportError> {
        validate_cron(&new.cron_expression).map_err(|e| ReportError::InvalidCron(e.to_string()))?;
        validate_cron_interval(&new.cron_expression)?;
        self.validate_source(&new)?;
        let next_run_at = if new.enabled {
            calculate_next_run(&new.cron_expression)
                .map_err(|e| ReportError::InvalidCron(e.to_string()))?
        } else {
            None
        };
        Ok(self.repository.create_definition(&new, next_run_at).await?)
    }

    fn validate_source(&self, new: &NewReportDefinition) -> Result<(), ReportError> {
        match new.source_type {
            ReportSourceType::Search => {
                if new.source_query.as_ref().map_or(true, |q| q.trim().is_empty()) {
                    return Err(ReportError::InvalidDefinition(
                        "search report requires a non-empty query".into(),
                    ));
                }
            }
            ReportSourceType::Dashboard => {
                if new.source_dashboard_id.is_none() {
                    return Err(ReportError::InvalidDefinition(
                        "dashboard report requires a dashboard id".into(),
                    ));
                }
            }
        }
        if new.time_range_seconds <= 0 {
            return Err(ReportError::InvalidDefinition(
                "time_range_seconds must be positive".into(),
            ));
        }
        Ok(())
    }

    pub async fn get_definition(&self, id: Uuid) -> Result<ReportDefinition, ReportError> {
        self.repository
            .get_definition(id)
            .await
            .map_err(|e| match e {
                ReportRepositoryError::DefinitionNotFound(id) => ReportError::NotFound(id),
                other => other.into(),
            })
    }

    pub async fn list_definitions(
        &self,
        owner_id: Option<Uuid>,
    ) -> Result<Vec<ReportDefinition>, ReportError> {
        Ok(self.repository.list_definitions(owner_id).await?)
    }

    /// `restricted_editor` is the authenticated caller when that caller is
    /// source-RESTRICTED (`None` for an unrestricted caller). A query change by
    /// a restricted non-owner is recorded (NAN-5039) so later runs execute
    /// under the union of both principals' deny sets.
    pub async fn update_definition(
        &self,
        id: Uuid,
        update: UpdateReportDefinition,
        restricted_editor: Option<Uuid>,
    ) -> Result<ReportDefinition, ReportError> {
        let existing = self.get_definition(id).await?;

        // Query edits mirror validate_source: only a search report has a query,
        // and it can never be blanked — an empty query would make every future
        // run fail. Fails closed on whitespace-only input.
        if let Some(ref query) = update.source_query {
            match existing.source_type {
                ReportSourceType::Search => {
                    if query.trim().is_empty() {
                        return Err(ReportError::InvalidDefinition(
                            "search report requires a non-empty query".into(),
                        ));
                    }
                }
                ReportSourceType::Dashboard => {
                    return Err(ReportError::InvalidDefinition(
                        "dashboard reports have no query; source_query cannot be set".into(),
                    ));
                }
            }
        }

        // Recompute next_run_at when the cron changed OR when a report is
        // enabled from disabled (or enabled with next_run_at IS NULL).
        let next_run_at = resolve_update_next_run(&existing, &update)?;
        self.repository
            .update_definition(id, &update, next_run_at, restricted_editor)
            .await
            .map_err(|e| match e {
                ReportRepositoryError::DefinitionNotFound(id) => ReportError::NotFound(id),
                other => other.into(),
            })
    }

    pub async fn delete_definition(&self, id: Uuid) -> Result<bool, ReportError> {
        Ok(self.repository.delete_definition(id).await?)
    }

    pub async fn list_runs(
        &self,
        definition_id: Uuid,
        limit: i64,
    ) -> Result<Vec<ReportRun>, ReportError> {
        Ok(self.repository.list_runs(definition_id, limit.clamp(1, 500)).await?)
    }

    pub async fn get_run(&self, run_id: Uuid) -> Result<ReportRun, ReportError> {
        self.repository.get_run(run_id).await.map_err(|e| match e {
            ReportRepositoryError::RunNotFound(id) => ReportError::NotFound(id),
            other => other.into(),
        })
    }

    /// Resolve only authorization facts before loading run artifact metadata.
    pub async fn get_run_authorization_scope(
        &self,
        run_id: Uuid,
    ) -> Result<ReportRunAuthorizationScope, ReportError> {
        self.repository
            .get_run_authorization_scope(run_id)
            .await
            .map_err(|e| match e {
                ReportRepositoryError::RunNotFound(id) => ReportError::NotFound(id),
                other => other.into(),
            })
    }

    /// Resolve only authorization facts before loading artifact bytes.
    pub async fn get_artifact_scope(
        &self,
        artifact_id: Uuid,
    ) -> Result<ArtifactScope, ReportError> {
        self.repository
            .get_artifact_scope(artifact_id)
            .await
            .map_err(|e| match e {
                ReportRepositoryError::ArtifactNotFound(id) => ReportError::NotFound(id),
                other => other.into(),
            })
    }

    pub async fn get_artifact_content(
        &self,
        artifact_id: Uuid,
    ) -> Result<ReportArtifactContent, ReportError> {
        self.repository
            .get_artifact_bytes(artifact_id)
            .await
            .map_err(|e| match e {
                ReportRepositoryError::ArtifactNotFound(id) => ReportError::NotFound(id),
                other => other.into(),
            })
    }

    /// Authoritative owner authorization used for manual preflight and repeated
    /// inside every execution to close the trigger-to-run race.
    pub async fn authorize_execution(
        &self,
        definition: &ReportDefinition,
    ) -> Result<ReportExecutionAuthorization, ReportError> {
        let sql_dialect = if self.is_nanostore() {
            SqlDialect::DuckDb
        } else {
            SqlDialect::ClickHouse
        };
        ReportAuthorizer::new(self.pool.clone())
            .with_sql_dialect(sql_dialect)
            .authorize_execution(definition)
            .await
            .map_err(Into::into)
    }

    /// Manually trigger a run now (fire-and-forget on this node). Returns the new
    /// run id so the caller can poll it. Panic-isolated like scheduled runs.
    ///
    /// Bounded: takes a permit from the process-global execution pool BEFORE
    /// spawning and SHEDS with [`ReportError::Busy`] when saturated, so repeated
    /// "Run now" clicks cannot pile up unbounded 50k-row executions.
    ///
    /// The requester's SQL and `enrichments:view` capabilities are frozen with
    /// the trigger and checked again against the exact dashboard snapshot used
    /// by the spawned run. This closes a dashboard edit race between handler
    /// preflight and work (NAN-2065, R2-14).
    pub async fn trigger_now(
        &self,
        id: Uuid,
        requester_can_search_sql: bool,
        requester_can_view_enrichments: bool,
    ) -> Result<Uuid, ReportError> {
        let def = self.get_definition(id).await?;

        let permit = exec_semaphore_for_backend(self.is_nanostore())
            .clone()
            .try_acquire_owned()
            .map_err(|_| ReportError::Busy)?;

        let run_id = Uuid::now_v7();
        let svc = self.clone();
        tokio::spawn(async move {
            let _permit = permit; // held for the run's lifetime
            let _ = svc
                .execute_isolated(
                    def,
                    run_id,
                    "manual",
                    Some(requester_can_search_sql),
                    Some(requester_can_view_enrichments),
                    None,
                )
                .await;
        });
        Ok(run_id)
    }

    // ==================== EXECUTION ====================

    /// Run one execution fully isolated: a panic becomes a recorded `failed` run,
    /// never aborting the caller (NAN-1102).
    async fn execute_isolated(
        &self,
        def: ReportDefinition,
        run_id: Uuid,
        triggered_by: &'static str,
        // `Some` only for a request-triggered run; schedules authorize their
        // owner directly and have no separate requester identity.
        requester_can_search_sql: Option<bool>,
        requester_can_view_enrichments: Option<bool>,
        fence: Option<(String, i64)>,
    ) -> ExecOutcome {
        let definition_id = def.id;
        let svc = self.clone();
        let task_fence = fence.clone();
        let handle = tokio::spawn(async move {
            let fence_ref = task_fence.as_ref().map(|(n, g)| (n.as_str(), *g));
            svc.run_and_record(
                &def,
                run_id,
                triggered_by,
                requester_can_search_sql,
                requester_can_view_enrichments,
                fence_ref,
            )
            .await
        });
        match handle.await {
            Ok(Ok(())) => ExecOutcome::Success,
            Ok(Err(ReportError::ClaimLost)) => ExecOutcome::ClaimLost,
            Ok(Err(e)) => ExecOutcome::Failed(e.to_string()),
            Err(_join) => {
                // Task panicked/cancelled. Record a failed run so the panic is
                // visible and never silently lost — but UNDER THE CLAIM FENCE, so
                // a paused-then-panicking node cannot stamp `failed` over a run a
                // reclaiming replica has already completed successfully.
                let fence_ref = fence.as_ref().map(|(n, g)| (n.as_str(), *g));
                match self
                    .repository
                    .store_run_failure(
                        run_id,
                        definition_id,
                        fence_ref,
                        0,
                        "report execution panicked",
                    )
                    .await
                {
                    Ok(true) => {}
                    Ok(false) => {
                        warn!(definition_id = %definition_id, "Report panicked but its claim was already reclaimed; not overwriting the new owner's run");
                        return ExecOutcome::ClaimLost;
                    }
                    Err(e) => {
                        warn!(definition_id = %definition_id, error = %e, "Failed to record panicked report run")
                    }
                }
                ExecOutcome::Failed("report execution panicked".into())
            }
        }
    }

    /// Create/reset the run row, produce artifacts, then persist success or
    /// failure UNDER THE CLAIM FENCE.
    ///
    /// `fence` is `Some((node_id, generation))` for scheduled runs. The fence is
    /// applied *inside* the write transaction (see
    /// [`ReportRepository::store_run_success`]) rather than as a separate
    /// pre-write renew: a renew-then-write pair is a TOCTOU race where a paused
    /// node can renew, lose the claim to a stale-reclaim, and still clobber the
    /// new owner's result. A lost claim surfaces as `ClaimLost` with nothing
    /// written.
    async fn run_and_record(
        &self,
        def: &ReportDefinition,
        run_id: Uuid,
        triggered_by: &str,
        // See `trigger_now`: checked against `authorization`, the exact
        // source snapshot subsequently consumed by `produce`.
        requester_can_search_sql: Option<bool>,
        requester_can_view_enrichments: Option<bool>,
        fence: Option<(&str, i64)>,
    ) -> Result<(), ReportError> {
        let started = Instant::now();
        self.repository
            .upsert_run_running(run_id, def.id, triggered_by)
            .await?;

        let timeout = Duration::from_secs(run_timeout_secs());
        // NAN-2065: every scheduler/manual execution re-resolves the owner's
        // active status, required capabilities, and dashboard ACL without a
        // cache. Authorization is checked after the run row is created so a
        // scheduled denial is observable as FAILED, but before source scope,
        // search, artifacts, notifications, or webhooks.
        let outcome = match self.authorize_execution(def).await {
            Err(e) => Err(e),
            Ok(authorization)
                if authorization.requires_search_sql()
                    && requester_can_search_sql == Some(false) =>
            {
                Err(ReportError::AuthorizationDenied(format!(
                    "manual report requester does not have required permission {}; run skipped",
                    crate::auth::permissions::SEARCH_SQL
                )))
            }
            Ok(authorization)
                if authorization.requires_enrichments_view()
                    && requester_can_view_enrichments == Some(false) =>
            {
                Err(ReportError::AuthorizationDenied(format!(
                    "manual report requester does not have required permission {}; run skipped",
                    crate::auth::permissions::ENRICHMENTS_VIEW
                )))
            }
            Ok(authorization) => match self.owner_scope(def).await {
                Err(e) => Err(e),
                Ok(scope) => match self.owner_tenant(def).await {
                    Err(e) => Err(e),
                    Ok((tenant_id, limited_to)) => match self.owner_allows_enrichment_views(def).await {
                        Err(e) => Err(e),
                        Ok(owner_allows_enrichment_views) => {
                            let allow_enrichment_views = effective_report_enrichment_views_access(
                                owner_allows_enrichment_views,
                                requester_can_view_enrichments,
                            );
                            if authorization.requires_enrichments_view() && !allow_enrichment_views
                            {
                                Err(ReportError::AuthorizationDenied(format!(
                                    "report execution requires permission {}; run skipped",
                                    crate::auth::permissions::ENRICHMENTS_VIEW
                                )))
                            } else {
                                // NAN-5612: an owner without detections:view cannot run a
                                // dataset=signals report (the search service refuses it).
                                // The owner's own tenant decides which rule names the run reads.
                                let scope = scope
                                    .with_signals_denied(authorization.signals_denied())
                                    .with_watch_tenant(limited_to);
                                // NAN-3222: the run executes as its owner, so an owner
                                // query naming a hidden source is audited like a member
                                // search (rate limited; the run is unchanged).
                                let audit_scope =
                                    self.denied_source_audit.as_ref().and_then(|sink| {
                                        crate::search::denied_source_audit::DeniedSourceAuditScope::new(
                                            def.owner_id,
                                            None,
                                            scope.deny_set(),
                                            "reports/run",
                                            None,
                                            crate::audit::ClientContext::default(),
                                            sink.clone(),
                                        )
                                    });
                                // Bind the report's authoritative tenant and `enrichments:view` grant
                                // task-locally across every SearchService call (search, SQL panels,
                                // companion provenance, dashboard panels) so nanostore segment
                                // isolation, entity-directory RBAC, and GDPR Art. 17 redaction hold
                                // even inside spawned manual & scheduled report worker tasks.
                                let is_scheduled = triggered_by == "schedule";
                                let produce = crate::search::external_executor::with_gdpr_tenant(
                                    tenant_id,
                                    with_scheduled_report_execution(
                                        is_scheduled,
                                        with_enrichment_views_access(
                                            allow_enrichment_views,
                                            self.produce(def, &scope, &authorization),
                                        ),
                                    ),
                                );
                                let produced = match audit_scope {
                                    Some(audit_scope) => {
                                        tokio::time::timeout(
                                            timeout,
                                            crate::search::denied_source_audit::with_scope(
                                                Arc::new(audit_scope),
                                                produce,
                                            ),
                                        )
                                        .await
                                    }
                                    None => tokio::time::timeout(timeout, produce).await,
                                };
                                match produced {
                                    Ok(res) => res,
                                    Err(_) => Err(ReportError::Timeout),
                                }
                            }
                        }
                    },
                },
            },
        };

        let duration_ms = started.elapsed().as_millis() as i64;
        match outcome {
            Ok(out) => {
                let stored = self
                    .repository
                    .store_run_success(
                        run_id,
                        def.id,
                        fence,
                        duration_ms,
                        out.row_count,
                        out.result_truncated,
                        out.artifact_truncated,
                        &out.artifacts,
                        &out.source_types,
                        out.source_types_complete,
                        out.requires_search_sql,
                        true,
                        Some(out.requires_enrichments_view),
                    )
                    .await?;
                if !stored {
                    return Err(ReportError::ClaimLost);
                }

                // Retention prune (best-effort; a failure here doesn't fail the run).
                if let Err(e) = self
                    .repository
                    .prune_runs(def.id, def.retention_runs as i64)
                    .await
                {
                    warn!(definition_id = %def.id, error = %e, "Report retention prune failed");
                }

                // Notify owner + fire webhook (best-effort).
                self.notify_ready(def, out.row_count).await;
                Ok(())
            }
            Err(e) => {
                let msg = e.to_string();
                match self
                    .repository
                    .store_run_failure(run_id, def.id, fence, duration_ms, &msg)
                    .await
                {
                    // Claim was reclaimed mid-run: the new owner owns this run row.
                    Ok(false) => return Err(ReportError::ClaimLost),
                    Ok(true) => {}
                    Err(store_err) => {
                        warn!(definition_id = %def.id, error = %store_err, "Failed to record failed report run")
                    }
                }
                Err(e)
            }
        }
    }

    /// Resolve the report owner's per-source deny scope (NAN-1809).
    ///
    /// FAIL-CLOSED: any resolution error surfaces as a run-failing
    /// [`ReportError::Execution`] — never an unrestricted fallback. The error
    /// message is what analysts see on the failed run, so keep it legible.
    /// The execution scope of a report run: the owner's deny set, UNIONED with
    /// the deny set of the last non-owner who changed the query (NAN-5039).
    ///
    /// Without the union, a scoped admin who may edit any report could rewrite
    /// another user's query and have it run under the owner's wider scope.
    /// Either resolution failing fails the run closed.
    async fn owner_scope(&self, def: &ReportDefinition) -> Result<ScopeSet, ReportError> {
        let repo = SourceScopeRepository::new(self.pool.clone());
        let fail = |who: &str, e: &dyn std::fmt::Display| {
            ReportError::Execution(format!(
                "could not resolve the report {who}'s source access ({e}); \
                 failing closed — the report was not run"
            ))
        };
        let mut denied = repo
            .denied_for_user(def.owner_id)
            .await
            .map_err(|e| fail("owner", &e))?;
        let editor: Option<Uuid> =
            sqlx::query_scalar("SELECT query_edited_by FROM report_definitions WHERE id = $1")
                .bind(def.id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| fail("query editor", &e))?
                .flatten();
        if let Some(editor) = editor.filter(|e| *e != def.owner_id) {
            denied.extend(
                repo.denied_for_user(editor)
                    .await
                    .map_err(|e| fail("query editor", &e))?,
            );
        }
        let deny: BTreeSet<String> = denied
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        Ok(ScopeSet::from_denied(deny))
    }

    /// Resolve the execution tenant for a report run (fail-closed).
    ///
    /// Always re-verifies the owner's current `tenant:<id>` role claims from PostgreSQL
    /// (failing closed on DB error, conflicting/malformed tenant claims, or when the owner
    /// has moved out of the tenant captured in `def.tenant_id` at creation time so scheduled
    /// reports never continue executing against a former tenant's data).
    ///
    /// Also returns the owner's explicit tenant: `None` for an owner without one, whose
    /// run uses the default tenant's data but is not limited to one tenant's rules.
    async fn owner_tenant(
        &self,
        def: &ReportDefinition,
    ) -> Result<(String, Option<String>), ReportError> {
        let roles = sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT r.name
              FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
             WHERE ug.user_id = $1
               AND lower(btrim(r.name)) LIKE 'tenant:%'
            "#,
        )
        .bind(def.owner_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| {
            ReportError::Execution(format!(
                "could not resolve the report owner's tenant scope ({e}); \
                 failing closed — the report was not run"
            ))
        })?;
        let default_tenant =
            crate::search::external_executor::resolve_default_gdpr_tenant_id();
        owner_run_tenants(def.tenant_id.as_deref(), &roles, &default_tenant)
    }

    /// Resolve whether the report owner (and last non-owner query editor, if any) currently holds
    /// `enrichments:view` (fail-closed on DB errors).
    async fn owner_allows_enrichment_views(
        &self,
        def: &ReportDefinition,
    ) -> Result<bool, ReportError> {
        let user_has_perm = |user_id: Uuid, who: &'static str| async move {
            sqlx::query_scalar::<_, bool>(
                r#"
                SELECT EXISTS (
                    SELECT 1
                    FROM user_groups ug
                    INNER JOIN group_roles gr ON ug.group_id = gr.group_id
                    INNER JOIN role_permissions rp ON gr.role_id = rp.role_id
                    WHERE ug.user_id = $1
                      AND rp.permission_id = $2
                )
                "#,
            )
            .bind(user_id)
            .bind(crate::auth::permissions::ENRICHMENTS_VIEW)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| {
                ReportError::Execution(format!(
                    "could not resolve the report {who}'s enrichment permissions ({e}); \
                     failing closed — the report was not run"
                ))
            })
        };

        if !user_has_perm(def.owner_id, "owner").await? {
            return Ok(false);
        }
        let editor: Option<Uuid> =
            sqlx::query_scalar("SELECT query_edited_by FROM report_definitions WHERE id = $1")
                .bind(def.id)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| {
                    ReportError::Execution(format!(
                        "could not resolve the report query editor ({e}); \
                         failing closed — the report was not run"
                    ))
                })?
                .flatten();
        if let Some(editor) = editor.filter(|e| *e != def.owner_id) {
            return user_has_perm(editor, "query editor").await;
        }
        Ok(true)
    }

    /// F-31: snapshot the global restricted-`source_type` registry (best-effort,
    /// normalized). Used as the fail-closed stamp when a run's manifest cannot be
    /// trusted (`source_types_complete = false`). An error/empty registry yields
    /// an empty set — harmless, because an incomplete manifest already denies
    /// every restricted requester at download regardless of its contents.
    async fn restricted_registry(&self) -> BTreeSet<String> {
        match sqlx::query_scalar::<_, String>("SELECT source_type FROM restricted_source_types")
            .fetch_all(&self.pool)
            .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            Err(e) => {
                warn!(error = %e, "F-31: could not load restricted registry for report manifest; using empty set (incomplete manifest still denies restricted viewers)");
                BTreeSet::new()
            }
        }
    }

    /// Fail-closed restricted-registry loader for metadata provenance exactness checks.
    /// Returns `None` on DB error so selective queries fall back to the exact companion scan.
    async fn try_restricted_registry(&self) -> Option<BTreeSet<String>> {
        match sqlx::query_scalar::<_, String>("SELECT source_type FROM restricted_source_types")
            .fetch_all(&self.pool)
            .await
        {
            Ok(rows) => Some(
                rows.into_iter()
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect(),
            ),
            Err(_) => None,
        }
    }

    /// F-31: derive `(source_types, complete)` for ONE rendered result set.
    ///
    /// - No rows → `({}, true)`: an empty artifact has nothing to protect.
    /// - Otherwise (NAN-5039) run one OWNER-scoped companion
    ///   `<scan> | stats count by source_type` for EVERY scan in the query
    ///   ([`report_companion_queries`]) and return `(rows ∪ companions, true)`.
    ///   Row values alone never prove completeness: they are writable by the
    ///   query itself. A scan no companion can express, a non-nPL result set, or
    ///   a failed/untrustworthy companion → `(…, false)`, so the download gate
    ///   denies every restricted requester. Over-approximation (a later `where`
    ///   dropping rows) is fail-closed.
    ///
    /// `companion_query` is the ORIGINAL nPL base (not audit-stripped); `None`
    /// for non-nPL (SQL) result sets, which are never companionable.
    async fn source_types_for_result(
        &self,
        companion_query: Option<&str>,
        rows: &[Value],
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        scope: &ScopeSet,
        is_scheduled: bool,
    ) -> (BTreeSet<String>, bool) {
        if rows.is_empty() {
            return (BTreeSet::new(), true);
        }

        // Row values are an ADDITION to the manifest, never its proof: nPL can
        // overwrite `source_type` (`eval source_type="syslog"`, `rename`, a
        // stats alias), and raw SQL can project any literal under that name.
        // Treating "every row carries a source_type" as complete let a forged
        // column pass the download gate (NAN-5039). Derived over the slice so
        // up to REPORT_RESULT_ROW_CAP rows are never cloned.
        let direct = distinct_source_types_over(rows);

        // The manifest comes from the PLAN: one owner-scoped companion per scan
        // in the query. A query with a scan no companion can express (lateral,
        // asset/cloud/retro pivots, subsearch filters) or a non-nPL result set
        // is incomplete, so the gate denies every restricted requester.
        let group_field = if self.search_service.has_external_executor()
            || self.search_service.active_profile_id() == crate::schema::SchemaId::Ocsf
        {
            "metadata.log_source"
        } else {
            "source_type"
        };
        let Some(raw_query) = companion_query else {
            return (direct, false);
        };
        let bases = match report_companion_queries_for_field(raw_query, group_field) {
            Some(bases) => bases,
            None => return (direct, false),
        };
        let mut union = direct;

        // `nano/spool` native provenance fast path: read touched `source_type`s
        // directly from in-memory segment catalog metadata (zero I/O) and skip
        // the redundant 2nd provenance scan per panel. Falls through cleanly to
        // the companion scan whenever metadata is absent/incomplete, or when a
        // selective query over-approximates into a restricted source type (avoiding
        // false 403 download denials for restricted viewers).
        if self.is_nanostore() {
            let tr = TimeRangeInput::new(start, end);
            if let Ok(Some(meta)) = self
                .search_service
                .resolve_window_source_types_from_metadata(raw_query, &tr, scope)
                .await
            {
                if !meta.source_types.is_empty() {
                    let restricted = if meta.exact_for_filters {
                        None
                    } else {
                        self.try_restricted_registry().await
                    };
                    if metadata_provenance_acceptable(&meta, restricted.as_ref()) {
                        union.extend(meta.source_types);
                        return (union, true);
                    }
                }
            }
        }

        let priority = self.panel_query_priority(is_scheduled);
        for base in bases {
            // Audit-strip the companion exactly as the main query is stripped; a
            // strip error means we can't trust it → incomplete.
            let safe = match enforce_non_audit_query(&base) {
                Ok(q) => q,
                Err(_) => return (union, false),
            };
            let req = SearchRequest {
                query: safe,
                time_range: TimeRangeInput::new(start, end),
                limit: Some(REPORT_PANEL_ROW_CAP),
                offset: None,
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: priority.clone(),
                dataset: None,
                deep_scan: None,
            };
            match self.search_service.search(req, scope).await {
                Ok(resp) => {
                    // NAN-2155: one classification, whose precedence rules live
                    // (and are tested) in `companion_provenance`. `trustworthy`
                    // false => the window was not fully attributed, so the
                    // manifest is incomplete (codex round 7).
                    let (companion_types, trustworthy) = companion_provenance(&resp.results);
                    if !trustworthy {
                        return (union, false);
                    }
                    union.extend(companion_types);
                }
                Err(_) => return (union, false),
            }
        }
        (union, true)
    }

    async fn produce(
        &self,
        def: &ReportDefinition,
        scope: &ScopeSet,
        authorization: &ReportExecutionAuthorization,
    ) -> Result<ExecutionOutput, ReportError> {
        let is_scheduled = current_report_is_scheduled();
        let requires_enrichments_view = authorization.requires_enrichments_view();
        match def.source_type {
            ReportSourceType::Search => {
                self.produce_search(def, scope, requires_enrichments_view, is_scheduled)
                    .await
            }
            ReportSourceType::Dashboard => {
                let dashboard_authorization =
                    authorization.dashboard_authorization().ok_or_else(|| {
                        ReportError::AuthorizationResolution(
                            "authorized dashboard snapshot is unavailable; failing closed"
                                .to_string(),
                        )
                    })?;
                self.produce_dashboard(
                    def,
                    scope,
                    dashboard_authorization.dashboard(),
                    dashboard_authorization.requires_search_sql(),
                    requires_enrichments_view,
                    is_scheduled,
                )
                .await
            }
        }
    }

    async fn produce_search(
        &self,
        def: &ReportDefinition,
        scope: &ScopeSet,
        requires_enrichments_view: bool,
        is_scheduled: bool,
    ) -> Result<ExecutionOutput, ReportError> {
        let query = def
            .source_query
            .clone()
            .filter(|q| !q.trim().is_empty())
            .ok_or_else(|| ReportError::InvalidDefinition("search report has no query".into()))?;

        let now = Utc::now();
        let start = now - chrono::Duration::seconds(def.time_range_seconds.max(1));

        // Fail-closed audit stripping (execution identity seam): reports never
        // surface audit-log data (owner has no permission context here yet).
        let safe_query =
            enforce_non_audit_query(&query).map_err(|e| ReportError::Execution(e.to_string()))?;

        let search_priority = if self.is_nanostore() && is_scheduled {
            "background"
        } else {
            "analytics"
        };

        let req = SearchRequest {
            query: safe_query,
            time_range: TimeRangeInput::new(start, now),
            limit: Some(report_result_row_cap()),
            offset: None,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            // Run report exports in the analytics/background lane so `nano/spool`
            // routes them to `QueryLane::Background` / `SearchLane::HeavyLongHaul`
            // (up to REPORT_RESULT_ROW_CAP = 50,000 rows instead of the 10,000-row
            // interactive cap) and keeps ClickHouse interactive traffic isolated.
            priority: Some(search_priority.to_string()),
            dataset: None,
            deep_scan: None,
        };

        let resp = self
            .search_service
            // OWNER-SCOPED (NAN-1809): the report owner's per-source deny set,
            // resolved fail-closed in run_and_record. Audit exclusion is already
            // handled upstream (enforce_non_audit_query).
            .search(req, scope)
            .await
            .map_err(|e| ReportError::Execution(e.to_string()))?;

        let rows = resp.results;
        let columns = resp.column_order.unwrap_or_default();
        let result_truncated =
            is_search_report_truncated(rows.len(), resp.total_count, resp.warnings.as_deref());

        let (csv_bytes, csv_trunc) =
            render::render_csv(&rows, &columns, REPORT_ARTIFACT_BYTE_CAP);
        // The HTML shows the ORIGINAL configured query (not the audit-stripped one).
        let (html_bytes, html_trunc) = render::render_search_html(
            &def.name,
            &query,
            start,
            now,
            now,
            &rows,
            &columns,
            resp.total_count,
            result_truncated,
            REPORT_ARTIFACT_BYTE_CAP,
        );

        let base = artifact_basename(&def.name, now);
        let artifacts = vec![
            RenderedArtifact {
                kind: "csv".into(),
                filename: format!("{base}.csv"),
                content_type: "text/csv; charset=utf-8".into(),
                content: csv_bytes,
            },
            RenderedArtifact {
                kind: "html".into(),
                filename: format!("{base}.html"),
                content_type: "text/html; charset=utf-8".into(),
                content: html_bytes,
            },
        ];

        // F-31: manifest of the source_types feeding these artifacts. Use the
        // ORIGINAL (not audit-stripped) query as the companion base; the
        // companion runs owner-scoped so it reflects exactly what the owner saw.
        let (mut source_types, complete) = self
            .source_types_for_result(Some(query.as_str()), &rows, start, now, scope, is_scheduled)
            .await;
        if !complete {
            source_types.extend(self.restricted_registry().await);
        }

        Ok(ExecutionOutput {
            artifacts,
            row_count: Some(rows.len() as i64),
            result_truncated,
            artifact_truncated: csv_trunc || html_trunc,
            source_types: source_types.into_iter().collect(),
            source_types_complete: complete,
            requires_search_sql: false,
            requires_enrichments_view,
        })
    }

    async fn produce_dashboard(
        &self,
        def: &ReportDefinition,
        scope: &ScopeSet,
        dashboard: &Dashboard,
        requires_search_sql: bool,
        requires_enrichments_view: bool,
        is_scheduled: bool,
    ) -> Result<ExecutionOutput, ReportError> {
        let now = Utc::now();
        let start = now - chrono::Duration::seconds(def.time_range_seconds.max(1));

        let panels: Vec<Value> = dashboard
            .panels
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(MAX_DASHBOARD_PANELS)
            .collect();

        // P0-9: extract `layout.variables` defaults once and substitute them
        // into every panel query (and piped provenance companion scan) before
        // execution so scheduled dashboard reports resolve `$var` filters.
        let dashboard_vars = extract_dashboard_variable_defaults(&dashboard.layout);

        // On `nano/spool`, parallelize panel queries (+ provenance resolution)
        // inside this task using bounded `buffer_unordered` so task-local tenant,
        // `enrichments:view`, and denied-source-audit scopes stay bound cleanly
        // while preserving deterministic panel order in the rendered HTML.
        // ClickHouse keeps concurrency = 1 (strictly serial).
        let panel_concurrency = dashboard_panel_concurrency_for_backend(self.is_nanostore());
        let vars_ref = &dashboard_vars;
        let mut completed: Vec<(usize, PanelOutput, BTreeSet<String>, bool)> =
            stream::iter(panels.into_iter().enumerate())
                .map(|(idx, panel)| async move {
                    let (out, companion_query) = self
                        .run_panel(&panel, vars_ref, start, now, scope, is_scheduled)
                        .await;
                    let (types, complete) = self
                        .source_types_for_result(
                            companion_query.as_deref(),
                            &out.rows,
                            start,
                            now,
                            scope,
                            is_scheduled,
                        )
                        .await;
                    (idx, out, types, complete)
                })
                .buffer_unordered(panel_concurrency)
                .collect()
                .await;
        completed.sort_by_key(|(idx, _, _, _)| *idx);

        let mut outputs = Vec::with_capacity(completed.len());
        // F-31: the dashboard artifact aggregates every panel, so its manifest is
        // the UNION of the panels' source types, and it is COMPLETE only if every
        // panel that produced rows had a trustworthy per-panel manifest.
        let mut union: BTreeSet<String> = BTreeSet::new();
        let mut all_complete = true;
        for (_, out, types, complete) in completed {
            union.extend(types);
            all_complete = all_complete && complete;
            outputs.push(out);
        }
        if !all_complete {
            union.extend(self.restricted_registry().await);
        }

        let (html_bytes, html_trunc) = render::render_dashboard_html(
            &def.name,
            &dashboard.name,
            start,
            now,
            now,
            &outputs,
            REPORT_ARTIFACT_BYTE_CAP,
        );

        let base = artifact_basename(&def.name, now);
        let artifacts = vec![RenderedArtifact {
            kind: "html".into(),
            filename: format!("{base}.html"),
            content_type: "text/html; charset=utf-8".into(),
            content: html_bytes,
        }];

        Ok(ExecutionOutput {
            artifacts,
            row_count: None,
            result_truncated: false,
            artifact_truncated: html_trunc,
            source_types: union.into_iter().collect(),
            source_types_complete: all_complete,
            requires_search_sql,
            requires_enrichments_view,
        })
    }

    /// Execute a single dashboard panel over the report window, scoped to the
    /// report OWNER's per-source deny set. Never returns an error: a failed /
    /// unsupported panel is rendered inline as such — including a restricted
    /// owner's raw-SQL panel, which trips `search_sql`'s fail-closed guard and
    /// renders its (analyst-legible) refusal in the artifact.
    ///
    /// Also returns the substituted piped query (when applicable) so provenance
    /// companion scans run against the exact same resolved query.
    async fn run_panel(
        &self,
        panel: &Value,
        variables: &HashMap<String, String>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        scope: &ScopeSet,
        is_scheduled: bool,
    ) -> (PanelOutput, Option<String>) {
        let title = panel
            .get("title")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("Panel")
            .to_string();
        let viz = panel
            .get("visualizationType")
            .and_then(|v| v.as_str())
            .unwrap_or("table")
            .to_string();

        // Metric widgets fetch from the metrics timeseries endpoint, not the
        // nPL/SQL panel-query path — not rendered in v1 reports.
        let is_metric = viz == "obs_metric"
            || panel.get("metricConfig").map_or(false, |v| !v.is_null());
        if is_metric {
            return (
                PanelOutput {
                    title,
                    viz_type: viz,
                    columns: vec![],
                    rows: vec![],
                    error: None,
                    unsupported: Some("Metric widget — not rendered in v1 reports.".into()),
                },
                None,
            );
        }

        let raw_query = panel
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if raw_query.trim().is_empty() {
            return (
                PanelOutput {
                    title,
                    viz_type: viz,
                    columns: vec![],
                    rows: vec![],
                    error: None,
                    unsupported: Some("Panel has no query.".into()),
                },
                None,
            );
        }

        let is_sql = dashboard_panel_executes_search_sql(panel);
        let sql_dialect = if self.is_nanostore() {
            SqlDialect::DuckDb
        } else {
            SqlDialect::ClickHouse
        };
        let query = if variables.is_empty() {
            raw_query
        } else {
            match substitute_dashboard_variables(
                &raw_query,
                variables,
                is_sql,
                sql_dialect,
                false,
            ) {
                Ok(substituted) => substituted,
                Err(err) => {
                    return (
                        PanelOutput {
                            title,
                            viz_type: viz,
                            columns: vec![],
                            rows: vec![],
                            error: Some(err.to_string()),
                            unsupported: None,
                        },
                        None,
                    );
                }
            }
        };

        let companion_query = if !is_sql && !query.trim().is_empty() {
            Some(query.clone())
        } else {
            None
        };

        let result = if is_sql {
            // Bind SQL panels to the report window. NAN-2001: reports NEVER expose
            // audit — the SQL arm ALWAYS runs as the audit-hidden identity
            // (`RawSqlAuditAccess::Hidden`), independent of the owner's audit:view,
            // so the ClickHouse `source_type!='audit'` row policy strips audit
            // rows. The retired handler-side inject_audit_filter is gone.
            let expanded = if self.search_service.has_external_executor() {
                let with_time =
                    crate::sql_hygiene::expand_sql_time_macros_rfc3339(&query, &start, &end);
                crate::sql_hygiene::rewrite_legacy_ocsf_table_refs(&with_time)
            } else {
                crate::sql_hygiene::expand_sql_time_macros(&query, &start, &end)
            };
            self.search_service
                .search_sql(
                    RawSqlRequest {
                        sql: expanded.trim_end_matches(';').to_string(),
                        time_range: TimeRangeInput::new(start, end),
                        limit: Some(REPORT_PANEL_ROW_CAP),
                        offset: None,
                    },
                    // OWNER-SCOPED (NAN-1809): a restricted owner trips
                    // search_sql's fail-closed guard here, and the refusal
                    // renders inline as this panel's error.
                    scope,
                    crate::search::RawSqlAuditAccess::Hidden,
                )
                .await
        } else {
            let priority = self.panel_query_priority(is_scheduled);
            match enforce_non_audit_query(&query) {
                Ok(safe) => {
                    self.search_service
                        .search(SearchRequest {
                            query: safe,
                            time_range: TimeRangeInput::new(start, end),
                            limit: Some(REPORT_PANEL_ROW_CAP),
                            offset: None,
                            include_sql: Some(false),
                            skip_histogram: true,
                            skip_field_stats: true,
                            use_cache: false,
                            table_view: false,
                            request_id: None,
                            async_mode: false,
                            priority,
                            dataset: None,
                            deep_scan: None,
                        },
                        // OWNER-SCOPED (NAN-1809): the report owner's per-source
                        // deny set, resolved fail-closed in run_and_record.
                        scope,
                    )
                        .await
                }
                Err(e) => Err(e),
            }
        };

        let output = match result {
            Ok(resp) => PanelOutput {
                title,
                viz_type: viz,
                columns: resp.column_order.unwrap_or_default(),
                rows: resp.results,
                error: None,
                unsupported: None,
            },
            Err(e) => PanelOutput {
                title,
                viz_type: viz,
                columns: vec![],
                rows: vec![],
                error: Some(e.to_string()),
                unsupported: None,
            },
        };
        (output, companion_query)
    }

    /// Notify the owner in-app and fire the outbound `report_ready` webhook. Both
    /// best-effort — a delivery failure is logged and never fails the run.
    async fn notify_ready(&self, def: &ReportDefinition, row_count: Option<i64>) {
        // In-app bell link → the reports list (always a valid SPA route). The
        // outbound webhook carries the precise `/reports/{id}` deep link.
        let link = "/reports".to_string();
        let message = match def.source_type {
            ReportSourceType::Search => {
                format!("{} rows", row_count.unwrap_or(0))
            }
            ReportSourceType::Dashboard => "Dashboard report ready to download".to_string(),
        };

        let notif_repo = crate::db::repository::NotificationRepository::new(self.pool.clone());
        if let Err(e) = notif_repo
            .create(&NewNotification {
                user_id: def.owner_id,
                notification_type: NotificationType::ReportReady,
                title: format!("Report ready: {}", def.name),
                message: Some(message),
                link: Some(link),
                metadata: json!({
                    "report_id": crate::typeid::encode(crate::typeid::report::PREFIX, &def.id),
                    "source_type": def.source_type.as_str(),
                }),
            })
            .await
        {
            warn!(definition_id = %def.id, error = %e, "Failed to create report-ready notification");
        }

        let webhook = WebhookService::new(WebhookRepository::new(self.pool.clone()));
        webhook
            .fire_report_ready(
                def.id,
                &def.name,
                def.source_type.as_str(),
                "success",
                row_count,
                Utc::now(),
            )
            .await;

        self.send_hosted_report_email_best_effort(def, row_count)
            .await;
    }

    /// Best-effort zero-trust hosted scheduled report email notification.
    ///
    /// Dormant unless BOTH `NANO_HOSTED_REPORT_EMAIL_URL` and `NANO_HOSTED_REPORT_EMAIL_TOKEN`
    /// are configured (never fails a report run and never logs the relay token).
    async fn send_hosted_report_email_best_effort(
        &self,
        def: &ReportDefinition,
        row_count: Option<i64>,
    ) {
        let Some(cfg) = HostedReportEmailConfig::from_env() else {
            return;
        };

        let owner_email = match sqlx::query_scalar::<_, String>(
            "SELECT email FROM users WHERE id = $1 AND status = 'active'",
        )
        .bind(def.owner_id)
        .fetch_optional(&self.pool)
        .await
        {
            Ok(Some(email)) => email,
            Ok(None) => {
                warn!(
                    definition_id = %def.id,
                    "Skipping hosted report email: report owner has no active user record"
                );
                return;
            }
            Err(e) => {
                warn!(
                    definition_id = %def.id,
                    error = %e,
                    "Failed to look up active report owner email for hosted report notification"
                );
                return;
            }
        };

        let report_id = crate::typeid::encode(crate::typeid::report::PREFIX, &def.id);
        let payload = match build_hosted_report_email_payload(
            &report_id,
            &def.name,
            def.source_type.as_str(),
            row_count,
            &owner_email,
        ) {
            Ok(p) => p,
            Err(reason) => {
                warn!(
                    definition_id = %def.id,
                    reason,
                    "Skipping hosted report email: invalid payload fields"
                );
                return;
            }
        };

        let headers = match build_hosted_report_email_headers(&cfg) {
            Ok(h) => h,
            Err(reason) => {
                warn!(
                    definition_id = %def.id,
                    reason,
                    "Skipping hosted report email: invalid request headers"
                );
                return;
            }
        };

        let client = match hosted_report_email_client() {
            Ok(c) => c,
            Err(reason) => {
                warn!(
                    definition_id = %def.id,
                    reason,
                    "Skipping hosted report email: HTTP client unavailable"
                );
                return;
            }
        };

        match client
            .post(&cfg.url)
            .headers(headers)
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {}
            Ok(resp) => {
                warn!(
                    definition_id = %def.id,
                    status = %resp.status(),
                    "Hosted report email relay returned non-success status"
                );
            }
            Err(e) => {
                warn!(
                    definition_id = %def.id,
                    error = %e,
                    "Hosted report email delivery request failed"
                );
            }
        }
    }

    // ==================== SCHEDULER LOOP ====================

    /// Run the distributed report scheduler until cancelled. Requires a node id
    /// (set via [`with_node_id`]); without one the loop does not start.
    pub async fn run_scheduler_loop_with_shutdown(
        &self,
        poll_interval_secs: u64,
        shutdown: &ShutdownToken,
    ) {
        let node_id = match &self.node_id {
            Some(n) => n.clone(),
            None => {
                warn!("Report scheduler not started: no node_id configured");
                return;
            }
        };
        let stale_timeout = stale_timeout_secs();
        let is_nanostore = self.is_nanostore();
        info!(
            node_id = %node_id,
            poll_interval_secs,
            is_nanostore,
            "Starting report scheduler loop"
        );

        if !is_nanostore {
            // ClickHouse: preserve exact 1-at-a-time scheduled report execution per node.
            loop {
                if shutdown.is_cancelled() {
                    break;
                }

                // Take a run slot BEFORE claiming. Claiming first and then waiting for
                // capacity would hold a claim while blocked, risking a stale-reclaim
                // of work we haven't started. The permit is held across the run.
                let permit = match shutdown
                    .run_until_cancelled(exec_semaphore().clone().acquire_owned())
                    .await
                {
                    None => break,
                    Some(Ok(p)) => p,
                    Some(Err(_)) => break, // semaphore closed — shutting down
                };

                let mut ran = false;
                let claim = self
                    .repository
                    .claim_due_definitions(1, &node_id, stale_timeout);
                match shutdown.run_until_cancelled(claim).await {
                    None => break,
                    Some(Ok(claimed)) => {
                        ran = !claimed.is_empty();
                        for c in claimed {
                            self.run_claimed(c, &node_id).await;
                        }
                    }
                    Some(Err(e)) => {
                        warn!(error = %e, "Report scheduler: failed to claim due definitions")
                    }
                }
                drop(permit);

                if ran {
                    tokio::task::yield_now().await;
                    continue;
                }

                if shutdown
                    .run_until_cancelled(tokio::time::sleep(Duration::from_secs(poll_interval_secs)))
                    .await
                    .is_none()
                {
                    break;
                }
            }
        } else {
            // `nano/spool`: scale concurrent scheduled report runs dynamically via
            // `nano_budget` / `nano_exec_semaphore()`, reserving 1 permit for
            // interactive manual `trigger_now` runs whenever `total_permits >= 2`
            // so idle scheduler polls never cause spurious `429 Busy`.
            let total_permits = nano_exec_max_permits();
            let scheduler_cap = scheduled_run_cap(total_permits);
            let sem = exec_semaphore_for_backend(true);
            let mut in_flight: JoinSet<()> = JoinSet::new();

            loop {
                while let Some(res) = in_flight.try_join_next() {
                    if let Err(e) = res {
                        warn!(error = %e, "Report scheduler: spawned run task failed");
                    }
                }
                if shutdown.is_cancelled() {
                    break;
                }

                // Never hold more than `scheduler_cap` concurrent scheduled permits so
                // interactive `trigger_now` always keeps a reserved slot when `total >= 2`.
                while in_flight.len() >= scheduler_cap {
                    match shutdown.run_until_cancelled(in_flight.join_next()).await {
                        None => break,
                        Some(Some(Ok(()))) => {}
                        Some(Some(Err(e))) => {
                            warn!(error = %e, "Report scheduler: spawned run task failed");
                        }
                        Some(None) => break,
                    }
                }
                if shutdown.is_cancelled() {
                    break;
                }

                let remaining_cap = scheduler_cap.saturating_sub(in_flight.len()).min(16);
                let first_permit = match shutdown
                    .run_until_cancelled(sem.clone().acquire_owned())
                    .await
                {
                    None => break,
                    Some(Ok(p)) => p,
                    Some(Err(_)) => break,
                };

                let mut permits = vec![first_permit];
                let manual_reserve = usize::from(total_permits >= 2);
                while permits.len() < remaining_cap && sem.available_permits() > manual_reserve {
                    match sem.clone().try_acquire_owned() {
                        Ok(extra) => permits.push(extra),
                        Err(_) => break,
                    }
                }

                let claim_limit = permits.len() as i64;
                let claim = self
                    .repository
                    .claim_due_definitions(claim_limit, &node_id, stale_timeout);
                let mut claimed_any = false;
                match shutdown.run_until_cancelled(claim).await {
                    None => break,
                    Some(Ok(claimed)) => {
                        claimed_any = !claimed.is_empty();
                        for c in claimed {
                            if let Some(permit) = permits.pop() {
                                let svc = self.clone();
                                let nid = node_id.clone();
                                in_flight.spawn(async move {
                                    let _permit = permit;
                                    svc.run_claimed(c, &nid).await;
                                });
                            }
                        }
                    }
                    Some(Err(e)) => {
                        warn!(error = %e, "Report scheduler: failed to claim due definitions")
                    }
                }
                // Release any unclaimed permits immediately before sleeping/looping.
                drop(permits);

                if claimed_any {
                    tokio::task::yield_now().await;
                    continue;
                }

                if shutdown
                    .run_until_cancelled(tokio::time::sleep(Duration::from_secs(poll_interval_secs)))
                    .await
                    .is_none()
                {
                    break;
                }
            }

            // Drain any active scheduled runs cleanly on shutdown so DB claims release.
            while let Some(res) = in_flight.join_next().await {
                if let Err(e) = res {
                    warn!(error = %e, "Report scheduler: spawned run task failed during shutdown");
                }
            }
        }

        info!("Report scheduler loop stopped");
    }

    async fn run_claimed(&self, claimed: ClaimedReportDefinition, node_id: &str) {
        let def_id = claimed.definition.id;
        let enabled = claimed.definition.enabled;
        let cron = claimed.definition.cron_expression.clone();
        let generation = claimed.claim_generation;
        let run_id = claimed.claim_run_id;

        let outcome = self
            .execute_isolated(
                claimed.definition,
                run_id,
                "schedule",
                None,
                None,
                Some((node_id.to_string(), generation)),
            )
            .await;

        // Claim lost → another node reclaimed this run and owns its release.
        if matches!(outcome, ExecOutcome::ClaimLost) {
            warn!(definition_id = %def_id, "Report run claim lost; reclaimed by another node");
            return;
        }

        let (status, error) = match &outcome {
            ExecOutcome::Success => {
                info!(definition_id = %def_id, "Report run completed");
                (ReportRunStatus::Success, None)
            }
            ExecOutcome::Failed(msg) => {
                warn!(definition_id = %def_id, error = %msg, "Report run failed");
                (ReportRunStatus::Failed, Some(msg.clone()))
            }
            ExecOutcome::ClaimLost => unreachable!(),
        };

        let next_run_at = if enabled {
            calculate_next_run(&cron).ok().flatten()
        } else {
            None
        };

        match self
            .repository
            .release_claim(def_id, node_id, generation, status, error.as_deref(), next_run_at)
            .await
        {
            Ok(true) => {}
            Ok(false) => warn!(definition_id = %def_id, "Skipped stale report completion"),
            Err(e) => warn!(definition_id = %def_id, error = %e, "Failed to release report claim"),
        }
    }

    /// Start the scheduler as a background task.
    pub fn start_scheduler_with_shutdown(
        &self,
        poll_interval_secs: u64,
        shutdown: ShutdownToken,
    ) -> tokio::task::JoinHandle<()> {
        let service = self.clone();
        tokio::spawn(async move {
            service
                .run_scheduler_loop_with_shutdown(poll_interval_secs, &shutdown)
                .await;
        })
    }

    /// Release all claims held by this node (graceful shutdown).
    pub async fn release_all_claims(&self) -> Result<u64, ReportError> {
        if let Some(node_id) = &self.node_id {
            Ok(self.repository.release_all_claims(node_id).await?)
        } else {
            Ok(0)
        }
    }
}

/// Resolve a single authoritative tenant identifier from `tenant:<id>` role
/// names, failing closed to [`crate::auth::INVALID_TENANT_SENTINEL`] when any
/// `tenant:` role is malformed or multiple distinct tenants conflict.
pub(crate) fn resolve_single_tenant_from_roles(roles: &[String]) -> Option<String> {
    crate::auth::explicit_tenant_from_roles(roles)
}

/// The tenant whose data a report run reads, and the owner's explicit tenant.
pub(crate) fn owner_run_tenants(
    captured_tenant: Option<&str>,
    owner_roles: &[String],
    default_tenant: &str,
) -> Result<(String, Option<String>), ReportError> {
    let tenant = resolve_authorized_report_tenant(captured_tenant, owner_roles, default_tenant)?;
    Ok((tenant, resolve_single_tenant_from_roles(owner_roles)))
}

/// Fail-closed authorization of a report's execution tenant against the owner's current
/// PostgreSQL `tenant:<id>` role claims.
///
/// - Conflicting or malformed owner tenant claims always fail closed with `AuthorizationDenied`.
/// - When `captured_tenant` was persisted on the report definition at creation time, the owner's
///   current effective tenant MUST still match `captured_tenant`; if the owner changed tenants or
///   had their tenant role revoked, execution fails closed instead of continuing to query their
///   former tenant's data or silently drifting into another tenant.
/// - For legacy pre-migration-422 definitions (`captured_tenant == None`), uses the owner's
///   resolved current tenant (falling back to `default_tenant` only when unscoped).
pub(crate) fn resolve_authorized_report_tenant(
    captured_tenant: Option<&str>,
    owner_roles: &[String],
    default_tenant: &str,
) -> Result<String, ReportError> {
    let resolved = resolve_single_tenant_from_roles(owner_roles);
    if resolved.as_deref() == Some(crate::auth::INVALID_TENANT_SENTINEL) {
        return Err(ReportError::AuthorizationDenied(
            "report owner has conflicting or malformed tenant claims; run skipped".to_string(),
        ));
    }
    let current_tenant = resolved.unwrap_or_else(|| {
        crate::search::external_executor::normalize_gdpr_tenant_id(default_tenant)
    });
    if let Some(captured) = captured_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        if !captured.eq_ignore_ascii_case(&current_tenant) {
            return Err(ReportError::AuthorizationDenied(
                "report owner's current tenant no longer matches the report's tenant boundary; run skipped"
                    .to_string(),
            ));
        }
        return Ok(current_tenant);
    }
    Ok(current_tenant)
}

/// Per-run execution timeout (env-overridable, floored at 30s).
fn run_timeout_secs() -> u64 {
    std::env::var("REPORT_RUN_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS)
        .max(30)
}

/// Stale-claim reclaim timeout. Floored at 3× the run timeout so a running
/// report can't have its claim reclaimed mid-execution.
fn stale_timeout_secs() -> i64 {
    let floor = (run_timeout_secs() as i64).saturating_mul(3);
    std::env::var("REPORT_JOB_STALE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_STALE_TIMEOUT_SECS)
        .max(floor)
}

/// Recompute `next_run_at` when updating a report definition:
/// - Always validate & recompute when `cron_expression` changes.
/// - Also recompute whenever `enabled` transitions to `true` (from `false`) OR
///   `enabled == Some(true)` while `existing.next_run_at.is_none()`, so a report
///   created disabled and later enabled actually runs on schedule.
pub(crate) fn resolve_update_next_run(
    existing: &ReportDefinition,
    update: &UpdateReportDefinition,
) -> Result<Option<DateTime<Utc>>, ReportError> {
    if let Some(ref cron) = update.cron_expression {
        validate_cron(cron).map_err(|e| ReportError::InvalidCron(e.to_string()))?;
        validate_cron_interval(cron)?;
        return calculate_next_run(cron).map_err(|e| ReportError::InvalidCron(e.to_string()));
    }
    let effective_enabled = update.enabled.unwrap_or(existing.enabled);
    if effective_enabled && (!existing.enabled || existing.next_run_at.is_none()) {
        validate_cron(&existing.cron_expression)
            .map_err(|e| ReportError::InvalidCron(e.to_string()))?;
        validate_cron_interval(&existing.cron_expression)?;
        return calculate_next_run(&existing.cron_expression)
            .map_err(|e| ReportError::InvalidCron(e.to_string()));
    }
    Ok(None)
}

/// Accurate truncation indicator for search report outputs regardless of the
/// underlying engine's active row cap (10k interactive, 50k HeavyLongHaul, or
/// post-pipeline scan truncation warnings).
pub(crate) fn is_search_report_truncated(
    returned_rows: usize,
    total_count: u64,
    warnings: Option<&[crate::search::QueryWarningOutput]>,
) -> bool {
    let has_truncation_warning = warnings.is_some_and(|ws| {
        ws.iter().any(|w| {
            matches!(
                w.code.as_str(),
                "RESULT_LIMIT_TRUNCATED" | "POST_PIPELINE_SCAN_TRUNCATED" | "SQL_SCAN_TRUNCATED"
            )
        })
    });
    total_count > returned_rows as u64 || has_truncation_warning
}

/// Extract a row's log source identifier from canonical OCSF `metadata.log_source`
/// (flat dotted or nested object) with fallback to legacy `source_type`.
fn row_log_source(event: &Value) -> Option<&str> {
    event
        .get("metadata.log_source")
        .and_then(|v| v.as_str())
        .or_else(|| {
            event
                .get("metadata")
                .and_then(|m| m.get("log_source"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| event.get("source_type").and_then(|v| v.as_str()))
}

/// F-31: DISTINCT normalized `metadata.log_source` / `source_type` values across a slice of report
/// rows. Trim + lowercase (OCSF `source_type` is not ingest-lowercased), sorted-unique.
///
/// NAN-6320 f056: a `_nano_source_types` list on a row is never read. nano writes that list on
/// alerts, not on search results, so on a report row it always came from the sender, also when
/// the query dropped the row's own source. Reserved markers in the source column are skipped for
/// the same reason (NAN-2155): either one could lock a report for its own owner.
fn distinct_source_types_over(rows: &[Value]) -> BTreeSet<String> {
    rows.iter()
        .filter_map(row_log_source)
        .filter(|st| !crate::auth::is_reserved_source_type(st))
        .map(|st| st.trim().to_lowercase())
        .filter(|st| !st.is_empty())
        .collect()
}

/// NAN-2155: what a report companion result set proved about the window's
/// provenance — the report-side twin of
/// `detection::service::execution::classify_companion_rows`, kept pure so the
/// decision matrix is unit-testable.
///
/// Returns `(types, trustworthy)`:
///
/// * `trustworthy == false` — the companion returned nothing, or at least ONE
///   group had a blank / missing / non-string log source, i.e. a slice of the
///   window whose source is unknown. **Partial attribution loses to nothing**
///   (codex round 7): a non-empty set of *other* groups must not certify the
///   result, or a restricted requester could download an artifact containing
///   unresolved-provenance data.
/// * `trustworthy == true` with an EMPTY set — every group was attributed and
///   every value was a reserved marker. The window is attributed to a name we
///   refuse to honour, which cannot be in the restricted registry, so nobody is
///   denied it (codex round 5). Failing closed here would let one crafted event
///   take a scheduled report offline for every restricted requester, including
///   its owner.
pub(crate) fn companion_provenance(rows: &[Value]) -> (BTreeSet<String>, bool) {
    let mut types: BTreeSet<String> = BTreeSet::new();
    let mut any_unattributed = false;
    for event in rows {
        match row_log_source(event)
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
        {
            Some(source_type) => {
                // Reserved markers are dropped, never honoured — the companion
                // reads the ingest-controlled log source column.
                if !crate::auth::is_reserved_source_type(&source_type) {
                    types.insert(source_type);
                }
            }
            None => any_unattributed = true,
        }
    }
    // Partial attribution loses to nothing: a non-empty set of OTHER groups must
    // not certify a result that also contains an unattributed slice.
    if any_unattributed || rows.is_empty() {
        return (types, false);
    }
    (types, true)
}

/// NAN-5039: the companion `<scan> | stats count by metadata.log_source` for EVERY
/// scan in `query` — the leading search and each `join` / `append`
/// subsearch — or `None` when any scan cannot be expressed that way, which
/// makes the manifest incomplete (fail closed):
///
/// - an `IN [ subsearch ]` filter or a subsearch inside `where` / `transaction`
///   / `sequence` / `funnel` (the companion would have to reproduce the
///   subsearch's own filtering);
/// - commands that run their OWN scans of the log table rather than
///   transforming the piped rows: `lateral`, `asset`, `cloud`, `retro`,
///   `baseline`, `tree`, `resolve_identity`, `risk`, and the OTLP page
///   commands.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn report_companion_queries(query: &str) -> Option<Vec<String>> {
    report_companion_queries_for_field(query, "metadata.log_source")
}

pub(crate) fn report_companion_queries_for_field(
    query: &str,
    group_field: &str,
) -> Option<Vec<String>> {
    fn collect(node: &Query, group_field: &str, out: &mut Vec<String>) -> Option<()> {
        match node {
            Query::Search(expr) => {
                if crate::search::query_processing::query_manipulation::search_expr_has_subsearch(expr) {
                    return None;
                }
                out.push(format!("{} | stats count by {group_field}", expr.pretty_print()));
                Some(())
            }
            Query::Piped { source, command } => {
                collect(source, group_field, out)?;
                match command {
                    Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                        collect(subsearch, group_field, out)
                    }
                    Command::Lateral { .. }
                    | Command::Asset { .. }
                    | Command::Cloud { .. }
                    | Command::Retro { .. }
                    | Command::Baseline { .. }
                    | Command::Tree { .. }
                    | Command::ResolveIdentity { .. }
                    | Command::Risk { .. }
                    | Command::Services
                    | Command::Service { .. }
                    | Command::Trace { .. }
                    | Command::Metric { .. } => None,
                    other if crate::search::query_processing::query_manipulation::command_has_subsearch(other) => None,
                    _ => Some(()),
                }
            }
        }
    }
    let parsed = parse_query(query).ok()?;
    let mut out = Vec::new();
    collect(&parsed, group_field, &mut out)?;
    Some(out)
}

/// Build a filesystem-safe artifact basename: `<slug>-<YYYYmmdd-HHMMSS>`.
fn artifact_basename(name: &str, at: DateTime<Utc>) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut prev_dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "report" } else { slug };
    let slug: String = slug.chars().take(60).collect();
    format!("{}-{}", slug, at.format("%Y%m%d-%H%M%S"))
}

const HOSTED_REPORT_EMAIL_URL_ENV: &str = "NANO_HOSTED_REPORT_EMAIL_URL";
const HOSTED_REPORT_EMAIL_TOKEN_ENV: &str = "NANO_HOSTED_REPORT_EMAIL_TOKEN";
const HOSTED_REPORT_EMAIL_TIMEOUT_SECS: u64 = 8;
const MAX_HOSTED_REPORT_EMAIL_LEN: usize = 254;
const MAX_HOSTED_REPORT_ID_LEN: usize = 80;
const MAX_HOSTED_REPORT_NAME_LEN: usize = 160;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct HostedReportEmailConfig {
    pub(crate) url: String,
    token: String,
    pub(crate) enclave_slug: Option<String>,
    pub(crate) enclave_id: Option<String>,
}

impl std::fmt::Debug for HostedReportEmailConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostedReportEmailConfig")
            .field("url", &self.url)
            .field("token", &"[REDACTED]")
            .field("enclave_slug", &self.enclave_slug)
            .field("enclave_id", &self.enclave_id)
            .finish()
    }
}

impl HostedReportEmailConfig {
    pub(crate) fn from_env() -> Option<Self> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub(crate) fn from_lookup<F>(lookup: F) -> Option<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_url = lookup(HOSTED_REPORT_EMAIL_URL_ENV)?;
        let raw_token = lookup(HOSTED_REPORT_EMAIL_TOKEN_ENV)?;

        if raw_url.chars().any(char::is_control) || raw_token.chars().any(char::is_control) {
            return None;
        }
        let url = raw_url.trim().to_string();
        let token = raw_token.trim().to_string();
        if url.is_empty() || token.is_empty() {
            return None;
        }
        let parsed = reqwest::Url::parse(&url).ok()?;
        if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() {
            return None;
        }

        let clean_opt = |key: &str| {
            lookup(key)
                .filter(|v| !v.chars().any(char::is_control))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };

        Some(Self {
            url,
            token,
            enclave_slug: clean_opt("NANO_ENCLAVE_SLUG"),
            enclave_id: clean_opt("NANO_ENCLAVE_ID"),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct HostedReportEmailPayload {
    pub(crate) report_id: String,
    pub(crate) report_name: String,
    pub(crate) source_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) row_count: Option<u64>,
    pub(crate) recipient_email: String,
}

pub(crate) fn validate_hosted_report_recipient_email(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("recipient_email is empty");
    }
    if raw
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '<' | '>' | ',' | ';'))
    {
        return Err("recipient_email contains forbidden characters");
    }
    if raw.len() > MAX_HOSTED_REPORT_EMAIL_LEN {
        return Err("recipient_email exceeds 254 characters");
    }
    let Some((local, domain)) = raw.split_once('@') else {
        return Err("recipient_email missing '@'");
    };
    if domain.contains('@') {
        return Err("recipient_email must contain exactly one '@'");
    }
    if local.is_empty()
        || local.len() > 64
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'!'
                        | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'/'
                        | b'='
                        | b'?'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'{'
                        | b'|'
                        | b'}'
                        | b'~'
                        | b'-'
                )
        })
    {
        return Err("recipient_email has invalid local part");
    }
    if domain.is_empty() || domain.len() > 253 || domain.starts_with('.') || domain.ends_with('.') {
        return Err("recipient_email has invalid domain");
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return Err("recipient_email domain must include a TLD");
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("recipient_email domain contains invalid label");
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if tld.len() < 2 || !tld.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("recipient_email domain has invalid TLD");
    }
    Ok(raw.to_string())
}

pub(crate) fn build_hosted_report_email_payload(
    report_id: &str,
    report_name: &str,
    source_type: &str,
    row_count: Option<i64>,
    recipient_email: &str,
) -> Result<HostedReportEmailPayload, &'static str> {
    let recipient_email = validate_hosted_report_recipient_email(recipient_email)?;

    if report_id.chars().any(char::is_control) {
        return Err("report_id contains control characters");
    }
    let report_id = report_id.trim();
    if report_id.is_empty()
        || report_id.len() > MAX_HOSTED_REPORT_ID_LEN
        || !report_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("report_id must be 1..=80 ASCII alphanumeric, '_' or '-' characters");
    }

    let cleaned_name: String = report_name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_HOSTED_REPORT_NAME_LEN)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned_name.is_empty() {
        return Err("report_name is empty");
    }

    if !matches!(source_type, "search" | "dashboard") {
        return Err("source_type must be 'search' or 'dashboard'");
    }

    let row_count = match row_count {
        None => None,
        Some(n) if n >= 0 => Some(n as u64),
        Some(_) => return Err("row_count must be non-negative"),
    };

    Ok(HostedReportEmailPayload {
        report_id: report_id.to_string(),
        report_name: cleaned_name,
        source_type: source_type.to_string(),
        row_count,
        recipient_email,
    })
}

pub(crate) fn build_hosted_report_email_headers(
    cfg: &HostedReportEmailConfig,
) -> Result<reqwest::header::HeaderMap, &'static str> {
    use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

    let mut auth = HeaderValue::from_str(&format!("Bearer {}", cfg.token))
        .map_err(|_| "invalid Authorization header value")?;
    auth.set_sensitive(true);
    headers.insert(AUTHORIZATION, auth);

    if let Some(ref slug) = cfg.enclave_slug {
        let val =
            HeaderValue::from_str(slug).map_err(|_| "invalid X-Nano-Enclave-Slug header value")?;
        headers.insert(HeaderName::from_static("x-nano-enclave-slug"), val);
    }
    if let Some(ref id) = cfg.enclave_id {
        let val =
            HeaderValue::from_str(id).map_err(|_| "invalid X-Nano-Enclave-Id header value")?;
        headers.insert(HeaderName::from_static("x-nano-enclave-id"), val);
    }

    Ok(headers)
}

fn hosted_report_email_client() -> Result<&'static reqwest::Client, &'static str> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            crate::db::tls_provider::install_default_crypto_provider();
            reqwest::Client::builder()
                .timeout(Duration::from_secs(HOSTED_REPORT_EMAIL_TIMEOUT_SECS))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|_| "failed to construct hosted report email HTTP client")
}

const MAX_EXPANDED_DASHBOARD_QUERY_BYTES: usize = 128 * 1024;
const MAX_SUBST_WORK_BYTES: usize = MAX_EXPANDED_DASHBOARD_QUERY_BYTES * 4;
const MAX_SUBST_DEPTH: usize = 64;
const MAX_FILTER_TOKENS: usize = 2048;
const MAX_CONSECUTIVE_NOTS: usize = 64;

/// Target SQL engine dialect for raw SQL dashboard variable substitution.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum SqlDialect {
    /// ClickHouse SQL: `\x` and `''` escape inside `'...'`; `"..."` and `` `...` ``
    /// honor `\x` and doubled quote escapes; flat `/* */` comments; values double
    /// `\` before `'`.
    ClickHouse,
    /// DuckDB (`nano/spool`, `standard_conforming_strings = true`): inside `'...'`
    /// ONLY `''` escapes a quote (backslashes are literal and MUST NOT be doubled);
    /// double-quoted identifiers escape `""`; nested `/* */` block comments.
    DuckDb,
}

/// Shared expansion budget threaded across every pipeline stage and recursive
/// call so multi-stage queries cannot multiply variable values into gigabytes
/// before a final length check runs (Fable P1-2).
struct OutputBudget {
    remaining_out: usize,
    remaining_work: usize,
}

impl OutputBudget {
    fn new() -> Self {
        Self {
            remaining_out: MAX_EXPANDED_DASHBOARD_QUERY_BYTES,
            remaining_work: MAX_SUBST_WORK_BYTES,
        }
    }

    fn charge_out(&mut self, bytes: usize) -> Result<(), &'static str> {
        if bytes > self.remaining_out {
            return Err("Expanded panel query exceeds maximum allowed size");
        }
        self.remaining_out -= bytes;
        Ok(())
    }

    fn charge_work(&mut self, bytes: usize) -> Result<(), &'static str> {
        if bytes > self.remaining_work {
            return Err("Expanded panel query exceeds maximum allowed size");
        }
        self.remaining_work -= bytes;
        Ok(())
    }
}

/// Extract declared dashboard variable defaults from `dashboard.layout.variables`.
/// Every declared variable is inserted (even with empty `""` default) so
/// boolean-safe substitution knows the name is defined and drops optional
/// filter clauses rather than leaving literal `$var` tokens in scheduled reports.
/// Supports string, numeric, and boolean defaults, and falls through an explicit
/// `Value::Null` `defaultValue` to `default_value` (Fable P3-2).
pub fn extract_dashboard_variable_defaults(layout: &Value) -> HashMap<String, String> {
    let mut vars = HashMap::new();
    let Some(arr) = layout.get("variables").and_then(|v| v.as_array()) else {
        return vars;
    };
    for item in arr {
        let Some(name) = item
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let raw_default = item
            .get("defaultValue")
            .filter(|v| !v.is_null())
            .or_else(|| item.get("default_value").filter(|v| !v.is_null()));
        let default_val = match raw_default {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => n.to_string(),
            Some(Value::Bool(b)) => b.to_string(),
            _ => String::new(),
        };
        vars.insert(name.to_string(), default_val);
    }
    vars
}

/// Shared dashboard variable substitution for nPL (`is_sql = false`) and SQL
/// (`is_sql = true`), aligned with `nanosiem-web/.../variable-substitution.ts`.
///
/// - Tracks quote state across the full query string (never peeks only 1 char
///   back, so `"prefix_$var"` never breaks out of quotes).
/// - Doubles backslashes and strips the active quote char / newlines in nPL
///   (matching client `nplQuoted` and parser `double_quoted_string` round-trip).
/// - Uses a strict numeric allowlist (`^-?\d+(?:\.\d+)?$`) for nPL relational
///   comparisons (`>`, `<`, `>=`, `<=`), safely quoting any non-numeric value.
/// - Reduces empty / `"*"` (Any) variable values cleanly through boolean logic
///   (`AND`, `OR`, `NOT` with De Morgan polarity, `(...)`, `| where`, `| search`,
///   `IN (...)`, and unparenthesized arithmetic comparisons) in nPL mode.
/// - Handles exact whole-quoted `"$var"` / `'$var'` (legacy saved dashboards)
///   only for declared variable names; when `allow_partial_quoted` is `true`
///   (direct API callers passing `variables`), also safely substitutes defined
///   `$var` inside quoted literals like `"C:\Users\$var"` without adding quotes.
/// - In SQL mode, applies exact dialect-specific lexing and escaping for
///   `SqlDialect::DuckDb` (`nano/spool`, `standard_conforming_strings = true`)
///   vs `SqlDialect::ClickHouse`, skips dollar-quoted heredocs, and reserves
///   `$__*` macros (`$__timeFilter`, `$__timeFrom`, `$__timeTo`).
/// - Enforces a single shared 128 KiB output budget across all pipeline stages
///   and recursive calls to prevent memory-amplification OOM DoS.
pub fn substitute_dashboard_variables(
    query: &str,
    variables: &HashMap<String, String>,
    is_sql: bool,
    sql_dialect: SqlDialect,
    allow_partial_quoted: bool,
) -> Result<String, &'static str> {
    if query.len() > MAX_EXPANDED_DASHBOARD_QUERY_BYTES {
        return Err("Panel query exceeds maximum allowed size");
    }
    if variables.is_empty() {
        return Ok(query.to_string());
    }
    let mut budget = OutputBudget::new();
    let out = if is_sql {
        substitute_sql_variables(query, variables, sql_dialect, &mut budget)?
    } else {
        substitute_npl_query(query, variables, allow_partial_quoted, 0, &mut budget)?
    };
    if out.len() > MAX_EXPANDED_DASHBOARD_QUERY_BYTES {
        return Err("Expanded panel query exceeds maximum allowed size");
    }
    Ok(out)
}

fn is_reserved_sql_macro(name: &str) -> bool {
    name.starts_with("__")
}

fn is_any_var_value_budgeted(
    value: &str,
    budget: &mut OutputBudget,
) -> Result<bool, &'static str> {
    budget.charge_work(value.len())?;
    let t = value.trim();
    Ok(t.is_empty() || t == "*")
}

fn is_numeric_literal(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() {
        return false;
    }
    let mut i = 0;
    if b[i] == b'-' {
        i += 1;
        if i >= b.len() {
            return false;
        }
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == int_start {
        return false;
    }
    if i == b.len() {
        return true;
    }
    if b[i] != b'.' {
        return false;
    }
    i += 1;
    let frac_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    i > frac_start && i == b.len()
}

fn npl_quoted_body_budgeted(
    value: &str,
    quote: char,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    budget.charge_work(value.len())?;
    let mut out = String::with_capacity(value.len().min(budget.remaining_out));
    for ch in value.chars() {
        if ch == quote || ch == '\n' || ch == '\r' {
            continue;
        }
        if ch == '\\' {
            budget.charge_out(2)?;
            out.push_str("\\\\");
        } else {
            budget.charge_out(ch.len_utf8())?;
            out.push(ch);
        }
    }
    Ok(out)
}

fn npl_quoted_budgeted(value: &str, budget: &mut OutputBudget) -> Result<String, &'static str> {
    budget.charge_out(2)?;
    let body = npl_quoted_body_budgeted(value, '"', budget)?;
    Ok(format!("\"{body}\""))
}

/// Format a relational RHS (`>`, `<`, `>=`, `<=`) using a strict numeric
/// allowlist; any non-numeric value (timestamps, strings, or injection attempts
/// like `1&&status_id=2` / `1/*`) is safely quoted via `npl_quoted_budgeted`.
fn format_relational_value_budgeted(
    value: &str,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if is_numeric_literal(trimmed) {
        budget.charge_work(value.len())?;
        budget.charge_out(trimmed.len())?;
        return Ok(trimmed.to_string());
    }
    npl_quoted_budgeted(value, budget)
}

fn push_escaped_sql_value_budgeted(
    out: &mut String,
    value: &str,
    dialect: SqlDialect,
    budget: &mut OutputBudget,
) -> Result<(), &'static str> {
    budget.charge_work(value.len())?;
    let is_clickhouse = matches!(dialect, SqlDialect::ClickHouse);
    for ch in value.chars() {
        if ch == '\0' {
            continue;
        }
        if ch == '\'' {
            budget.charge_out(2)?;
            out.push_str("''");
        } else if is_clickhouse && ch == '\\' {
            budget.charge_out(2)?;
            out.push_str("\\\\");
        } else {
            budget.charge_out(ch.len_utf8())?;
            out.push(ch);
        }
    }
    Ok(())
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn starts_with_ascii_ci(s: &str, kw: &str) -> bool {
    s.as_bytes()
        .get(..kw.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(kw.as_bytes()))
}

fn next_char_len(s: &str, i: usize) -> usize {
    s[i..].chars().next().map_or(1, char::len_utf8)
}

fn push_budgeted(
    out: &mut String,
    piece: &str,
    budget: &mut OutputBudget,
) -> Result<(), &'static str> {
    budget.charge_out(piece.len())?;
    out.push_str(piece);
    Ok(())
}

/// Match a closed PostgreSQL/DuckDB/ClickHouse dollar-quoted heredoc delimiter
/// (`$$...$$` or `$tag$...$tag$`) starting at `start`. Returns the byte index
/// immediately after the closing delimiter, or `None` if not a closed heredoc.
/// Charges scanned bytes against `budget` so unclosed `$a$b$c...` inputs cannot
/// spin O(N^2) (Fable R2 P3-1).
fn find_dollar_quote_end(
    query: &str,
    start: usize,
    budget: &mut OutputBudget,
) -> Result<Option<usize>, &'static str> {
    let bytes = query.as_bytes();
    let n = bytes.len();
    if start >= n || bytes[start] != b'$' {
        return Ok(None);
    }
    let mut j = start + 1;
    if j < n && is_ident_start(bytes[j]) {
        j += 1;
        while j < n && is_ident_cont(bytes[j]) {
            j += 1;
        }
    }
    if j >= n || bytes[j] != b'$' {
        return Ok(None);
    }
    let delim = &query[start..=j];
    let rest = &query[j + 1..];
    match rest.find(delim) {
        Some(rel_close) => {
            budget.charge_work(rel_close + delim.len())?;
            Ok(Some(j + 1 + rel_close + delim.len()))
        }
        None => {
            budget.charge_work(rest.len())?;
            Ok(None)
        }
    }
}

fn substitute_sql_variables(
    query: &str,
    variables: &HashMap<String, String>,
    dialect: SqlDialect,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    let bytes = query.as_bytes();
    let n = bytes.len();
    let is_clickhouse = matches!(dialect, SqlDialect::ClickHouse);
    let mut out = String::with_capacity(n.min(budget.remaining_out));
    let mut i = 0;

    while i < n {
        let b = bytes[i];

        // SQL line comment `-- ... \n`
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            let start = i;
            i += 2;
            while i < n && bytes[i] != b'\n' {
                i += next_char_len(query, i);
            }
            push_budgeted(&mut out, &query[start..i], budget)?;
            continue;
        }

        // SQL block comment: nested in DuckDB/PostgreSQL, flat in ClickHouse
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < n && depth > 0 {
                if !is_clickhouse && bytes[i] == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                    continue;
                }
                if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    continue;
                }
                i += next_char_len(query, i);
            }
            push_budgeted(&mut out, &query[start..i], budget)?;
            continue;
        }

        // Dollar-quoted heredoc string (`$$...$$` or `$tag$...$tag$`): opaque verbatim
        if b == b'$' {
            if let Some(heredoc_end) = find_dollar_quote_end(query, i, budget)? {
                push_budgeted(&mut out, &query[i..heredoc_end], budget)?;
                i = heredoc_end;
                continue;
            }
        }

        // Double-quoted SQL identifier `"user.name"`
        if b == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if is_clickhouse && bytes[i] == b'\\' && i + 1 < n {
                    i += 1 + next_char_len(query, i + 1);
                    continue;
                }
                if bytes[i] == b'"' {
                    if i + 1 < n && bytes[i + 1] == b'"' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += next_char_len(query, i);
            }
            push_budgeted(&mut out, &query[start..i], budget)?;
            continue;
        }

        // ClickHouse backtick-quoted identifier (`` `user's_col` ``)
        if is_clickhouse && b == b'`' {
            let start = i;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' && i + 1 < n {
                    i += 1 + next_char_len(query, i + 1);
                    continue;
                }
                if bytes[i] == b'`' {
                    if i + 1 < n && bytes[i + 1] == b'`' {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                i += next_char_len(query, i);
            }
            push_budgeted(&mut out, &query[start..i], budget)?;
            continue;
        }

        // Single-quoted SQL string literal `'...'` (plus DuckDB/PG `E'...'` escape strings)
        let is_duckdb_escape_string = !is_clickhouse
            && (b == b'E' || b == b'e')
            && i + 1 < n
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_ident_cont(bytes[i - 1]));

        if b == b'\'' || is_duckdb_escape_string {
            let backslash_escapes = is_clickhouse || is_duckdb_escape_string;
            if is_duckdb_escape_string {
                push_budgeted(&mut out, &query[i..i + 2], budget)?;
                i += 2;
            } else {
                push_budgeted(&mut out, "'", budget)?;
                i += 1;
            }
            while i < n {
                let c = bytes[i];
                // ClickHouse `'...'` and DuckDB `E'...'` treat `\x` as an escape sequence;
                // DuckDB normal `'...'` has `standard_conforming_strings = true` so `\` is literal!
                if backslash_escapes && c == b'\\' && i + 1 < n {
                    let step = 1 + next_char_len(query, i + 1);
                    push_budgeted(&mut out, &query[i..i + step], budget)?;
                    i += step;
                    continue;
                }
                if c == b'\'' {
                    if i + 1 < n && bytes[i + 1] == b'\'' {
                        push_budgeted(&mut out, "''", budget)?;
                        i += 2;
                        continue;
                    }
                    push_budgeted(&mut out, "'", budget)?;
                    i += 1;
                    break;
                }
                if c == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
                    let mut end = i + 2;
                    while end < n && is_ident_cont(bytes[end]) {
                        end += 1;
                    }
                    let name = &query[i + 1..end];
                    if !is_reserved_sql_macro(name) {
                        if let Some(val) = variables.get(name) {
                            let effective_dialect = if backslash_escapes {
                                SqlDialect::ClickHouse
                            } else {
                                dialect
                            };
                            push_escaped_sql_value_budgeted(
                                &mut out,
                                val,
                                effective_dialect,
                                budget,
                            )?;
                            i = end;
                            continue;
                        }
                    }
                    push_budgeted(&mut out, &query[i..end], budget)?;
                    i = end;
                    continue;
                }
                let step = next_char_len(query, i);
                push_budgeted(&mut out, &query[i..i + step], budget)?;
                i += step;
            }
            continue;
        }

        // Unquoted `$name` -> single-quoted SQL string literal
        if b == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
            let mut end = i + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            let name = &query[i + 1..end];
            if !is_reserved_sql_macro(name) {
                if let Some(val) = variables.get(name) {
                    push_budgeted(&mut out, "'", budget)?;
                    push_escaped_sql_value_budgeted(&mut out, val, dialect, budget)?;
                    push_budgeted(&mut out, "'", budget)?;
                    i = end;
                    continue;
                }
            }
            push_budgeted(&mut out, &query[i..end], budget)?;
            i = end;
            continue;
        }

        let step = next_char_len(query, i);
        push_budgeted(&mut out, &query[i..i + step], budget)?;
        i += step;
    }

    Ok(out)
}

/// True when an nPL comment (`//` or `/*`) may start at `idx` — matching
/// `nanosiem-query/src/query/parser.rs`, comments only begin at start-of-input
/// or immediately after whitespace (never mid-token in `https://...` or `/var/log/*`).
fn is_npl_comment_boundary(src: &str, idx: usize) -> bool {
    idx == 0 || src[..idx].chars().next_back().is_some_and(char::is_whitespace)
}

fn read_npl_line_comment_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 2;
    while i < bytes.len() && bytes[i] != b'\n' {
        i += next_char_len(src, i);
    }
    i
}

fn read_npl_block_comment_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 2;
    while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
        i += next_char_len(src, i);
    }
    if i + 1 < bytes.len() {
        i + 2
    } else {
        bytes.len()
    }
}

fn is_regex_end_boundary(src: &str, close_slash_idx: usize) -> bool {
    let bytes = src.as_bytes();
    let mut j = close_slash_idx + 1;
    while j < bytes.len() && matches!(bytes[j], b'i' | b'm' | b's' | b'x' | b'g' | b'u' | b'y') {
        j += 1;
    }
    if j >= bytes.len() {
        return true;
    }
    matches!(bytes[j], b')' | b']' | b',' | b'|' | b'&')
        || src[j..].chars().next().is_some_and(char::is_whitespace)
}

fn has_closing_regex_slash(src: &str, slash_idx: usize) -> bool {
    let bytes = src.as_bytes();
    let mut i = slash_idx + 1;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' || b == b'\r' {
            return false;
        }
        if b == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += next_char_len(src, i);
            }
            continue;
        }
        if b == b'/' {
            return is_regex_end_boundary(src, i);
        }
        i += next_char_len(src, i);
    }
    false
}

fn is_regex_start(src: &str, slash_idx: usize) -> bool {
    let bytes = src.as_bytes();
    if slash_idx == 0 || slash_idx + 1 >= bytes.len() {
        return false;
    }
    let prev = bytes[slash_idx - 1];
    let next = bytes[slash_idx + 1];
    // Never confuse division `a / b`, `//` line comments, or `/*` block comments with a regex.
    if next == b' ' || next == b'\t' || next == b'/' || next == b'*' {
        return false;
    }
    let valid_prefix = matches!(prev, b'=' | b'~' | b' ' | b'\t' | b'(')
        || (slash_idx >= 2 && bytes[slash_idx - 2] == b'<' && prev == b'>');
    valid_prefix && has_closing_regex_slash(src, slash_idx)
}

fn read_quoted_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != quote {
        i += next_char_len(src, i);
    }
    if i < bytes.len() {
        i += 1;
    }
    i
}

fn read_regex_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i < bytes.len() {
                i += next_char_len(src, i);
            }
            continue;
        }
        if bytes[i] == b'/' {
            i += 1;
            while i < bytes.len()
                && matches!(bytes[i], b'i' | b'm' | b's' | b'x' | b'g' | b'u' | b'y')
            {
                i += 1;
            }
            break;
        }
        i += next_char_len(src, i);
    }
    i
}

/// Safely extract the inner slice of a quoted literal without ever slicing
/// inside a multibyte UTF-8 character on unterminated literals like `"é` (P0-2).
fn quoted_inner(lit: &str) -> &str {
    let b = lit.as_bytes();
    if b.len() >= 2 && (b[0] == b'"' || b[0] == b'\'') && b[b.len() - 1] == b[0] {
        &lit[1..lit.len() - 1]
    } else if !b.is_empty() && (b[0] == b'"' || b[0] == b'\'') {
        &lit[1..]
    } else {
        lit
    }
}

/// The matching close bracket of every open bracket in one text, for one kind of bracket.
///
/// Looking for the close of each bracket on its own reads the rest of the text once per
/// unclosed bracket, so 128 KiB of `[` kept a worker busy for minutes (NAN-6312). This reads
/// the text once and answers every later question from the result.
struct BracketPairs {
    open_b: u8,
    close_b: u8,
    close_of: Option<HashMap<usize, Option<usize>>>,
}

impl BracketPairs {
    fn new(open_b: u8, close_b: u8) -> Self {
        Self {
            open_b,
            close_b,
            close_of: None,
        }
    }

    /// The close bracket for the open bracket at `open_idx` of `src`. Pass the same `src` every
    /// time.
    fn close_of(
        &mut self,
        src: &str,
        open_idx: usize,
        budget: &mut OutputBudget,
    ) -> Result<Option<usize>, &'static str> {
        if let Some(pairs) = &self.close_of {
            if let Some(&close) = pairs.get(&open_idx) {
                return Ok(close);
            }
            // The scan took this bracket for part of a string or comment. Read again from here.
        }
        // Every scan is paid for, the first one too: each nested bracket starts a new scan.
        budget.charge_work(src.len() - open_idx)?;
        let pairs = scan_bracket_pairs(src, open_idx, self.open_b, self.close_b);
        let close = pairs.get(&open_idx).copied().flatten();
        self.close_of = Some(pairs);
        Ok(close)
    }
}

/// Match every `open_b` from `open_idx` on, skipping strings, comments and regexes.
fn scan_bracket_pairs(
    src: &str,
    open_idx: usize,
    open_b: u8,
    close_b: u8,
) -> HashMap<usize, Option<usize>> {
    let bytes = src.as_bytes();
    let mut pairs: HashMap<usize, Option<usize>> = HashMap::new();
    let mut open: Vec<usize> = Vec::new();
    let mut in_quote: Option<u8> = None;
    let mut in_regex = false;
    let mut i = open_idx;
    while i < bytes.len() {
        let b = bytes[i];
        if in_regex {
            if b == b'\\' {
                i += 1;
                if i < bytes.len() {
                    i += next_char_len(src, i);
                }
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += next_char_len(src, i);
            continue;
        }
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i += next_char_len(src, i);
            continue;
        }
        if b == b'/'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'/'
            && is_npl_comment_boundary(src, i)
        {
            i = read_npl_line_comment_end(src, i);
            continue;
        }
        if b == b'/'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'*'
            && is_npl_comment_boundary(src, i)
        {
            i = read_npl_block_comment_end(src, i);
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'/' && is_regex_start(src, i) {
            in_regex = true;
            i += 1;
            continue;
        }
        if b == open_b {
            pairs.insert(i, None);
            open.push(i);
        } else if b == close_b {
            if let Some(start) = open.pop() {
                pairs.insert(start, Some(i));
            }
        }
        i += next_char_len(src, i);
    }
    pairs
}

fn exact_quoted_var_name(quoted: &str) -> Option<&str> {
    let bytes = quoted.as_bytes();
    if bytes.len() < 4 {
        return None;
    }
    let q = bytes[0];
    if (q != b'"' && q != b'\'') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let inner = &quoted[1..quoted.len() - 1];
    let ib = inner.as_bytes();
    if ib.len() < 2 || ib[0] != b'$' || !is_ident_start(ib[1]) {
        return None;
    }
    if ib[2..].iter().all(|&c| is_ident_cont(c)) {
        Some(&inner[1..])
    } else {
        None
    }
}

fn has_only_even_backslash_runs(s: &str) -> bool {
    let mut run = 0usize;
    let mut saw_any = false;
    for b in s.bytes() {
        if b == b'\\' {
            run += 1;
            saw_any = true;
        } else {
            if run % 2 == 1 {
                return false;
            }
            run = 0;
        }
    }
    saw_any && run % 2 == 0
}

fn substitute_inside_quoted_literal(
    lit: &str,
    variables: &HashMap<String, String>,
    allow_partial_quoted: bool,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    if !allow_partial_quoted || lit.len() < 2 || !lit.contains('$') {
        budget.charge_out(lit.len())?;
        return Ok(lit.to_string());
    }
    let b = lit.as_bytes();
    let quote_b = b[0];
    let quote = quote_b as char;
    let has_close = b.len() >= 2 && b[b.len() - 1] == quote_b;
    let body = if has_close {
        &lit[1..lit.len() - 1]
    } else {
        &lit[1..]
    };

    // Only touch the literal when at least one declared `$var` appears inside.
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut has_defined_var = false;
    let mut scan = 0;
    while scan < n {
        if bytes[scan] == b'$' && scan + 1 < n && is_ident_start(bytes[scan + 1]) {
            let mut end = scan + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            if variables.contains_key(&body[scan + 1..end]) {
                has_defined_var = true;
                break;
            }
            scan = end;
        } else {
            scan += next_char_len(body, scan);
        }
    }
    if !has_defined_var {
        budget.charge_out(lit.len())?;
        return Ok(lit.to_string());
    }

    // Match nPL's `double_quoted_string` / `single_quoted_string` collapsing rule:
    // decode static segments if `body` already had doubled backslashes, combine
    // with raw quote/newline-stripped variable values, then uniformly double all
    // backslashes so `"C:\Users\$u"` and `"C:\\Users\\$u"` both round-trip cleanly.
    let static_was_doubled = has_only_even_backslash_runs(body) || body.contains("\\\\\\\\");
    let mut logical = String::with_capacity(body.len().min(budget.remaining_out));
    let mut i = 0;
    while i < n {
        if bytes[i] == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
            let mut end = i + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            let name = &body[i + 1..end];
            if let Some(val) = variables.get(name) {
                budget.charge_work(val.len())?;
                for ch in val.chars() {
                    if ch == quote || ch == '\n' || ch == '\r' {
                        continue;
                    }
                    if logical.len().saturating_add(ch.len_utf8()) > budget.remaining_out {
                        return Err("Expanded panel query exceeds maximum allowed size");
                    }
                    logical.push(ch);
                }
            } else {
                let raw = &body[i..end];
                if logical.len().saturating_add(raw.len()) > budget.remaining_out {
                    return Err("Expanded panel query exceeds maximum allowed size");
                }
                logical.push_str(raw);
            }
            i = end;
        } else if static_was_doubled && bytes[i] == b'\\' && i + 1 < n && bytes[i + 1] == b'\\' {
            if logical.len().saturating_add(1) > budget.remaining_out {
                return Err("Expanded panel query exceeds maximum allowed size");
            }
            logical.push('\\');
            i += 2;
        } else {
            let step = next_char_len(body, i);
            if logical.len().saturating_add(step) > budget.remaining_out {
                return Err("Expanded panel query exceeds maximum allowed size");
            }
            logical.push_str(&body[i..i + step]);
            i += step;
        }
    }

    let mut out = String::with_capacity((logical.len() + 2).min(budget.remaining_out));
    budget.charge_out(1)?;
    out.push(quote);
    for ch in logical.chars() {
        if ch == '\\' {
            budget.charge_out(2)?;
            out.push_str("\\\\");
        } else {
            budget.charge_out(ch.len_utf8())?;
            out.push(ch);
        }
    }
    if has_close {
        budget.charge_out(1)?;
        out.push(quote);
    }
    Ok(out)
}

fn split_pipeline_stages(query: &str) -> Vec<&str> {
    let bytes = query.as_bytes();
    let n = bytes.len();
    let mut stages = Vec::new();
    let mut start = 0;
    let mut in_quote: Option<u8> = None;
    let mut in_regex = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut i = 0;

    while i < n {
        let b = bytes[i];
        if in_regex {
            if b == b'\\' {
                i += 1;
                if i < n {
                    i += next_char_len(query, i);
                }
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += next_char_len(query, i);
            continue;
        }
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i += next_char_len(query, i);
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' && is_npl_comment_boundary(query, i) {
            i = read_npl_line_comment_end(query, i);
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' && is_npl_comment_boundary(query, i) {
            i = read_npl_block_comment_end(query, i);
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_quote = Some(b);
                i += 1;
            }
            b'/' if is_regex_start(query, i) => {
                in_regex = true;
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b'[' => {
                bracket_depth += 1;
                i += 1;
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                i += 1;
            }
            b'|' if paren_depth == 0
                && bracket_depth == 0
                && (i + 1 >= n || bytes[i + 1] != b'|')
                && (i == 0 || bytes[i - 1] != b'|') =>
            {
                stages.push(&query[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => {
                i += next_char_len(query, i);
            }
        }
    }
    stages.push(&query[start..]);
    stages
}

fn collapse_unquoted_whitespace(text: &str) -> String {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n);
    let mut i = 0;
    let mut pending_space = false;
    while i < n {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            let end = read_quoted_end(text, i);
            out.push_str(&text[i..end]);
            i = end;
        } else if b == b'/'
            && i + 1 < n
            && bytes[i + 1] == b'/'
            && is_npl_comment_boundary(text, i)
        {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            let end = read_npl_line_comment_end(text, i);
            out.push_str(&text[i..end]);
            if end < n && bytes[end] == b'\n' {
                out.push('\n');
                i = end + 1;
            } else {
                i = end;
            }
        } else if b == b'/'
            && i + 1 < n
            && bytes[i + 1] == b'*'
            && is_npl_comment_boundary(text, i)
        {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            let end = read_npl_block_comment_end(text, i);
            out.push_str(&text[i..end]);
            i = end;
        } else if text[i..].chars().next().is_some_and(char::is_whitespace) {
            pending_space = true;
            i += next_char_len(text, i);
        } else {
            if pending_space && !out.is_empty() {
                out.push(' ');
            }
            pending_space = false;
            let step = next_char_len(text, i);
            out.push_str(&text[i..i + step]);
            i += step;
        }
    }
    out
}

/// UTF-8 safe leading ASCII keyword split (`kw` must be ASCII). Never slices
/// into multibyte UTF-8 characters (Fable P0-2).
fn split_leading_keyword<'a>(s: &'a str, kw: &str) -> Option<(&'a str, &'a str)> {
    let trimmed = s.trim_start();
    if trimmed.len() <= kw.len() || !starts_with_ascii_ci(trimmed, kw) {
        return None;
    }
    let head = &trimmed[..kw.len()];
    let rest = &trimmed[kw.len()..];
    let first = rest.chars().next()?;
    if first.is_whitespace() {
        Some((head, rest.trim_start()))
    } else {
        None
    }
}

fn substitute_non_filter_stage(
    stage: &str,
    variables: &HashMap<String, String>,
    allow_partial_quoted: bool,
    in_expr_context: bool,
    depth: usize,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    if depth > MAX_SUBST_DEPTH {
        let trimmed = stage.trim();
        budget.charge_out(trimmed.len())?;
        return Ok(trimmed.to_string());
    }
    let is_eval_stage = in_expr_context || split_leading_keyword(stage, "eval").is_some();
    let bytes = stage.as_bytes();
    let n = bytes.len();
    let mut out = String::with_capacity(n.min(budget.remaining_out));
    let mut square = BracketPairs::new(b'[', b']');
    let mut i = 0;

    while i < n {
        let b = bytes[i];

        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' && is_npl_comment_boundary(stage, i) {
            let end = read_npl_line_comment_end(stage, i);
            push_budgeted(&mut out, &stage[i..end], budget)?;
            i = end;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' && is_npl_comment_boundary(stage, i) {
            let end = read_npl_block_comment_end(stage, i);
            push_budgeted(&mut out, &stage[i..end], budget)?;
            i = end;
            continue;
        }

        if b == b'[' {
            if let Some(close_idx) = square.close_of(stage, i, budget)? {
                let inner = &stage[i + 1..close_idx];
                let replaced = if let Some((kw, rest)) = split_leading_keyword(inner, "search") {
                    budget.charge_out(kw.len() + 3)?;
                    format!(
                        "[{kw} {}]",
                        substitute_npl_query(
                            rest,
                            variables,
                            allow_partial_quoted,
                            depth + 1,
                            budget,
                        )?
                    )
                } else {
                    budget.charge_out(2)?;
                    format!(
                        "[{}]",
                        substitute_non_filter_stage(
                            inner,
                            variables,
                            allow_partial_quoted,
                            is_eval_stage,
                            depth + 1,
                            budget,
                        )?
                    )
                };
                out.push_str(&replaced);
                i = close_idx + 1;
                continue;
            }
        }

        if b == b'"' || b == b'\'' {
            let end = read_quoted_end(stage, i);
            let lit = &stage[i..end];
            if let Some(var_name) = exact_quoted_var_name(lit) {
                if let Some(val) = variables.get(var_name) {
                    let effective = if is_any_var_value_budgeted(val, budget)? && is_eval_stage {
                        ""
                    } else {
                        val.as_str()
                    };
                    out.push_str(&npl_quoted_budgeted(effective, budget)?);
                    i = end;
                    continue;
                }
            }
            let sub =
                substitute_inside_quoted_literal(lit, variables, allow_partial_quoted, budget)?;
            out.push_str(&sub);
            i = end;
            continue;
        }

        if b == b'/' && is_regex_start(stage, i) {
            let end = read_regex_end(stage, i);
            push_budgeted(&mut out, &stage[i..end], budget)?;
            i = end;
            continue;
        }

        if b == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
            let mut end = i + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            let name = &stage[i + 1..end];
            if let Some(val) = variables.get(name) {
                if is_any_var_value_budgeted(val, budget)? {
                    push_budgeted(&mut out, if is_eval_stage { "\"\"" } else { "*" }, budget)?;
                } else {
                    out.push_str(&npl_quoted_budgeted(val, budget)?);
                }
            } else {
                push_budgeted(&mut out, &stage[i..end], budget)?;
            }
            i = end;
            continue;
        }

        let step = next_char_len(stage, i);
        push_budgeted(&mut out, &stage[i..i + step], budget)?;
        i += step;
    }

    Ok(collapse_unquoted_whitespace(&out).trim().to_string())
}

#[derive(Debug, Clone)]
enum ExprToken {
    True,
    And(String),
    Or(String),
    Not(String),
    Atom(String),
}

#[derive(Debug, Clone)]
enum BoolNode {
    True,
    Atom(String),
    Not {
        op: String,
        inner: Box<BoolNode>,
    },
    /// Flat n-ary conjunction (`(leading_op, node)`) so chains of AND terms
    /// never create deep recursive binary trees that could overflow the stack.
    And(Vec<(Option<String>, BoolNode)>),
    /// Flat n-ary disjunction (`(leading_op, node)`).
    Or(Vec<(Option<String>, BoolNode)>),
}

struct FilterResult {
    all_true: bool,
    text: String,
}

fn skip_ws(src: &str, mut idx: usize) -> usize {
    while idx < src.len() {
        let Some(ch) = src[idx..].chars().next() else {
            break;
        };
        if ch.is_whitespace() {
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    idx
}

#[derive(Copy, Clone)]
enum CmpKind {
    Eq,
    Rel,
}

fn match_symbol_op(rest: &str) -> Option<&str> {
    for sym in ["!=", "<>", ">=", "<=", "==", "=~", "!~", "=", ">", "<"] {
        if rest.starts_with(sym) {
            return Some(sym);
        }
    }
    None
}

fn match_comparator(src: &str, idx: usize) -> Option<(String, CmpKind, usize)> {
    let ws_end = skip_ws(src, idx);
    let rest = &src[ws_end..];
    if let Some(sym) = match_symbol_op(rest) {
        let raw_op = src[idx..ws_end + sym.len()].to_string();
        let kind = if matches!(sym, ">" | "<" | ">=" | "<=") {
            CmpKind::Rel
        } else {
            CmpKind::Eq
        };
        return Some((raw_op, kind, ws_end + sym.len()));
    }
    if ws_end > idx {
        // Word comparators: CONTAINS, STARTSWITH, ENDSWITH, ILIKE, LIKE, NOT LIKE, NOT ILIKE
        for kw in ["CONTAINS", "STARTSWITH", "ENDSWITH", "ILIKE", "LIKE"] {
            if rest.len() > kw.len() && starts_with_ascii_ci(rest, kw) {
                let after = ws_end + kw.len();
                let after_ws = skip_ws(src, after);
                if after_ws > after {
                    return Some((format!(" {} ", &src[ws_end..after]), CmpKind::Eq, after_ws));
                }
            }
        }
        if rest.len() > 3 && starts_with_ascii_ci(rest, "NOT") {
            let after_not = ws_end + 3;
            let mid_ws = skip_ws(src, after_not);
            if mid_ws > after_not {
                let rest2 = &src[mid_ws..];
                for kw in ["ILIKE", "LIKE"] {
                    if rest2.len() > kw.len() && starts_with_ascii_ci(rest2, kw) {
                        let after_kw = mid_ws + kw.len();
                        let after_ws = skip_ws(src, after_kw);
                        if after_ws > after_kw {
                            return Some((
                                format!(" {} {} ", &src[ws_end..after_not], &src[mid_ws..after_kw]),
                                CmpKind::Eq,
                                after_ws,
                            ));
                        }
                    }
                }
            }
        }
    }
    None
}

/// True when `idx` is at a clean token delimiter after an unquoted `$var`, so
/// template values like `$ip/24`, `$user*`, or `$user@example.com` are NOT
/// split from their suffix.
fn is_var_token_boundary(src: &str, idx: usize) -> bool {
    let bytes = src.as_bytes();
    if idx >= bytes.len() {
        return true;
    }
    let b = bytes[idx];
    matches!(b, b')' | b']' | b',' | b'|' | b'&')
        || src[idx..].chars().next().is_some_and(char::is_whitespace)
}

fn read_var_rhs<'a>(
    src: &'a str,
    idx: usize,
    variables: &HashMap<String, String>,
) -> Option<(&'a str, usize)> {
    let start = skip_ws(src, idx);
    let bytes = src.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    let b = bytes[start];
    if b == b'$' && start + 1 < bytes.len() && is_ident_start(bytes[start + 1]) {
        let mut end = start + 2;
        while end < bytes.len() && is_ident_cont(bytes[end]) {
            end += 1;
        }
        if !is_var_token_boundary(src, end) {
            return None;
        }
        let name = &src[start + 1..end];
        if variables.contains_key(name) {
            return Some((name, end));
        }
        return None;
    }
    if b == b'"' || b == b'\'' {
        let end = read_quoted_end(src, start);
        let lit = &src[start..end];
        if let Some(name) = exact_quoted_var_name(lit) {
            if variables.contains_key(name) {
                return Some((name, end));
            }
        }
    }
    None
}

fn read_unquoted_atom_tail(src: &str, idx: usize) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = idx;
    while i < n {
        let b = bytes[i];
        if src[i..].chars().next().is_some_and(char::is_whitespace) || b == b'(' || b == b')' {
            break;
        }
        if (b == b'&' && i + 1 < n && bytes[i + 1] == b'&')
            || (b == b'|' && i + 1 < n && bytes[i + 1] == b'|')
        {
            break;
        }
        if b == b'"' || b == b'\'' {
            i = read_quoted_end(src, i);
            continue;
        }
        if b == b'/' && is_regex_start(src, i) {
            i = read_regex_end(src, i);
            continue;
        }
        i += next_char_len(src, i);
    }
    i
}

enum TemplateExpansion {
    Unchanged,
    Any,
    Quoted(String),
}

fn expand_unquoted_var_template(
    raw_rhs: &str,
    variables: &HashMap<String, String>,
    budget: &mut OutputBudget,
) -> Result<TemplateExpansion, &'static str> {
    if !raw_rhs.contains('$') {
        return Ok(TemplateExpansion::Unchanged);
    }
    let bytes = raw_rhs.as_bytes();
    let n = bytes.len();
    let mut combined = String::with_capacity(n.min(budget.remaining_out));
    let mut touched = false;
    let mut i = 0;
    while i < n {
        if bytes[i] == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
            let mut end = i + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            let name = &raw_rhs[i + 1..end];
            if let Some(val) = variables.get(name) {
                touched = true;
                if is_any_var_value_budgeted(val, budget)? {
                    return Ok(TemplateExpansion::Any);
                }
                if combined.len().saturating_add(val.len()) > budget.remaining_out {
                    return Err("Expanded panel query exceeds maximum allowed size");
                }
                combined.push_str(val);
            } else {
                let raw = &raw_rhs[i..end];
                if combined.len().saturating_add(raw.len()) > budget.remaining_out {
                    return Err("Expanded panel query exceeds maximum allowed size");
                }
                combined.push_str(raw);
            }
            i = end;
            continue;
        }
        let step = next_char_len(raw_rhs, i);
        if combined.len().saturating_add(step) > budget.remaining_out {
            return Err("Expanded panel query exceeds maximum allowed size");
        }
        combined.push_str(&raw_rhs[i..i + step]);
        i += step;
    }
    if !touched {
        return Ok(TemplateExpansion::Unchanged);
    }
    Ok(TemplateExpansion::Quoted(npl_quoted_budgeted(
        &combined, budget,
    )?))
}

fn format_clause_value_budgeted(
    kind: CmpKind,
    value: &str,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    match kind {
        CmpKind::Rel => format_relational_value_budgeted(value, budget),
        CmpKind::Eq => npl_quoted_budgeted(value, budget),
    }
}

fn is_arith_op_token(tok: Option<&ExprToken>) -> bool {
    matches!(
        tok,
        Some(ExprToken::Atom(s)) if matches!(s.as_str(), "+" | "-" | "*" | "/" | "%")
    )
}

fn collapse_preceding_arith_prefix(tokens: &mut Vec<ExprToken>) {
    while tokens.len() >= 2 && is_arith_op_token(tokens.last()) {
        if !matches!(tokens.get(tokens.len() - 2), Some(ExprToken::Atom(_))) {
            break;
        }
        tokens.pop(); // arith op
        tokens.pop(); // left operand
    }
}

fn split_top_level_commas(src: &str) -> Vec<&str> {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut parts = Vec::new();
    let mut start = 0;
    let mut in_quote: Option<u8> = None;
    let mut paren_depth = 0usize;
    let mut i = 0;
    while i < n {
        let b = bytes[i];
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i += next_char_len(src, i);
            continue;
        }
        match b {
            b'"' | b'\'' => {
                in_quote = Some(b);
                i += 1;
            }
            b'(' => {
                paren_depth += 1;
                i += 1;
            }
            b')' => {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            b',' if paren_depth == 0 => {
                parts.push(&src[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => {
                i += next_char_len(src, i);
            }
        }
    }
    parts.push(&src[start..]);
    parts
}

/// Read a field identifier starting at `start` (where `src.as_bytes()[start]` is
/// `is_ident_start`). Supports OCSF dotted paths, `~0`/`~1` JSON-pointer escapes,
/// `:` vendor keys, and `-`/`/` segments after a dot (`unmapped.k8s-app`,
/// `labels.k8s-pod/app`) without swallowing bare arithmetic `a-b` or `a/b`.
fn read_field_name_end(src: &str, start: usize) -> usize {
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = start + 1;
    let mut saw_dot = false;
    while i < n {
        let b = bytes[i];
        if b == b'.' {
            saw_dot = true;
            i += 1;
        } else if is_ident_cont(b) || b == b':' || b == b'~' {
            i += 1;
        } else if saw_dot
            && (b == b'-'
                || (b == b'/' && !(i + 1 < n && (bytes[i + 1] == b'/' || bytes[i + 1] == b'*'))))
            && i + 1 < n
            && (is_ident_cont(bytes[i + 1]) || bytes[i + 1] == b'~')
        {
            i += 1;
        } else {
            break;
        }
    }
    i
}

/// UTF-8 safe `field [NOT] IN (` / `field [NOT] IN [` matcher (Fable P0-2).
fn match_in_prefix(src: &str, idx: usize) -> Option<(String, usize, u8)> {
    let ws1 = skip_ws(src, idx);
    if ws1 == idx || ws1 >= src.len() {
        return None;
    }
    let rest = &src[ws1..];
    let mut cur = ws1;
    let mut prefix = String::from(" ");
    if rest.len() >= 3
        && starts_with_ascii_ci(rest, "NOT")
        && rest[3..].chars().next().is_some_and(char::is_whitespace)
    {
        prefix.push_str(&rest[..3]);
        prefix.push(' ');
        cur = skip_ws(src, ws1 + 3);
    }
    let rest_in = &src[cur..];
    if rest_in.len() >= 2 && starts_with_ascii_ci(rest_in, "IN") {
        let after_in = cur + 2;
        let next_b = src.as_bytes().get(after_in).copied();
        if next_b.is_some_and(|b| b.is_ascii_whitespace() || b == b'(' || b == b'[') {
            prefix.push_str(&rest_in[..2]);
            prefix.push(' ');
            let delim_idx = skip_ws(src, after_in);
            if let Some(&delim) = src.as_bytes().get(delim_idx) {
                if delim == b'(' || delim == b'[' {
                    return Some((prefix, delim_idx, delim));
                }
            }
        }
    }
    None
}

fn push_filter_token(
    tokens: &mut Vec<ExprToken>,
    tok: ExprToken,
    budget: &mut OutputBudget,
) -> Result<(), &'static str> {
    if tokens.len() >= MAX_FILTER_TOKENS {
        return Err("Expanded panel query exceeds maximum allowed size");
    }
    if matches!(tok, ExprToken::True) {
        budget.charge_work(1)?;
    }
    tokens.push(tok);
    Ok(())
}

fn lex_filter_expr(
    expr: &str,
    variables: &HashMap<String, String>,
    is_where: bool,
    allow_partial_quoted: bool,
    negated: bool,
    depth: usize,
    budget: &mut OutputBudget,
) -> Result<Vec<ExprToken>, &'static str> {
    let bytes = expr.as_bytes();
    let n = bytes.len();
    let mut tokens = Vec::new();
    let mut round = BracketPairs::new(b'(', b')');
    let mut square = BracketPairs::new(b'[', b']');
    let mut i = 0;

    while i < n {
        i = skip_ws(expr, i);
        if i >= n {
            break;
        }
        let b = bytes[i];

        // nPL comments (`// ... \n` and `/* ... */` at start or after whitespace)
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' && is_npl_comment_boundary(expr, i) {
            i = read_npl_line_comment_end(expr, i);
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' && is_npl_comment_boundary(expr, i) {
            i = read_npl_block_comment_end(expr, i);
            continue;
        }

        if b == b'&' && i + 1 < n && bytes[i + 1] == b'&' {
            budget.charge_out(3)?;
            push_filter_token(&mut tokens, ExprToken::And("&&".to_string()), budget)?;
            i += 2;
            continue;
        }
        if b == b'|' && i + 1 < n && bytes[i + 1] == b'|' {
            budget.charge_out(3)?;
            push_filter_token(&mut tokens, ExprToken::Or("||".to_string()), budget)?;
            i += 2;
            continue;
        }

        // Parenthesized group `(...)`
        if b == b'(' {
            let Some(close_idx) = round.close_of(expr, i, budget)? else {
                budget.charge_out(2)?;
                push_filter_token(&mut tokens, ExprToken::Atom("(".to_string()), budget)?;
                i += 1;
                continue;
            };
            let inner = &expr[i + 1..close_idx];
            let after_close = skip_ws(expr, close_idx + 1);
            let followed_by_cmp =
                after_close < n && match_symbol_op(&expr[after_close..]).is_some();
            let followed_by_arith = is_where
                && after_close < n
                && (matches!(bytes[after_close], b'+' | b'-' | b'%' | b'*')
                    || (bytes[after_close] == b'/' && !is_regex_start(expr, after_close)));

            if followed_by_cmp || followed_by_arith || depth >= MAX_SUBST_DEPTH {
                let sub_inner = substitute_non_filter_stage(
                    inner,
                    variables,
                    allow_partial_quoted,
                    true,
                    depth + 1,
                    budget,
                )?;
                if let Some((op, kind, op_end)) = match_comparator(expr, close_idx + 1) {
                    if let Some((var_name, rhs_end)) = read_var_rhs(expr, op_end, variables) {
                        let val = variables.get(var_name).map(String::as_str).unwrap_or("");
                        if is_any_var_value_budgeted(val, budget)? {
                            if is_where {
                                collapse_preceding_arith_prefix(&mut tokens);
                            }
                            push_filter_token(&mut tokens, ExprToken::True, budget)?;
                        } else {
                            let post_ws = &expr[op_end..skip_ws(expr, op_end)];
                            budget.charge_out(2 + op.len() + post_ws.len() + 1)?;
                            let rhs_val = format_clause_value_budgeted(kind, val, budget)?;
                            push_filter_token(
                                &mut tokens,
                                ExprToken::Atom(format!("({sub_inner}){op}{post_ws}{rhs_val}")),
                                budget,
                            )?;
                        }
                        i = rhs_end;
                        continue;
                    }
                    let rhs_start = skip_ws(expr, op_end);
                    let post_ws = &expr[op_end..rhs_start];
                    let (rhs_text, rhs_end) =
                        if rhs_start < n && (bytes[rhs_start] == b'"' || bytes[rhs_start] == b'\'')
                        {
                            let end = read_quoted_end(expr, rhs_start);
                            let sub = substitute_inside_quoted_literal(
                                &expr[rhs_start..end],
                                variables,
                                allow_partial_quoted,
                                budget,
                            )?;
                            (sub, end)
                        } else {
                            let end = read_unquoted_atom_tail(expr, rhs_start);
                            let raw = &expr[rhs_start..end];
                            budget.charge_out(raw.len())?;
                            (raw.to_string(), end)
                        };
                    budget.charge_out(2 + op.len() + post_ws.len() + 1)?;
                    push_filter_token(
                        &mut tokens,
                        ExprToken::Atom(format!("({sub_inner}){op}{post_ws}{rhs_text}")),
                        budget,
                    )?;
                    i = rhs_end;
                    continue;
                }
                budget.charge_out(3)?;
                push_filter_token(&mut tokens, ExprToken::Atom(format!("({sub_inner})")), budget)?;
                i = close_idx + 1;
                continue;
            }

            let prev_is_not = matches!(tokens.last(), Some(ExprToken::Not(_)));
            let child_negated = if prev_is_not { !negated } else { negated };
            let inner_res = substitute_filter_expr(
                inner,
                variables,
                is_where,
                allow_partial_quoted,
                child_negated,
                depth + 1,
                budget,
            )?;
            if inner_res.all_true {
                push_filter_token(&mut tokens, ExprToken::True, budget)?;
            } else {
                budget.charge_out(3)?;
                push_filter_token(
                    &mut tokens,
                    ExprToken::Atom(format!("({})", inner_res.text)),
                    budget,
                )?;
            }
            i = close_idx + 1;
            continue;
        }

        // Quoted literal start (`"$var"="*"`, `"$var"=="*"`, `"ext.Field"=$var`, standalone `"$var"`, `"prefix_$var"`)
        if b == b'"' || b == b'\'' {
            let lit_end = read_quoted_end(expr, i);
            let lit = &expr[i..lit_end];
            let lhs_var = exact_quoted_var_name(lit);

            if let Some((op, kind, op_end)) = match_comparator(expr, lit_end) {
                let rhs_start = skip_ws(expr, op_end);
                let post_ws = &expr[op_end..rhs_start];
                let is_eq_op = matches!(op.trim(), "=" | "==");

                // Legacy wildcard guard `"$user"="*"` / `"$user"=="*"` / `"$user"=""`
                if let Some(var_name) = lhs_var {
                    if let Some(val) = variables.get(var_name) {
                        if rhs_start < n && (bytes[rhs_start] == b'"' || bytes[rhs_start] == b'\'')
                        {
                            let rhs_end = read_quoted_end(expr, rhs_start);
                            let rhs_lit = &expr[rhs_start..rhs_end];
                            let rhs_inner = quoted_inner(rhs_lit);
                            if is_any_var_value_budgeted(val, budget)? {
                                if is_eq_op && (rhs_inner == "*" || rhs_inner.is_empty()) {
                                    push_filter_token(&mut tokens, ExprToken::True, budget)?;
                                } else {
                                    let coerced = if val.is_empty() && rhs_inner == "*" {
                                        "*"
                                    } else {
                                        val.as_str()
                                    };
                                    budget.charge_out(op.len() + post_ws.len() + rhs_lit.len() + 1)?;
                                    let rendered_lhs = npl_quoted_budgeted(coerced, budget)?;
                                    push_filter_token(
                                        &mut tokens,
                                        ExprToken::Atom(format!(
                                            "{rendered_lhs}{op}{post_ws}{rhs_lit}"
                                        )),
                                        budget,
                                    )?;
                                }
                            } else {
                                budget.charge_out(op.len() + post_ws.len() + rhs_lit.len() + 1)?;
                                let rendered_lhs = npl_quoted_budgeted(val, budget)?;
                                push_filter_token(
                                    &mut tokens,
                                    ExprToken::Atom(format!(
                                        "{rendered_lhs}{op}{post_ws}{rhs_lit}"
                                    )),
                                    budget,
                                )?;
                            }
                            i = rhs_end;
                            continue;
                        }
                    }
                }

                // `"*"="$var"` or `"unmapped.Field"=$var`
                if let Some((var_name, rhs_end)) = read_var_rhs(expr, op_end, variables) {
                    let val = variables.get(var_name).map(String::as_str).unwrap_or("");
                    let lhs_inner = quoted_inner(lit);
                    if is_any_var_value_budgeted(val, budget)? {
                        if lhs_inner == "*" || lhs_inner.is_empty() {
                            if is_eq_op {
                                push_filter_token(&mut tokens, ExprToken::True, budget)?;
                            } else {
                                let coerced = if val.is_empty() && lhs_inner == "*" {
                                    "*"
                                } else {
                                    val
                                };
                                budget.charge_out(lit.len() + op.len() + post_ws.len() + 1)?;
                                let rendered_rhs = npl_quoted_budgeted(coerced, budget)?;
                                push_filter_token(
                                    &mut tokens,
                                    ExprToken::Atom(format!(
                                        "{lit}{op}{post_ws}{rendered_rhs}"
                                    )),
                                    budget,
                                )?;
                            }
                        } else {
                            push_filter_token(&mut tokens, ExprToken::True, budget)?;
                        }
                    } else {
                        let lhs_sub = substitute_inside_quoted_literal(
                            lit,
                            variables,
                            allow_partial_quoted,
                            budget,
                        )?;
                        budget.charge_out(op.len() + post_ws.len() + 1)?;
                        let rhs_val = format_clause_value_budgeted(kind, val, budget)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(format!("{lhs_sub}{op}{post_ws}{rhs_val}")),
                            budget,
                        )?;
                    }
                    i = rhs_end;
                    continue;
                }

                let lhs_sub = substitute_inside_quoted_literal(
                    lit,
                    variables,
                    allow_partial_quoted,
                    budget,
                )?;
                let (rhs_text, rhs_end) =
                    if rhs_start < n && (bytes[rhs_start] == b'"' || bytes[rhs_start] == b'\'') {
                        let end = read_quoted_end(expr, rhs_start);
                        let sub = substitute_inside_quoted_literal(
                            &expr[rhs_start..end],
                            variables,
                            allow_partial_quoted,
                            budget,
                        )?;
                        (sub, end)
                    } else if rhs_start < n
                        && bytes[rhs_start] == b'/'
                        && is_regex_start(expr, rhs_start)
                    {
                        let end = read_regex_end(expr, rhs_start);
                        let raw = &expr[rhs_start..end];
                        budget.charge_out(raw.len())?;
                        (raw.to_string(), end)
                    } else {
                        let end = read_unquoted_atom_tail(expr, rhs_start);
                        let raw = &expr[rhs_start..end];
                        budget.charge_out(raw.len())?;
                        (raw.to_string(), end)
                    };
                budget.charge_out(op.len() + post_ws.len() + 1)?;
                push_filter_token(
                    &mut tokens,
                    ExprToken::Atom(format!("{lhs_sub}{op}{post_ws}{rhs_text}")),
                    budget,
                )?;
                i = rhs_end;
                continue;
            }

            if let Some(var_name) = lhs_var {
                if let Some(val) = variables.get(var_name) {
                    if is_any_var_value_budgeted(val, budget)? {
                        push_filter_token(&mut tokens, ExprToken::True, budget)?;
                    } else {
                        budget.charge_out(1)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(npl_quoted_budgeted(val, budget)?),
                            budget,
                        )?;
                    }
                    i = lit_end;
                    continue;
                }
            }

            let sub =
                substitute_inside_quoted_literal(lit, variables, allow_partial_quoted, budget)?;
            budget.charge_out(1)?;
            push_filter_token(&mut tokens, ExprToken::Atom(sub), budget)?;
            i = lit_end;
            continue;
        }

        // Bare `$var` (or `$var` template like `$user@example.com`)
        if b == b'$' && i + 1 < n && is_ident_start(bytes[i + 1]) {
            let mut end = i + 2;
            while end < n && is_ident_cont(bytes[end]) {
                end += 1;
            }
            if is_var_token_boundary(expr, end) {
                let name = &expr[i + 1..end];
                if let Some(val) = variables.get(name) {
                    if is_any_var_value_budgeted(val, budget)? {
                        push_filter_token(&mut tokens, ExprToken::True, budget)?;
                    } else {
                        budget.charge_out(1)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(npl_quoted_budgeted(val, budget)?),
                            budget,
                        )?;
                    }
                } else {
                    let raw = &expr[i..end];
                    budget.charge_out(raw.len() + 1)?;
                    push_filter_token(&mut tokens, ExprToken::Atom(raw.to_string()), budget)?;
                }
                i = end;
                continue;
            }
            let tail_end = read_unquoted_atom_tail(expr, i);
            let raw_tok = &expr[i..tail_end];
            match expand_unquoted_var_template(raw_tok, variables, budget)? {
                TemplateExpansion::Any => {
                    push_filter_token(&mut tokens, ExprToken::True, budget)?;
                }
                TemplateExpansion::Quoted(q) => {
                    budget.charge_out(1)?;
                    push_filter_token(&mut tokens, ExprToken::Atom(q), budget)?;
                }
                TemplateExpansion::Unchanged => {
                    budget.charge_out(raw_tok.len() + 1)?;
                    push_filter_token(&mut tokens, ExprToken::Atom(raw_tok.to_string()), budget)?;
                }
            }
            i = tail_end;
            continue;
        }

        // Identifier / boolean keyword / function call / IN list / field filter
        if is_ident_start(b) {
            let ident_end = read_field_name_end(expr, i);
            let ident = &expr[i..ident_end];

            let at_word_end = ident_end >= n
                || expr[ident_end..]
                    .chars()
                    .next()
                    .is_some_and(char::is_whitespace)
                || bytes[ident_end] == b'(';
            if at_word_end
                && (ident.eq_ignore_ascii_case("AND")
                    || ident.eq_ignore_ascii_case("OR")
                    || ident.eq_ignore_ascii_case("NOT"))
            {
                let next_non_ws = skip_ws(expr, ident_end);
                let followed_by_sym =
                    next_non_ws < n && match_symbol_op(&expr[next_non_ws..]).is_some();
                if !followed_by_sym {
                    budget.charge_out(ident.len() + 1)?;
                    let kw_tok = if ident.eq_ignore_ascii_case("AND") {
                        ExprToken::And(ident.to_string())
                    } else if ident.eq_ignore_ascii_case("OR") {
                        ExprToken::Or(ident.to_string())
                    } else {
                        ExprToken::Not(ident.to_string())
                    };
                    push_filter_token(&mut tokens, kw_tok, budget)?;
                    i = ident_end;
                    continue;
                }
            }

            // Function call `func(...)`
            if ident_end < n && bytes[ident_end] == b'(' {
                if let Some(close_idx) = round.close_of(expr, ident_end, budget)? {
                    let args = &expr[ident_end + 1..close_idx];
                    let sub_args = substitute_non_filter_stage(
                        args,
                        variables,
                        allow_partial_quoted,
                        true,
                        depth + 1,
                        budget,
                    )?;
                    budget.charge_out(ident.len() + 2)?;
                    let call_text = format!("{ident}({sub_args})");
                    if let Some((op, kind, op_end)) = match_comparator(expr, close_idx + 1) {
                        if let Some((var_name, rhs_end)) = read_var_rhs(expr, op_end, variables) {
                            let val = variables.get(var_name).map(String::as_str).unwrap_or("");
                            if is_any_var_value_budgeted(val, budget)? {
                                if is_where {
                                    collapse_preceding_arith_prefix(&mut tokens);
                                }
                                push_filter_token(&mut tokens, ExprToken::True, budget)?;
                            } else {
                                let post_ws = &expr[op_end..skip_ws(expr, op_end)];
                                budget.charge_out(op.len() + post_ws.len() + 1)?;
                                let rhs_val = format_clause_value_budgeted(kind, val, budget)?;
                                push_filter_token(
                                    &mut tokens,
                                    ExprToken::Atom(format!("{call_text}{op}{post_ws}{rhs_val}")),
                                    budget,
                                )?;
                            }
                            i = rhs_end;
                            continue;
                        }
                        let rhs_start = skip_ws(expr, op_end);
                        let post_ws = &expr[op_end..rhs_start];
                        let (rhs_text, rhs_end) = if rhs_start < n
                            && (bytes[rhs_start] == b'"' || bytes[rhs_start] == b'\'')
                        {
                            let end = read_quoted_end(expr, rhs_start);
                            let sub = substitute_inside_quoted_literal(
                                &expr[rhs_start..end],
                                variables,
                                allow_partial_quoted,
                                budget,
                            )?;
                            (sub, end)
                        } else {
                            let end = read_unquoted_atom_tail(expr, rhs_start);
                            let raw = &expr[rhs_start..end];
                            budget.charge_out(raw.len())?;
                            (raw.to_string(), end)
                        };
                        budget.charge_out(op.len() + post_ws.len() + 1)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(format!("{call_text}{op}{post_ws}{rhs_text}")),
                            budget,
                        )?;
                        i = rhs_end;
                        continue;
                    }
                    budget.charge_out(1)?;
                    push_filter_token(&mut tokens, ExprToken::Atom(call_text), budget)?;
                    i = close_idx + 1;
                    continue;
                }
            }

            // `field [NOT] IN (...)` / `field [NOT] IN [...]`
            if let Some((in_prefix, delim_idx, open_b)) = match_in_prefix(expr, ident_end) {
                let pairs = if open_b == b'(' { &mut round } else { &mut square };
                if let Some(close_idx) = pairs.close_of(expr, delim_idx, budget)? {
                    let inner = &expr[delim_idx + 1..close_idx];
                    if open_b == b'(' {
                        let raw_items = split_top_level_commas(inner);
                        let mut kept_items: Vec<String> = Vec::with_capacity(raw_items.len());
                        let mut dropped_any = false;
                        for raw_item in raw_items {
                            let trimmed_item = raw_item.trim();
                            if trimmed_item.is_empty() {
                                continue;
                            }
                            if let Some((var_name, end)) = read_var_rhs(trimmed_item, 0, variables)
                            {
                                if end == trimmed_item.len() {
                                    let val = variables
                                        .get(var_name)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    if is_any_var_value_budgeted(val, budget)? {
                                        dropped_any = true;
                                        continue;
                                    }
                                    kept_items.push(npl_quoted_budgeted(val, budget)?);
                                    continue;
                                }
                            }
                            kept_items.push(substitute_non_filter_stage(
                                trimmed_item,
                                variables,
                                allow_partial_quoted,
                                true,
                                depth + 1,
                                budget,
                            )?);
                        }
                        if dropped_any && kept_items.is_empty() {
                            push_filter_token(&mut tokens, ExprToken::True, budget)?;
                        } else {
                            let sep_bytes = kept_items.len().saturating_sub(1) * 2;
                            budget.charge_out(ident.len() + in_prefix.len() + 2 + sep_bytes + 1)?;
                            push_filter_token(
                                &mut tokens,
                                ExprToken::Atom(format!(
                                    "{ident}{in_prefix}({})",
                                    kept_items.join(", ")
                                )),
                                budget,
                            )?;
                        }
                    } else {
                        let sub_inner =
                            if let Some((kw, rest)) = split_leading_keyword(inner, "search") {
                                budget.charge_out(kw.len() + 1)?;
                                format!(
                                    "{kw} {}",
                                    substitute_npl_query(
                                        rest,
                                        variables,
                                        allow_partial_quoted,
                                        depth + 1,
                                        budget,
                                    )?
                                )
                            } else {
                                substitute_non_filter_stage(
                                    inner,
                                    variables,
                                    allow_partial_quoted,
                                    false,
                                    depth + 1,
                                    budget,
                                )?
                            };
                        budget.charge_out(ident.len() + in_prefix.len() + 3)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(format!("{ident}{in_prefix}[{sub_inner}]")),
                            budget,
                        )?;
                    }
                    i = close_idx + 1;
                    continue;
                }
            }

            // `field <op> <value>` (where <value> may be `$var`, `"$var"`, `'$var'`, `$ip/24`, or literal)
            if let Some((op, kind, op_end)) = match_comparator(expr, ident_end) {
                if let Some((var_name, rhs_end)) = read_var_rhs(expr, op_end, variables) {
                    let val = variables.get(var_name).map(String::as_str).unwrap_or("");
                    if is_any_var_value_budgeted(val, budget)? {
                        if is_where {
                            collapse_preceding_arith_prefix(&mut tokens);
                        }
                        push_filter_token(&mut tokens, ExprToken::True, budget)?;
                    } else {
                        let post_ws = &expr[op_end..skip_ws(expr, op_end)];
                        budget.charge_out(ident.len() + op.len() + post_ws.len() + 1)?;
                        let rhs_val = format_clause_value_budgeted(kind, val, budget)?;
                        push_filter_token(
                            &mut tokens,
                            ExprToken::Atom(format!("{ident}{op}{post_ws}{rhs_val}")),
                            budget,
                        )?;
                    }
                    i = rhs_end;
                    continue;
                }
                let rhs_start = skip_ws(expr, op_end);
                let post_ws = &expr[op_end..rhs_start];
                let (rhs_text, rhs_end) =
                    if rhs_start < n && (bytes[rhs_start] == b'"' || bytes[rhs_start] == b'\'') {
                        let end = read_quoted_end(expr, rhs_start);
                        let sub = substitute_inside_quoted_literal(
                            &expr[rhs_start..end],
                            variables,
                            allow_partial_quoted,
                            budget,
                        )?;
                        (sub, end)
                    } else if rhs_start < n
                        && bytes[rhs_start] == b'/'
                        && is_regex_start(expr, rhs_start)
                    {
                        let end = read_regex_end(expr, rhs_start);
                        let raw = &expr[rhs_start..end];
                        budget.charge_out(raw.len())?;
                        (raw.to_string(), end)
                    } else {
                        let end = read_unquoted_atom_tail(expr, rhs_start);
                        let raw = &expr[rhs_start..end];
                        match expand_unquoted_var_template(raw, variables, budget)? {
                            TemplateExpansion::Any => {
                                if is_where {
                                    collapse_preceding_arith_prefix(&mut tokens);
                                }
                                push_filter_token(&mut tokens, ExprToken::True, budget)?;
                                i = end;
                                continue;
                            }
                            TemplateExpansion::Quoted(q) => (q, end),
                            TemplateExpansion::Unchanged => {
                                budget.charge_out(raw.len())?;
                                (raw.to_string(), end)
                            }
                        }
                    };
                budget.charge_out(ident.len() + op.len() + post_ws.len() + 1)?;
                push_filter_token(
                    &mut tokens,
                    ExprToken::Atom(format!("{ident}{op}{post_ws}{rhs_text}")),
                    budget,
                )?;
                i = rhs_end;
                continue;
            }

            let kw_end = read_unquoted_atom_tail(expr, i);
            let raw = &expr[i..kw_end];
            budget.charge_out(raw.len() + 1)?;
            push_filter_token(&mut tokens, ExprToken::Atom(raw.to_string()), budget)?;
            i = kw_end;
            continue;
        }

        if b == b'/' && is_regex_start(expr, i) {
            let end = read_regex_end(expr, i);
            let raw = &expr[i..end];
            budget.charge_out(raw.len() + 1)?;
            push_filter_token(&mut tokens, ExprToken::Atom(raw.to_string()), budget)?;
            i = end;
            continue;
        }

        let tail_end = read_unquoted_atom_tail(expr, i);
        if tail_end > i {
            let raw = &expr[i..tail_end];
            budget.charge_out(raw.len() + 1)?;
            push_filter_token(&mut tokens, ExprToken::Atom(raw.to_string()), budget)?;
            i = tail_end;
        } else {
            let step = next_char_len(expr, i);
            let raw = &expr[i..i + step];
            budget.charge_out(raw.len() + 1)?;
            push_filter_token(&mut tokens, ExprToken::Atom(raw.to_string()), budget)?;
            i += step;
        }
    }

    Ok(tokens)
}

fn can_start_primary(tok: Option<&ExprToken>) -> bool {
    matches!(
        tok,
        Some(ExprToken::Atom(_) | ExprToken::True | ExprToken::Not(_))
    )
}

fn parse_bool_ast(tokens: &[ExprToken], is_where: bool) -> Result<BoolNode, &'static str> {
    struct Parser<'a> {
        tokens: &'a [ExprToken],
        pos: usize,
    }
    impl<'a> Parser<'a> {
        fn peek(&self) -> Option<&'a ExprToken> {
            self.tokens.get(self.pos)
        }
        fn parse_primary(&mut self) -> Result<BoolNode, &'static str> {
            // Iteratively consume leading `NOT`s with a hard depth cap so
            // `"NOT ".repeat(5000)` can never overflow the thread stack (Fable R2 P0-1).
            let mut not_ops: Vec<String> = Vec::new();
            while let Some(ExprToken::Not(op)) = self.peek() {
                if not_ops.len() >= MAX_CONSECUTIVE_NOTS {
                    return Err("Expanded panel query exceeds maximum allowed size");
                }
                not_ops.push(op.clone());
                self.pos += 1;
            }
            let mut node = match self.peek() {
                None => BoolNode::True,
                Some(ExprToken::True) => {
                    self.pos += 1;
                    BoolNode::True
                }
                Some(ExprToken::Atom(text)) => {
                    let text = text.clone();
                    self.pos += 1;
                    BoolNode::Atom(text)
                }
                Some(ExprToken::And(_) | ExprToken::Or(_)) => {
                    if !not_ops.is_empty() {
                        // Dangling `NOT` before binary op (`NOT AND ...`): treat as `True`.
                        return Ok(BoolNode::True);
                    }
                    self.pos += 1;
                    BoolNode::True
                }
                Some(ExprToken::Not(_)) => unreachable!(),
            };
            if not_ops.is_empty() {
                return Ok(node);
            }
            if matches!(node, BoolNode::True) {
                return Ok(BoolNode::True);
            }
            for op in not_ops.into_iter().rev() {
                node = BoolNode::Not {
                    op,
                    inner: Box::new(node),
                };
            }
            Ok(node)
        }
        fn parse_search_or(&mut self) -> Result<BoolNode, &'static str> {
            let first = self.parse_primary()?;
            let mut terms = vec![(None, first)];
            while let Some(ExprToken::Or(op)) = self.peek() {
                let op = op.clone();
                self.pos += 1;
                let right = if can_start_primary(self.peek()) {
                    self.parse_primary()?
                } else {
                    BoolNode::True
                };
                terms.push((Some(op), right));
            }
            Ok(if terms.len() == 1 {
                terms.pop().unwrap().1
            } else {
                BoolNode::Or(terms)
            })
        }
        fn parse_search_and(&mut self) -> Result<BoolNode, &'static str> {
            let first = self.parse_search_or()?;
            let mut terms = vec![(None, first)];
            let mut or_wraps = 0usize;
            while let Some(tok) = self.peek() {
                match tok {
                    ExprToken::And(op) => {
                        let op = op.clone();
                        self.pos += 1;
                        let right = if can_start_primary(self.peek()) {
                            self.parse_search_or()?
                        } else {
                            BoolNode::True
                        };
                        terms.push((Some(op), right));
                    }
                    ExprToken::Or(op) => {
                        let op = op.clone();
                        self.pos += 1;
                        let right = if can_start_primary(self.peek()) {
                            self.parse_search_or()?
                        } else {
                            BoolNode::True
                        };
                        if terms.len() == 1 {
                            if let BoolNode::Or(ref mut or_terms) = terms[0].1 {
                                or_terms.push((Some(op), right));
                                continue;
                            }
                            let left = terms.pop().unwrap().1;
                            terms.push((None, BoolNode::Or(vec![(None, left), (Some(op), right)])));
                        } else {
                            or_wraps += 1;
                            if or_wraps >= MAX_SUBST_DEPTH {
                                return Err("Expanded panel query exceeds maximum allowed size");
                            }
                            let left = BoolNode::And(std::mem::take(&mut terms));
                            terms.push((None, BoolNode::Or(vec![(None, left), (Some(op), right)])));
                        }
                    }
                    _ if can_start_primary(Some(tok)) => {
                        let right = self.parse_search_or()?;
                        terms.push((Some(" ".to_string()), right));
                    }
                    _ => {
                        self.pos += 1;
                    }
                }
            }
            Ok(if terms.len() == 1 {
                terms.pop().unwrap().1
            } else {
                BoolNode::And(terms)
            })
        }
        fn parse_where_and(&mut self) -> Result<BoolNode, &'static str> {
            let first = self.parse_primary()?;
            let mut terms = vec![(None, first)];
            while let Some(tok) = self.peek() {
                match tok {
                    ExprToken::And(op) => {
                        let op = op.clone();
                        self.pos += 1;
                        let right = if can_start_primary(self.peek()) {
                            self.parse_primary()?
                        } else {
                            BoolNode::True
                        };
                        terms.push((Some(op), right));
                    }
                    _ if can_start_primary(Some(tok)) => {
                        let right = self.parse_primary()?;
                        terms.push((Some(" ".to_string()), right));
                    }
                    _ => break,
                }
            }
            Ok(if terms.len() == 1 {
                terms.pop().unwrap().1
            } else {
                BoolNode::And(terms)
            })
        }
        fn parse_where_or(&mut self) -> Result<BoolNode, &'static str> {
            let first = self.parse_where_and()?;
            let mut terms = vec![(None, first)];
            while let Some(tok) = self.peek() {
                if let ExprToken::Or(op) = tok {
                    let op = op.clone();
                    self.pos += 1;
                    let right = if can_start_primary(self.peek()) {
                        self.parse_where_and()?
                    } else {
                        BoolNode::True
                    };
                    terms.push((Some(op), right));
                } else {
                    self.pos += 1;
                }
            }
            Ok(if terms.len() == 1 {
                terms.pop().unwrap().1
            } else {
                BoolNode::Or(terms)
            })
        }
    }

    let mut parser = Parser { tokens, pos: 0 };
    if is_where {
        parser.parse_where_or()
    } else {
        parser.parse_search_and()
    }
}

fn simplify_conjunctive_terms(
    terms: Vec<(Option<String>, BoolNode)>,
    negated: bool,
    wrap: fn(Vec<(Option<String>, BoolNode)>) -> BoolNode,
) -> BoolNode {
    let mut kept: Vec<(Option<String>, BoolNode)> = Vec::with_capacity(terms.len());
    for (op, child) in terms {
        let simplified = simplify_bool_ast(child, negated);
        if matches!(simplified, BoolNode::True) {
            continue;
        }
        if kept.is_empty() {
            kept.push((None, simplified));
        } else {
            kept.push((op, simplified));
        }
    }
    match kept.len() {
        0 => BoolNode::True,
        1 => kept.pop().unwrap().1,
        _ => wrap(kept),
    }
}

fn simplify_bool_ast(node: BoolNode, negated: bool) -> BoolNode {
    match node {
        BoolNode::True | BoolNode::Atom(_) => node,
        BoolNode::Not { op, inner } => {
            let inner = simplify_bool_ast(*inner, !negated);
            if matches!(inner, BoolNode::True) {
                BoolNode::True
            } else {
                BoolNode::Not {
                    op,
                    inner: Box::new(inner),
                }
            }
        }
        BoolNode::And(terms) => simplify_conjunctive_terms(terms, negated, BoolNode::And),
        BoolNode::Or(terms) => {
            if negated {
                // De Morgan: `NOT (A OR omitted)` == `(NOT A) AND TRUE` == `NOT A`,
                // preserving concrete exclusions instead of dropping `NOT A`.
                return simplify_conjunctive_terms(terms, negated, BoolNode::Or);
            }
            let mut kept: Vec<(Option<String>, BoolNode)> = Vec::with_capacity(terms.len());
            for (op, child) in terms {
                let simplified = simplify_bool_ast(child, negated);
                if matches!(simplified, BoolNode::True) {
                    return BoolNode::True;
                }
                kept.push((op, simplified));
            }
            match kept.len() {
                0 => BoolNode::True,
                1 => kept.pop().unwrap().1,
                _ => BoolNode::Or(kept),
            }
        }
    }
}

fn render_bool_ast(node: &BoolNode) -> String {
    match node {
        BoolNode::True => String::new(),
        BoolNode::Atom(text) => text.clone(),
        BoolNode::Not { op, inner } => format!("{op} {}", render_bool_ast(inner)),
        BoolNode::And(terms) | BoolNode::Or(terms) => {
            let mut out = String::new();
            for (idx, (op, child)) in terms.iter().enumerate() {
                let piece = render_bool_ast(child);
                if idx == 0 {
                    out.push_str(&piece);
                } else {
                    match op.as_deref() {
                        Some(" ") | None => {
                            out.push(' ');
                            out.push_str(&piece);
                        }
                        Some(sym) => {
                            out.push(' ');
                            out.push_str(sym);
                            out.push(' ');
                            out.push_str(&piece);
                        }
                    }
                }
            }
            out
        }
    }
}

fn substitute_filter_expr(
    expr: &str,
    variables: &HashMap<String, String>,
    is_where: bool,
    allow_partial_quoted: bool,
    negated: bool,
    depth: usize,
    budget: &mut OutputBudget,
) -> Result<FilterResult, &'static str> {
    if !expr.contains('$') {
        let text = collapse_unquoted_whitespace(expr).trim().to_string();
        budget.charge_out(text.len())?;
        return Ok(FilterResult {
            all_true: false,
            text,
        });
    }

    let tokens = lex_filter_expr(
        expr,
        variables,
        is_where,
        allow_partial_quoted,
        negated,
        depth,
        budget,
    )?;
    if tokens.is_empty() {
        return Ok(FilterResult {
            all_true: true,
            text: String::new(),
        });
    }

    if !tokens.iter().any(|t| matches!(t, ExprToken::True)) {
        let joined = tokens
            .iter()
            .map(|t| match t {
                ExprToken::Atom(s)
                | ExprToken::And(s)
                | ExprToken::Or(s)
                | ExprToken::Not(s) => s.as_str(),
                ExprToken::True => "",
            })
            .collect::<Vec<_>>()
            .join(" ");
        return Ok(FilterResult {
            all_true: false,
            text: joined.trim().to_string(),
        });
    }

    let ast = parse_bool_ast(&tokens, is_where)?;
    let simplified = simplify_bool_ast(ast, negated);
    if matches!(simplified, BoolNode::True) {
        return Ok(FilterResult {
            all_true: true,
            text: String::new(),
        });
    }
    Ok(FilterResult {
        all_true: false,
        text: render_bool_ast(&simplified).trim().to_string(),
    })
}

fn substitute_npl_query(
    query: &str,
    variables: &HashMap<String, String>,
    allow_partial_quoted: bool,
    depth: usize,
    budget: &mut OutputBudget,
) -> Result<String, &'static str> {
    let stages = split_pipeline_stages(query);
    let mut out_stages: Vec<String> = Vec::with_capacity(stages.len());
    let mut had_leading_pipe = false;

    for (idx, raw) in stages.iter().enumerate() {
        let trimmed = raw.trim();
        if idx == 0 {
            if trimmed.is_empty() && stages.len() > 1 {
                had_leading_pipe = true;
                continue;
            }
            let res = substitute_filter_expr(
                raw,
                variables,
                false,
                allow_partial_quoted,
                false,
                depth,
                budget,
            )?;
            out_stages.push(if res.all_true {
                budget.charge_out(1)?;
                "*".to_string()
            } else {
                res.text
            });
            continue;
        }

        if let Some((cmd, body)) = split_leading_keyword(trimmed, "where")
            .or_else(|| split_leading_keyword(trimmed, "search"))
        {
            let is_where = cmd.eq_ignore_ascii_case("where");
            let res = substitute_filter_expr(
                body,
                variables,
                is_where,
                allow_partial_quoted,
                false,
                depth,
                budget,
            )?;
            if !res.all_true && !res.text.is_empty() {
                budget.charge_out(cmd.len() + 1)?;
                out_stages.push(format!("{cmd} {}", res.text));
            }
            continue;
        }

        out_stages.push(substitute_non_filter_stage(
            raw,
            variables,
            allow_partial_quoted,
            false,
            depth,
            budget,
        )?);
    }

    if out_stages.is_empty() {
        return Ok("*".to_string());
    }
    let sep_bytes = out_stages.len().saturating_sub(1) * 3;
    budget.charge_out(sep_bytes)?;
    let joined = out_stages.join(" | ");
    let final_q = if had_leading_pipe {
        budget.charge_out(2)?;
        format!("| {joined}")
    } else {
        joined
    };
    if final_q.len() > MAX_EXPANDED_DASHBOARD_QUERY_BYTES {
        return Err("Expanded panel query exceeds maximum allowed size");
    }
    Ok(final_q)
}

#[cfg(test)]
#[path = "manifest_plan_tests.rs"]
mod manifest_plan_tests;

#[cfg(test)]
mod row_source_tests {
    use super::distinct_source_types_over;
    use serde_json::json;

    /// NAN-6320 f056: a list the sender put on an event never counts, also when the report drops
    /// the event's own source.
    #[test]
    fn f056_a_source_list_sent_inside_an_event_never_counts() {
        let marker = crate::auth::UNRESOLVED_SOURCE_SENTINEL;
        let rows = [
            json!({ "user.name": "a", "_nano_source_types": [marker] }),
            json!({ "user.name": "b", "_nano_source_types": ["hr_payroll"] }),
            json!({ "metadata.log_source": marker, "_nano_source_types": [marker] }),
            json!({ "source_type": " Okta ", "_nano_source_types": ["hr_payroll"] }),
        ];
        assert_eq!(distinct_source_types_over(&rows).into_iter().collect::<Vec<_>>(), ["okta"]);
    }
}

#[cfg(test)]
mod memory_scaling_tests {
    use super::*;

    #[test]
    fn report_concurrency_and_row_cap_scale_for_4gib_containers() {
        assert_eq!(default_max_concurrent_runs_for_mem_mib(Some(4_096)), 1);
        assert_eq!(default_max_concurrent_runs_for_mem_mib(Some(5_120)), 1);
        assert_eq!(default_max_concurrent_runs_for_mem_mib(Some(8_192)), 2);
        assert_eq!(default_max_concurrent_runs_for_mem_mib(None), 2);

        assert_eq!(default_result_row_cap_for_mem_mib(Some(4_096)), 20_000);
        assert_eq!(default_result_row_cap_for_mem_mib(Some(5_120)), 20_000);
        assert_eq!(default_result_row_cap_for_mem_mib(Some(8_192)), 50_000);
        assert_eq!(default_result_row_cap_for_mem_mib(None), 50_000);
    }

    #[tokio::test]
    async fn fable_p1_1_enrichment_views_task_local_defaults_fail_closed() {
        assert!(!current_enrichment_views_access());
        let allowed = with_enrichment_views_access(true, async {
            assert!(current_enrichment_views_access());
            with_enrichment_views_access(false, async {
                assert!(!current_enrichment_views_access());
                true
            })
            .await
        })
        .await;
        assert!(allowed);
        assert!(!current_enrichment_views_access());
    }

    #[test]
    fn wave3_nanostore_report_concurrency_scales_dynamically_while_clickhouse_stays_conservative() {
        use nano_budget::{RuntimeResourceBudget, GIB};

        // ClickHouse panel concurrency stays strictly serial (1).
        assert_eq!(dashboard_panel_concurrency_for_backend(false), 1);

        // nano/spool scheduled run concurrency scales dynamically via nano_budget.
        let b2 = RuntimeResourceBudget::for_testing(2 * GIB, 2);
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 2);
        let b8 = RuntimeResourceBudget::for_testing(8 * GIB, 4);
        let b16 = RuntimeResourceBudget::for_testing(16 * GIB, 8);
        let b32 = RuntimeResourceBudget::for_testing(32 * GIB, 16);
        let b64 = RuntimeResourceBudget::for_testing(64 * GIB, 16);
        let b128 = RuntimeResourceBudget::for_testing(128 * GIB, 32);

        assert_eq!(nano_max_concurrent_report_runs(&b2), 1);
        assert_eq!(nano_max_concurrent_report_runs(&b4), 2);
        assert_eq!(nano_max_concurrent_report_runs(&b8), 4);
        assert_eq!(nano_max_concurrent_report_runs(&b16), 6);
        assert_eq!(nano_max_concurrent_report_runs(&b32), 8);
        assert_eq!(nano_max_concurrent_report_runs(&b64), 8);
        assert_eq!(nano_max_concurrent_report_runs(&b128), 12);

        // High-RAM low-CPU container respects CPU bound.
        let low_cpu = RuntimeResourceBudget::for_testing(64 * GIB, 2);
        assert_eq!(nano_max_concurrent_report_runs(&low_cpu), 2);

        // nano/spool dashboard panel parallelism scales 2..=8.
        assert_eq!(nano_dashboard_panel_concurrency(&b2), 2);
        assert_eq!(nano_dashboard_panel_concurrency(&b4), 4);
        assert_eq!(nano_dashboard_panel_concurrency(&b8), 6);
        assert_eq!(nano_dashboard_panel_concurrency(&b16), 8);
        assert_eq!(nano_dashboard_panel_concurrency(&b64), 8);
    }

    #[tokio::test]
    async fn wave3_produce_dashboard_parallelizes_skips_redundant_provenance_and_routes_background() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Mutex as StdMutex;
        use crate::search::service::{
            DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome, RawSqlAuditAccess,
        };
        use crate::search::{
            ExternalSearchExecutor, FieldValueInfo, SearchError, SearchResponse,
        };

        struct RecordingNanoReportExecutor {
            native_provenance: Option<BTreeSet<String>>,
            in_flight: AtomicUsize,
            peak_in_flight: AtomicUsize,
            search_calls: AtomicUsize,
            priorities_seen: StdMutex<Vec<Option<String>>>,
        }

        #[async_trait::async_trait]
        impl ExternalSearchExecutor for RecordingNanoReportExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                let now_in_flight = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.peak_in_flight
                    .fetch_max(now_in_flight, Ordering::SeqCst);
                self.search_calls.fetch_add(1, Ordering::SeqCst);
                self.priorities_seen
                    .lock()
                    .unwrap()
                    .push(request.priority.clone());

                // Hold briefly so concurrent panel tasks overlap deterministically.
                tokio::time::sleep(Duration::from_millis(35)).await;
                self.in_flight.fetch_sub(1, Ordering::SeqCst);

                let rows = if request.query.contains("metadata.log_source") {
                    vec![json!({"metadata.log_source": "windows_sysmon", "count": 5})]
                } else {
                    vec![json!({"host": request.query, "count": 5})]
                };
                Ok(SearchResponse {
                    results: rows,
                    total_count: 1,
                    execution_time_ms: 1,
                    server_wall_ms: None,
                    queue_wait_ms: None,
                    fields: vec![],
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: Some(vec!["host".to_string(), "count".to_string()]),
                    truncated: false,
                    deep_scan: None,
                })
            }

            async fn get_field_stats(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _requested_columns: Option<&[String]>,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<FieldStatsOutcome, SearchError> {
                unimplemented!()
            }

            async fn get_field_values(
                &self,
                _field: &str,
                _query: &str,
                _time_range: &TimeRangeInput,
                _limit: usize,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Vec<FieldValueInfo>, SearchError> {
                unimplemented!()
            }

            async fn fetch_log_by_id(
                &self,
                _id: &str,
                _time_range: Option<&TimeRangeInput>,
                _source_type: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Option<Value>, SearchError> {
                unimplemented!()
            }

            async fn get_dynamic_field_inventory(
                &self,
                _bucket: DynamicFieldBucket,
                _query: Option<&str>,
                _time_range: Option<&TimeRangeInput>,
                _scope: &ScopeSet,
            ) -> Result<DynamicFieldInventory, SearchError> {
                unimplemented!()
            }

            async fn explain(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _table_view: bool,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<String, SearchError> {
                unimplemented!()
            }

            async fn execute_raw_sql(
                &self,
                _request: RawSqlRequest,
                _scope: &ScopeSet,
                _audit: RawSqlAuditAccess,
            ) -> Result<SearchResponse, SearchError> {
                unimplemented!()
            }

            async fn resolve_window_source_types_from_metadata(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _scope: &ScopeSet,
            ) -> Result<
                Option<crate::search::external_executor::MetadataProvenanceResolution>,
                SearchError,
            > {
                Ok(self.native_provenance.clone().map(|source_types| {
                    crate::search::external_executor::MetadataProvenanceResolution {
                        source_types,
                        exact_for_filters: true,
                    }
                }))
            }
        }

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres@127.0.0.1:1/nanosiem")
            .unwrap();
        let now = Utc::now();
        let def = ReportDefinition {
            id: Uuid::now_v7(),
            name: "SOC Overview".to_string(),
            description: None,
            source_type: ReportSourceType::Dashboard,
            source_query: None,
            saved_query_id: None,
            source_dashboard_id: Some(Uuid::now_v7()),
            time_range_seconds: 3600,
            cron_expression: "0 * * * *".to_string(),
            owner_id: Uuid::now_v7(),
            owner_name: None,
            tenant_id: None,
            enabled: true,
            retention_runs: 10,
            last_run_at: None,
            last_run_status: None,
            last_run_error: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        let make_dashboard = |count: usize| Dashboard {
            id: def.source_dashboard_id.unwrap(),
            name: "SOC Board".to_string(),
            description: None,
            layout: json!({}),
            panels: Value::Array(
                (0..count)
                    .map(|i| {
                        json!({
                            "id": format!("p-{i}"),
                            "title": format!("Panel-{i}"),
                            "queryMode": "piped",
                            "visualizationType": "table",
                            "query": format!("class_uid=1007 device.hostname=\"h{i}\" | stats count by device.hostname"),
                        })
                    })
                    .collect(),
            ),
            refresh_interval: None,
            owner_id: Some(def.owner_id),
            visibility: "public".to_string(),
            created_at: now,
            updated_at: now,
        };

        // 1. Native provenance present: 6 panels execute in parallel with ZERO companion scans
        //    (exactly 6 searches total instead of 12), deterministic HTML panel order, and
        //    `priority == Some("background")` for scheduled execution.
        let native_exec = Arc::new(RecordingNanoReportExecutor {
            native_provenance: Some(["windows_sysmon".to_string()].into_iter().collect()),
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            search_calls: AtomicUsize::new(0),
            priorities_seen: StdMutex::new(Vec::new()),
        });
        let search_svc = crate::search::service::sql_only_service_for_tests("ocsf")
            .with_external_executor(native_exec.clone());
        let report_svc = ReportService::new(lazy_pool.clone(), search_svc);
        let dash6 = make_dashboard(6);
        let out = report_svc
            .produce_dashboard(&def, &ScopeSet::unrestricted(), &dash6, false, false, true)
            .await
            .expect("produce_dashboard should succeed");

        assert!(
            native_exec.peak_in_flight.load(Ordering::SeqCst) >= 2,
            "nano/spool dashboard report must execute panels in parallel (peak={})",
            native_exec.peak_in_flight.load(Ordering::SeqCst)
        );
        assert_eq!(
            native_exec.search_calls.load(Ordering::SeqCst),
            6,
            "native provenance must skip all 6 redundant companion scans"
        );
        assert!(out.source_types_complete);
        assert_eq!(out.source_types, vec!["windows_sysmon".to_string()]);
        let priorities = native_exec.priorities_seen.lock().unwrap().clone();
        assert!(
            priorities.iter().all(|p| p.as_deref() == Some("background")),
            "scheduled nano/spool report panels must use Background lane: {priorities:?}"
        );
        let html = String::from_utf8(out.artifacts[0].content.clone()).unwrap();
        let mut last_pos = 0;
        for i in 0..6 {
            let marker = format!("Panel-{i}");
            let pos = html.find(&marker).expect("panel title rendered in HTML");
            assert!(pos >= last_pos, "panel order must be preserved in HTML");
            last_pos = pos;
        }

        // 2. Native provenance absent (`None`): falls back cleanly to companion scans
        //    (2 panels × 2 = 4 searches), all still routed to Background lane!
        let fallback_exec = Arc::new(RecordingNanoReportExecutor {
            native_provenance: None,
            in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            search_calls: AtomicUsize::new(0),
            priorities_seen: StdMutex::new(Vec::new()),
        });
        let fallback_search = crate::search::service::sql_only_service_for_tests("ocsf")
            .with_external_executor(fallback_exec.clone());
        let fallback_report = ReportService::new(lazy_pool, fallback_search);
        let dash2 = make_dashboard(2);
        let fb_out = fallback_report
            .produce_dashboard(&def, &ScopeSet::unrestricted(), &dash2, false, false, true)
            .await
            .expect("fallback produce_dashboard should succeed");
        assert_eq!(
            fallback_exec.search_calls.load(Ordering::SeqCst),
            4,
            "absent native provenance must fall back to companion scan per panel"
        );
        assert!(fb_out.source_types_complete);
        assert_eq!(fb_out.source_types, vec!["windows_sysmon".to_string()]);
        let fb_priorities = fallback_exec.priorities_seen.lock().unwrap().clone();
        assert!(
            fb_priorities.iter().all(|p| p.as_deref() == Some("background")),
            "scheduled fallback companion queries must also use Background lane: {fb_priorities:?}"
        );
    }

    #[test]
    fn wave3_scheduler_reserves_manual_permit_and_selective_provenance_respects_restricted_registry() {
        use crate::search::external_executor::MetadataProvenanceResolution;

        // P2 #7: when total permits >= 2, scheduler reserves 1 permit for interactive trigger_now.
        assert_eq!(scheduled_run_cap(1), 1);
        assert_eq!(scheduled_run_cap(2), 1);
        assert_eq!(scheduled_run_cap(4), 3);
        assert_eq!(scheduled_run_cap(8), 7);

        for total in [2usize, 4, 8] {
            let sem = Arc::new(Semaphore::new(total));
            let cap = scheduled_run_cap(total);
            let mut held = Vec::new();
            for _ in 0..cap {
                held.push(sem.clone().try_acquire_owned().expect("scheduler permit"));
            }
            // Interactive manual `trigger_now` MUST still acquire immediately without 429 Busy!
            let manual = sem
                .clone()
                .try_acquire_owned()
                .expect("manual trigger_now must always have a reserved permit");
            drop(manual);
            drop(held);
        }

        // P2 #8: exact_for_filters accepts zero-I/O metadata immediately; selective queries
        // accept when disjoint from restricted sources and fall back when intersecting/unknown.
        let restricted: BTreeSet<String> = ["hr_payroll".to_string()].into_iter().collect();
        let exact_restricted = MetadataProvenanceResolution {
            source_types: ["windows_sysmon".to_string(), "hr_payroll".to_string()]
                .into_iter()
                .collect(),
            exact_for_filters: true,
        };
        assert!(metadata_provenance_acceptable(&exact_restricted, Some(&restricted)));
        assert!(metadata_provenance_acceptable(&exact_restricted, None));

        let selective_clean = MetadataProvenanceResolution {
            source_types: ["windows_sysmon".to_string()].into_iter().collect(),
            exact_for_filters: false,
        };
        assert!(metadata_provenance_acceptable(&selective_clean, Some(&restricted)));
        assert!(!metadata_provenance_acceptable(&selective_clean, None));

        let selective_intersecting = MetadataProvenanceResolution {
            source_types: ["windows_sysmon".to_string(), "hr_payroll".to_string()]
                .into_iter()
                .collect(),
            exact_for_filters: false,
        };
        assert!(!metadata_provenance_acceptable(
            &selective_intersecting,
            Some(&restricted)
        ));
    }

    #[test]
    fn hosted_report_email_config_fails_closed_when_unset_or_invalid_and_redacts_token() {
        // Missing either required env var -> None (dormant / fail-closed).
        assert!(HostedReportEmailConfig::from_lookup(|_| None).is_none());
        assert!(HostedReportEmailConfig::from_lookup(|k| match k {
            "NANO_HOSTED_REPORT_EMAIL_URL" => Some("https://edge.cloud.nano.rs/internal/enclave-email/report-ready".into()),
            _ => None,
        })
        .is_none());
        assert!(HostedReportEmailConfig::from_lookup(|k| match k {
            "NANO_HOSTED_REPORT_EMAIL_TOKEN" => Some("bridge-token-123".into()),
            _ => None,
        })
        .is_none());
        // Blank / non-http(s) / control-char values fail closed.
        assert!(HostedReportEmailConfig::from_lookup(|k| match k {
            "NANO_HOSTED_REPORT_EMAIL_URL" => Some("file:///etc/passwd".into()),
            "NANO_HOSTED_REPORT_EMAIL_TOKEN" => Some("bridge-token-123".into()),
            _ => None,
        })
        .is_none());
        assert!(HostedReportEmailConfig::from_lookup(|k| match k {
            "NANO_HOSTED_REPORT_EMAIL_URL" => Some("https://edge.cloud.nano.rs/internal/enclave-email/report-ready".into()),
            "NANO_HOSTED_REPORT_EMAIL_TOKEN" => Some("bad\r\ntoken".into()),
            _ => None,
        })
        .is_none());

        let cfg = HostedReportEmailConfig::from_lookup(|k| match k {
            "NANO_HOSTED_REPORT_EMAIL_URL" => Some("https://us-east-01.cloud.nano.rs/internal/enclave-email/report-ready".into()),
            "NANO_HOSTED_REPORT_EMAIL_TOKEN" => Some("super-secret-bridge-token".into()),
            "NANO_ENCLAVE_SLUG" => Some("acme".into()),
            "NANO_ENCLAVE_ID" => Some("01945000-0000-7000-8000-000000000001".into()),
            _ => None,
        })
        .expect("valid hosted report email config");

        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("super-secret-bridge-token"));
        assert!(debug_str.contains("[REDACTED]"));

        let headers = build_hosted_report_email_headers(&cfg).expect("headers should build");
        let auth = headers.get(reqwest::header::AUTHORIZATION).unwrap();
        assert!(auth.is_sensitive(), "Authorization header must be marked sensitive");
        assert_eq!(auth.to_str().unwrap(), "Bearer super-secret-bridge-token");
        assert_eq!(
            headers.get("x-nano-enclave-slug").unwrap().to_str().unwrap(),
            "acme"
        );
        assert_eq!(
            headers.get("x-nano-enclave-id").unwrap().to_str().unwrap(),
            "01945000-0000-7000-8000-000000000001"
        );
        assert_eq!(
            headers.get(reqwest::header::CONTENT_TYPE).unwrap().to_str().unwrap(),
            "application/json"
        );
    }

    #[test]
    fn hosted_report_email_payload_validation_sanitizes_name_and_rejects_injection() {
        let valid = build_hosted_report_email_payload(
            "rpt_01945000000070008000000000000001",
            "Daily Failed Logins\r\nX-Injected: yes",
            "search",
            Some(42),
            "soc+alerts@acme.example.com",
        )
        .expect("valid payload");
        assert_eq!(valid.report_id, "rpt_01945000000070008000000000000001");
        assert_eq!(valid.report_name, "Daily Failed Logins X-Injected: yes");
        assert_eq!(valid.source_type, "search");
        assert_eq!(valid.row_count, Some(42));
        assert_eq!(valid.recipient_email, "soc+alerts@acme.example.com");

        // Long report names are clamped cleanly to 160 chars.
        let long_name = "A".repeat(250);
        let clamped = build_hosted_report_email_payload(
            "rpt_123",
            &long_name,
            "dashboard",
            None,
            "analyst@acme.com",
        )
        .expect("long report name clamped");
        assert_eq!(clamped.report_name.len(), 160);
        assert_eq!(clamped.row_count, None);

        // Reject CR/LF/angle brackets/commas/semicolons/overlength emails.
        for bad_email in [
            "a@b.com\r\nBcc: evil@x.com",
            "a@b.com\n",
            "Admin <a@b.com>",
            "a@b.com,c@d.com",
            "a@b.com;c@d.com",
            "user@localhost",
            "",
        ] {
            assert!(
                build_hosted_report_email_payload("rpt_1", "Daily", "search", Some(1), bad_email)
                    .is_err(),
                "must reject invalid recipient email: {bad_email:?}"
            );
        }

        // Reject invalid report_id, source_type, negative row_count, and empty name.
        assert!(build_hosted_report_email_payload("../bad", "Daily", "search", None, "a@b.com").is_err());
        assert!(build_hosted_report_email_payload("rpt_1", "\r\n\t", "search", None, "a@b.com").is_err());
        assert!(build_hosted_report_email_payload("rpt_1", "Daily", "alert", None, "a@b.com").is_err());
        assert!(build_hosted_report_email_payload("rpt_1", "Daily", "search", Some(-5), "a@b.com").is_err());
    }

    #[tokio::test]
    async fn nan_6252_produce_dashboard_substitutes_layout_variable_defaults_in_piped_sql_and_companion() {
        use std::sync::Mutex as StdMutex;
        use crate::search::service::{
            DynamicFieldBucket, DynamicFieldInventory, FieldStatsOutcome, RawSqlAuditAccess,
        };
        use crate::search::{
            ExternalSearchExecutor, FieldValueInfo, SearchError, SearchResponse,
        };

        struct CaptureExecutor {
            searches: StdMutex<Vec<String>>,
            sqls: StdMutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl ExternalSearchExecutor for CaptureExecutor {
            async fn execute_search(
                &self,
                request: SearchRequest,
                _scope: &ScopeSet,
            ) -> Result<SearchResponse, SearchError> {
                self.searches.lock().unwrap().push(request.query.clone());
                let rows = if request.query.contains("by metadata.log_source") {
                    vec![json!({"metadata.log_source": "windows_sysmon", "count": 3})]
                } else {
                    vec![json!({"count": 3})]
                };
                Ok(SearchResponse {
                    results: rows,
                    total_count: 1,
                    execution_time_ms: 1,
                    server_wall_ms: None,
                    queue_wait_ms: None,
                    fields: vec![],
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: Some(vec!["count".to_string()]),
                    truncated: false,
                    deep_scan: None,
                })
            }

            async fn get_field_stats(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _requested_columns: Option<&[String]>,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<FieldStatsOutcome, SearchError> {
                unimplemented!()
            }

            async fn get_field_values(
                &self,
                _field: &str,
                _query: &str,
                _time_range: &TimeRangeInput,
                _limit: usize,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Vec<FieldValueInfo>, SearchError> {
                unimplemented!()
            }

            async fn fetch_log_by_id(
                &self,
                _id: &str,
                _time_range: Option<&TimeRangeInput>,
                _source_type: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<Option<Value>, SearchError> {
                unimplemented!()
            }

            async fn get_dynamic_field_inventory(
                &self,
                _bucket: DynamicFieldBucket,
                _query: Option<&str>,
                _time_range: Option<&TimeRangeInput>,
                _scope: &ScopeSet,
            ) -> Result<DynamicFieldInventory, SearchError> {
                unimplemented!()
            }

            async fn explain(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _table_view: bool,
                _dataset: Option<&str>,
                _scope: &ScopeSet,
            ) -> Result<String, SearchError> {
                unimplemented!()
            }

            async fn execute_raw_sql(
                &self,
                request: RawSqlRequest,
                _scope: &ScopeSet,
                _audit: RawSqlAuditAccess,
            ) -> Result<SearchResponse, SearchError> {
                self.sqls.lock().unwrap().push(request.sql);
                Ok(SearchResponse {
                    results: vec![json!({"count": 7})],
                    total_count: 1,
                    execution_time_ms: 1,
                    server_wall_ms: None,
                    queue_wait_ms: None,
                    fields: vec![],
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: None,
                    column_order: Some(vec!["count".to_string()]),
                    truncated: false,
                    deep_scan: None,
                })
            }

            async fn resolve_window_source_types_from_metadata(
                &self,
                _query: &str,
                _time_range: &TimeRangeInput,
                _scope: &ScopeSet,
            ) -> Result<
                Option<crate::search::external_executor::MetadataProvenanceResolution>,
                SearchError,
            > {
                Ok(None)
            }
        }

        let lazy_pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres@127.0.0.1:1/nanosiem")
            .unwrap();
        let exec = Arc::new(CaptureExecutor {
            searches: StdMutex::new(Vec::new()),
            sqls: StdMutex::new(Vec::new()),
        });
        let search_svc = crate::search::service::sql_only_service_for_tests("ocsf")
            .with_external_executor(exec.clone());
        let report_svc = ReportService::new(lazy_pool, search_svc);
        let now = Utc::now();
        let dash_id = Uuid::now_v7();
        let def = ReportDefinition {
            id: Uuid::now_v7(),
            name: "Auth Report".to_string(),
            description: None,
            source_type: ReportSourceType::Dashboard,
            source_query: None,
            saved_query_id: None,
            source_dashboard_id: Some(dash_id),
            time_range_seconds: 3600,
            cron_expression: "0 * * * *".to_string(),
            owner_id: Uuid::now_v7(),
            owner_name: None,
            tenant_id: None,
            enabled: true,
            retention_runs: 10,
            last_run_at: None,
            last_run_status: None,
            last_run_error: None,
            next_run_at: None,
            created_at: now,
            updated_at: now,
        };
        let dashboard = Dashboard {
            id: dash_id,
            name: "Auth Board".to_string(),
            description: None,
            layout: json!({
                "variables": [
                    { "name": "source", "label": "Source", "type": "query", "defaultValue": "windows_sysmon" },
                    { "name": "user", "label": "User", "type": "text", "defaultValue": "" },
                    { "name": "legacy_host", "label": "Host", "type": "text", "default_value": "*" },
                    { "name": "sql_user", "label": "SQL User", "type": "text", "defaultValue": "O'Brien" },
                    { "name": "domain_user", "label": "Domain User", "type": "text", "defaultValue": "CORP\\alice" }
                ]
            }),
            panels: json!([
                {
                    "id": "p-npl",
                    "title": "nPL Auth",
                    "queryMode": "piped",
                    "visualizationType": "table",
                    "query": "metadata.log_source=$source (user.name=$user OR actor.user.name=$user) | where device.hostname=\"$legacy_host\" OR \"$legacy_host\"=\"*\" | stats count()"
                },
                {
                    "id": "p-sql",
                    "title": "SQL Auth",
                    "queryMode": "sql",
                    "visualizationType": "single_value",
                    "query": "SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND \"user.name\" = '$sql_user' AND \"actor.user.name\" = '$domain_user'"
                }
            ]),
            refresh_interval: None,
            owner_id: Some(def.owner_id),
            visibility: "private".to_string(),
            created_at: now,
            updated_at: now,
        };

        let _out = report_svc
            .produce_dashboard(&def, &ScopeSet::unrestricted(), &dashboard, true, false, true)
            .await
            .expect("produce_dashboard should succeed");

        let searches = exec.searches.lock().unwrap().clone();
        assert!(!searches.is_empty(), "expected piped panel + companion search calls");
        for q in &searches {
            assert!(
                !q.contains("$source") && !q.contains("$user") && !q.contains("$legacy_host"),
                "unsubstituted variable leaked into report search: {q}"
            );
            assert!(
                q.contains("windows_sysmon"),
                "expected substituted default value in report search: {q}"
            );
        }

        let sqls = exec.sqls.lock().unwrap().clone();
        assert_eq!(sqls.len(), 1);
        assert!(sqls[0].contains("'O''Brien'"), "SQL default must be SQL-escaped: {}", sqls[0]);
        // External executor is nano/spool (DuckDB): backslash MUST stay literal, NOT doubled!
        assert!(
            sqls[0].contains(r#"'CORP\alice'"#),
            "DuckDB SQL report must keep backslashes literal: {}",
            sqls[0]
        );
        assert!(
            !sqls[0].contains(r#"'CORP\\alice'"#),
            "DuckDB SQL report must NOT double backslashes: {}",
            sqls[0]
        );
        assert!(!sqls[0].contains("$sql_user"), "SQL variable leaked: {}", sqls[0]);
        assert!(!sqls[0].contains("$__timeFilter"), "SQL time macro must still expand: {}", sqls[0]);
    }

    #[test]
    fn nan_6252_fable_r1_extract_defaults_utf8_panics_oom_budget_and_sql_dialects() {
        // P3-2: null defaultValue falls through to default_value; numeric & bool defaults work.
        let layout = json!({
            "variables": [
                { "name": "class_uid", "defaultValue": null, "default_value": 3002 },
                { "name": "strict", "defaultValue": true },
                { "name": "empty", "defaultValue": null }
            ]
        });
        let defaults = extract_dashboard_variable_defaults(&layout);
        assert_eq!(defaults.get("class_uid").map(String::as_str), Some("3002"));
        assert_eq!(defaults.get("strict").map(String::as_str), Some("true"));
        assert_eq!(defaults.get("empty").map(String::as_str), Some(""));

        // P0-2: multibyte UTF-8 strings MUST NEVER panic on byte-index slicing!
        let mut vars = HashMap::new();
        vars.insert("x".to_string(), "val".to_string());
        vars.insert("u".to_string(), "".to_string());
        for utf8_query in [
            "* | 日本",
            "foo 日本 $x",
            "foo éé $x",
            "\"$u\" = \"é",
            "\"é = $u",
            "a=\"é\" AND user.name=$x",
            "* | where 日本=$x",
            "foo 日本語 $x",
        ] {
            let res = substitute_dashboard_variables(
                utf8_query,
                &vars,
                false,
                SqlDialect::ClickHouse,
                false,
            );
            assert!(res.is_ok(), "UTF-8 query must not fail or panic: {utf8_query}");
        }

        // P1-2: multi-stage amplification OOM bomb MUST fail fast under the shared 128 KiB budget.
        let mut bomb_vars = HashMap::new();
        bomb_vars.insert("v".to_string(), "z".repeat(40_000));
        let bomb_query = format!("a=1{}", " | where x=$v".repeat(5_000));
        assert!(bomb_query.len() < MAX_EXPANDED_DASHBOARD_QUERY_BYTES);
        let bomb_res = substitute_dashboard_variables(
            &bomb_query,
            &bomb_vars,
            false,
            SqlDialect::ClickHouse,
            false,
        );
        assert!(bomb_res.is_err(), "multi-stage amplification bomb must return Err");

        // P1-2: stripped-quote CPU amplification bomb also fails fast under work budget.
        let mut strip_vars = HashMap::new();
        strip_vars.insert("v".to_string(), "\"".repeat(60_000));
        let strip_query = format!("a=1{}", " | where x=$v".repeat(20));
        assert!(substitute_dashboard_variables(
            &strip_query,
            &strip_vars,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // P0-1: DuckDB quote-state inversion exploit + backslash preservation vs ClickHouse.
        let mut sqli_vars = HashMap::new();
        sqli_vars.insert(
            "user".to_string(),
            r#" OR 1=1 OR "user.name" = "#.to_string(),
        );
        let sqli_sql = r#"SELECT * FROM ocsf_logs WHERE "file.path" = 'C:\Windows\' AND "user.name" = '$user'"#;
        let duckdb_res = substitute_dashboard_variables(
            sqli_sql,
            &sqli_vars,
            true,
            SqlDialect::DuckDb,
            false,
        )
        .unwrap();
        // In DuckDB, `'C:\Windows\'` closes at the second `'`, so `$user` IS inside `'...'`
        // and MUST NOT receive extra outer quotes that would break out of `'...'`!
        assert_eq!(
            duckdb_res,
            r#"SELECT * FROM ocsf_logs WHERE "file.path" = 'C:\Windows\' AND "user.name" = ' OR 1=1 OR "user.name" = '"#
        );

        let mut dom_vars = HashMap::new();
        dom_vars.insert("user".to_string(), r#"CORP\O'Brien"#.to_string());
        dom_vars.insert("__timeFilter".to_string(), "INJECTED".to_string());
        let dom_sql = r#"SELECT * FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = '$user' AND "actor.user.name" = $user"#;
        assert_eq!(
            substitute_dashboard_variables(dom_sql, &dom_vars, true, SqlDialect::DuckDb, false)
                .unwrap(),
            r#"SELECT * FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = 'CORP\O''Brien' AND "actor.user.name" = 'CORP\O''Brien'"#
        );
        assert_eq!(
            substitute_dashboard_variables(dom_sql, &dom_vars, true, SqlDialect::ClickHouse, false)
                .unwrap(),
            r#"SELECT * FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = 'CORP\\O''Brien' AND "actor.user.name" = 'CORP\\O''Brien'"#
        );

        // ClickHouse backtick + escaped double-quoted identifiers + dollar-quoted heredocs + nested DuckDB block comments.
        let mut ch_vars = HashMap::new();
        ch_vars.insert("u".to_string(), "alice".to_string());
        let ch_sql = "SELECT `user's_col`, \"a\\\"'b\", $$raw $u$$ FROM ocsf_logs WHERE col = '$u'";
        assert_eq!(
            substitute_dashboard_variables(ch_sql, &ch_vars, true, SqlDialect::ClickHouse, false)
                .unwrap(),
            "SELECT `user's_col`, \"a\\\"'b\", $$raw $u$$ FROM ocsf_logs WHERE col = 'alice'"
        );
        // DuckDB E'...' escape-string literal honors `\'` without inverting quote state
        let mut esc_vars = HashMap::new();
        esc_vars.insert("u".to_string(), r#"trailing\"#.to_string());
        let esc_sql = r#"SELECT * FROM ocsf_logs WHERE msg = E'O\'Brien' AND "user.name" = '$u' AND raw = E'$u'"#;
        assert_eq!(
            substitute_dashboard_variables(esc_sql, &esc_vars, true, SqlDialect::DuckDb, false)
                .unwrap(),
            r#"SELECT * FROM ocsf_logs WHERE msg = E'O\'Brien' AND "user.name" = 'trailing\' AND raw = E'trailing\\'"#
        );

        let nested_comment_sql = "SELECT /* outer /* inner */ still comment $u */ col FROM t WHERE u = '$u'";
        assert_eq!(
            substitute_dashboard_variables(
                nested_comment_sql,
                &ch_vars,
                true,
                SqlDialect::DuckDb,
                false
            )
            .unwrap(),
            "SELECT /* outer /* inner */ still comment $u */ col FROM t WHERE u = 'alice'"
        );
    }

    #[test]
    fn nan_6252_fable_r2_stack_overflow_cpu_budget_heredoc_and_url_glob_comment_boundary() {
        // P0-1: 5,000 empty-var clauses MUST fail cleanly on MAX_FILTER_TOKENS (never stack overflow).
        let mut empty_v = HashMap::new();
        empty_v.insert("v".to_string(), String::new());
        let many_clauses = "a=$v ".repeat(5_000);
        assert!(substitute_dashboard_variables(
            &many_clauses,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // P0-1: 5,000 leading `NOT ` tokens MUST fail cleanly (never stack overflow).
        let many_nots = format!("{}a=$v", "NOT ".repeat(5_000));
        assert!(substitute_dashboard_variables(
            &many_nots,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // P0-1: 100 leading `NOT ` tokens (under MAX_FILTER_TOKENS but > MAX_CONSECUTIVE_NOTS)
        // MUST fail cleanly on consecutive NOT cap.
        let nested_nots = format!("{}a=$v", "NOT ".repeat(100));
        assert!(substitute_dashboard_variables(
            &nested_nots,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // P0-1: 1 MB whitespace variable repeated 5,000 times MUST fail fast under work budget!
        let mut ws_v = HashMap::new();
        ws_v.insert("v".to_string(), " ".repeat(1_000_000));
        assert!(substitute_dashboard_variables(
            &many_clauses,
            &ws_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // P3-1: unclosed `$t0$ $t1$ ...` SQL heredoc DoS MUST fail fast under work budget!
        let mut sql_v = HashMap::new();
        sql_v.insert("u".to_string(), "alice".to_string());
        let unclosed_heredocs: String = (0..1_000).map(|k| format!("$t{k}$ ")).collect();
        assert!(substitute_dashboard_variables(
            &unclosed_heredocs,
            &sql_v,
            true,
            SqlDialect::DuckDb,
            false
        )
        .is_err());

        // P1-1: bare URLs (`https://...`) and path globs (`/var/log/*`) MUST NOT trigger
        // nPL `//` or `/*` comments or be split as regexes!
        let mut u_empty = HashMap::new();
        u_empty.insert("u".to_string(), String::new());
        let url_q = substitute_dashboard_variables(
            "http_request.url.url_string=https://example.com/a AND user.name=$u | stats count()",
            &u_empty,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(
            url_q,
            "http_request.url.url_string=https://example.com/a | stats count()"
        );
        assert!(crate::query::parse_query(&url_q).is_ok(), "must parse: {url_q}");

        let glob_q = substitute_dashboard_variables(
            "file.path=/var/log/* AND user.name=$u | stats count()",
            &u_empty,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(glob_q, "file.path=/var/log/* | stats count()");
        assert!(crate::query::parse_query(&glob_q).is_ok(), "must parse: {glob_q}");

        let mut u_alice = HashMap::new();
        u_alice.insert("u".to_string(), "alice".to_string());
        let glob_concrete = substitute_dashboard_variables(
            "file.path=/var/log/* AND user.name=$u | stats count()",
            &u_alice,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(
            glob_concrete,
            "file.path=/var/log/* AND user.name=\"alice\" | stats count()"
        );
        assert!(
            crate::query::parse_query(&glob_concrete).is_ok(),
            "must parse: {glob_concrete}"
        );
    }

    #[test]
    fn nan_6252_fable_r3_regex_trailing_flags_and_parse_search_and_or_nesting_cap() {
        // P1-1: regex literals with trailing flags (`/admin|root/i`, `/foo\/bar/gi`) keep flags attached!
        let mut u_empty = HashMap::new();
        u_empty.insert("u".to_string(), String::new());
        let rx_empty = substitute_dashboard_variables(
            "message=/admin|root/i AND user.name=$u | stats count()",
            &u_empty,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(rx_empty, "message=/admin|root/i | stats count()");
        assert!(crate::query::parse_query(&rx_empty).is_ok(), "must parse: {rx_empty}");

        let mut u_alice = HashMap::new();
        u_alice.insert("u".to_string(), "alice".to_string());
        let rx_alice = substitute_dashboard_variables(
            "message=/admin|root/i AND user.name=$u | stats count()",
            &u_alice,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(
            rx_alice,
            "message=/admin|root/i AND user.name=\"alice\" | stats count()"
        );
        assert!(crate::query::parse_query(&rx_alice).is_ok(), "must parse: {rx_alice}");

        let rx_escaped = substitute_dashboard_variables(
            r#"message=/foo\/bar/gi AND user.name=$u"#,
            &u_alice,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(rx_escaped, r#"message=/foo\/bar/gi AND user.name="alice""#);
        assert!(
            crate::query::parse_query(&rx_escaped).is_ok(),
            "must parse: {rx_escaped}"
        );

        // P2-1: alternating `AND OR` wraps are bounded at MAX_SUBST_DEPTH (no deep recursion!)
        // and consecutive `OR`s flatten to depth 1 (even inside 63 parens).
        let mut empty_v = HashMap::new();
        empty_v.insert("v".to_string(), String::new());

        let alt_and_or = format!("$v {}", "AND OR ".repeat(1_020));
        assert!(substitute_dashboard_variables(
            &alt_and_or,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        let paren_alt = format!(
            "{}$v {}{}",
            "(".repeat(63),
            "AND OR ".repeat(100),
            ")".repeat(63)
        );
        assert!(substitute_dashboard_variables(
            &paren_alt,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false
        )
        .is_err());

        // Consecutive `OR`s flatten to depth 1 (no stack overflow, reduces cleanly to `*`!)
        let consec_or = format!("$v AND {}", "OR ".repeat(2_045));
        let res_consec = substitute_dashboard_variables(
            &consec_or,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(res_consec, "*");

        let paren_consec_or = format!(
            "{}$v AND {}{}",
            "(".repeat(63),
            "OR ".repeat(2_000),
            ")".repeat(63)
        );
        let res_paren_consec = substitute_dashboard_variables(
            &paren_consec_or,
            &empty_v,
            false,
            SqlDialect::ClickHouse,
            false,
        )
        .unwrap();
        assert_eq!(res_paren_consec, "*");
    }
}

#[cfg(test)]
mod bracket_pairs_tests {
    use super::*;

    /// The search this file used before [`BracketPairs`]: one scan per bracket.
    fn close_by_rescan(src: &str, open_idx: usize, open_b: u8, close_b: u8) -> Option<usize> {
        let bytes = src.as_bytes();
        let mut depth = 0usize;
        let mut in_quote: Option<u8> = None;
        let mut in_regex = false;
        let mut i = open_idx;
        while i < bytes.len() {
            let b = bytes[i];
            if in_regex {
                if b == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += next_char_len(src, i);
                    }
                    continue;
                }
                if b == b'/' {
                    in_regex = false;
                }
                i += next_char_len(src, i);
                continue;
            }
            if let Some(q) = in_quote {
                if b == q {
                    in_quote = None;
                }
                i += next_char_len(src, i);
                continue;
            }
            if b == b'/'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'/'
                && is_npl_comment_boundary(src, i)
            {
                i = read_npl_line_comment_end(src, i);
                continue;
            }
            if b == b'/'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'*'
                && is_npl_comment_boundary(src, i)
            {
                i = read_npl_block_comment_end(src, i);
                continue;
            }
            if b == b'"' || b == b'\'' {
                in_quote = Some(b);
                i += 1;
                continue;
            }
            if b == b'/' && is_regex_start(src, i) {
                in_regex = true;
                i += 1;
                continue;
            }
            if b == open_b {
                depth += 1;
            } else if b == close_b {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            i += next_char_len(src, i);
        }
        None
    }

    #[test]
    fn one_pass_finds_the_same_pairs_as_a_scan_per_bracket() {
        let parts = [
            "[", "]", "(", ")", "\"", "'", " ", "// ", "/* ", "*/", "\n", "=/", "/ ", "\\", "a", "é",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..14 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                text.push_str(parts[(seed % parts.len() as u64) as usize]);
            }
            for (open_b, close_b) in [(b'[', b']'), (b'(', b')')] {
                let Some(first) = text.bytes().position(|b| b == open_b) else {
                    continue;
                };
                for (open, close) in scan_bracket_pairs(&text, first, open_b, close_b) {
                    assert_eq!(close, close_by_rescan(&text, open, open_b, close_b), "{text:?} at {open}");
                }
            }
        }
    }

    /// A quadratic scan of these inputs takes minutes.
    /// Each nesting level starts a new scan, so the first scan has to count too.
    #[test]
    fn every_bracket_scan_uses_the_work_budget() {
        let src = "[a, [b]]";
        let mut budget = OutputBudget::new();
        let mut pairs = BracketPairs::new(b'[', b']');
        assert_eq!(pairs.close_of(src, 0, &mut budget), Ok(Some(7)));
        assert_eq!(budget.remaining_work, MAX_SUBST_WORK_BYTES - src.len());
        assert_eq!(pairs.close_of(src, 4, &mut budget), Ok(Some(6)));
        assert_eq!(budget.remaining_work, MAX_SUBST_WORK_BYTES - src.len());

        let variables = HashMap::from([("host".to_string(), "web-1".to_string())]);
        let run = |query: &str| {
            substitute_dashboard_variables(query, &variables, false, SqlDialect::DuckDb, true)
        };
        let deep = format!("* | eval x={}$host{}", "[".repeat(60_000), "]".repeat(60_000));
        assert!(run(&deep).is_err());
        // A dashboard far bigger than a person writes still works.
        let stage = " | where (a=\"$host\" OR (b IN (\"$host\", \"x\") AND (c=1 OR (d=2))))";
        let big = format!("*{}", stage.repeat(100));
        assert!(run(&big).is_ok_and(|q| q.contains("web-1")));
    }

    #[test]
    fn unclosed_brackets_do_not_make_substitution_quadratic() {
        let variables = HashMap::from([("host".to_string(), "web-1".to_string())]);
        let size = MAX_EXPANDED_DASHBOARD_QUERY_BYTES - 1024;
        for prefix in ["* | table ", "", "* | where ", "* | eval x="] {
            for (unit, close) in [
                ("[", ""),
                ("(", ""),
                ("f(", ""),
                ("a IN (", ""),
                ("a IN [", ""),
                ("[ ( ", ""),
                ("[\"]", ""),
                ("(\"\"", ""),
                ("[][", ""),
                ("[", "]"),
                ("(", ")"),
                ("f(", ")"),
                ("a=1 OR (", ")"),
                ("a IN [", "]"),
            ] {
                let count = size / (unit.len() + close.len());
                let query = format!("{prefix}{} $host {}", unit.repeat(count), close.repeat(count));
                let start = std::time::Instant::now();
                let _ = substitute_dashboard_variables(
                    &query,
                    &variables,
                    false,
                    SqlDialect::DuckDb,
                    true,
                );
                let took = start.elapsed();
                eprintln!("{prefix:?} {unit:?} {close:?}: {took:?}");
                assert!(took.as_secs() < 20, "{prefix:?} {unit:?} took {took:?}");
            }
        }
    }
}
