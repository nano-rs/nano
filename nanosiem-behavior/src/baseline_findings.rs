// SPDX-License-Identifier: AGPL-3.0-or-later

//! Continuous Baselines & Triage health checks for SIEM Health (`nano/spool`, Opus P0-7).
//!
//! Only runs on `nano/spool` deployments where continuous behavioral baselines
//! are active. Surfaces 4 deterministic operational health checks without ever
//! leaking customer entity names:
//! 1. **Checkpoint age / fold lag** — stale behavior ledger checkpoint or high
//!    unfolded `.bhd` delta backlog.
//! 2. **Definitions revision drift** — PostgreSQL `nanostore_control_state`
//!    (`baseline_definitions`) wanted revision ahead of `nano-spool`'s
//!    `applied_definitions_revision`.
//! 3. **Capacity / quota drops** — non-zero quota drops, capacity evictions, or
//!    high `.bhr` spill-run accumulation.
//! 4. **AI triage backlog & failures** — aged pending trips or 24h failures in
//!    `baseline_triage_trips`.
//!
//! # Older-Spool Contract
//! If `nano-spool` returns `404 Not Found` for `/internal/baselines/status`,
//! [`BaselineHealthSnapshot::status`] MUST be [`BaselineHealthStatus::Unknown`]
//! (`"unknown"`) — NEVER `"healthy"`.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::{SpoolBaselineClient, SpoolBaselineStatus, SpoolBaselineStatusState};
use nanosiem_core::nanostore_control_plane::{
    is_undefined_table_error, DOMAIN_BASELINE_DEFINITIONS,
};
use nanosiem_core::siem_health::types::{AnalysisResult, Recommendation};

/// Warning threshold for behavior ledger checkpoint age (30 minutes).
pub const CHECKPOINT_WARN_AGE_SECS: u64 = 30 * 60;
/// Critical threshold for behavior ledger checkpoint age (2 hours).
pub const CHECKPOINT_CRITICAL_AGE_SECS: u64 = 2 * 60 * 60;

/// Warning threshold for unfolded `.bhd` delta backlog count.
pub const BHD_BACKLOG_WARN_COUNT: usize = 50;
/// Critical threshold for unfolded `.bhd` delta backlog count.
pub const BHD_BACKLOG_CRITICAL_COUNT: usize = 200;

/// Warning threshold for accumulated `.bhr` spill runs.
pub const BHR_RUN_WARN_COUNT: usize = 32;
/// Critical threshold for accumulated `.bhr` spill runs.
pub const BHR_RUN_CRITICAL_COUNT: usize = 128;

/// Warning threshold for oldest pending AI baseline triage trip (15 minutes).
pub const TRIAGE_BACKLOG_WARN_AGE_SECS: i64 = 15 * 60;
/// Critical threshold for oldest pending AI baseline triage trip (1 hour).
pub const TRIAGE_BACKLOG_CRITICAL_AGE_SECS: i64 = 60 * 60;

/// 24h failed triage trip count threshold that escalates priority to `"high"`.
pub const TRIAGE_FAILED_HIGH_COUNT: i64 = 5;

/// Fixed finding titles (stable for SIEM Health suppression signatures).
pub const TITLE_STATUS_UNKNOWN: &str = "Continuous baselines status unknown on nano/spool";
pub const TITLE_STATUS_UNREACHABLE: &str = "Continuous baselines status probe unreachable";
pub const TITLE_CHECKPOINT_OR_FOLD_LAG: &str =
    "Continuous baseline ledger checkpoint or fold lag detected";
pub const TITLE_DEFINITIONS_DRIFT: &str =
    "Continuous baseline definitions are out of sync with nano/spool";
pub const TITLE_CAPACITY_OR_QUOTA: &str =
    "Continuous baseline ledger hit capacity or quota limits";
pub const TITLE_TRIAGE_BACKLOG_OR_FAILURES: &str =
    "Continuous baseline AI triage queue has backlog or failures";

/// Overall health status for the continuous baselines subsystem.
///
/// Older `nano-spool` binaries that do not expose `/internal/baselines/status`
/// report [`BaselineHealthStatus::Unknown`] (`"unknown"`), NEVER `"healthy"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BaselineHealthStatus {
    Healthy,
    Warning,
    Critical,
    Unknown,
}

impl BaselineHealthStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Unknown => "unknown",
        }
    }
}

/// Tenant-safe aggregate AI triage queue metrics from `baseline_triage_trips`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineTriageQueueHealth {
    pub pending_count: i64,
    pub running_count: i64,
    pub failed_count_24h: i64,
    pub oldest_pending_age_secs: Option<i64>,
}

/// Complete continuous-baseline operational health snapshot surfaced inside
/// SIEM Health (`metrics.nanostore_guardrails.baselines`) and converted into
/// deterministic recommendations.
///
/// Contains tenant-safe operational scalars ONLY — zero entity names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineHealthSnapshot {
    pub status: BaselineHealthStatus,
    pub spool_status_supported: bool,
    pub spool_reachable: bool,
    pub ledger_enabled: bool,
    pub checkpoint_age_secs: Option<u64>,
    pub bhr_run_count: usize,
    pub bhd_delta_count: usize,
    pub wanted_definitions_revision: Option<u64>,
    pub applied_definitions_revision: Option<u64>,
    pub quota_suppressed_total: Option<u64>,
    pub capacity_evictions_total: Option<u64>,
    pub triage: BaselineTriageQueueHealth,
}

/// Build a [`BaselineHealthSnapshot`] from probed spool status, wanted PG
/// definitions revision, and PG triage queue health.
pub fn build_snapshot(
    spool_result: Option<Result<SpoolBaselineStatus, String>>,
    wanted_definitions_revision: Option<u64>,
    triage: BaselineTriageQueueHealth,
) -> BaselineHealthSnapshot {
    let (
        spool_reachable,
        spool_status_supported,
        ledger_enabled,
        checkpoint_age_secs,
        bhr_run_count,
        bhd_delta_count,
        applied_definitions_revision,
        quota_suppressed_total,
        capacity_evictions_total,
    ) = match spool_result {
        Some(Ok(st)) if st.state == SpoolBaselineStatusState::Ok => (
            true,
            true,
            st.ledger_enabled,
            st.checkpoint_age_secs,
            st.bhr_run_count,
            st.bhd_delta_count,
            st.applied_definitions_revision,
            st.quota_suppressed_total,
            st.capacity_evictions_total,
        ),
        Some(Ok(st)) if st.state == SpoolBaselineStatusState::Unknown => {
            // Spool answered 404 Not Found: reachable, but does NOT implement
            // `/internal/baselines/status` -> MUST report "unknown", NEVER "healthy"!
            (true, false, false, None, 0, 0, None, None, None)
        }
        _ => (false, false, false, None, 0, 0, None, None, None),
    };

    let mut snap = BaselineHealthSnapshot {
        status: BaselineHealthStatus::Unknown,
        spool_status_supported,
        spool_reachable,
        ledger_enabled,
        checkpoint_age_secs,
        bhr_run_count,
        bhd_delta_count,
        wanted_definitions_revision,
        applied_definitions_revision,
        quota_suppressed_total,
        capacity_evictions_total,
        triage,
    };
    snap.status = compute_status(&snap);
    snap
}

fn has_definitions_drift(snap: &BaselineHealthSnapshot) -> bool {
    if !snap.spool_status_supported {
        return false;
    }
    let Some(wanted) = snap.wanted_definitions_revision.filter(|&v| v > 0) else {
        return false;
    };
    wanted > snap.applied_definitions_revision.unwrap_or(0)
}

fn has_critical_triage_issue(triage: &BaselineTriageQueueHealth) -> bool {
    triage
        .oldest_pending_age_secs
        .is_some_and(|age| age >= TRIAGE_BACKLOG_CRITICAL_AGE_SECS)
        || triage.failed_count_24h >= TRIAGE_FAILED_HIGH_COUNT
}

fn has_warning_triage_issue(triage: &BaselineTriageQueueHealth) -> bool {
    triage
        .oldest_pending_age_secs
        .is_some_and(|age| age >= TRIAGE_BACKLOG_WARN_AGE_SECS)
        || triage.failed_count_24h > 0
}

fn compute_status(snap: &BaselineHealthSnapshot) -> BaselineHealthStatus {
    // Older spool (404) or unreachable probe MUST NEVER report "healthy".
    if !snap.spool_status_supported || !snap.spool_reachable {
        return if has_critical_triage_issue(&snap.triage) {
            BaselineHealthStatus::Critical
        } else {
            BaselineHealthStatus::Unknown
        };
    }

    let checkpoint_critical = snap.ledger_enabled
        && (snap
            .checkpoint_age_secs
            .is_some_and(|age| age >= CHECKPOINT_CRITICAL_AGE_SECS)
            || snap.bhd_delta_count >= BHD_BACKLOG_CRITICAL_COUNT);
    let checkpoint_warn = snap.ledger_enabled
        && (snap
            .checkpoint_age_secs
            .is_some_and(|age| age >= CHECKPOINT_WARN_AGE_SECS)
            || snap.bhd_delta_count >= BHD_BACKLOG_WARN_COUNT);

    let drift = has_definitions_drift(snap);

    let capacity_critical = snap.quota_suppressed_total.unwrap_or(0) > 0
        || snap.bhr_run_count >= BHR_RUN_CRITICAL_COUNT;
    let capacity_warn = snap.capacity_evictions_total.unwrap_or(0) > 0
        || snap.bhr_run_count >= BHR_RUN_WARN_COUNT;

    if checkpoint_critical || drift || capacity_critical || has_critical_triage_issue(&snap.triage)
    {
        BaselineHealthStatus::Critical
    } else if checkpoint_warn || capacity_warn || has_warning_triage_issue(&snap.triage) {
        BaselineHealthStatus::Warning
    } else {
        BaselineHealthStatus::Healthy
    }
}

/// Produce the deterministic SIEM Health recommendations for the 4 baseline
/// health checks (checkpoint/fold lag, definitions revision drift,
/// capacity/quota drops, and AI triage backlog/failures), plus an honest
/// `"unknown"` finding when an older `nano-spool` returns `404`.
pub fn recommendations(snap: &BaselineHealthSnapshot) -> Vec<Recommendation> {
    let mut out = Vec::new();

    // 1. Spool status support / reachability / checkpoint age & fold lag
    if !snap.spool_reachable {
        out.push(Recommendation {
            title: TITLE_STATUS_UNREACHABLE.to_string(),
            description: "SIEM Health could not reach nano/spool at /internal/baselines/status \
                          (status: unknown). Continuous baseline ledger lag, definitions sync, \
                          and capacity drop checks could not be verified. Check nano-spool \
                          connectivity and NANO_INTERNAL_CONTROL_TOKEN."
                .to_string(),
            priority: "high".to_string(),
        });
    } else if !snap.spool_status_supported {
        out.push(Recommendation {
            title: TITLE_STATUS_UNKNOWN.to_string(),
            description: "The connected nano/spool instance returned 404 for \
                          /internal/baselines/status, so continuous baseline ledger health is \
                          unknown (not healthy). Upgrade nano/spool to a 2.7.3+ build that \
                          exposes baseline ledger telemetry."
                .to_string(),
            priority: "medium".to_string(),
        });
    } else if snap.ledger_enabled {
        let stale_age = snap
            .checkpoint_age_secs
            .filter(|&age| age >= CHECKPOINT_WARN_AGE_SECS);
        let high_bhd = snap.bhd_delta_count >= BHD_BACKLOG_WARN_COUNT;
        if stale_age.is_some() || high_bhd {
            let is_critical = stale_age.is_some_and(|a| a >= CHECKPOINT_CRITICAL_AGE_SECS)
                || snap.bhd_delta_count >= BHD_BACKLOG_CRITICAL_COUNT;
            let mut details = Vec::new();
            if let Some(age) = stale_age {
                details.push(format!(
                    "last checkpoint is {} minutes old ({age}s)",
                    age / 60
                ));
            }
            if high_bhd {
                details.push(format!(
                    "{} unfolded .bhd delta file(s) are queued",
                    snap.bhd_delta_count
                ));
            }
            out.push(Recommendation {
                title: TITLE_CHECKPOINT_OR_FOLD_LAG.to_string(),
                description: format!(
                    "Continuous baseline ledger compaction is lagging: {}. Stalled folding \
                     delays deviation emission and can make an active incident look quiet. \
                     Check nano-spool compactor/ledger logs and disk headroom.",
                    details.join(" and ")
                ),
                priority: if is_critical { "high" } else { "medium" }.to_string(),
            });
        }
    }

    // 2. Definitions revision drift (PG wanted vs spool applied)
    if has_definitions_drift(snap) {
        let wanted = snap.wanted_definitions_revision.unwrap_or(0);
        let applied_desc = match snap.applied_definitions_revision {
            Some(rev) => format!("revision {rev}"),
            None => "none (no definitions snapshot loaded)".to_string(),
        };
        out.push(Recommendation {
            title: TITLE_DEFINITIONS_DRIFT.to_string(),
            description: format!(
                "PostgreSQL control state expects continuous baseline definitions revision \
                 {wanted}, but nano/spool reports {applied_desc}. Dynamic baseline definitions or \
                 relation toggles are not fully applied. Trigger a sync from Baselines > \
                 Definitions or check nano-spool control-plane connectivity."
            ),
            priority: "high".to_string(),
        });
    }

    // 3. Capacity / quota drops & spill-run buildup
    if snap.spool_status_supported {
        let quota_drops = snap.quota_suppressed_total.unwrap_or(0);
        let evictions = snap.capacity_evictions_total.unwrap_or(0);
        let high_bhr = snap.bhr_run_count >= BHR_RUN_WARN_COUNT;
        if quota_drops > 0 || evictions > 0 || high_bhr {
            let is_critical = quota_drops > 0 || snap.bhr_run_count >= BHR_RUN_CRITICAL_COUNT;
            let mut details = Vec::new();
            if quota_drops > 0 {
                details.push(format!("{quota_drops} deviation(s) suppressed by quota"));
            }
            if evictions > 0 {
                details.push(format!("{evictions} ledger capacity eviction(s)"));
            }
            if high_bhr {
                details.push(format!(
                    "{} uncompacted .bhr spill run(s) on disk",
                    snap.bhr_run_count
                ));
            }
            out.push(Recommendation {
                title: TITLE_CAPACITY_OR_QUOTA.to_string(),
                description: format!(
                    "The continuous baseline ledger experienced capacity pressure: {}. Review \
                     noisy custom baseline definitions or high-cardinality sources and check \
                     nano-spool memory/disk budgets.",
                    details.join(", ")
                ),
                priority: if is_critical { "high" } else { "medium" }.to_string(),
            });
        }
    }

    // 4. AI triage backlog & failures (`baseline_triage_trips`)
    if has_warning_triage_issue(&snap.triage) {
        let is_critical = has_critical_triage_issue(&snap.triage);
        let mut details = Vec::new();
        if let Some(age) = snap
            .triage
            .oldest_pending_age_secs
            .filter(|&a| a >= TRIAGE_BACKLOG_WARN_AGE_SECS)
        {
            details.push(format!(
                "{} pending trip(s), oldest waiting {} minutes",
                snap.triage.pending_count,
                age / 60
            ));
        }
        if snap.triage.failed_count_24h > 0 {
            details.push(format!(
                "{} failed triage trip(s) in the last 24h",
                snap.triage.failed_count_24h
            ));
        }
        out.push(Recommendation {
            title: TITLE_TRIAGE_BACKLOG_OR_FAILURES.to_string(),
            description: format!(
                "Baseline AI triage is falling behind or failing: {}. Unusual behavioral \
                 episodes may remain untriaged. Check AI provider credentials, model quotas, \
                 and baseline triage worker logs.",
                details.join("; ")
            ),
            priority: if is_critical { "high" } else { "medium" }.to_string(),
        });
    }

    out
}

/// Append baseline health recommendations onto `analysis` (idempotent by title).
pub fn ensure_baseline_findings(analysis: &mut AnalysisResult, snap: &BaselineHealthSnapshot) {
    for rec in recommendations(snap) {
        if !analysis.recommendations.iter().any(|r| r.title == rec.title) {
            analysis.recommendations.push(rec);
        }
    }
}

/// Load the wanted continuous baseline definitions revision from PostgreSQL
/// `nanostore_control_state` (`domain = 'baseline_definitions'`).
pub async fn load_wanted_definitions_revision(pool: &PgPool) -> Result<Option<u64>, sqlx::Error> {
    let raw: Option<i64> = match sqlx::query_scalar(
        "SELECT version FROM nanostore_control_state WHERE domain = $1",
    )
    .bind(DOMAIN_BASELINE_DEFINITIONS)
    .fetch_optional(pool)
    .await
    {
        Ok(v) => v,
        Err(e) if is_undefined_table_error(&e) => return Ok(None),
        Err(e) => return Err(e),
    };
    Ok(raw.and_then(|v| u64::try_from(v).ok()).filter(|&v| v > 0))
}

/// Load aggregate AI baseline triage queue metrics from `baseline_triage_trips`.
pub async fn load_triage_queue_health(
    pool: &PgPool,
) -> Result<BaselineTriageQueueHealth, sqlx::Error> {
    let row: (i64, i64, i64, Option<f64>) = match sqlx::query_as(
        "SELECT \
             COUNT(*) FILTER (WHERE status = 'pending'), \
             COUNT(*) FILTER (WHERE status = 'running'), \
             COUNT(*) FILTER (WHERE status = 'failed' AND updated_at >= NOW() - INTERVAL '24 hours'), \
             EXTRACT(EPOCH FROM NOW() - MIN(created_at) FILTER (WHERE status = 'pending'))::float8 \
         FROM baseline_triage_trips",
    )
    .fetch_one(pool)
    .await
    {
        Ok(r) => r,
        Err(e) if is_undefined_table_error(&e) => return Ok(BaselineTriageQueueHealth::default()),
        Err(e) => return Err(e),
    };

    Ok(BaselineTriageQueueHealth {
        pending_count: row.0,
        running_count: row.1,
        failed_count_24h: row.2,
        oldest_pending_age_secs: row.3.map(|secs| secs.max(0.0) as i64),
    })
}

/// Collect live continuous-baseline health metrics on a `nano/spool` deployment
/// using dynamic endpoint discovery from PostgreSQL + environment fallback.
pub async fn collect(pool: &PgPool) -> BaselineHealthSnapshot {
    let client = match SpoolBaselineClient::from_pool_with_timeout(pool, Duration::from_secs(3))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to construct SpoolBaselineClient for SIEM Health");
            None
        }
    };
    collect_with_client(pool, client.as_ref()).await
}

/// Collect live continuous-baseline health metrics with an explicit optional
/// [`SpoolBaselineClient`] (used by tests and callers with a pre-built client).
pub async fn collect_with_client(
    pool: &PgPool,
    client: Option<&SpoolBaselineClient>,
) -> BaselineHealthSnapshot {
    let spool_fut = async {
        match client {
            Some(c) => Some(c.get_ledger_status().await.map_err(|e| e.to_string())),
            None => None,
        }
    };
    let (spool_res, wanted_rev_res, triage_res) = tokio::join!(
        spool_fut,
        load_wanted_definitions_revision(pool),
        load_triage_queue_health(pool),
    );

    let wanted_revision = match wanted_rev_res {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to load wanted baseline definitions revision for SIEM Health");
            None
        }
    };
    let triage = match triage_res {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!(error = %e, "Failed to load baseline triage queue health for SIEM Health");
            BaselineTriageQueueHealth::default()
        }
    };

    build_snapshot(spool_res, wanted_revision, triage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::siem_health::types::DimensionDetails;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn empty_analysis() -> AnalysisResult {
        AnalysisResult {
            overall_score: 95,
            ingestion_score: 95,
            parsing_score: 95,
            enrichment_score: 95,
            detection_score: 95,
            alerting_score: 95,
            summary: String::new(),
            recommendations: Vec::new(),
            dimension_details: DimensionDetails {
                ingestion: String::new(),
                parsing: String::new(),
                enrichment: String::new(),
                detection: String::new(),
                alerting: String::new(),
            },
        }
    }

    fn healthy_spool_status() -> SpoolBaselineStatus {
        SpoolBaselineStatus {
            state: SpoolBaselineStatusState::Ok,
            ledger_enabled: true,
            checkpoint_age_secs: Some(120),
            bhr_run_count: 2,
            bhd_delta_count: 3,
            applied_definitions_revision: Some(5),
            quota_suppressed_total: Some(0),
            capacity_evictions_total: Some(0),
        }
    }

    #[test]
    fn healthy_baselines_report_healthy_with_zero_findings() {
        let snap = build_snapshot(
            Some(Ok(healthy_spool_status())),
            Some(5),
            BaselineTriageQueueHealth::default(),
        );
        assert_eq!(snap.status, BaselineHealthStatus::Healthy);
        assert_eq!(snap.status.as_str(), "healthy");
        assert!(recommendations(&snap).is_empty());
    }

    #[tokio::test]
    async fn older_spool_404_reports_unknown_never_healthy() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let client = SpoolBaselineClient::new(vec![server.uri()], None).unwrap();
        let spool_res = client.get_ledger_status().await.map_err(|e| e.to_string());
        let snap = build_snapshot(Some(spool_res), Some(3), BaselineTriageQueueHealth::default());

        assert_eq!(snap.status, BaselineHealthStatus::Unknown);
        assert_eq!(snap.status.as_str(), "unknown");
        assert!(!snap.spool_status_supported);
        assert!(snap.spool_reachable);
        let recs = recommendations(&snap);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, TITLE_STATUS_UNKNOWN);
    }

    #[test]
    fn check_1_checkpoint_age_and_bhd_fold_lag_emit_warning_and_critical() {
        let mut warn_st = healthy_spool_status();
        warn_st.checkpoint_age_secs = Some(CHECKPOINT_WARN_AGE_SECS + 60);
        let warn_snap = build_snapshot(
            Some(Ok(warn_st)),
            Some(5),
            BaselineTriageQueueHealth::default(),
        );
        assert_eq!(warn_snap.status, BaselineHealthStatus::Warning);
        let warn_recs = recommendations(&warn_snap);
        assert_eq!(warn_recs.len(), 1);
        assert_eq!(warn_recs[0].title, TITLE_CHECKPOINT_OR_FOLD_LAG);
        assert_eq!(warn_recs[0].priority, "medium");

        let mut crit_st = healthy_spool_status();
        crit_st.bhd_delta_count = BHD_BACKLOG_CRITICAL_COUNT;
        let crit_snap = build_snapshot(
            Some(Ok(crit_st)),
            Some(5),
            BaselineTriageQueueHealth::default(),
        );
        assert_eq!(crit_snap.status, BaselineHealthStatus::Critical);
        let crit_recs = recommendations(&crit_snap);
        assert_eq!(crit_recs.len(), 1);
        assert_eq!(crit_recs[0].title, TITLE_CHECKPOINT_OR_FOLD_LAG);
        assert_eq!(crit_recs[0].priority, "high");
    }

    #[test]
    fn check_2_definitions_revision_drift_emits_high_finding() {
        let mut st = healthy_spool_status();
        st.applied_definitions_revision = Some(4);
        let snap = build_snapshot(Some(Ok(st)), Some(7), BaselineTriageQueueHealth::default());
        assert_eq!(snap.status, BaselineHealthStatus::Critical);
        let recs = recommendations(&snap);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, TITLE_DEFINITIONS_DRIFT);
        assert_eq!(recs[0].priority, "high");
        assert!(recs[0].description.contains("revision 7"));
        assert!(recs[0].description.contains("revision 4"));
    }

    #[test]
    fn check_3_capacity_and_quota_drops_emit_finding() {
        let mut st = healthy_spool_status();
        st.quota_suppressed_total = Some(12);
        st.bhr_run_count = BHR_RUN_WARN_COUNT + 4;
        let snap = build_snapshot(Some(Ok(st)), Some(5), BaselineTriageQueueHealth::default());
        assert_eq!(snap.status, BaselineHealthStatus::Critical);
        let recs = recommendations(&snap);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, TITLE_CAPACITY_OR_QUOTA);
        assert_eq!(recs[0].priority, "high");
        assert!(recs[0].description.contains("12 deviation(s) suppressed"));
    }

    #[test]
    fn check_4_ai_triage_backlog_and_failures_emit_finding_and_dedup() {
        let snap = build_snapshot(
            Some(Ok(healthy_spool_status())),
            Some(5),
            BaselineTriageQueueHealth {
                pending_count: 14,
                running_count: 1,
                failed_count_24h: 6,
                oldest_pending_age_secs: Some(TRIAGE_BACKLOG_CRITICAL_AGE_SECS + 120),
            },
        );
        assert_eq!(snap.status, BaselineHealthStatus::Critical);
        let recs = recommendations(&snap);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, TITLE_TRIAGE_BACKLOG_OR_FAILURES);
        assert_eq!(recs[0].priority, "high");
        assert!(recs[0].description.contains("14 pending trip(s)"));
        assert!(recs[0].description.contains("6 failed triage trip(s)"));

        let mut analysis = empty_analysis();
        ensure_baseline_findings(&mut analysis, &snap);
        ensure_baseline_findings(&mut analysis, &snap);
        assert_eq!(analysis.recommendations.len(), 1);
    }
}
