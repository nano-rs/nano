// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stateless `nano-ocsf` backend integration for `nanosiem-search` (NAN-5991).
//!
//! Opt-in via `NANO_OCSF_DATA_DIR`. When unset, `nanosiem-search` executes 100%
//! unchanged against ClickHouse.

pub mod prevalence_cutover;
pub(crate) mod prevalence_extract;
pub(crate) mod scoped_prevalence;
pub mod cold_tier;
pub mod adapter;
pub mod backend;
pub mod cutover;
pub mod detections;
pub use nanosiem_rules::detection::finding_breaker;
pub(crate) mod duckdb_join;
pub mod duckdb_pushdown;
pub mod lanes;
pub mod pipes;
pub mod fields;
pub mod workload_monitor;

pub use adapter::{expand_source_type_alias_positive, DEVIATION_CLASS_UID};
pub use backend::{
    CancelTokenDropGuard, NanoMetadataSnapshot, NanoOcsfBackend, NanoOcsfHealthSummary,
    NanoSegmentMetaSummary, SearchServiceDeviationsExt,
};
pub use lanes::{
    LaneHeadroomSnapshot, LaneStatusSnapshot, QueryLane, QueryLaneConfig, QueryLaneController,
    QueryLanePermit, ResolvedHttpLanes,
};
pub use workload_monitor::{
    OrphanSweepReport, PreflightCostConfig, PreflightCostEstimate, PressureState,
    ScratchLeaseGuard, ScratchQuotaError, ScratchQuotaManager, SearchProgressSnapshot,
    SearchProgressTracker, VelocityElevationConfig, WorkloadMonitor, WorkloadSnapshot,
};
pub use cold_tier::NanoColdTierStats;
pub use cutover::{SourceTelemetrySummary, TelemetryOverview};
pub use detections::{
    classify_scheduled_rule_weight, DetectionTickReport, LateArrivalBackcheckConfig,
    NanoDetectionAlert, NanoOcsfDetectionRunner, NanoOcsfRuleSpec, RuleEvalError,
    ScheduledRuleWeight,
};
pub use pipes::{CoreLookupServiceProvider, InMemoryLookupProvider, LookupTableProvider};

pub mod agentlane;
pub mod otel_cutover;
pub mod risk_aggregate;
pub mod risk_audit;
pub mod signals;
pub mod stragglers;
#[cfg(test)]
mod tenant_findings_tests;

pub use signals::{
    build_tier0_rule_specs, classify_npl_tier, compute_signal_dedup_hash,
    is_tier0_realtime_eligible, list_nano_ioc_feed_names, rule_uuid_to_tier0_id,
    tier0_rules_fingerprint, DetectionTier, NanoSignalDrainReport, NanoSignalEvaluator,
    NanoSignalOutcome, NanoSignalPlan, NanoSignalProcessor, NanoSignalProcessorConfig,
    NanoTier1BatchReport,
};

pub use agentlane::{
    AgentLaneError, AgentLaneExecutor, AgentLaneLiveSchema, AgentLaneNplRequest,
    AgentLaneNplResponse, AgentLaneQuota, AgentLaneQuotaTier, AgentLaneSqlRequest,
    AgentLaneSqlResponse,
};

#[cfg(test)]
mod exact_term_tests;
