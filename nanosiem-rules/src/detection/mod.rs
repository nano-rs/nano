// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection Engine Module
//!
//! This module provides the detection engine functionality for NanoSIEM:
//! - Detection rule CRUD operations with query validation
//! - Scheduled rule execution
//! - Real-time rule evaluation
//! - Alert generation
//! - Historical analysis for false positive tuning
//! - Rule modes: live (bake-in) and alerting (production)
//! - Finding logging: detection matches and alerts logged as searchable events
//! - Risk-based alerting with weighted scoring
//! - Cumulative risk detection for meta-detections
//! - Prevalence-based detection conditions

pub mod distributed_scheduler;
pub mod finding_breaker;
pub(crate) mod finding_evidence;
pub mod findings;
pub mod match_payload;
pub mod match_scope;
pub mod materialized_view;
pub mod nano_signals;
pub mod risk;
pub mod rule_transfer;
#[cfg(test)]
mod ocsf_conformance_tests;
#[cfg(test)]
mod rule_transfer_tests;
#[cfg(test)]
mod realtime_delete_live_tests;
#[cfg(test)]
pub(crate) mod scratch_db;
pub mod schedule_lag;
pub mod scheduler;
pub mod service;
pub mod signal_processor;
#[cfg(test)]
mod signal_processor_match_record_tests;
pub mod test_admission;

// Contracts that live in core because layers below this crate read them too.
pub use nanosiem_core::detection::{
    detections_source, error, event_envelope, health, normalize_match_event,
    normalize_match_events_for_query, normalize_match_events_with_entity_field, query_enrichment,
    risk_entity_field_for_query, scheduler_config, DetectionError,
};

pub use distributed_scheduler::{
    generate_node_id, DistributedDetectionScheduler, DistributedSchedulerConfig,
};
pub use finding_breaker::{
    build_rate_cap_summary_finding, FindingRateBreaker, FindingRateBreakerConfig,
    SuppressedRuleFindings, DEFAULT_MAX_FINDINGS_PER_RULE_PER_HOUR,
    DEFAULT_MAX_FINDINGS_PER_RULE_PER_RUN, FINDING_RATE_CAP_MARKER, FINDING_RATE_CAP_TYPE,
    MAX_BREAKER_RULES, MAX_FINDINGS_PER_RULE_PER_HOUR_ENV, MAX_FINDINGS_PER_RULE_PER_RUN_ENV,
};
pub use findings::{FindingEvent, FindingLogError, FindingLogger, FindingType};
pub use nano_signals::{
    NanoDetectionAlert, NanoSignalDrainReport, NanoSignalEndpointTransport, NanoSignalEngine,
    NanoSignalEvaluator, NanoSignalOutcome, NanoSignalPlan, NanoSignalProcessorConfig,
    NanoTier1BatchReport, PendingTier0Gap, Tier0SignalRecord,
};
pub use materialized_view::{MaterializedViewError, MaterializedViewGenerator};
pub use risk::{RiskError, RiskModifier, RiskResult, ScoreCalculator};
pub use scheduler::{calculate_next_run_phased, validate_cron_expression};
pub use service::{
    prevalence_backtest_warning_for_ast, prevalence_backtest_warning_for_query,
    resolve_alert_tenant_id, CaseStormBreaker, CaseStormBreakerConfig, DailyMatchCount,
    DetectionService, DetectionServiceConfig, HistoricalAnalysisResult,
    StormBreakerCaseGroupingHook, StormRollupContext, StormRollupStore,
    StormRollupVisibilityDecision, TimeBucket, PREVALENCE_BACKTEST_WARNING_CLICKHOUSE,
    PREVALENCE_BACKTEST_WARNING_NANO_SPOOL,
};
pub use signal_processor::{SignalProcessor, SignalProcessorConfig};
pub use test_admission::{RuleTestAdmission, RuleTestAdmissionError, RuleTestPermit};
