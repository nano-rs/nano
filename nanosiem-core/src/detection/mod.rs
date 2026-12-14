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

pub mod detections_source;
pub mod distributed_scheduler;
pub mod error;
pub mod event_envelope;
pub(crate) mod finding_evidence;
pub mod findings;
pub mod health;
pub mod match_payload;
pub mod match_scope;
pub mod materialized_view;
pub mod query_enrichment;
pub mod risk;
pub mod rule_transfer;
#[cfg(test)]
mod rule_transfer_tests;
#[cfg(test)]
mod realtime_delete_live_tests;
pub mod schedule_lag;
pub mod scheduler;
pub mod service;
pub mod signal_processor;
#[cfg(test)]
mod signal_processor_match_record_tests;
pub mod test_admission;

pub use event_envelope::{
    normalize_match_event, normalize_match_events_for_query, normalize_match_events_with_entity_field,
    risk_entity_field_for_query,
};

pub use distributed_scheduler::{
    generate_node_id, DistributedDetectionScheduler, DistributedSchedulerConfig,
};
pub use error::DetectionError;
pub use findings::{FindingEvent, FindingLogError, FindingLogger, FindingType};
pub use materialized_view::{MaterializedViewError, MaterializedViewGenerator};
pub use risk::{RiskError, RiskModifier, RiskResult, ScoreCalculator};
pub use scheduler::{calculate_next_run_phased, validate_cron_expression};
pub use service::{
    resolve_alert_tenant_id, CaseStormBreaker, CaseStormBreakerConfig, DailyMatchCount,
    DetectionService, DetectionServiceConfig, HistoricalAnalysisResult,
    StormBreakerCaseGroupingHook, StormRollupContext, StormRollupStore,
    StormRollupVisibilityDecision, TimeBucket,
};
pub use signal_processor::{SignalProcessor, SignalProcessorConfig};
pub use test_admission::{RuleTestAdmission, RuleTestAdmissionError, RuleTestPermit};
