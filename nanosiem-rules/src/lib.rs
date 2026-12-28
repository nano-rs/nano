// SPDX-License-Identifier: AGPL-3.0-or-later

//! nano's rule and detection engine (NAN-6142).
//!
//! This crate sits directly above `nanosiem-core`. Rule and alert models, their
//! repositories, and [`nanosiem_core::detection::DetectionError`] stay in core
//! because search, SIEM Health, hunts and cases read them too; rule behavior
//! lives here.
//!
//! It must not depend on `nanosiem-cases`, `nanosiem-search`, `nanosiem-api`,
//! `nanosiem-api-lib`, `nanosiem-enterprise` or `nano-spool`. Work that belongs
//! to a higher layer, such as case grouping, is reached through the hooks in
//! [`nanosiem_core::extensions`].

pub mod detection;
pub mod detection_code_target;
pub mod risk;
pub mod rule_repository;
pub mod tuning;

pub use detection::{
    calculate_next_run_phased, DailyMatchCount, DetectionService, DistributedDetectionScheduler,
    FindingRateBreaker, FindingRateBreakerConfig, HistoricalAnalysisResult, MaterializedViewError,
    MaterializedViewGenerator, NanoDetectionAlert, NanoSignalDrainReport,
    NanoSignalEndpointTransport, NanoSignalEngine, NanoSignalEvaluator, NanoSignalOutcome,
    NanoSignalPlan, NanoSignalProcessorConfig, NanoTier1BatchReport, PendingTier0Gap, RiskResult,
    RuleTestAdmission, RuleTestAdmissionError, RuleTestPermit, ScoreCalculator, SignalProcessor,
    SignalProcessorConfig, SuppressedRuleFindings, Tier0SignalRecord, TimeBucket,
};
pub use rule_repository::{
    CoverageAnalysis, CoverageAnalyzer, CoverageFilter, CoverageResult, FolderInfo,
    ImportOutcome, ImportPreview, ImportRequest, ImportType, NewRuleRepository, RepositoryRule,
    RepositoryRuleFilter, RepositoryRulesRepository, RuleImport, RuleImportsRepository,
    RuleRepository, RuleRepositoryError, RuleRepositoryRepository, RuleRepositoryService,
    RuleRepositoryServiceConfig, SyncResult, SyncStatus, UpdateRuleRepository, UpdatedRule,
};
pub use tuning::{
    AlertPattern, Baseline, ComparisonMetrics, Notification, NotificationType, PatternChange,
    RuleMetrics, RuleVersion, SafetyCheck, SafetyValidation, StagingDeployment, TestResults,
    ThresholdBreach, TuningLogEntry, TuningProposal, TuningStatus, VersionChangeReason,
};
