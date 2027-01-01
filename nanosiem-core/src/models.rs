// SPDX-License-Identifier: AGPL-3.0-or-later

//! Database models for NanoSIEM

pub mod alert;
pub mod artifact;
pub mod case;
pub mod dashboard;
pub mod detection_rule;
pub mod incident;
pub mod log;
pub mod notebook;
pub mod notification;
pub mod queue;
pub mod retro_hunt;
pub mod saved_search;
pub mod shared_search;

pub use alert::{AcknowledgeAlert, Alert, AlertStatus, CloseAlert, Disposition, NewAlert};
pub use artifact::{Artifact, ArtifactSummary, NewArtifact, UpdateArtifact};
pub use case::{
    AddAlertToCase,
    AiRecommendation,
    AiSummaryResponse,
    AssignCase,
    Case,
    CaseAffectedUser,
    CaseAlert,
    CaseAlertDetail,
    // Workflow models (NAN-415)
    CaseCloseNote,
    CaseDisposition,
    CaseEntity,
    CaseEntityType,
    CaseEscalation,
    CaseFilter,
    CaseFullResponse,
    CaseGroupingRule,
    CaseHandoff,
    CasePendingState,
    // Linked-case lookup (NAN-422)
    LinkedCaseRef,
    CaseRelation,
    CaseRelationType,
    CaseResponseStats,
    CaseShareResult,
    CaseSort,
    CaseStats,
    CaseStatus,
    CaseSummary,
    CaseWallEntry,
    CaseWallEntryType,
    CaseWallEntryWithCreator,
    CaseWithDetails,
    CaseWithDetailsRow,
    CaseWorkflowEvent,
    ChangeCaseStatus,
    EntityTypeSummary,
    EscalateCase,
    GenerateAiSummaryRequest,
    GroupingType,
    NewCase,
    NewCaseCloseNote,
    NewCaseCloseNoteInline,
    NewCaseEntity,
    NewCaseEscalation,
    NewCaseGroupingRule,
    NewCaseHandoff,
    NewCaseRelation,
    NewCaseWallEntry,
    NewCaseWorkflowEvent,
    DuplicateCandidate,
    RelatedCaseSummary,
    SeverityRule,
    ShareCaseRequest,
    // Sharing types
    SharedGroup as CaseSharedGroup,
    // NAN-1095 — SLA sort target inputs
    SlaTargets,
    UpdateCase,
    UpdateCaseGroupingRule,
};
pub use dashboard::{
    Dashboard, DashboardAffectedUser, DashboardShareResult, DashboardSharedGroup,
    DashboardWithContext, DashboardWithOwner, NewDashboard, ShareDashboardRequest, UpdateDashboard,
};
pub use detection_rule::{
    canary_ocsf_warnings, validate_canary_events, AiTriageHints, AlertMode, CanaryEventFixture,
    DetectionMode, DetectionRule, DetectionRuleWithCaseGroups, NewDetectionRule,
    RiskValidationError, RuleMode, Severity, UpdateDetectionRule, UpdateRuleCasePermissionsRequest,
    MAX_CANARY_EVENTS_PER_RULE, MAX_CANARY_EVENTS_TOTAL_BYTES, MAX_CANARY_EVENT_BYTES,
};
pub use incident::{
    CreateIncidentRequest, Incident, IncidentSummary, IncidentWithCases, NewIncident,
};
pub use retro_hunt::{
    CreateRetroHuntRequest, RetroHuntConfig, RetroHuntRun, RetroHuntRuleView, RetroHuntState,
    UpdateRetroHuntConfigRequest, RetroHuntConfigValidationError, DEFAULT_RETRO_HUNT_CRON,
    DEFAULT_RETRO_HUNT_LOOKBACK_DAYS, DEFAULT_RETRO_HUNT_MAX_INDICATORS, MAX_RETRO_HUNT_LOOKBACK_DAYS,
    MAX_RETRO_HUNT_MAX_INDICATORS, VALID_RETRO_HUNT_ARTIFACT_TYPES,
};
pub use log::{Log, NewLog};
pub use notebook::{
    NewNotebook, NewNotebookEntry, NewNotebookReference, NewNotebookShare, Notebook, NotebookEntry,
    NotebookEntryType, NotebookEntryWithCreator, NotebookReference, NotebookShare,
    NotebookShareWithNames, NotebookStatus, NotebookSummary, NotebookVisibility, NotebookWithOwner,
    ReferenceType, SharePermission, UpdateNotebook,
};
pub use notification::{NewNotification, Notification, NotificationType, UnreadCountResponse};
pub use queue::{
    NewQueue, NewQueueRoutingRule, Queue, QueueKind, QueueRoutingPreviewRequest,
    QueueRoutingPreviewResponse, QueueRoutingRule, QueueRoutingRuleUpdate, QueueUpdate,
    QueueWithMembership, QueueWithMembershipRow,
};
pub use saved_search::{
    AffectedUser, NewSavedSearch, SavedSearch, SavedSearchWithContext, ShareResult,
    ShareSavedSearchRequest, SharedGroup, UpdateSavedSearch,
};
pub use shared_search::{NewSharedSearch, SharedSearch, SharedSearchResponse};
