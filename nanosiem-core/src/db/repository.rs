// SPDX-License-Identifier: AGPL-3.0-or-later

//! Database repository implementations

pub mod alerts;
pub mod artifacts;
// Case ACL SQL shared by playbooks, hunts and the `nanosiem-cases` crate, which
// owns the cases, notebooks and incidents repositories (NAN-6145). Enterprise
// only, like everything that uses it.
#[cfg(feature = "enterprise")]
pub mod case_visibility;
pub mod dashboards;
pub mod share_disclosure;
pub mod detection_rules;
pub mod feedback;
pub mod folder_settings;
pub mod notifications;
pub mod query_explanations;
pub mod rate_limit;
pub mod recent_activity;
pub mod retro_hunt;
pub mod saved_searches;
pub mod search_history;
pub mod shared_searches;
pub mod source_scope;

pub use alerts::{
    compute_event_hash, AlertInsert, AlertListFilter, AlertRepository, AlertRepositoryError, AlertSort,
};
pub use artifacts::{ArtifactRepository, ArtifactRepositoryError};
pub use dashboards::{DashboardRepository, DashboardRepositoryError};
pub use detection_rules::{DailyStat, DetectionRuleRepository};
pub use feedback::{
    CreateFeedbackRequest, Feedback, FeedbackError, FeedbackQuery, FeedbackRepository,
    FeedbackWithUser, UpdateFeedbackRequest,
};
pub use folder_settings::{FolderSetting, FolderSettingsError, FolderSettingsRepository};
pub use notifications::{NotificationError, NotificationRepository};
pub use retro_hunt::{RetroHuntRepository, RetroHuntRepositoryError};
pub use query_explanations::{
    NewQueryExplanation, QueryExplanation, QueryExplanationError, QueryExplanationRepository,
    ReasoningStepRow,
};
pub use rate_limit::{RateLimitRepository, RateLimitRepositoryError};
pub use recent_activity::{
    RecentActivityError, RecentActivityItem, RecentActivityRepository, RecentItemType,
};
pub use saved_searches::{SavedSearchPrincipal, SavedSearchRepository, SavedSearchRepositoryError};
pub use search_history::{
    NewSearchHistoryEntry, SearchHistoryEntry, SearchHistoryError, SearchHistoryRepository,
};
pub use shared_searches::{SharedSearchRepository, SharedSearchRepositoryError};
pub use source_scope::{
    RestrictedSourceType, SourceScopeError, SourceScopeRepository, SourceTypeGrant,
};
