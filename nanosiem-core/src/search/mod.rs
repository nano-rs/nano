// SPDX-License-Identifier: AGPL-3.0-or-later

//! Search Engine for NanoSIEM
//!
//! This module provides:
//! - Search execution service for running piped queries
//! - Field statistics calculation
//! - UDM field querying across sources
//! - Support for both PostgreSQL and ClickHouse backends
//! - Query tracking for cancellation support
//! - Async job support for long-running queries

pub mod admission;
pub mod ai_command_policy;
pub mod background;
pub mod classification;
pub mod clickhouse_rejection;
pub mod companion_query_id;
mod config;
pub mod denied_source_audit;
pub mod display_sql;
pub mod external_executor;
mod evaluator;
/// NAN-5304: the real-time OCSF matched event applies the same empty-value
/// stripping the search executor applies to scheduled rows.
#[doc(hidden)]
pub use evaluator::helpers::strip_empty_values;
mod execution;
/// Shared with the generated-SQL tripwire (`nanosiem_query::query::generated_sql_tripwire`).
#[allow(unused_imports)]
pub(crate) use nanosiem_query::query_helpers::DISALLOWED_FUNCTIONS;
pub mod field_usage;
pub use nanosiem_query::query_helpers::field_utils;
/// Log a search failure at the level its cause deserves (NAN-5817): WARN for
/// a caller's query or request error, ERROR only for an internal failure (see
/// [`SearchError::is_internal`]). A macro so the event keeps the call site's
/// module as its target. Extra fields go before the message, as in `tracing`.
macro_rules! log_search_failure {
    ($err:expr, $($arg:tt)+) => {{
        let err: &$crate::search::SearchError = &$err;
        if err.is_internal() {
            ::tracing::error!(error = %err, $($arg)+);
        } else {
            ::tracing::warn!(error = %err, $($arg)+);
        }
    }};
}
pub(crate) use log_search_failure;

pub mod jobs;
pub mod count_companion;
pub mod partial_run;
mod processing;
pub mod query_processing;
mod query_tracking;
pub mod request_actor;
#[cfg(test)]
mod request_timing_tests;
#[cfg(test)]
mod client_error_message_tests;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod log_capture;
#[cfg(test)]
mod clickhouse_rejection_tests;
pub use nanosiem_query::query_helpers::settled_reuse;
pub mod service;
pub mod streaming;
pub mod tenant_findings;
mod types;
pub mod view_memory;

pub use admission::{
    AdmissionConfig, AdmissionController, AdmissionError, AdmissionLane, AdmissionPermit,
    AdmissionStats, ClickHouseQuerySettings, QueryClass, QueryPriority,
};
pub use config::{SearchBackend, SearchConfig};
pub use external_executor::ExternalSearchExecutor;
// NAN-2001: `inject_audit_filter` retired — the audit gate is enforced by the
// ClickHouse `nanosiem_rawsql_noaudit` row policy, not by AST rewriting.
pub use execution::{validate_duckdb_sql_query, validate_sql_query};
/// NAN-5793: for generated SQL that goes to the driver outside the search
/// executor (it doubles `?` in literals, quoted identifiers and comments).
pub use execution::escape_question_marks_in_strings;
// NAN-1389: exposed for the lookup pre-check PG integration suite
pub use processing::validate_lookup_tables;
// NAN-4933: the Nano-side replay and lookup merge, exposed for the real-
// ClickHouse SQL vs post-processing parity suite (tests/npl_bc_ch.rs).
#[doc(hidden)]
pub use processing::{apply_post_prevalence_commands, merge_lookup_batch, post_processing};
pub use jobs::{
    AdminSearchJobSummary, AsyncSearchResponse, InMemoryJobStore, RedisJobStore, SearchJob,
    SearchJobProgress, SearchJobRegistry, SearchJobStatus, SearchJobStatusResponse, SearchJobStore,
    SearchJobSummary,
};
pub use query_tracking::QueryTracker;
pub use service::asset_dossier::{
    AssetActivityTimeline, AssetAuthSummary, AssetDnsSummary, AssetDossier, AssetFilesSummary,
    AssetIdentity, AssetLogSource, AssetNetworkSummary, AssetProcessesSummary, AuthRecent, DnsTop,
    FileRecent, NetworkDest, NetworkRareCountry, ProcessRare, ProcessTop,
};
pub use service::cloud_overview::{
    CloudOverview, CloudOverviewAccount, CloudOverviewAnomaly, CloudOverviewChange,
    CloudOverviewHeader, CloudOverviewOpenAlerts, CloudOverviewPrincipal,
    CloudOverviewProviderBreakdown, CloudOverviewServiceHealth, CloudOverviewTimeline,
    CloudOverviewTimelineLane, CloudOverviewTimelineMarker,
};
pub use service::cloud_dossier::{
    CloudDossier, CloudDossierActionRow, CloudDossierAssumeChain, CloudDossierAssumeHop,
    CloudDossierAuthPosture, CloudDossierErrorCode, CloudDossierErrorRate,
    CloudDossierFacetFilters, CloudDossierFacetItem, CloudDossierFacets, CloudDossierIdentity,
    CloudDossierIp, CloudDossierKeyAction, CloudDossierPosturePrincipal, CloudDossierRegion,
    CloudDossierResource, CloudDossierRisk, CloudDossierRiskFactor, CloudDossierStreamEvent,
    CloudDossierTimeline, CloudDossierTimelineLane, CloudDossierTimelineMarker,
    CloudDossierUserAgent,
};
pub use service::{
    host_matches_family, is_builtin_service_account, is_non_routable_asset_ip,
    is_placeholder_asset_value, touches_signals_dataset, touches_signals_dataset_parsed,
    user_matches_principal, RawSqlAuditAccess, SearchService,
};
// NAN-4943: prevalence pushdown predicate SQL, for the cross-path parity suite.
#[doc(hidden)]
pub use service::prevalence_where_sql;
pub use streaming::{is_query_streamable, SearchStreamEvent, StreamingChunk};
pub use types::{
    client_error_message, clickhouse_error_code, compute_truncated_from_warnings,
    parse_clickhouse_error, search_error_from_error,
    classify_clickhouse_failure, sql_gen_message_is_user_error, sql_gen_message_is_user_facing,
    AssetEventFilters, AssetFacets, AssetPagination, CloudEventFilters,
    CloudFacets, CloudUserActivity, CloudUserSessionSummary, DisplayType, EntityCrossReference,
    ErrorSuggestion, FieldInfo, FieldStatistics, FieldValueInfo, HistogramBucket,
    QueryWarningOutput, RawSqlRequest,
    RetroFeedCandidate, RetroHuntHit, RetroIndicatorSummary, RetroListRow, RetroPivotRow,
    RetroRequest, RetroResponse, RetroTopEntity, RetroVerdict, SearchError, SearchRequest,
    SearchResponse, TimeRangeInput, UdmFieldQueryRequest, UdmQueryOperator,
};
#[doc(hidden)]
pub use types::SearchExecutionLimits;
