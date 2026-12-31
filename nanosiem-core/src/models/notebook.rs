// SPDX-License-Identifier: AGPL-3.0-or-later

//! Investigation Notebook models
//!
//! AI-powered shadow agent for tracking analyst investigations

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::typeid;

fn default_source() -> String {
    "analyst".to_string()
}

fn default_source_option() -> Option<String> {
    Some("analyst".to_string())
}

/// Notebook visibility options
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum NotebookVisibility {
    Private,
    Shared,
    Public,
}

impl Default for NotebookVisibility {
    fn default() -> Self {
        Self::Private
    }
}

/// Notebook status
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum NotebookStatus {
    Active,
    Paused,
    Closed,
    Merged,
}

impl Default for NotebookStatus {
    fn default() -> Self {
        Self::Active
    }
}

/// Entry types for notebook timeline
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum NotebookEntryType {
    ManualNote,
    SearchExecuted,
    SearchRefined,
    AlertViewed,
    AlertActioned,
    DetectionViewed,
    DetectionModified,
    AiSuggestion,
    AiSummary,
    // @ command entry types
    EntityReference,
    /// Per-entity behavioural baseline computed by the shadow investigator
    /// (NAN-1864) — what is normal for this user/host/ip, and what in the alert
    /// window is new to them. Admitted by migration 255.
    EntityBaseline,
    IocMarker,
    TimelineMarker,
    LinkedAlert,
    LinkedDetection,
    AiQuery,
    PivotSuggestions,
    UserMention,
    CaseEvent,
    // AI chat types (NAN-48: conversational AI in notebooks)
    AiChatMessage,
    AiChatResponse,
    AiSearchResult,
    /// Server-generated chronological investigation timeline (enterprise migration 9000187).
    InvestigationTimeline,
}

/// Share permission levels
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
#[serde(rename_all = "lowercase")]
pub enum SharePermission {
    View,
    Edit,
}

impl Default for SharePermission {
    fn default() -> Self {
        Self::View
    }
}

/// Reference types for linking notebooks to other entities
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, sqlx::Type, utoipa::ToSchema,
)]
#[sqlx(type_name = "text", rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
pub enum ReferenceType {
    Alert,
    Detection,
    SavedSearch,
    Case,
}

/// An investigation notebook
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct Notebook {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub title: String,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub owner_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::case::opt")]
    #[schema(value_type = Option<String>)]
    pub case_id: Option<Uuid>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "typeid::notebook::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub merged_into_id: Option<Uuid>,
    pub visibility: String,
    pub status: String,
    pub summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

/// Notebook with owner name for display
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookWithOwner {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub title: String,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub owner_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::case::opt")]
    #[schema(value_type = Option<String>)]
    pub case_id: Option<Uuid>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "typeid::notebook::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub merged_into_id: Option<Uuid>,
    pub visibility: String,
    pub status: String,
    pub summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub owner_name: Option<String>,
}

/// Notebook with entry count and owner for list view
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookSummary {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub title: String,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub owner_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::case::opt")]
    #[schema(value_type = Option<String>)]
    pub case_id: Option<Uuid>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "typeid::notebook::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub merged_into_id: Option<Uuid>,
    pub visibility: String,
    pub status: String,
    pub summary: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
    pub owner_name: Option<String>,
    pub entry_count: i64,
}

/// Input for creating a new notebook
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewNotebook {
    pub title: String,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub owner_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::case::opt")]
    #[schema(value_type = Option<String>)]
    pub case_id: Option<Uuid>,
    #[serde(default)]
    pub visibility: NotebookVisibility,
}

/// Input for updating a notebook
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateNotebook {
    pub title: Option<String>,
    pub visibility: Option<NotebookVisibility>,
    pub status: Option<NotebookStatus>,
    pub summary: Option<String>,
}

/// A notebook entry (timeline item)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookEntry {
    #[serde(with = "typeid::notebook_entry")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub entry_type: String,
    pub content: serde_json::Value,
    pub source_url: Option<String>,
    /// NULL once the author is deleted: the entry stays in the notebook
    /// (NAN-5721, ON DELETE SET NULL). Render as "deleted user".
    #[serde(default, with = "typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "typeid::notebook::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub merged_from_notebook_id: Option<Uuid>,
    pub merged_from_notebook_title: Option<String>,
    pub original_created_at: Option<DateTime<Utc>>,
    /// Source of the entry: 'analyst' (default) or 'shadow_investigation'
    #[serde(default = "default_source")]
    pub source: String,
}

/// Notebook entry with creator name
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookEntryWithCreator {
    #[serde(with = "typeid::notebook_entry")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub entry_type: String,
    pub content: serde_json::Value,
    pub source_url: Option<String>,
    /// NULL once the author is deleted: the entry stays in the notebook
    /// (NAN-5721, ON DELETE SET NULL). Render as "deleted user".
    #[serde(default, with = "typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub creator_name: Option<String>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "typeid::notebook::opt"
    )]
    #[schema(value_type = Option<String>)]
    pub merged_from_notebook_id: Option<Uuid>,
    pub merged_from_notebook_title: Option<String>,
    pub original_created_at: Option<DateTime<Utc>>,
    /// Source of the entry: 'analyst' (default) or 'shadow_investigation'
    #[serde(default = "default_source_option")]
    pub source: Option<String>,
}

/// Input for creating a new notebook entry
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewNotebookEntry {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub entry_type: NotebookEntryType,
    pub content: serde_json::Value,
    pub source_url: Option<String>,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub created_by: Uuid,
    /// Optional custom timestamp for the entry (e.g., timeline markers)
    pub original_created_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// A notebook share record
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookShare {
    #[serde(with = "typeid::notebook_share")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::group::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_group_id: Option<Uuid>,
    pub permission: String,
    pub created_at: DateTime<Utc>,
}

/// Notebook share with names for display
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookShareWithNames {
    #[serde(with = "typeid::notebook_share")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::group::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_group_id: Option<Uuid>,
    pub permission: String,
    pub created_at: DateTime<Utc>,
    pub user_name: Option<String>,
    pub group_name: Option<String>,
}

/// Input for creating a notebook share
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewNotebookShare {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::user::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::group::opt")]
    #[schema(value_type = Option<String>)]
    pub shared_with_group_id: Option<Uuid>,
    #[serde(default)]
    pub permission: SharePermission,
}

/// A reference linking notebook to another entity
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookReference {
    #[serde(with = "typeid::notebook_ref")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub reference_type: String,
    pub reference_id: Uuid,
    pub reference_name: Option<String>,
    pub created_at: DateTime<Utc>,
}

/// Input for creating a notebook reference
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewNotebookReference {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub reference_type: ReferenceType,
    pub reference_id: Uuid,
    pub reference_name: Option<String>,
}

/// One event the shadow agent pins as evidence backing a finding/hypothesis.
/// Rendered as a row in the Evidence drawer, tied back to the notebook entry
/// whose content carried it.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct EvidenceEvent {
    pub timestamp: DateTime<Utc>,
    /// One of: critical, high, medium, low, informational, or a free-form level
    /// like error/warn/info that the UI maps to a visual severity.
    pub severity: String,
    /// Service or source name (e.g. "auth-api", "waf"). Shown inline.
    pub service: String,
    /// One-line event description / summary.
    pub message: String,
    /// Optional host / source IP, displayed adjacent to the service.
    pub host: Option<String>,
    /// Log sources the event came from, for the per-source filter on reads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub origin_source_types: Vec<String>,
}

// ============================================================================
// Notebook Tabs
// ============================================================================

/// A notebook tab (user's open notebook)
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookTab {
    #[serde(with = "typeid::notebook_tab")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub user_id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub is_pinned: bool,
    pub is_active: bool,
    pub tab_order: i32,
    pub last_accessed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Notebook tab with notebook details for display
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookTabWithDetails {
    #[serde(with = "typeid::notebook_tab")]
    #[schema(value_type = String)]
    pub id: Uuid,
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub user_id: Uuid,
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
    pub is_pinned: bool,
    pub is_active: bool,
    pub tab_order: i32,
    pub last_accessed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    // Notebook details
    pub notebook_title: String,
    pub notebook_status: String,
    pub entry_count: i64,
    #[serde(skip_serializing_if = "Option::is_none", with = "typeid::case::opt")]
    #[schema(value_type = Option<String>)]
    pub case_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_number: Option<i32>,
}

/// Input for opening a notebook as a tab
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OpenTabRequest {
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
}

/// Input for updating a notebook tab
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UpdateTabRequest {
    pub is_pinned: Option<bool>,
}

/// Input for reordering tabs
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ReorderTabsRequest {
    #[serde(default, with = "typeid::notebook::vec")]
    #[schema(value_type = Vec<String>)]
    pub tab_ids: Vec<Uuid>,
}

// ============================================================================
// Notebook Merge & Link Types
// ============================================================================

/// Request to merge multiple notebooks into a target notebook
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MergeNotebooksRequest {
    /// IDs of notebooks to merge into the target
    #[serde(default, with = "typeid::notebook::vec")]
    #[schema(value_type = Vec<String>)]
    pub source_notebook_ids: Vec<Uuid>,
}

/// Response from merge operation
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct MergeNotebooksResponse {
    /// Number of entries merged
    pub entries_merged: i64,
    /// IDs of source notebooks that were merged and archived
    #[serde(default, with = "typeid::notebook::vec")]
    #[schema(value_type = Vec<String>)]
    pub merged_notebook_ids: Vec<Uuid>,
}

/// Request to link a notebook to a case
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LinkNotebookRequest {
    /// ID of the notebook to link
    #[serde(with = "typeid::notebook")]
    #[schema(value_type = String)]
    pub notebook_id: Uuid,
}

// ============================================================================
// Notebook Sharing
// ============================================================================

/// Request to share a notebook (bulk visibility + group update)
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ShareNotebookRequest {
    /// Visibility: 'public', 'shared', or 'private'
    pub visibility: String,
    /// Group IDs to share with (required when visibility = 'shared')
    pub group_ids: Option<Vec<Uuid>>,
}

/// A group that a notebook is shared with
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookSharedGroup {
    #[serde(with = "typeid::group")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub name: String,
}

/// A user affected by a notebook sharing change
#[derive(Debug, Clone, Serialize, Deserialize, FromRow, utoipa::ToSchema)]
pub struct NotebookAffectedUser {
    #[serde(with = "typeid::user")]
    #[schema(value_type = String)]
    pub user_id: Uuid,
    pub user_name: String,
    pub user_email: String,
}

/// Result of sharing a notebook
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NotebookShareResult {
    pub notebook: NotebookSummary,
    /// Groups the notebook is shared with
    pub shared_groups: Vec<NotebookSharedGroup>,
    /// Users who lost access due to this change
    pub users_who_lost_access: Vec<NotebookAffectedUser>,
}

/// NAN-5023 / P1-5 / P1-R2-2 / NAN-6217: Redact `soar_enrichment` and
/// `shadow_gauntlet` notebook entries on EVERY notebook reader path
/// (`GET /api/notebooks/{id}/entries`, Notebook Chat, `ClosureDraftSnapshot`,
/// and Closure Summary) whenever the viewer holds a non-empty effective source
/// deny set and the entry's `source_types` provenance is missing/empty,
/// incomplete, or overlaps the viewer's denied sources (or
/// [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`]).
///
/// Also removes stored search rows the viewer could not have searched for
/// (NAN-6319, see [`hide_unreadable_rows`]).
pub fn redact_restricted_soar_entries(
    mut entries: Vec<NotebookEntryWithCreator>,
    denied: &std::collections::BTreeSet<String>,
) -> Vec<NotebookEntryWithCreator> {
    for entry in &mut entries {
        hide_unreadable_rows(&mut entry.content, denied);
    }
    if denied.is_empty() {
        return entries;
    }
    for entry in &mut entries {
        if entry.entry_type != "ai_suggestion" {
            continue;
        }
        let suggestion_type = entry
            .content
            .get("suggestion_type")
            .and_then(|v| v.as_str());
        let is_soar_enrichment = suggestion_type == Some("soar_enrichment");
        let is_shadow_gauntlet = suggestion_type == Some("shadow_gauntlet");
        if !is_soar_enrichment && !is_shadow_gauntlet {
            continue;
        }

        let top_sources: Vec<String> = entry
            .content
            .get("source_types")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut sources = top_sources.clone();
        let mut any_item_unprovenanced = false;
        if is_soar_enrichment {
            if let Some(items) = entry
                .content
                .get("soar_enrichments")
                .and_then(|v| v.as_array())
            {
                for item in items {
                    let item_sources: Vec<String> = item
                        .get("source_types")
                        .and_then(|v| v.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_str())
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    if top_sources.is_empty() && item_sources.is_empty() {
                        any_item_unprovenanced = true;
                    }
                    sources.extend(item_sources);
                }
            }
        }

        let restricted = sources.is_empty()
            || any_item_unprovenanced
            || sources.iter().any(|st| {
                st == "unknown"
                    || st == crate::auth::UNRESOLVED_SOURCE_SENTINEL
                    || denied.contains(st)
            });

        if restricted {
            if is_shadow_gauntlet {
                let gauntlet_passed = entry
                    .content
                    .get("gauntlet_passed")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                entry.content = serde_json::json!({
                    "suggestion_type": "shadow_gauntlet",
                    "text": "Redacted: Shadow Judge gauntlet summary derived from a restricted log source.",
                    "gauntlet_passed": gauntlet_passed,
                    "untrusted_content": true,
                    "redacted": true,
                    "blocking_gaps": [],
                    "probes": [],
                    "requested_pivots": [],
                });
            } else {
                entry.content = serde_json::json!({
                    "suggestion_type": "soar_enrichment",
                    "text": "Redacted: SOAR enrichment derived from a restricted log source.",
                    "untrusted_content": true,
                    "redacted": true,
                    "soar_enrichments": [],
                });
            }
        }
    }
    entries
}

/// Content keys under which an entry stores event rows.
const ROW_KEYS: [&str; 4] = ["results_preview", "sample_results", "sample_events", "evidence_events"];

/// Content key: the log sources that were hidden from the search which produced
/// the entry's rows, as digests. Server-written, and removed on every read
/// because the reader may not know these sources; a server from before this key
/// does show it, so it carries no names.
const SEARCHED_WITHOUT: &str = "searched_without";

fn source_digest(source: &str) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(source.trim().to_ascii_lowercase().as_bytes());
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

fn source_digests(sources: &std::collections::BTreeSet<String>) -> std::collections::BTreeSet<String> {
    sources.iter().map(|s| source_digest(s)).collect()
}

/// Record that the rows in `content` came from a search which could not read
/// `denied`. A viewer with no further restriction may then see them all, also
/// rows that do not name their log source (`stats` output).
pub fn with_search_scope(
    mut content: serde_json::Value,
    denied: &std::collections::BTreeSet<String>,
) -> serde_json::Value {
    if let Some(map) = content.as_object_mut() {
        map.remove(SEARCHED_WITHOUT);
        if !denied.is_empty() && ROW_KEYS.iter().any(|k| map.contains_key(*k)) {
            map.insert(SEARCHED_WITHOUT.into(), serde_json::json!(source_digests(denied)));
        }
    }
    content
}

/// Drop the stored search rows a viewer with `denied` sources may not read: a
/// row stays when the search already ran without all of `denied`, or when the
/// row names its log source and that source is allowed. Rows of older entries
/// that do not name one are dropped.
fn hide_unreadable_rows(
    content: &mut serde_json::Value,
    denied: &std::collections::BTreeSet<String>,
) {
    let Some(map) = content.as_object_mut() else {
        return;
    };
    let searched_without: std::collections::BTreeSet<String> = map
        .remove(SEARCHED_WITHOUT)
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if source_digests(denied).is_subset(&searched_without) {
        return;
    }
    let mut hidden = false;
    let mut shown = 0;
    for key in ROW_KEYS {
        let Some(value) = map.get_mut(key).filter(|v| !v.is_null()) else {
            continue;
        };
        match value.as_array_mut() {
            Some(rows) => {
                let before = rows.len();
                rows.retain(|row| row_is_readable(row, denied));
                hidden |= rows.len() < before;
                shown = shown.max(rows.len());
            }
            None => {
                *value = serde_json::json!([]);
                hidden = true;
            }
        }
    }
    if hidden {
        // The stored count includes the hidden rows.
        if map.contains_key("result_count") {
            map.insert("result_count".into(), serde_json::json!(shown));
        }
        map.insert("rows_hidden".into(), serde_json::json!(true));
    }
}

/// `row` names at least one log source, and every one it names is allowed.
fn row_is_readable(
    row: &serde_json::Value,
    denied: &std::collections::BTreeSet<String>,
) -> bool {
    let base = |s: &str| s.strip_suffix("_ocsf").unwrap_or(s).to_string();
    let denied: std::collections::BTreeSet<String> =
        denied.iter().map(|d| base(&d.trim().to_ascii_lowercase())).collect();
    row_source_types(row).is_some_and(|sources| {
        sources.iter().all(|source| {
            source != "unknown"
                && source != crate::auth::UNRESOLVED_SOURCE_SENTINEL
                && !denied.contains(&base(source))
        })
    })
}

/// Every log source an event row says it comes from, lowercased. `None` when it
/// names none, or in a form that cannot be read. A detection finding is made
/// from other events: its own source type says nothing, so it counts only with
/// the sources of those events.
pub fn row_source_types(row: &serde_json::Value) -> Option<Vec<String>> {
    let (mut own, mut origins) = (Vec::new(), Vec::new());
    for path in [&["metadata", "log_source"][..], &["source_type"], &["origin_source_type"]] {
        collect_sources(row, path, &mut own)?;
    }
    for path in [
        &["origin_source_types"][..],
        &["origin_source_types_csv"],
        &["unmapped", "origin_source_types"],
        &["unmapped", "origin_source_types_csv"],
        &["unmapped_tail", "origin_source_types"],
        &["unmapped_tail", "origin_source_types_csv"],
        &["finding_info", "data_sources"],
    ] {
        collect_sources(row, path, &mut origins)?;
    }
    let finding = own.iter().any(|s| {
        matches!(s.as_str(), "detection_finding" | "detection_finding_ocsf" | "detection_findings" | "signals")
    }) || row.get("class_uid").is_some_and(|c| c.as_i64() == Some(2004) || c.as_str() == Some("2004"));
    if finding && origins.is_empty() {
        return None;
    }
    own.append(&mut origins);
    own.sort();
    own.dedup();
    (!own.is_empty()).then_some(own)
}

/// Adds the sources stored at `path`, written as one dotted key, as a nested
/// object, or as an object in a JSON string. `None` when a value is there but
/// is not a name, a list of names, or a comma-separated list.
fn collect_sources(row: &serde_json::Value, path: &[&str], out: &mut Vec<String>) -> Option<()> {
    use serde_json::Value;
    fn add(value: &Value, out: &mut Vec<String>) -> Option<()> {
        match value {
            Value::Null => Some(()),
            Value::Array(items) => items.iter().try_for_each(|item| match item {
                Value::String(s) if !s.trim().is_empty() => {
                    out.push(s.trim().to_ascii_lowercase());
                    Some(())
                }
                _ => None,
            }),
            Value::String(s) if s.trim_start().starts_with('[') => {
                add(&serde_json::from_str::<Value>(s).ok().filter(Value::is_array)?, out)
            }
            Value::String(s) => {
                out.extend(s.split(',').map(|p| p.trim().to_ascii_lowercase()).filter(|p| !p.is_empty()));
                Some(())
            }
            _ => None,
        }
    }
    if let Some(value) = row.get(path.join(".")) {
        add(value, out)?;
    }
    if let [parent, child] = path {
        match row.get(parent) {
            Some(Value::String(s)) if s.trim_start().starts_with('{') => {
                if let Some(value) = serde_json::from_str::<Value>(s).ok()?.get(child) {
                    add(value, out)?;
                }
            }
            Some(object) => {
                if let Some(value) = object.get(child) {
                    add(value, out)?;
                }
            }
            None => {}
        }
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn stored_search_rows_of_denied_sources_are_hidden() {
        let deny = BTreeSet::from(["hr_payroll".to_string()]);
        for key in ROW_KEYS {
            for entry_type in ["search_executed", "ai_search_result", "manual_note"] {
                let mut e = entry(serde_json::json!({
                    "query": "salary",
                    "result_count": 41,
                    key: [
                        {"metadata.log_source": "HR_Payroll", "message": "secret-1"},
                        {"metadata": {"log_source": "hr_payroll"}, "message": "secret-2"},
                        {"source_type": "okta", "metadata.log_source": "hr_payroll", "message": "secret-3"},
                        {"message": "secret-4"},
                        {"source_type": "unknown", "message": "secret-5"},
                        {"source_type": ["okta", "hr_payroll"], "message": "secret-6"},
                        {"metadata.log_source": "okta", "message": "fine"},
                    ],
                }));
                e.entry_type = entry_type.to_string();
                let out = redact_restricted_soar_entries(vec![e.clone()], &deny);
                let text = out[0].content.to_string();
                assert!(!text.contains("secret"), "{text}");
                assert_eq!(out[0].content[key].as_array().unwrap().len(), 1);
                assert_eq!(out[0].content["result_count"], 1);
                assert_eq!(out[0].content["rows_hidden"], true);
                let all = redact_restricted_soar_entries(vec![e.clone()], &BTreeSet::new());
                assert_eq!(all[0].content, e.content);
            }
        }
    }

    #[test]
    fn rows_of_an_equally_restricted_search_stay_and_its_scope_never_leaves() {
        let deny = BTreeSet::from(["hr_payroll".to_string()]);
        let wider = BTreeSet::from(["hr_payroll".to_string(), "legal".to_string()]);
        let rows = serde_json::json!({"sample_results": [{"count": 3}], "searched_without": ["legal"]});
        let stored = entry(with_search_scope(rows, &deny));
        let text = stored.content.to_string();
        assert!(text.contains("searched_without") && !text.contains("hr_payroll"), "{text}");
        for (viewer, shown) in [(&deny, 1), (&wider, 0), (&BTreeSet::new(), 1)] {
            let out = redact_restricted_soar_entries(vec![stored.clone()], viewer);
            assert_eq!(out[0].content["sample_results"].as_array().unwrap().len(), shown);
            assert!(out[0].content.get("searched_without").is_none());
        }
        // A client cannot claim a scope for its own rows.
        let forged = with_search_scope(
            serde_json::json!({"results_preview": [{}], "searched_without": ["hr_payroll"]}),
            &BTreeSet::new(),
        );
        assert!(forged.get("searched_without").is_none());
    }

    #[test]
    fn a_finding_is_readable_only_with_the_sources_it_was_made_from() {
        let deny = BTreeSet::from(["hr_payroll".to_string()]);
        let hidden = [
            serde_json::json!({"source_type": "detection_finding", "message": "x"}),
            serde_json::json!({"source_type": "signals", "message": "x"}),
            serde_json::json!({"class_uid": 2004, "metadata.log_source": "okta"}),
            serde_json::json!({"class_uid": "2004", "source_type": "okta"}),
            serde_json::json!({"source_type": "detection_finding", "origin_source_types": ["okta", "HR_Payroll"]}),
            serde_json::json!({"source_type": "detection_finding", "unmapped.origin_source_types": "[\"hr_payroll\"]"}),
            serde_json::json!({"source_type": "detection_finding", "unmapped": {"origin_source_types": ["hr_payroll"]}}),
            serde_json::json!({"source_type": "detection_finding", "unmapped": "{\"origin_source_types_csv\":\"okta,hr_payroll\"}"}),
            serde_json::json!({"source_type": "detection_finding", "unmapped.origin_source_types_csv": "okta, hr_payroll"}),
            serde_json::json!({"source_type": "detection_finding", "finding_info.data_sources": ["hr_payroll_ocsf"]}),
            serde_json::json!({"source_type": "detection_finding", "finding_info": {"data_sources": ["hr_payroll"]}}),
            serde_json::json!({"source_type": "detection_finding", "origin_source_types": ["unknown"]}),
            serde_json::json!({"source_type": "detection_finding", "origin_source_types": [7, "okta"]}),
            serde_json::json!({"source_type": "detection_finding", "origin_source_types": []}),
            serde_json::json!({"source_type": "okta", "finding_info": {"data_sources": ["hr_payroll"]}}),
            serde_json::json!({"source_type": "okta", "unmapped": "{broken"}),
        ];
        let shown = [
            serde_json::json!({"source_type": "detection_finding", "origin_source_types": ["okta"]}),
            serde_json::json!({"class_uid": 2004, "finding_info.data_sources": "[\"okta\"]"}),
            serde_json::json!({"class_uid": 2004, "unmapped": {"origin_source_types_csv": "okta,syslog"}}),
            serde_json::json!({"source_type": "okta", "finding_info": {"title": "t"}, "unmapped": {"a": 1}}),
        ];
        for (rows, want) in [(&hidden[..], false), (&shown[..], true)] {
            for row in rows {
                assert_eq!(row_is_readable(row, &deny), want, "{row}");
            }
        }
    }

    #[test]
    fn stored_evidence_events_follow_the_reader() {
        let deny = BTreeSet::from(["hr_payroll".to_string()]);
        let mut summary = entry(serde_json::json!({"summary": "s", "evidence_events": [
            // From before the stamp: `service` is display text, not provenance.
            {"service": "okta", "message": "old-row"},
            {"service": "hr", "message": "secret", "origin_source_types": ["hr_payroll"]},
            {"service": "okta", "message": "fine", "origin_source_types": ["okta"]},
        ]}));
        summary.entry_type = "ai_summary".into();
        let out = redact_restricted_soar_entries(vec![summary.clone()], &deny);
        let text = out[0].content.to_string();
        assert!(text.contains("fine") && !text.contains("secret") && !text.contains("old-row"), "{text}");
        let all = redact_restricted_soar_entries(vec![summary.clone()], &BTreeSet::new());
        assert_eq!(all[0].content, summary.content);
    }

    fn entry(content: serde_json::Value) -> NotebookEntryWithCreator {
        NotebookEntryWithCreator {
            id: Uuid::new_v4(),
            notebook_id: Uuid::new_v4(),
            entry_type: "ai_suggestion".to_string(),
            content,
            source_url: None,
            created_by: None,
            created_at: Utc::now(),
            creator_name: None,
            source: Some("shadow_investigation".to_string()),
            original_created_at: None,
            merged_from_notebook_id: None,
            merged_from_notebook_title: None,
        }
    }

    #[test]
    fn redact_restricted_soar_entries_treats_unknown_as_restricted_for_scoped_viewers() {
        let deny = BTreeSet::from(["hr_payroll".to_string()]);
        let entries = vec![
            entry(serde_json::json!({
                "suggestion_type": "shadow_gauntlet",
                "text": "Unknown source gauntlet prose",
                "gauntlet_passed": false,
                "source_types": ["Unknown"],
            })),
            entry(serde_json::json!({
                "suggestion_type": "soar_enrichment",
                "text": "Item-level unknown SOAR prose",
                "source_types": ["windows_sysmon"],
                "soar_enrichments": [{"run_id": "r1", "source_types": ["unknown"]}],
            })),
            entry(serde_json::json!({
                "suggestion_type": "shadow_gauntlet",
                "text": "Allowed sysmon gauntlet prose",
                "gauntlet_passed": true,
                "source_types": ["windows_sysmon"],
            })),
        ];

        let out = redact_restricted_soar_entries(entries.clone(), &deny);
        assert_eq!(out[0].content["redacted"], serde_json::json!(true));
        assert_eq!(out[1].content["redacted"], serde_json::json!(true));
        assert_eq!(
            out[2].content["text"],
            serde_json::json!("Allowed sysmon gauntlet prose")
        );

        let unrestricted = redact_restricted_soar_entries(entries, &BTreeSet::new());
        assert_eq!(
            unrestricted[0].content["text"],
            serde_json::json!("Unknown source gauntlet prose")
        );
    }
}
