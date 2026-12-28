// SPDX-License-Identifier: AGPL-3.0-or-later

//! Contract for persisting a case-storm roll-up (NAN-6099, NAN-6145).
//!
//! The storm breaker in the detection engine decides WHEN an overflow alert
//! rolls up. A [`StormRollupStore`] decides WHERE it goes. The enterprise cases
//! crate provides the PostgreSQL store; open core has none. The types sit here,
//! below both, so neither side depends on the other.

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::extensions::{AlertCasePermissions, AlertGrouped, ExtensionError};
use crate::models::Alert;
use crate::text_bounds::single_line;

/// Canonical single-line title for a storm roll-up case.
pub fn storm_rollup_case_title(rule_name: &str) -> String {
    let clean = single_line(rule_name);
    let name = if clean.is_empty() {
        "Detection Rule"
    } else {
        clean.as_str()
    };
    format!("[Alert Storm] {name} — auto-throttled")
}

/// Informative description persisted on the storm roll-up case, recording the rolled-up count.
pub fn storm_rollup_case_description(
    rule_name: &str,
    rule_id: Uuid,
    rolled_up_count: u64,
    window_started_at: DateTime<Utc>,
    max_new_cases_per_window: usize,
    window_secs: u64,
) -> String {
    let clean = single_line(rule_name);
    format!(
        "Auto-throttled alert storm roll-up for rule '{}' ({}). \
         Exceeded {} new cases within a rolling {}s window starting at {}. \
         Suppressed/rolled-up overflow alerts in this storm case: {}.",
        clean,
        rule_id,
        max_new_cases_per_window,
        window_secs,
        window_started_at.to_rfc3339(),
        rolled_up_count
    )
}

/// Collect all normalized (trimmed + lowercased) `source_type` values carried by
/// an alert, merging both `alert.source_types` and `distinct_source_types(&alert.matched_events)`.
pub fn collect_alert_source_types(alert: &Alert) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for st in &alert.source_types {
        let norm = st.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.insert(norm);
        }
    }
    for st in crate::db::repository::alerts::distinct_source_types(&alert.matched_events) {
        let norm = st.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.insert(norm);
        }
    }
    out
}

/// Policy for retaining an individual principal (`assigned_to` / `created_by`)
/// already present on a storm roll-up case when an overflow alert joins it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StormRollupPrincipalPolicy<'a> {
    /// Public, unrestricted alert: any individual principal may view it.
    Any,
    /// Group-restricted, unrestricted alert: only members of at least one of
    /// these groups may view it.
    GroupMembers(&'a [Uuid]),
    /// Private rule, restricted/unattributed/unresolved source, stale/unavailable
    /// registry, empty group list, or unrecognized non-public visibility:
    /// fail closed — no individual principal is assumed authorized.
    None,
}

/// Visibility clamping verdict for a storm roll-up case creation or attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StormRollupVisibilityDecision {
    /// Visibility to assign if creating a brand-new storm roll-up case.
    pub visibility: Option<String>,
    /// Shared group IDs if creating a `"group"`-visibility roll-up case.
    pub group_ids: Option<Vec<Uuid>>,
    /// True when the alert has empty provenance, contains `"audit"` or
    /// [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`], matches a source in the
    /// restricted-source registry, or a fresh registry lookup failed closed.
    pub has_restricted_source: bool,
    /// True when the firing rule explicitly configured `case_visibility = "private"`.
    pub rule_is_private: bool,
    /// True when the firing rule explicitly configured a non-public visibility (`"private"` or `"group"`).
    pub rule_is_non_public: bool,
}

impl StormRollupVisibilityDecision {
    /// Whether an existing roll-up case must be narrowed to `"private"` before
    /// this overflow alert may join it.
    ///
    /// A rule's groups can change while its storm window is open, and the storm
    /// grouping key carries no group. So a group-restricted alert may only join
    /// a `"group"` case when EVERY group on that case is also authorized for the
    /// alert, the same rule regular grouping applies. Anything else, including an
    /// alert whose groups are missing, fails closed to `"private"`.
    ///
    /// The caller must hold the case row lock and pass the groups it read under
    /// that lock, or a concurrent share can invalidate the answer.
    pub fn should_clamp_existing_to_private(
        &self,
        existing_visibility: &str,
        existing_group_ids: &[Uuid],
    ) -> bool {
        let existing = existing_visibility.trim();
        if existing.eq_ignore_ascii_case("private") {
            return false;
        }
        if self.has_restricted_source || self.rule_is_private {
            return true;
        }
        if !self.rule_is_non_public {
            return false;
        }
        let incoming_is_group = self
            .visibility
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("group"));
        if !incoming_is_group || !existing.eq_ignore_ascii_case("group") {
            return true;
        }
        let incoming = self.group_ids.as_deref().unwrap_or_default();
        !existing_group_ids.iter().all(|id| incoming.contains(id))
    }

    /// Who among an existing case's individual principals (`assigned_to` or
    /// `created_by`) is authorized for this incoming overflow alert.
    ///
    /// The canonical case ACL grants access independently to `assigned_to` and
    /// `created_by` even on a `"private"` case with no `case_groups`, so storm
    /// attachment MUST validate (or clear) those principals in the same
    /// transaction as group clamping.
    pub fn individual_principal_policy(&self) -> StormRollupPrincipalPolicy<'_> {
        if self.has_restricted_source || self.rule_is_private {
            return StormRollupPrincipalPolicy::None;
        }
        if !self.rule_is_non_public {
            return StormRollupPrincipalPolicy::Any;
        }
        let incoming_is_group = self
            .visibility
            .as_deref()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("group"));
        if !incoming_is_group {
            return StormRollupPrincipalPolicy::None;
        }
        match self.group_ids.as_deref() {
            Some(groups) if !groups.is_empty() => StormRollupPrincipalPolicy::GroupMembers(groups),
            _ => StormRollupPrincipalPolicy::None,
        }
    }
}

/// Pure, unconditionally fail-closed visibility evaluation for storm roll-up cases.
///
/// - **Empty provenance** (`alert_sources.is_empty()`) fails CLOSED to `"private"`
///   (`has_restricted_source = true`). Every storm overflow alert originates from a
///   detection rule (`alert.rule_id.is_some()`), whose alerts carry resolved
///   `source_types` or [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`]; missing
///   provenance cannot be proven unrestricted, so it never creates or preserves a
///   public/group roll-up.
/// - Any alert source matching `"audit"`, [`crate::auth::UNRESOLVED_SOURCE_SENTINEL`],
///   or an entry in `restricted_snapshot` forces `"private"` (and clears `group_ids`).
/// - **Stale or unavailable registry**: `restricted_snapshot == Err(())` (including
///   when a PG refresh fails with only a stale cached snapshot, via
///   [`SourceScopeResolver::restricted_snapshot_fresh`](crate::auth::source_scope_resolver::SourceScopeResolver::restricted_snapshot_fresh))
///   fails CLOSED to `"private"`, preventing a newly restricted source absent from a
///   stale cache from escaping the clamp.
/// - Rule-level `"private"` visibility is always preserved (never widened).
pub fn evaluate_storm_rollup_visibility(
    alert_sources: &BTreeSet<String>,
    case_permissions: Option<&AlertCasePermissions>,
    restricted_snapshot: Result<&BTreeSet<String>, ()>,
) -> StormRollupVisibilityDecision {
    let has_restricted_source = if alert_sources.is_empty() {
        true
    } else if alert_sources.contains("audit")
        || alert_sources.contains(crate::auth::UNRESOLVED_SOURCE_SENTINEL)
    {
        true
    } else {
        match restricted_snapshot {
            Ok(restricted) => alert_sources
                .iter()
                .any(|st| restricted.contains(st)),
            Err(()) => true,
        }
    };

    let rule_vis = case_permissions
        .map(|p| p.visibility.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());
    let rule_is_private = rule_vis.as_deref() == Some("private");
    let rule_is_non_public = rule_vis.as_deref().is_some_and(|v| v != "public");

    let (visibility, group_ids) = if has_restricted_source || rule_is_private {
        (Some("private".to_string()), None)
    } else if let Some(perms) = case_permissions {
        (Some(perms.visibility.clone()), perms.group_ids.clone())
    } else {
        (None, None)
    };

    StormRollupVisibilityDecision {
        visibility,
        group_ids,
        has_restricted_source,
        rule_is_private,
        rule_is_non_public,
    }
}

/// Parameters passed to a [`StormRollupStore`] when an overflow alert routes to
/// the single deterministic storm roll-up case for `(tenant, rule_id, window)`.
#[derive(Debug, Clone)]
pub struct StormRollupContext<'a> {
    pub rule_id: Uuid,
    pub rule_name: &'a str,
    pub alert: &'a Alert,
    pub case_permissions: Option<AlertCasePermissions>,
    pub tenant_id: Option<&'a str>,
    pub grouping_key: &'a str,
    /// Overflow attempts routed to the breaker during this storm episode (diagnostic
    /// only; persisted case descriptions must derive counts from committed rows).
    pub overflow_attempts: u64,
    pub window_started_at: DateTime<Utc>,
    pub max_new_cases_per_window: usize,
    pub window_secs: u64,
}

/// Result of persisting an overflow alert in a storm roll-up case.
#[derive(Debug, Clone)]
pub struct StormRollupStored {
    pub grouped: AlertGrouped,
    /// `true` when `(case_id, alert_id)` was newly inserted; `false` when the
    /// alert was already linked to this roll-up case (`ON CONFLICT DO NOTHING`).
    pub newly_attached: bool,
    /// Authoritative count of alerts stored in the roll-up case inside the
    /// committing transaction, when reported by the store.
    pub stored_alert_count: Option<u64>,
}

/// Persistence backend for attaching overflow alerts to a single storm roll-up case.
///
/// Enterprise builds get the PostgreSQL store of the cases crate through
/// [`CaseGroupingHook::storm_rollup_store`](crate::extensions::CaseGroupingHook::storm_rollup_store);
/// unit tests may inject an in-memory mock store.
///
/// `Ok(None)` means nothing was stored (for example, the license does not admit
/// cases right now). The breaker does not count that as a roll-up.
#[async_trait]
pub trait StormRollupStore: Send + Sync {
    async fn attach_alert_to_rollup(
        &self,
        ctx: StormRollupContext<'_>,
    ) -> Result<Option<StormRollupStored>, ExtensionError>;
}
