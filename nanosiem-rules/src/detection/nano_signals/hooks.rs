// SPDX-License-Identifier: AGPL-3.0-or-later

//! Alert/review record construction, coalesced rule stats, connected-component case-grouping lane
//! partitioning, webhook pre-filtering, and per-batch hook cache for the native signal engine
//! (NAN-6143).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::NaiveDate;
use futures::{stream, StreamExt};
use nanosiem_core::db::pg_text::{pg_safe_str, sanitize_json_for_pg};
use nanosiem_core::db::repository::alerts::{compute_event_hash_of, distinct_source_types_of};
use nanosiem_core::db::repository::detection_rules::DetectionRuleRepositoryError;
use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::extensions::AlertCasePermissions;
use nanosiem_core::models::{Alert, AlertMode, DetectionRule, NewAlert, Severity};
use nanosiem_core::schema::entities::alert_primary_entity;
use nanosiem_core::webhooks::models::alert_kind_to_event_type;
use nanosiem_core::webhooks::service::passes_severity_filter;
use nanosiem_core::webhooks::{Webhook, WebhookService};
use serde_json::Value;
use uuid::Uuid;

use crate::detection::match_payload::bound_match_events;

use super::evaluator::{NanoSignalPlan, TIER0_EVENT_STAMPS};
use super::scope::severity_label;

/// Maximum concurrent post-alert case grouping / webhook hook lanes (`buffer_unordered`).
/// Scaled down automatically on smaller PG pools (`(pool_max_connections / 4).clamp(1, 8)`) so
/// case grouping and `BatchHookCache` preloads stay comfortably within the jobs PG pool budget
/// (`Fable R1 P1-5`).
pub(crate) const MAX_ALERT_HOOK_CONCURRENCY: usize = 8;

fn is_foreign_key_violation(err: &DetectionRuleRepositoryError) -> bool {
    matches!(err, DetectionRuleRepositoryError::DatabaseError(e)
        if e.as_database_error().is_some_and(|db| db.is_foreign_key_violation()))
}

/// Coalesces per-alert/per-signal rule execution and daily stats updates across a batch so
/// `2N` serial PostgreSQL updates become at most 2 sorted `UNNEST` statements (`nano/spool` Wave 2 #2).
#[derive(Debug, Default)]
pub(crate) struct CoalescedRuleStats {
    /// `rule_id -> (total_matches, live_matches)`
    pub(crate) match_stats: BTreeMap<Uuid, (i64, i64)>,
    /// `(rule_id, utc_date) -> (match_count, alert_count)`
    pub(crate) daily_stats: BTreeMap<(Uuid, NaiveDate), (i64, i64)>,
}

impl CoalescedRuleStats {
    pub(crate) fn record_alerting(
        &mut self,
        rule_id: Uuid,
        date: NaiveDate,
        matches: i64,
        alerts: i64,
    ) {
        let m = matches.max(0);
        let a = alerts.max(0);
        if m > 0 {
            let entry = self.match_stats.entry(rule_id).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(m);
        }
        if m > 0 || a > 0 {
            let daily = self.daily_stats.entry((rule_id, date)).or_insert((0, 0));
            daily.0 = daily.0.saturating_add(m);
            daily.1 = daily.1.saturating_add(a);
        }
    }

    pub(crate) fn record_live(&mut self, rule_id: Uuid, date: NaiveDate, matches: i64) {
        let m = matches.max(0);
        if m > 0 {
            let entry = self.match_stats.entry(rule_id).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(m);
            entry.1 = entry.1.saturating_add(m);
            let daily = self.daily_stats.entry((rule_id, date)).or_insert((0, 0));
            daily.0 = daily.0.saturating_add(m);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.match_stats.is_empty() && self.daily_stats.is_empty()
    }

    pub(crate) async fn flush(&mut self, rule_repo: &DetectionRuleRepository) {
        if self.is_empty() {
            return;
        }
        if !self.match_stats.is_empty() {
            let deltas: Vec<(Uuid, i64, i64)> = std::mem::take(&mut self.match_stats)
                .into_iter()
                .map(|(id, (total, live))| (id, total, live))
                .collect();
            if let Err(err) = rule_repo.batch_update_match_stats(&deltas).await {
                tracing::warn!(
                    rules = deltas.len(),
                    error = %err,
                    "Failed to flush coalesced detection rule match stats"
                );
            }
        }
        if !self.daily_stats.is_empty() {
            let deltas: Vec<(Uuid, NaiveDate, i64, i64)> = std::mem::take(&mut self.daily_stats)
                .into_iter()
                .map(|((id, date), (m, a))| (id, date, m, a))
                .collect();
            let mut result = rule_repo.batch_record_daily_stats(&deltas).await;
            if matches!(&result, Err(err) if is_foreign_key_violation(err)) {
                // A rule deleted since then must not cost the other rules their counts.
                result = Ok(());
                for delta in &deltas {
                    match rule_repo.batch_record_daily_stats(std::slice::from_ref(delta)).await {
                        Err(err) if !is_foreign_key_violation(&err) => result = Err(err),
                        _ => {}
                    }
                }
            }
            if let Err(err) = result {
                tracing::warn!(
                    entries = deltas.len(),
                    error = %err,
                    "Failed to flush coalesced detection daily stats"
                );
            }
        }
    }
}

/// Per-batch cache of enabled webhooks and non-public rule case groups (`nano/spool` Wave 2 #2).
///
/// Eliminates redundant `webhook_service.repo().list_enabled()` and `rule_repo.get_case_groups()`
/// queries inside per-alert hook dispatch. Transient DB failures are NEVER cached (`Fable R1 P2-5`):
/// `enabled_webhooks` stays `None` (uncached) on error so downstream dispatch falls back to live
/// lookup and retries cleanly. All PG preloads acquire permits from `alert_hook_sem` (`Fable R1 P1-5`).
#[derive(Debug, Default)]
pub(crate) struct BatchHookCache {
    pub(crate) enabled_webhooks: Option<Vec<Webhook>>,
    pub(crate) case_groups_by_rule: HashMap<Uuid, Option<Vec<Uuid>>>,
}

impl BatchHookCache {
    pub(crate) async fn preload<'a>(
        webhook_service: Option<&WebhookService>,
        rule_repo: &DetectionRuleRepository,
        pool_max_connections: u32,
        alert_hook_sem: &Arc<tokio::sync::Semaphore>,
        rules: impl IntoIterator<Item = &'a DetectionRule>,
    ) -> Self {
        let enabled_webhooks = if let Some(ws) = webhook_service {
            let _permit = alert_hook_sem.acquire().await.ok();
            match ws.repo().list_enabled().await {
                Ok(hooks) => Some(hooks),
                Err(err) => {
                    // Fable R1 P2-5: NEVER cache transient `list_enabled()` errors across the
                    // entire batch; store `None` so downstream dispatch falls back to live lookup
                    // and retries cleanly.
                    tracing::warn!(
                        error = %err,
                        "Failed to preload enabled webhooks for batch hook cache; will fall back to live lookup"
                    );
                    None
                }
            }
        } else {
            None
        };

        let non_public_ids: Vec<Uuid> = {
            let mut seen = BTreeSet::new();
            for r in rules {
                if r.case_visibility != "public" {
                    seen.insert(r.id);
                }
            }
            seen.into_iter().collect()
        };

        let mut case_groups_by_rule = HashMap::with_capacity(non_public_ids.len());
        if !non_public_ids.is_empty() {
            let concurrency = resolve_alert_hook_concurrency(pool_max_connections);
            let fetched: Vec<Option<(Uuid, Option<Vec<Uuid>>)>> = stream::iter(non_public_ids)
                .map(|rid| async move {
                    let _permit = alert_hook_sem.acquire().await.ok();
                    match rule_repo.get_case_groups(rid).await {
                        Ok(groups) => {
                            let ids = if groups.is_empty() {
                                None
                            } else {
                                Some(groups.into_iter().map(|g| g.id).collect())
                            };
                            Some((rid, ids))
                        }
                        Err(err) => {
                            // P2 #12: Never cache transient DB failures as `None` (no groups)
                            // for the whole tick; omit so hook dispatch falls back to live lookup.
                            tracing::warn!(
                                rule_id = %rid,
                                error = %err,
                                "Failed to preload rule case groups for batch hook cache; will fall back to live lookup"
                            );
                            None
                        }
                    }
                })
                .buffer_unordered(concurrency)
                .collect()
                .await;
            case_groups_by_rule.extend(fetched.into_iter().flatten());
        }

        Self {
            enabled_webhooks,
            case_groups_by_rule,
        }
    }

    pub(crate) fn resolve_cached_case_permissions(
        &self,
        rule: &DetectionRule,
    ) -> Option<Option<AlertCasePermissions>> {
        let has_non_public_visibility = rule.case_visibility != "public";
        let has_assigned_group = rule.case_assigned_group.is_some();
        if !has_non_public_visibility && !has_assigned_group {
            return Some(None);
        }
        let group_ids = if has_non_public_visibility {
            match self.case_groups_by_rule.get(&rule.id) {
                Some(cached) => cached.clone(),
                None => return None,
            }
        } else {
            None
        };
        Some(Some(AlertCasePermissions {
            visibility: rule.case_visibility.clone(),
            group_ids,
            assigned_group: rule.case_assigned_group,
            playbook_selector_mode: rule.playbook_selector_mode.clone(),
            playbook_id: rule.playbook_id,
        }))
    }
}

/// Returns `true` when at least one cached enabled webhook matches this alert's stream category,
/// rule filter, and severity filter (avoiding an unnecessary `WebhookService::fire_alert` PG
/// round-trip when no enabled webhook subscribes to the alert).
pub(crate) fn any_cached_webhook_matches_alert(
    webhooks: &[Webhook],
    alert_kind: &str,
    rule_id: Uuid,
    severity_str: &str,
) -> bool {
    if webhooks.is_empty() {
        return false;
    }
    let category = alert_kind_to_event_type(alert_kind);
    webhooks.iter().any(|w| {
        w.subscribes_to(category)
            && w.passes_rule_filter(Some(rule_id))
            && passes_severity_filter(w, severity_str)
    })
}

/// Resolve bounded hook concurrency (`1..=8`) safely from PostgreSQL pool capacity so concurrent
/// case grouping and `BatchHookCache` preloads stay within `(pool_max / 4).clamp(1, 8)`
/// (`Fable R1 P1-5`).
pub(crate) fn resolve_alert_hook_concurrency(pool_max_connections: u32) -> usize {
    ((pool_max_connections / 4) as usize).clamp(1, MAX_ALERT_HOOK_CONCURRENCY)
}

/// RAII guard releasing in-flight Tier-1 suppression cooldown keys from
/// [`super::NanoSignalEngine::inflight_cooldown_keys`] on completion, cancellation,
/// or panic, and waking any concurrent callers awaiting those keys (`Fable R1 P2-3`).
pub(crate) struct InflightCooldownKeysGuard {
    pub(crate) keys: Vec<String>,
    pub(crate) set: Arc<Mutex<HashSet<String>>>,
    pub(crate) notify: Arc<tokio::sync::Notify>,
}

impl Drop for InflightCooldownKeysGuard {
    fn drop(&mut self) {
        if !self.keys.is_empty() {
            let mut guard = self.set.lock().unwrap_or_else(|e| e.into_inner());
            for key in &self.keys {
                guard.remove(key);
            }
            drop(guard);
            self.notify.notify_waiters();
        }
    }
}

/// Extract ALL candidate case-grouping dimensions for an alert (`Wave 2 P0 #1`):
/// `rule.id`, every resolved `host` / `user` / `ip` value across the active schema profile AND
/// `nanosiem_core::schema::entities::resolve_all` (covering nested OCSF objects and flat UDM
/// keys), plus the rule's configured `risk_entity_field`.
///
/// Paired with [`partition_into_connected_lanes`], any two alerts sharing *any* host, user, IP,
/// risk entity, or `rule_id` (directly or transitively) serialize strictly in arrival order within
/// the same lane, while completely disjoint alerts execute concurrently.
pub(crate) fn alert_grouping_keys(rule: &DetectionRule, alert: &Alert) -> Vec<String> {
    use nanosiem_core::schema::entities::{resolve_all, EntityKind};
    use nanosiem_core::schema::{active_profile_from_env, EntityType, SchemaProfile, UdmProfile};

    let mut keys: Vec<String> = Vec::with_capacity(8);
    let mut seen: HashSet<String> = HashSet::with_capacity(8);
    let mut push_key = |prefix: &str, raw: &str| {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed == "-" || trimmed.eq_ignore_ascii_case("null") {
            return;
        }
        let key = format!("{prefix}:{}", trimmed.to_ascii_lowercase());
        if seen.insert(key.clone()) {
            keys.push(key);
        }
    };

    push_key("rule", &rule.id.to_string());

    if let Some(entity) =
        alert_primary_entity(rule.risk_entity_field.as_deref(), &alert.matched_events)
    {
        push_key("entity", &entity);
    }

    let profile: Arc<dyn SchemaProfile> =
        active_profile_from_env().unwrap_or_else(|_| Arc::new(UdmProfile::new()));

    let events: Vec<&serde_json::Map<String, Value>> = match &alert.matched_events {
        Value::Array(arr) => arr.iter().filter_map(Value::as_object).collect(),
        Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    };

    for row in events {
        // 1. Nested OCSF + UDM entity resolution (`entities::resolve_all`) across both source and
        //    destination hosts, users, and IPs.
        for (kind, prefix) in [
            (EntityKind::SrcHost, "host"),
            (EntityKind::DestHost, "host"),
            (EntityKind::User, "user"),
            (EntityKind::DestUser, "user"),
            (EntityKind::SrcIp, "ip"),
            (EntityKind::DestIp, "ip"),
        ] {
            for val in resolve_all(row, kind) {
                push_key(prefix, &val);
            }
        }
        // 2. Active schema profile entity fields — uses the exact shared
        //    `nanosiem_core::entity_extraction` helpers (`entity_field_candidates_for`
        //    + `lookup_dotted_strings_in_map` + `is_valid_entity_value`) so array
        //    values (`email.to`), partially-flattened objects (`{"actor.user":{"name":...}}`),
        //    structured `sender`/`recipient` fallbacks, placeholder skipping, and
        //    depth caps stay 100% identical to case grouping (`NAN-6279`).
        let mut candidates = Vec::new();
        for (target, prefix) in [
            (EntityType::Host, "host"),
            (EntityType::User, "user"),
            (EntityType::Ip, "ip"),
        ] {
            for field_name in
                nanosiem_core::entity_extraction::entity_field_candidates_for(profile.as_ref(), target)
            {
                candidates.clear();
                nanosiem_core::entity_extraction::lookup_dotted_strings_in_map(
                    row,
                    field_name,
                    &mut candidates,
                );
                for val in &candidates {
                    if nanosiem_core::entity_extraction::is_valid_entity_value(val) {
                        push_key(prefix, val);
                    }
                }
            }
        }
    }

    keys
}

/// Partition items into connected-component sequential lanes via union-find across ALL keys
/// returned by `keys_fn` (`Wave 2 P0 #1`).
///
/// Guarantees:
/// - Any two items sharing *any* key (directly or transitively) are placed in the SAME lane.
/// - Original arrival order is strictly preserved inside every lane.
/// - Lanes themselves are ordered deterministically by earliest member index.
pub(crate) fn partition_into_connected_lanes<T, F>(items: Vec<T>, mut keys_fn: F) -> Vec<Vec<T>>
where
    F: FnMut(&T) -> Vec<String>,
{
    let n = items.len();
    if n <= 1 {
        return if n == 0 { Vec::new() } else { vec![items] };
    }

    let mut parent: Vec<usize> = (0..n).collect();
    fn find(parent: &mut [usize], mut x: usize) -> usize {
        while parent[x] != x {
            parent[x] = parent[parent[x]];
            x = parent[x];
        }
        x
    }
    fn union(parent: &mut [usize], a: usize, b: usize) {
        let ra = find(parent, a);
        let rb = find(parent, b);
        if ra != rb {
            // Keep the smaller index as root for deterministic lane ordering.
            if ra < rb {
                parent[rb] = ra;
            } else {
                parent[ra] = rb;
            }
        }
    }

    let mut first_seen: HashMap<String, usize> = HashMap::with_capacity(n * 2);
    for (idx, item) in items.iter().enumerate() {
        for key in keys_fn(item) {
            if let Some(&prev_idx) = first_seen.get(&key) {
                union(&mut parent, prev_idx, idx);
            } else {
                first_seen.insert(key, idx);
            }
        }
    }

    let mut root_to_lane: HashMap<usize, usize> = HashMap::new();
    let mut lanes: Vec<Vec<T>> = Vec::new();
    for (idx, item) in items.into_iter().enumerate() {
        let root = find(&mut parent, idx);
        if let Some(&lane_idx) = root_to_lane.get(&root) {
            lanes[lane_idx].push(item);
        } else {
            let lane_idx = lanes.len();
            root_to_lane.insert(root, lane_idx);
            lanes.push(vec![item]);
        }
    }
    lanes
}

/// Pre-sanitized, provenance-preserving `alerts` row payload ready for single or batched INSERT.
pub(crate) struct PreparedAlertRow {
    pub(crate) rule_id: Uuid,
    pub(crate) severity: Severity,
    pub(crate) matched_events: Value,
    pub(crate) event_hash: String,
    pub(crate) source_id: String,
    pub(crate) match_count_col: Option<i32>,
    pub(crate) source_types: Vec<String>,
}

impl PreparedAlertRow {
    pub(crate) fn from_plan(
        rule: &DetectionRule,
        plan: &NanoSignalPlan,
        match_count_i64: i64,
    ) -> Self {
        let new_alert = build_bounded_new_alert(rule, plan, match_count_i64);
        Self::from_new_alert(&new_alert)
    }

    pub(crate) fn from_new_alert(alert: &NewAlert) -> Self {
        let mut matched_events = alert.matched_events.clone();
        sanitize_json_for_pg(&mut matched_events);
        let events_slice: Vec<Value> = match &matched_events {
            Value::Array(arr) => arr.clone(),
            other => vec![other.clone()],
        };
        let source_types: Vec<String> = distinct_source_types_of(&events_slice)
            .into_iter()
            .map(|s| pg_safe_str(&s).into_owned())
            .collect();
        let event_hash = alert
            .event_hash
            .clone()
            .unwrap_or_else(|| compute_event_hash_of(&events_slice));
        let match_count_col: Option<i32> = alert
            .match_count
            .map(|c| i32::try_from(c).unwrap_or(i32::MAX));
        let source_id = alert.rule_id.to_string();
        Self {
            rule_id: alert.rule_id,
            severity: alert.severity,
            matched_events,
            event_hash,
            source_id,
            match_count_col,
            source_types,
        }
    }

    pub(crate) fn dedup_key(&self) -> (Uuid, String) {
        (self.rule_id, self.event_hash.clone())
    }
}

pub(crate) fn build_bounded_new_alert(
    rule: &DetectionRule,
    plan: &NanoSignalPlan,
    match_count_i64: i64,
) -> NewAlert {
    let mut bounded_alert_events = bound_match_events(&plan.matched_events);
    if bounded_alert_events.dropped > 0 {
        let overflow = &plan.matched_events[bounded_alert_events.events.len()..];
        let extra = distinct_source_types_of(overflow);
        if !extra.is_empty() {
            let has_provenance = |e: &Value| {
                e.get("_nano_source_types").is_some()
                    || e.get("source_type")
                        .and_then(Value::as_str)
                        .is_some_and(|st| !st.trim().is_empty())
            };
            let target = bounded_alert_events.events.iter().position(has_provenance);
            if let Some(obj) = bounded_alert_events
                .events
                .get_mut(target.unwrap_or(0))
                .and_then(Value::as_object_mut)
            {
                let mut merged: BTreeSet<String> = obj
                    .get("_nano_source_types")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                if target.is_none() {
                    merged.insert(
                        nanosiem_core::auth::scope::UNRESOLVED_SOURCE_SENTINEL.to_string(),
                    );
                }
                merged.extend(extra);
                obj.insert(
                    "_nano_source_types".to_string(),
                    Value::Array(merged.into_iter().map(Value::String).collect()),
                );
            }
        }
    }
    NewAlert {
        rule_id: rule.id,
        severity: rule.severity,
        matched_events: Value::Array(bounded_alert_events.events),
        event_hash: plan.dedup_hash.clone(),
        match_count: Some(match_count_i64),
    }
}

pub(crate) fn buffer_review_events(
    rows: &mut Vec<(DetectionRule, Vec<Value>)>,
    rule: &DetectionRule,
    events: &[Value],
) {
    if events.is_empty() {
        return;
    }
    match rule.alert_mode {
        AlertMode::Grouped => {
            if let Some((_, existing)) = rows.iter_mut().find(|(r, _)| r.id == rule.id) {
                existing.extend(events.iter().cloned());
            } else {
                rows.push((rule.clone(), events.to_vec()));
            }
        }
        AlertMode::PerEvent => {
            for ev in events {
                rows.push((rule.clone(), vec![ev.clone()]));
            }
        }
    }
}

pub(crate) struct PreparedReviewRow {
    pub(crate) rule_id: Uuid,
    pub(crate) rule_name: String,
    pub(crate) severity_str: &'static str,
    pub(crate) matched_events: Value,
    pub(crate) event_count: i32,
    pub(crate) event_hash: String,
    pub(crate) source_types: Vec<String>,
}

pub(crate) fn prepare_review_row(
    rule: &DetectionRule,
    events: &[Value],
) -> Option<PreparedReviewRow> {
    if events.is_empty() {
        return None;
    }
    let event_count = i32::try_from(events.len()).unwrap_or(i32::MAX);
    let severity_str = severity_label(rule.severity);
    let bounded = bound_match_events(events);
    let mut matched_events = Value::Array(bounded.events);
    sanitize_json_for_pg(&mut matched_events);
    let source_types: Vec<String> = distinct_source_types_of(events)
        .into_iter()
        .map(|st| pg_safe_str(&st).into_owned())
        .collect();
    let event_hash = compute_event_hash_of(events);
    Some(PreparedReviewRow {
        rule_id: rule.id,
        rule_name: rule.name.clone(),
        severity_str,
        matched_events,
        event_count,
        event_hash,
        source_types,
    })
}

/// For `Alerting -> Live` demotion recovery, verifies that `existing_alert.matched_events`
/// actually contains this exact signal's sanitized `matched_event` payload so a distinct new
/// event arriving later in the same grouping window under `RuleMode::Live` is NEVER swallowed by
/// an earlier Alerting receipt (`P1-05` grouped-alert guard).
///
/// The stored event carries the fields the evaluator stamped on it
/// ([`TIER0_EVENT_STAMPS`]); those are not part of the payload and are ignored (NAN-6181).
pub(crate) fn alert_matches_signal_for_live_demotion_recovery(
    existing_alert: &Alert,
    sig_matched_event: &Value,
) -> bool {
    let mut sanitized_sig = sig_matched_event.clone();
    sanitize_json_for_pg(&mut sanitized_sig);
    // The evaluator drops sender-supplied engine keys before it stores the event.
    nanosiem_core::auth::strip_sender_engine_stamps(&mut sanitized_sig);
    let is_signal = |stored: &Value| match (stored, &sanitized_sig) {
        (Value::Object(stored), Value::Object(sig)) => {
            let payload = |key: &str| !TIER0_EVENT_STAMPS.contains(&key);
            sig.iter().all(|(k, v)| !payload(k) || stored.get(k) == Some(v))
                // `source_type` is stamped only when the payload has none.
                && stored.keys().all(|k| !payload(k) || k == "source_type" || sig.contains_key(k))
        }
        (stored, sig) => stored == sig,
    };
    match &existing_alert.matched_events {
        Value::Array(items) => items.iter().any(is_signal),
        other => is_signal(other),
    }
}
