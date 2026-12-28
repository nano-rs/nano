// SPDX-License-Identifier: AGPL-3.0-or-later

//! What one poll cycle of the real-time signal processor reads and writes once for the whole
//! batch instead of once per signal (NAN-6181): the rules, the matched logs and the match
//! counters.
//!
//! Both reads are only a head start. A signal whose rule or log could not be loaded with the
//! batch is looked up on its own, so its error (and with it hold, retry or dead-letter, see
//! `signal_failure`) is exactly the one it would have had without the batch.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use tokio::time::{Duration, Instant};
use tracing::warn;
use uuid::Uuid;

use super::{ClickHouseSignal, SignalProcessor};
use crate::detection::nano_signals::hooks::CoalescedRuleStats;
use crate::detection::nano_signals::pg_store::batch_preload_rules;
use nanosiem_core::db::repository::detection_rules::DetectionRuleRepositoryError;
use nanosiem_core::db::repository::DetectionRuleRepository;
use nanosiem_core::db::DualPool;
use nanosiem_core::models::{DetectionRule, RuleMode};
use nanosiem_core::schema::SchemaProfile;

/// Rules older than this are read again before the next signal, so pausing, demoting or
/// deleting a rule still takes effect in the middle of a slow batch.
const RULES_MAX_AGE: Duration = Duration::from_secs(1);

/// Signals fetched together span at most this much event time, which keeps the shared
/// time window narrow when a backlog mixes old and new events.
const LOG_GROUP_SPAN: chrono::Duration = chrono::Duration::hours(1);

pub(super) struct BatchInputs {
    pub(super) rules: BatchRules,
    logs: BatchLogs,
    /// Match counters of the batch, written before the watermark moves.
    pub(super) stats: CoalescedRuleStats,
}

impl BatchInputs {
    pub(super) async fn load(dual_pool: &DualPool, signals: &[ClickHouseSignal]) -> Self {
        let rules = BatchRules::load(dual_pool, signals).await;
        let logs = BatchLogs::load(dual_pool, signals, &rules).await;
        Self { rules, logs, stats: CoalescedRuleStats::default() }
    }

    /// The matched log loaded for `signal`: `None` when it was not loaded with these modifier
    /// columns, `Some(None)` when ClickHouse has no such log.
    pub(super) fn take_log(
        &mut self,
        signal: &ClickHouseSignal,
        modifier_cols: &[(String, String)],
    ) -> Option<Option<serde_json::Value>> {
        let (cols, log) = self.logs.by_signal.remove(&signal.id)?;
        (*cols == modifier_cols).then_some(log)
    }
}

pub(super) struct BatchRules {
    ids: Vec<Uuid>,
    /// `None` once the batch read failed: every signal then reads its own rule.
    loaded: Option<(Instant, HashMap<Uuid, Arc<DetectionRule>>)>,
}

impl BatchRules {
    async fn load(dual_pool: &DualPool, signals: &[ClickHouseSignal]) -> Self {
        let ids: HashSet<Uuid> = signals.iter().map(|s| s.rule_id).collect();
        let mut rules = Self { ids: ids.into_iter().collect(), loaded: None };
        rules.reload(dual_pool).await;
        rules
    }

    async fn reload(&mut self, dual_pool: &DualPool) {
        let started = Instant::now();
        self.loaded = match batch_preload_rules(dual_pool.postgres(), &self.ids).await {
            Ok(rules) => Some((started, rules.into_iter().map(|(id, r)| (id, Arc::new(r))).collect())),
            Err(e) => {
                warn!(
                    rules = self.ids.len(),
                    "Could not load the rules of a signal batch together; loading them one by one: {}",
                    nanosiem_core::db::pg_text::pg_safe_error_text(&e.to_string())
                );
                None
            }
        };
    }

    /// The rule, `None` when it no longer exists, or the error of looking it up.
    pub(super) async fn get(
        &mut self,
        dual_pool: &DualPool,
        rule_repo: &DetectionRuleRepository,
        id: Uuid,
    ) -> Result<Option<Arc<DetectionRule>>, DetectionRuleRepositoryError> {
        if self.loaded.as_ref().is_some_and(|(at, _)| at.elapsed() >= RULES_MAX_AGE) {
            self.reload(dual_pool).await;
        }
        if let Some((_, rules)) = &self.loaded {
            return Ok(rules.get(&id).cloned());
        }
        match rule_repo.find_by_id(id).await {
            Ok(rule) => Ok(Some(Arc::new(rule))),
            Err(DetectionRuleRepositoryError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

/// Whether signals of `rule` go on to read their matched log.
pub(super) fn processes_signals(rule: &DetectionRule) -> bool {
    !rule.archived && !matches!(rule.mode, RuleMode::Staging | RuleMode::Paused)
}

/// Signals whose logs one query can fetch.
pub(super) struct LogGroup<'a> {
    pub(super) modifier_cols: Vec<(String, String)>,
    /// Oldest event first.
    pub(super) signals: Vec<&'a ClickHouseSignal>,
}

pub(super) fn group_signals<'a>(
    profile: &dyn SchemaProfile,
    signals: &'a [ClickHouseSignal],
    rules: &HashMap<Uuid, Arc<DetectionRule>>,
) -> Vec<LogGroup<'a>> {
    let mut by_time: Vec<&ClickHouseSignal> = signals.iter().collect();
    by_time.sort_by_key(|s| s.timestamp);
    let cols_of: HashMap<Uuid, Vec<(String, String)>> = rules
        .values()
        .filter(|rule| processes_signals(rule))
        .map(|rule| (rule.id, SignalProcessor::resolve_modifier_columns(profile, &rule.risk_modifiers)))
        .collect();
    let mut groups: Vec<LogGroup> = Vec::new();
    for signal in by_time {
        let Some(cols) = cols_of.get(&signal.rule_id) else { continue };
        let open = groups.iter_mut().rev().find(|g| {
            g.modifier_cols == *cols && signal.timestamp - g.signals[0].timestamp <= LOG_GROUP_SPAN
        });
        match open {
            Some(group) => group.signals.push(signal),
            None => groups.push(LogGroup { modifier_cols: cols.clone(), signals: vec![signal] }),
        }
    }
    groups
}

#[derive(Default)]
struct BatchLogs {
    /// Signal id to the modifier columns its log was read with, and the log.
    by_signal: HashMap<Uuid, (Arc<Vec<(String, String)>>, Option<serde_json::Value>)>,
}

impl BatchLogs {
    async fn load(dual_pool: &DualPool, signals: &[ClickHouseSignal], rules: &BatchRules) -> Self {
        let mut logs = Self::default();
        let Some((_, rules)) = &rules.loaded else { return logs };
        let Ok(profile) = nanosiem_core::schema::active_profile_from_env() else { return logs };
        for group in group_signals(profile.as_ref(), signals, rules) {
            let [first, .., last] = group.signals.as_slice() else { continue };
            let ids: HashSet<Uuid> = group.signals.iter().map(|s| s.matched_log_id).collect();
            let ids: Vec<Uuid> = ids.into_iter().collect();
            let fetched = SignalProcessor::fetch_matched_logs(
                dual_pool,
                profile.as_ref(),
                &ids,
                (first.timestamp, last.timestamp),
                &group.modifier_cols,
            )
            .await;
            let fetched = match fetched {
                Ok(fetched) => fetched,
                Err(e) => {
                    warn!(
                        signals = group.signals.len(),
                        "Could not fetch the matched logs of a signal batch together; fetching the rest one by one: {}",
                        nanosiem_core::db::pg_text::pg_safe_error_text(&format!("{e:#}"))
                    );
                    return logs;
                }
            };
            let cols = Arc::new(group.modifier_cols);
            for signal in group.signals {
                let log = match fetched.get(&signal.matched_log_id) {
                    // The shared window is wider than this signal's own: let its own query decide.
                    Some((at, _)) if !in_window(signal.timestamp, *at) => continue,
                    Some((_, log)) => Some(log.clone()),
                    None => None,
                };
                logs.by_signal.insert(signal.id, (cols.clone(), log));
            }
        }
        logs
    }
}

fn in_window(event_ts: DateTime<Utc>, log_ts: DateTime<Utc>) -> bool {
    (event_ts - log_ts).abs() <= SignalProcessor::MATCHED_LOG_WINDOW
}
