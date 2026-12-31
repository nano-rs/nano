// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure, database-free signal evaluator for Tier-0 real-time signals and Tier-1 scheduled /
//! late-arrival back-check alerts (NAN-6143).
//!
//! Enforces `SignalProcessor` semantics: mode gating (`Staging`/`Paused`/`Archived`), fail-closed
//! tenant scope isolation, weighted risk scoring (`ScoreCalculator` + `risk_modifiers` +
//! `global_weight` + query-derived `| risk`), entity attribution, deterministic dedup + bounded
//! suppression windows, and OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) construction.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use nanosiem_core::db::pg_text::{pg_safe_string, sanitize_json_for_pg};
use nanosiem_core::models::{AlertMode, DetectionMode, DetectionRule, RuleMode, Severity};
use nanosiem_core::schema::OcsfProfile;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::detection::risk::{
    score_rule_match, without_event_supplied_risk_fields, RiskResult, RiskStageReader,
    ScoreCalculator,
};

use super::finding_2004::{
    build_ocsf_detection_finding_2004, extract_origin_source_types,
    extract_risk_entity_from_alert, infer_risk_entity_type_for_rows, stamp_scan_truncated,
    sync_finding_query_risk_factors, DetectionFinding2004Input,
};
use super::scope::{
    bucket_floor_ms, compute_per_event_signal_dedup_hash, compute_signal_dedup_hash,
    effective_suppression_window_secs, severity_label, signal_tenant_in_rule_scope,
    REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS, TIER0_THROTTLE_WARNING_RULE_UID,
};

/// Deduplicated Tier-1 match emitted by a scheduled or late-arrival back-check detection runner.
///
/// Storage-agnostic DTO consumed by [`NanoSignalEvaluator::evaluate_tier1_alert`] and
/// [`super::NanoSignalEngine::process_tier1_alerts`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoDetectionAlert {
    pub rule_id: String,
    pub rule_name: String,
    pub tenant_id: Option<String>,
    pub severity: String,
    pub entity_key: String,
    pub match_count: u64,
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub window_bucket_start_ms: i64,
    pub dedup_hash: String,
    pub is_late_arrival_backcheck: bool,
    pub matched_rows: Vec<Value>,
    /// `true` when the rule's candidate scan hit `post_pipeline_scan_cap` (e.g. a
    /// `dataset=risk` `accumulated_risk_threshold_exceeded` run over a very large window): the
    /// alert is real but the evaluation may have missed candidates. Surfaced loudly on the
    /// alert's `matched_events` and the OCSF `2004` finding (`unmapped.nano_scan_truncated`).
    #[serde(default)]
    pub scan_truncated: bool,
}

impl NanoDetectionAlert {
    /// Serialize matched rows into the JSON array shape expected by PostgreSQL `alerts.matched_events`,
    /// annotating each entry with non-dedup `_nano_*` metadata (including late-arrival back-check flag).
    pub fn to_matched_events_json(&self) -> Value {
        let detected_at = Utc::now().to_rfc3339();
        let rows: Vec<Value> = if self.matched_rows.is_empty() {
            vec![json!({
                "entity_key": self.entity_key,
                "count": self.match_count,
                "_nano_detection_engine": "nanostore",
                "_nano_late_arrival_backcheck": self.is_late_arrival_backcheck,
                "_nano_window_start_ms": self.window_start_ms,
                "_nano_window_end_ms": self.window_end_ms,
                "_nano_window_bucket_start_ms": self.window_bucket_start_ms,
                "_nano_detected_at": detected_at,
                "_nano_scan_truncated": self.scan_truncated,
                "_nano_source_types": [nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL],
            })]
        } else {
            self.matched_rows
                .iter()
                .cloned()
                .map(|mut row| {
                    if let Some(obj) = row.as_object_mut() {
                        obj.insert("_nano_detection_engine".to_string(), json!("nanostore"));
                        obj.insert(
                            "_nano_late_arrival_backcheck".to_string(),
                            json!(self.is_late_arrival_backcheck),
                        );
                        obj.insert(
                            "_nano_window_start_ms".to_string(),
                            json!(self.window_start_ms),
                        );
                        obj.insert("_nano_window_end_ms".to_string(), json!(self.window_end_ms));
                        obj.insert(
                            "_nano_window_bucket_start_ms".to_string(),
                            json!(self.window_bucket_start_ms),
                        );
                        obj.insert("_nano_entity_key".to_string(), json!(self.entity_key));
                        obj.insert("_nano_detected_at".to_string(), json!(detected_at));
                        if self.scan_truncated {
                            obj.insert("_nano_scan_truncated".to_string(), json!(true));
                        }
                    }
                    row
                })
                .collect()
        };
        Value::Array(rows)
    }
}

/// Storage-agnostic Tier-0 real-time detection signal record.
///
/// Wire-compatible with `nano_spool::detection::Tier0Signal` JSON payloads stored in PostgreSQL
/// `nanostore_tier0_signals` and drained over HTTP from ingest nodes, without pulling `nano-spool`
/// into `nanosiem-rules`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier0SignalRecord {
    /// Strictly monotonic per-buffer sequence number (starts at 1).
    pub seq: u64,
    /// Canonical UUID string of the matched OCSF record (`OcsfRecord::id`).
    pub event_id: String,
    /// Tenant scope carried by the ingest request (`X-Tenant-Id` or `"default"`).
    pub tenant_id: String,
    /// Normalized source type of the matched record (used for RBAC provenance).
    pub source_type: String,
    /// OCSF `class_uid` of the matched record.
    pub class_uid: u32,
    /// OCSF schema version string (e.g. `"1.10.0"`).
    pub ocsf_version: String,
    /// Event timestamp in epoch milliseconds.
    pub event_time_ms: i64,
    /// Ingest arrival timestamp in epoch milliseconds.
    pub ingest_time_ms: i64,
    /// Compact numeric Tier-0 rule ID.
    pub rule_id: u32,
    /// External rule UUID / string ID (PostgreSQL `detection_rules.id`).
    pub rule_uid: String,
    /// Human-readable detection rule name.
    pub rule_name: String,
    /// Rule severity label (`critical`, `high`, `medium`, `low`, `informational`).
    pub severity: String,
    /// Full matched OCSF record payload (enriched with `id`, `source_type`, `class_uid`,
    /// `event_time_ms`, `ingest_time_ms`, `ocsf_version`, and RFC 3339 `timestamp`).
    pub matched_event: Value,
}

/// Fields [`NanoSignalEvaluator`] adds to a Tier-0 event before it is stored. It also adds
/// `source_type` when the event has none.
pub(crate) const TIER0_EVENT_STAMPS: [&str; 4] =
    ["_nano_detected_at", "_nano_detection_engine", "_nano_tier", "_nano_signal_seq"];

impl Tier0SignalRecord {
    /// Returns `true` when this signal is a synthetic Tier-0 flood-breaker throttle warning
    /// (`A4.6`), matching `nano_spool::detection::is_tier0_throttle_warning_signal`.
    ///
    /// Only the envelope's reserved `rule_uid` counts. `matched_event` is the sender's
    /// event: a flag inside it must never turn a real match into a warning (NAN-6320 f213).
    pub fn is_throttle_warning(&self) -> bool {
        self.rule_uid == TIER0_THROTTLE_WARNING_RULE_UID
    }
}

fn extract_matched_event_id(events: &[Value]) -> Option<String> {
    for ev in events {
        for key in ["_id", "id"] {
            if let Some(s) = ev
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

fn extract_matched_event_time_ms(events: &[Value]) -> Option<i64> {
    let mut max_ts: Option<i64> = None;
    for ev in events {
        for key in ["event_time_ms", "time", "timestamp", "_time"] {
            let parsed = ev.get(key).and_then(|v| match v {
                Value::Number(n) => n.as_i64().map(|raw| {
                    if raw.abs() < 100_000_000_000 {
                        raw.saturating_mul(1_000)
                    } else {
                        raw
                    }
                }),
                Value::String(s) => s
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .map(|raw| {
                        if raw.abs() < 100_000_000_000 {
                            raw.saturating_mul(1_000)
                        } else {
                            raw
                        }
                    })
                    .or_else(|| {
                        chrono::DateTime::parse_from_rfc3339(s.trim())
                            .ok()
                            .map(|dt| dt.timestamp_millis())
                    }),
                _ => None,
            });
            if let Some(ts) = parsed {
                max_ts = Some(max_ts.map_or(ts, |prev| prev.max(ts)));
                break;
            }
        }
    }
    max_ts
}

/// Outcome of evaluating a single signal or Tier-1 match in [`NanoSignalEvaluator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NanoSignalOutcome {
    /// Alerting rule produced a new alert + OCSF `2004` finding.
    AlertReady,
    /// Live bake-in rule matched (record stats + OCSF `2004` finding, never create alert/case).
    LiveMatchReady,
    /// Grouped rule already emitted for `(kind, rule, entity, suppression_window)`.
    WindowDeduped,
    /// Rule mode is `Staging` or `Paused` (must not emit alerts or findings).
    ModeSkipped,
    /// Rule is archived or no longer exists.
    RuleMissing,
}

/// Evaluated action plan produced by [`NanoSignalEvaluator`] prior to I/O persistence.
#[derive(Debug, Clone)]
pub struct NanoSignalPlan {
    pub outcome: NanoSignalOutcome,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub severity: Severity,
    pub alert_mode: AlertMode,
    pub rule_mode: RuleMode,
    pub match_count: u64,
    pub matched_events: Vec<Value>,
    pub dedup_hash: Option<String>,
    /// Deferred suppression claim `(key, expires_at_ms)` committed into `NanoSignalEvaluator`
    /// ONLY AFTER durable PostgreSQL alert persistence succeeds (P1-9).
    pub pending_suppression_claim: Option<(String, i64)>,
    pub risk_result: RiskResult,
    pub risk_entity_type: String,
    pub origin_source_types: Vec<String>,
    pub tenant_id: Option<String>,
    /// Pre-built OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) JSON payload.
    pub finding_2004: Option<Value>,
}

/// Bounded FIFO suppression cache preventing duplicate alerts within a rule's suppression window
/// while bounding memory strictly to `capacity`.
struct BoundedSuppressionCache {
    capacity: usize,
    entries: HashMap<String, i64>,
    order: VecDeque<String>,
}

impl BoundedSuppressionCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `key` is currently suppressed at `now_ms` without mutating cache state.
    fn is_suppressed(&self, key: &str, now_ms: i64) -> bool {
        if self.capacity == 0 {
            return false;
        }
        self.entries
            .get(key)
            .is_some_and(|&existing_exp| now_ms < existing_exp)
    }

    /// Commit `key` into the suppression cache until `expires_at_ms` (after durable PG write).
    fn commit(&mut self, key: String, expires_at_ms: i64) {
        if self.capacity == 0 {
            return;
        }
        if self.entries.contains_key(&key) {
            self.entries.insert(key, expires_at_ms);
            return;
        }
        while self.entries.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.entries.remove(&evicted);
            } else {
                break;
            }
        }
        self.entries.insert(key.clone(), expires_at_ms);
        self.order.push_back(key);
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Pure, database-free signal evaluator enforcing `SignalProcessor` semantics:
/// mode gating (`Staging`/`Paused`/`Archived`), risk scoring (`ScoreCalculator` + `risk_modifiers`
/// + `global_weight`), entity attribution, deterministic dedup + suppression windows, and
/// OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) construction.
pub struct NanoSignalEvaluator {
    score_calculator: ScoreCalculator,
    default_suppression_window_secs: u64,
    suppression_cache: BoundedSuppressionCache,
    risk_stages: Option<RiskStageReader>,
}

impl std::fmt::Debug for NanoSignalEvaluator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NanoSignalEvaluator")
            .field(
                "default_suppression_window_secs",
                &self.default_suppression_window_secs,
            )
            .field("suppression_cache_len", &self.suppression_cache.len())
            .finish()
    }
}

impl NanoSignalEvaluator {
    pub fn new(default_suppression_window_secs: u64, dedup_cache_capacity: usize) -> Self {
        Self {
            score_calculator: ScoreCalculator::new().with_profile(Arc::new(OcsfProfile::new())),
            default_suppression_window_secs: default_suppression_window_secs.max(1),
            suppression_cache: BoundedSuppressionCache::new(dedup_cache_capacity),
            risk_stages: None,
        }
    }

    /// Read `| risk` stages with the parser of the engine that runs the rules.
    pub fn with_risk_stage_reader(mut self, reader: RiskStageReader) -> Self {
        self.set_risk_stage_reader(reader);
        self
    }

    pub(super) fn set_risk_stage_reader(&mut self, reader: RiskStageReader) {
        self.risk_stages = Some(reader);
    }

    pub fn suppression_cache_len(&self) -> usize {
        self.suppression_cache.len()
    }

    /// Commit a deferred suppression claim returned by `evaluate_*_uncommitted` once durable PG
    /// persistence has succeeded (P1-9).
    pub fn commit_suppression(&mut self, claim: (String, i64)) {
        self.suppression_cache.commit(claim.0, claim.1);
    }

    /// Evaluate a real-time Tier-0 signal against its [`DetectionRule`], committing any Grouped
    /// suppression window immediately (for standalone / synchronous evaluation).
    pub fn evaluate_tier0_signal(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier0_signal_impl(rule, signal, global_weight, now, true, false)
    }

    /// Evaluate a real-time Tier-0 signal WITHOUT committing its suppression claim into
    /// `suppression_cache` yet — callers must call [`Self::commit_suppression`] ONLY AFTER
    /// durable PostgreSQL persistence succeeds (P1-9).
    pub fn evaluate_tier0_signal_uncommitted(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier0_signal_impl(rule, signal, global_weight, now, false, false)
    }

    /// Reconstruct the deterministic Alerting-mode dedup hash, matched events, and class 2004
    /// finding for a rule that was archived or switched out of Alerting mode (including demoted
    /// `Alerting -> Live`) AFTER an alert row was already inserted (`P1-05`). Never mutates
    /// `suppression_cache` and ignores in-memory suppression so recovery always carries the full
    /// `finding_2004` payload and `dedup_hash`.
    pub fn evaluate_tier0_signal_for_existing_alert_recovery(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        let mut synthetic = rule.clone();
        synthetic.archived = false;
        synthetic.mode = RuleMode::Alerting;
        let mut plan =
            self.evaluate_tier0_signal_impl(&synthetic, signal, global_weight, now, false, true);
        plan.pending_suppression_claim = None;
        plan
    }

    /// The dedup hash an Alerting-mode alert for `signal` has, from the `plan` this evaluator
    /// already made for the same rule and signal in Live mode. Saves a second evaluation just
    /// to ask whether that alert exists (NAN-6181).
    pub(crate) fn tier0_alert_dedup_hash(
        &self,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        plan: &NanoSignalPlan,
    ) -> String {
        self.tier0_dedup_hash(
            "alert",
            rule,
            signal,
            plan.tenant_id.as_deref(),
            &plan.risk_result,
            &plan.matched_events,
        )
    }

    fn grouping_window_ms(&self, rule: &DetectionRule) -> i64 {
        (effective_suppression_window_secs(rule, self.default_suppression_window_secs) as i64)
            .saturating_mul(1_000)
    }

    /// `kind` (`alert` or `live`) keeps the two modes' hashes apart.
    fn tier0_dedup_hash(
        &self,
        kind: &str,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        tenant: Option<&str>,
        risk: &RiskResult,
        events: &[Value],
    ) -> String {
        match rule.alert_mode {
            AlertMode::Grouped => compute_signal_dedup_hash(
                kind,
                tenant,
                rule.id,
                risk.entity_field.as_deref().unwrap_or_default(),
                &risk.entity,
                bucket_floor_ms(signal.event_time_ms, self.grouping_window_ms(rule)),
            ),
            AlertMode::PerEvent => {
                let event_id =
                    (!signal.event_id.trim().is_empty()).then_some(signal.event_id.as_str());
                compute_per_event_signal_dedup_hash(kind, tenant, rule.id, event_id, events)
            }
        }
    }

    fn evaluate_tier0_signal_impl(
        &mut self,
        rule: &DetectionRule,
        signal: &Tier0SignalRecord,
        global_weight: f64,
        now: DateTime<Utc>,
        commit_immediately: bool,
        ignore_suppression: bool,
    ) -> NanoSignalPlan {
        if rule.archived {
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }
        if matches!(rule.mode, RuleMode::Staging | RuleMode::Paused) {
            return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
        }
        // Mythos f026: fail closed on a cross-tenant signal — for this tenant the rule does not
        // exist, so it is dropped exactly like a missing rule (no alert, no case, no finding).
        if !signal_tenant_in_rule_scope(rule, &signal.tenant_id) {
            tracing::warn!(
                rule_id = %rule.id,
                signal_tenant = %signal.tenant_id,
                "dropping Tier-0 signal outside the rule's tenant scope"
            );
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }

        let mut event = signal.matched_event.clone();
        sanitize_json_for_pg(&mut event);
        // NAN-6320 f056: engine keys sent inside the event are not the engine's.
        nanosiem_core::auth::strip_sender_engine_stamps(&mut event);
        if let Some(obj) = event.as_object_mut() {
            obj.insert("_nano_detected_at".to_string(), json!(now.to_rfc3339()));
            obj.insert("_nano_detection_engine".to_string(), json!("nanostore"));
            obj.insert("_nano_tier".to_string(), json!("tier0_realtime"));
            obj.insert("_nano_signal_seq".to_string(), json!(signal.seq));
            if !signal.source_type.is_empty()
                && !obj.contains_key("source_type")
                && !nanosiem_core::auth::is_reserved_source_type(&signal.source_type)
            {
                obj.insert("source_type".to_string(), json!(signal.source_type));
            }
        }
        let events_vec = vec![event];

        let risk_rows = without_event_supplied_risk_fields(rule, &events_vec, self.risk_stages);
        let (mut risk_result, risk_entity_type, query_risk_winning_idx) =
            self.compute_risk_and_entity(rule, "", &risk_rows, global_weight);
        risk_result.entity = pg_safe_string(std::mem::take(&mut risk_result.entity));

        let mut origin_source_types = extract_origin_source_types(&events_vec);
        let sig_src = signal.source_type.trim().to_ascii_lowercase();
        if !sig_src.is_empty()
            && !nanosiem_core::auth::is_reserved_source_type(&sig_src)
            && !origin_source_types.iter().any(|s| s == &sig_src)
        {
            origin_source_types.push(sig_src);
            origin_source_types.sort();
        }

        let tenant_opt = (!signal.tenant_id.trim().is_empty() && signal.tenant_id != "default")
            .then(|| signal.tenant_id.clone());

        let kind = if matches!(rule.mode, RuleMode::Live) {
            "live"
        } else {
            "alert"
        };

        let hash = self.tier0_dedup_hash(
            kind,
            rule,
            signal,
            tenant_opt.as_deref(),
            &risk_result,
            &events_vec,
        );
        let (dedup_hash, pending_suppression_claim, suppressed) = match rule.alert_mode {
            AlertMode::Grouped => {
                let window_ms = self.grouping_window_ms(rule);
                let bucket_start_ms = bucket_floor_ms(signal.event_time_ms, window_ms);
                let now_ms = now.timestamp_millis();
                // Keep this exact `(rule, entity, bucket_start_ms)` hash suppressed at least
                // through the 15-minute Tier-1 safety-net sweep; the next bucket carries a
                // distinct `bucket_start_ms` and fires immediately without interference.
                let retain_ms = window_ms.max(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                let expires_at_ms = bucket_start_ms
                    .saturating_add(retain_ms)
                    .max(now_ms.saturating_add(retain_ms));
                if !ignore_suppression && self.suppression_cache.is_suppressed(&hash, now_ms) {
                    (Some(hash), None, true)
                } else if !ignore_suppression && commit_immediately {
                    self.suppression_cache.commit(hash.clone(), expires_at_ms);
                    (Some(hash), None, false)
                } else if !ignore_suppression {
                    (Some(hash.clone()), Some((hash, expires_at_ms)), false)
                } else {
                    (Some(hash), None, false)
                }
            }
            AlertMode::PerEvent => {
                let has_event_id = !signal.event_id.trim().is_empty();
                let now_ms = now.timestamp_millis();
                let expires_at_ms = now_ms.saturating_add(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                if !ignore_suppression
                    && has_event_id
                    && self.suppression_cache.is_suppressed(&hash, now_ms)
                {
                    (Some(hash), None, true)
                } else if !ignore_suppression && has_event_id && commit_immediately {
                    self.suppression_cache.commit(hash.clone(), expires_at_ms);
                    (Some(hash), None, false)
                } else if !ignore_suppression && has_event_id {
                    (Some(hash.clone()), Some((hash, expires_at_ms)), false)
                } else {
                    (Some(hash), None, false)
                }
            }
        };

        if suppressed {
            return NanoSignalPlan {
                outcome: NanoSignalOutcome::WindowDeduped,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                severity: rule.severity,
                alert_mode: rule.alert_mode,
                rule_mode: rule.mode,
                match_count: 1,
                matched_events: events_vec,
                dedup_hash,
                pending_suppression_claim: None,
                risk_result,
                risk_entity_type,
                origin_source_types,
                tenant_id: tenant_opt,
                finding_2004: None,
            };
        }

        let (outcome, signal_type, rule_mode_str, detection_path) = match rule.mode {
            RuleMode::Alerting => (
                NanoSignalOutcome::AlertReady,
                "alert",
                "alerting",
                "nanostore_realtime",
            ),
            RuleMode::Live => (
                NanoSignalOutcome::LiveMatchReady,
                "detection_match",
                "live",
                "nanostore_realtime_live",
            ),
            RuleMode::Staging | RuleMode::Paused => {
                return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
            }
        };

        // P2-7: RuleMode::Live bake-in findings must stamp risk_score = 0 so they never inflate
        // production entity risk scores while preserving `risk_result.weighted_score` for tuning.
        let finding_risk_score = if matches!(rule.mode, RuleMode::Live) {
            0
        } else {
            risk_result.weighted_score
        };

        let finding_uid = Uuid::now_v7().to_string();
        let severity_str = severity_label(rule.severity);
        let mut finding_2004 = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: &finding_uid,
            rule_id: &rule.id.to_string(),
            rule_name: &rule.name,
            severity: severity_str,
            risk_score: finding_risk_score,
            risk_entity: &risk_result.entity,
            risk_entity_type: &risk_entity_type,
            risk_entity_field: risk_result.entity_field.as_deref(),
            detection_path,
            signal_type,
            rule_mode: rule_mode_str,
            is_late_arrival_backcheck: false,
            dedup_hash: dedup_hash.as_deref().unwrap_or_default(),
            match_count: 1,
            event_time_ms: signal.event_time_ms,
            matched_rows: &risk_rows,
            origin_source_types: &origin_source_types,
            mitre_tactics: &rule.mitre_tactics,
            mitre_techniques: &rule.mitre_techniques,
            tenant_id: tenant_opt.as_deref(),
        });
        if query_risk_winning_idx.is_some() {
            sync_finding_query_risk_factors(&mut finding_2004, &risk_result.factors);
        }

        NanoSignalPlan {
            outcome,
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            severity: rule.severity,
            alert_mode: rule.alert_mode,
            rule_mode: rule.mode,
            match_count: 1,
            matched_events: events_vec,
            dedup_hash,
            pending_suppression_claim,
            risk_result,
            risk_entity_type,
            origin_source_types,
            tenant_id: tenant_opt,
            finding_2004: Some(finding_2004),
        }
    }

    /// Evaluate a Tier-1 scheduled or 72h late-arrival back-check match ([`NanoDetectionAlert`])
    /// through the unified scoring, suppression, and OCSF `1.10.0` `2004` builder.
    pub fn evaluate_tier1_alert(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier1_alert_impl(rule, alert, global_weight, now, true)
    }

    /// Deferred-commit variant of [`Self::evaluate_tier1_alert`] (P1-9).
    pub fn evaluate_tier1_alert_uncommitted(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
    ) -> NanoSignalPlan {
        self.evaluate_tier1_alert_impl(rule, alert, global_weight, now, false)
    }

    fn evaluate_tier1_alert_impl(
        &mut self,
        rule: &DetectionRule,
        alert: &NanoDetectionAlert,
        global_weight: f64,
        now: DateTime<Utc>,
        commit_immediately: bool,
    ) -> NanoSignalPlan {
        if rule.archived {
            return empty_plan(rule, NanoSignalOutcome::RuleMissing);
        }
        if matches!(rule.mode, RuleMode::Staging | RuleMode::Paused) {
            return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
        }

        let mut matched_json = alert.to_matched_events_json();
        sanitize_json_for_pg(&mut matched_json);
        let events_vec = match matched_json {
            Value::Array(arr) => arr,
            other => vec![other],
        };

        let risk_rows = without_event_supplied_risk_fields(rule, &events_vec, self.risk_stages);
        let (mut risk_result, risk_entity_type, query_risk_winning_idx) =
            self.compute_risk_and_entity(rule, &alert.entity_key, &risk_rows, global_weight);
        risk_result.entity = pg_safe_string(std::mem::take(&mut risk_result.entity));

        let origin_source_types = extract_origin_source_types(&events_vec);
        let kind = if matches!(rule.mode, RuleMode::Live) {
            "live"
        } else {
            "alert"
        };

        // For RealTime rules evaluated via Tier-1 (15m periodic safety-net, gap catch-up, or
        // RealTime fallback), compute the EXACT SAME dedup hash format as Tier-0 so neither the
        // shared in-memory `suppression_cache` nor PostgreSQL `ON CONFLICT (rule_id, event_hash)`
        // ever double-fires an alert or `2004` finding already emitted by Tier-0!
        let (effective_dedup_hash, pending_suppression_claim, suppressed) =
            if rule.detection_mode == DetectionMode::RealTime {
                let now_ms = now.timestamp_millis();
                match rule.alert_mode {
                    AlertMode::Grouped => {
                        let window_secs = effective_suppression_window_secs(
                            rule,
                            self.default_suppression_window_secs,
                        );
                        let window_ms = (window_secs as i64).saturating_mul(1_000);
                        let event_ts_ms = extract_matched_event_time_ms(&events_vec)
                            .unwrap_or(alert.window_bucket_start_ms);
                        let bucket_start_ms = bucket_floor_ms(event_ts_ms, window_ms);
                        let field = risk_result.entity_field.as_deref().unwrap_or_default();
                        let hash = compute_signal_dedup_hash(
                            kind,
                            alert.tenant_id.as_deref(),
                            rule.id,
                            field,
                            &risk_result.entity,
                            bucket_start_ms,
                        );
                        let retain_ms = window_ms.max(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                        let expires_at_ms = bucket_start_ms
                            .saturating_add(retain_ms)
                            .max(now_ms.saturating_add(retain_ms));
                        if self.suppression_cache.is_suppressed(&hash, now_ms) {
                            (hash, None, true)
                        } else if commit_immediately {
                            self.suppression_cache.commit(hash.clone(), expires_at_ms);
                            (hash, None, false)
                        } else {
                            let claim = (hash.clone(), expires_at_ms);
                            (hash, Some(claim), false)
                        }
                    }
                    AlertMode::PerEvent => {
                        let event_id = extract_matched_event_id(&events_vec);
                        let hash = compute_per_event_signal_dedup_hash(
                            kind,
                            alert.tenant_id.as_deref(),
                            rule.id,
                            event_id.as_deref(),
                            &events_vec,
                        );
                        let expires_at_ms =
                            now_ms.saturating_add(REALTIME_SAFETY_NET_SUPPRESSION_FLOOR_MS);
                        if event_id.is_some() && self.suppression_cache.is_suppressed(&hash, now_ms)
                        {
                            (hash, None, true)
                        } else if event_id.is_some() && commit_immediately {
                            self.suppression_cache.commit(hash.clone(), expires_at_ms);
                            (hash, None, false)
                        } else if event_id.is_some() {
                            let claim = (hash.clone(), expires_at_ms);
                            (hash, Some(claim), false)
                        } else {
                            (hash, None, false)
                        }
                    }
                }
            } else if matches!(rule.alert_mode, AlertMode::Grouped)
                && !alert.is_late_arrival_backcheck
                && rule.alert_cooldown_minutes.is_some_and(|m| m > 0)
            {
                // Honor optional `alert_cooldown_minutes` suppression window on Tier-1 Grouped
                // scheduled rules (while preserving the runner's `alert.dedup_hash`).
                let cooldown_ms = (rule.alert_cooldown_minutes.unwrap_or(0) as i64)
                    .saturating_mul(60_000)
                    .max(60_000);
                let bucket_start_ms = bucket_floor_ms(alert.window_end_ms, cooldown_ms);
                let field = risk_result.entity_field.as_deref().unwrap_or_default();
                let cooldown_key = compute_signal_dedup_hash(
                    kind,
                    alert.tenant_id.as_deref(),
                    rule.id,
                    field,
                    &risk_result.entity,
                    bucket_start_ms,
                );
                let now_ms = now.timestamp_millis();
                let expires_at_ms = now_ms.saturating_add(cooldown_ms);
                if self.suppression_cache.is_suppressed(&cooldown_key, now_ms) {
                    (alert.dedup_hash.clone(), None, true)
                } else if commit_immediately {
                    self.suppression_cache.commit(cooldown_key, expires_at_ms);
                    (alert.dedup_hash.clone(), None, false)
                } else {
                    (
                        alert.dedup_hash.clone(),
                        Some((cooldown_key, expires_at_ms)),
                        false,
                    )
                }
            } else {
                (alert.dedup_hash.clone(), None, false)
            };

        if suppressed {
            return NanoSignalPlan {
                outcome: NanoSignalOutcome::WindowDeduped,
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                severity: rule.severity,
                alert_mode: rule.alert_mode,
                rule_mode: rule.mode,
                match_count: alert.match_count.max(1),
                matched_events: events_vec,
                dedup_hash: Some(effective_dedup_hash),
                pending_suppression_claim: None,
                risk_result,
                risk_entity_type,
                origin_source_types,
                tenant_id: alert.tenant_id.clone(),
                finding_2004: None,
            };
        }

        let (outcome, signal_type, rule_mode_str, detection_path) = match rule.mode {
            RuleMode::Alerting => (
                NanoSignalOutcome::AlertReady,
                "alert",
                "alerting",
                if alert.is_late_arrival_backcheck {
                    "nanostore_backcheck"
                } else {
                    "nanostore_scheduled"
                },
            ),
            RuleMode::Live => (
                NanoSignalOutcome::LiveMatchReady,
                "detection_match",
                "live",
                if alert.is_late_arrival_backcheck {
                    "nanostore_backcheck"
                } else {
                    "nanostore_live"
                },
            ),
            RuleMode::Staging | RuleMode::Paused => {
                return empty_plan(rule, NanoSignalOutcome::ModeSkipped);
            }
        };

        let finding_risk_score = if matches!(rule.mode, RuleMode::Live) {
            0
        } else {
            risk_result.weighted_score
        };

        let finding_uid = Uuid::now_v7().to_string();
        let severity_str = severity_label(rule.severity);
        let mut finding_2004 = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: &finding_uid,
            rule_id: &rule.id.to_string(),
            rule_name: &rule.name,
            severity: severity_str,
            risk_score: finding_risk_score,
            risk_entity: &risk_result.entity,
            risk_entity_type: &risk_entity_type,
            risk_entity_field: risk_result.entity_field.as_deref(),
            detection_path,
            signal_type,
            rule_mode: rule_mode_str,
            is_late_arrival_backcheck: alert.is_late_arrival_backcheck,
            dedup_hash: &effective_dedup_hash,
            match_count: alert.match_count.max(1),
            event_time_ms: alert.window_end_ms,
            matched_rows: &risk_rows,
            origin_source_types: &origin_source_types,
            mitre_tactics: &rule.mitre_tactics,
            mitre_techniques: &rule.mitre_techniques,
            tenant_id: alert.tenant_id.as_deref(),
        });
        if query_risk_winning_idx.is_some() {
            sync_finding_query_risk_factors(&mut finding_2004, &risk_result.factors);
        }
        if alert.scan_truncated {
            stamp_scan_truncated(&mut finding_2004, &rule.name);
        }

        NanoSignalPlan {
            outcome,
            rule_id: rule.id,
            rule_name: rule.name.clone(),
            severity: rule.severity,
            alert_mode: rule.alert_mode,
            rule_mode: rule.mode,
            match_count: alert.match_count.max(1),
            matched_events: events_vec,
            dedup_hash: Some(effective_dedup_hash),
            pending_suppression_claim,
            risk_result,
            risk_entity_type,
            origin_source_types,
            tenant_id: alert.tenant_id.clone(),
            finding_2004: Some(finding_2004),
        }
    }

    fn compute_risk_and_entity(
        &self,
        rule: &DetectionRule,
        entity_key: &str,
        events: &[Value],
        global_weight: f64,
    ) -> (RiskResult, String, Option<usize>) {
        let clamped_weight = global_weight.clamp(0.0, 1.0);
        // Honor query-derived `| risk` scores (stateless piped Tier-0 real-time rules or Tier-1
        // RBA queries) before falling back to static rule score / severity defaults (NAN-6073).
        // Track the winning event index so `explicit_entity_type` and `risk_factors` come from
        // the exact same highest-risk event (NAN-6078 F-07).
        let winning_query_risk = events
            .iter()
            .enumerate()
            .filter(|(_, ev)| ScoreCalculator::has_query_risk_score(ev))
            .filter_map(|(idx, ev)| {
                self.score_calculator
                    .calculate_from_query_result(ev, clamped_weight)
                    .map(|r| (idx, r))
            })
            .max_by_key(|(_, r)| r.weighted_score);

        let (winning_idx, mut risk_result) = match winning_query_risk {
            Some((idx, r)) => (Some(idx), r),
            None => (
                None,
                score_rule_match(&self.score_calculator, rule, events, clamped_weight),
            ),
        };
        let extract_entity_type = |ev: &Value| {
            ev.get("risk_entity_type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
        };
        let explicit_entity_type = match winning_idx {
            Some(idx) => events.get(idx).and_then(extract_entity_type),
            None => events.iter().find_map(extract_entity_type),
        };
        let needs_fallback = risk_result.entity.trim().is_empty()
            || risk_result.entity.trim().eq_ignore_ascii_case("unknown");
        let entity_type = if needs_fallback {
            let (fallback_entity, fallback_type, fallback_field) = extract_risk_entity_from_alert(
                rule.risk_entity_field.as_deref(),
                entity_key,
                events,
            );
            if !fallback_entity.is_empty() {
                risk_result.entity = fallback_entity;
                risk_result.entity_field = fallback_field.or(risk_result.entity_field);
                explicit_entity_type.unwrap_or(fallback_type)
            } else {
                String::new()
            }
        } else {
            explicit_entity_type.unwrap_or_else(|| {
                let target_rows: &[Value] = match winning_idx {
                    Some(idx) => events.get(idx).map(std::slice::from_ref).unwrap_or(&[]),
                    None => events,
                };
                infer_risk_entity_type_for_rows(
                    &risk_result.entity,
                    risk_result.entity_field.as_deref(),
                    target_rows,
                )
                .to_string()
            })
        };
        (risk_result, entity_type, winning_idx)
    }
}

fn empty_plan(rule: &DetectionRule, outcome: NanoSignalOutcome) -> NanoSignalPlan {
    NanoSignalPlan {
        outcome,
        rule_id: rule.id,
        rule_name: rule.name.clone(),
        severity: rule.severity,
        alert_mode: rule.alert_mode,
        rule_mode: rule.mode,
        match_count: 0,
        matched_events: Vec::new(),
        dedup_hash: None,
        pending_suppression_claim: None,
        risk_result: RiskResult::new(0, 0, String::new(), None, Vec::new()),
        risk_entity_type: String::new(),
        origin_source_types: Vec::new(),
        tenant_id: None,
        finding_2004: None,
    }
}
