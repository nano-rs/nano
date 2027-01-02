// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic Event-Time Cross-Family Fusion Reducer (`NAN-6532`).
//!
//! Pure, zero-LLM correlation engine immune to delivery lag and stage pacing:
//! - **NO wall-clock exponential decay** — all correlation windows run strictly
//!   on authoritative `event_time`.
//! - **Anti-loop guard** — rejects derived producer lineages (`fusion`,
//!   `hunt_escalation`, `shadow_investigation`, `case_notebook`,
//!   `soar_response`) and self-derived `class_uid = 2004` alerts.
//! - **1 origin counted once** — deduplicates by `(origin_id, entity_key)`
//!   across all families on an entity so a rule match + RBA delta + alert from
//!   one underlying event counts ONCE.
//! - **1 vote per family** — repeats within a family update timestamps and
//!   top-20 evidence IDs without casting additional votes.
//! - **Deterministic AlertNow rules (0 tokens):**
//!   - (A) `>= 3` distinct families across `>= 2` independent telemetry domains
//!     within `60 minutes` of event time; OR
//!   - (B) `>= 2` distinct families in valid temporal order within `30 minutes`
//!     of event time when at least one is `CredentialAbuse` or `PrivilegeGrant`; OR
//!   - (C) any human-approved `CriticalTripwire`.
//! - **InvestigateOnly:** `>= 3` distinct families within `7 days` of event time
//!   (slow/paced chains, armed for Phase 3 Decision AI / scoped wake without paging).
//! - **Benign suppression & open-case semantics:**
//!   - New family on an open entity updates the existing grouped case ONCE;
//!     repeats of already-seen families are quiet.
//!   - Benign dismissal suppresses ONLY the reviewed family set for 24h; ANY
//!     new unreviewed family immediately breaks suppression.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::linker::{
    intersect_visibility_scopes, EntityLinker, LinkRejectReason, SessionAttestation,
};
use super::types::{
    check_anti_loop_guard, resolve_global_entity_cap_from_budget, CaseAction, EntityFusionState,
    EntityRef, EvidenceFamily, FamilyObservationBucket, FusionDecision, FusionMode,
    FusionObservation, FusionStatus, ShadowDecisionEvent, TriggerRule, VisibilityScope,
    BENIGN_SUPPRESSION_DURATION_SECS, DEFAULT_MAX_ENTITIES_PER_TENANT,
    INVESTIGATE_ONLY_WINDOW_SECS, MAX_EVIDENCE_IDS_PER_FAMILY, THREE_FAMILY_WINDOW_SECS,
    TWO_FAMILY_HIGH_RISK_WINDOW_SECS,
};

/// Result of ingesting a single [`FusionObservation`] into [`FusionEngine`].
#[derive(Debug, Clone)]
pub enum IngestResult {
    /// Rejected by the producer-lineage or self-derived 2004 anti-loop guard.
    RejectedLoop { reason: String },
    /// Ignored because the engine is configured in [`FusionMode::Off`].
    Disabled,
    /// Underlying `(origin_id, entity_key)` was already counted on this entity.
    DuplicateOrigin {
        entity: EntityRef,
        origin_id: String,
    },
    /// Processed and evaluated (primary entity + any directly session-linked
    /// 1-hop principals that crossed a decision threshold).
    Processed {
        primary: EntityEvaluation,
        linked_evaluations: Vec<EntityEvaluation>,
        evicted_entities: usize,
    },
}

/// Evaluation outcome for one entity after ingesting an observation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityEvaluation {
    pub tenant_id: String,
    pub scope_hash: String,
    pub entity: EntityRef,
    pub decision: FusionDecision,
    pub case_action: CaseAction,
    pub status: FusionStatus,
    pub revision: i64,
    pub shadow_event: Option<ShadowDecisionEvent>,
}

/// Valid kill-chain temporal order check for the 2-family 30-minute rule
/// (`>= 2` distinct families in valid temporal order within 30 minutes when at
/// least one is `CredentialAbuse` or `PrivilegeGrant`).
///
/// Rejects backwards causal pairs (e.g., `CloudExfil -> PrivilegeGrant` or
/// `Tampering -> CredentialAbuse`) while admitting realistic progressions:
/// - Early/access/exec stages (`Execution`, `IdentitySession`, `LateralFanout`,
///   `ClusterAccess`) -> `CredentialAbuse` or `PrivilegeGrant`
/// - `CredentialAbuse` -> any distinct downstream family
/// - `PrivilegeGrant` -> any distinct downstream family
pub fn is_valid_two_family_pair(earlier: EvidenceFamily, later: EvidenceFamily) -> bool {
    if earlier == later {
        return false;
    }
    if earlier.is_high_risk_anchor() {
        return true;
    }
    if later.is_high_risk_anchor() {
        return matches!(
            earlier,
            EvidenceFamily::Execution
                | EvidenceFamily::IdentitySession
                | EvidenceFamily::LateralFanout
                | EvidenceFamily::ClusterAccess
                | EvidenceFamily::CredentialAbuse
                | EvidenceFamily::PrivilegeGrant
        );
    }
    false
}

/// Internal event point extracted from one entity's family bucket for pure
/// event-time sliding-window evaluation.
#[derive(Debug, Clone)]
pub struct EvaluationBucket<'a> {
    pub entity: EntityRef,
    pub bucket: &'a FamilyObservationBucket,
    /// Optional time bounds enforced by a direct session link when this bucket
    /// belongs to a 1-hop session-attested neighbor.
    pub session_window: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

#[derive(Debug, Clone)]
struct EventPoint<'a> {
    event_time: DateTime<Utc>,
    family: EvidenceFamily,
    domain: &'a str,
    entity: EntityRef,
    evidence_ids: &'a [String],
    critical_tripwire_approved: bool,
}

/// Pure, stateless event-time rule evaluator over a set of entity family buckets.
/// Zero wall-clock decay; strictly driven by `event_time`.
pub fn evaluate_event_time_rules(
    buckets: &[EvaluationBucket<'_>],
    effective_scope: VisibilityScope,
) -> FusionDecision {
    evaluate_event_time_rules_with_alerted(buckets, effective_scope, &BTreeSet::new())
}

/// Event-time rule evaluator aware of `already_alerted` families so a fresh
/// attack window/pair containing unalerted families is ALWAYS preferred over an
/// older already-alerted window on the same entity (P1-3).
pub fn evaluate_event_time_rules_with_alerted(
    buckets: &[EvaluationBucket<'_>],
    effective_scope: VisibilityScope,
    already_alerted: &BTreeSet<EvidenceFamily>,
) -> FusionDecision {
    let mut points: Vec<EventPoint<'_>> = Vec::new();
    let mut all_families: BTreeSet<EvidenceFamily> = BTreeSet::new();
    let mut all_domains: BTreeSet<String> = BTreeSet::new();

    for eb in buckets {
        let valid_times: Vec<DateTime<Utc>> = if eb.bucket.event_time_samples.is_empty() {
            vec![eb.bucket.first_event_time, eb.bucket.last_event_time]
        } else {
            eb.bucket.event_time_samples.clone()
        };

        let mut matched_any = false;
        for ts in valid_times {
            if let Some((from, until)) = eb.session_window {
                if ts < from || ts > until {
                    continue;
                }
            }
            matched_any = true;
            points.push(EventPoint {
                event_time: ts,
                family: eb.bucket.family,
                domain: eb.bucket.domain.as_str(),
                entity: eb.entity.clone(),
                evidence_ids: &eb.bucket.evidence_ids,
                critical_tripwire_approved: eb.bucket.critical_tripwire_approved,
            });
        }
        if matched_any {
            all_families.insert(eb.bucket.family);
            all_domains.insert(eb.bucket.domain.as_str().to_string());
        }
    }

    points.sort_by_key(|p| p.event_time);

    // Rule C: Any human-approved critical tripwire fires immediately.
    if let Some(tw) = points
        .iter()
        .find(|p| p.family == EvidenceFamily::CriticalTripwire && p.critical_tripwire_approved)
    {
        let mut evidence_ids = Vec::new();
        let mut entities = BTreeSet::new();
        for p in &points {
            entities.insert(p.entity.clone());
            for eid in p.evidence_ids {
                if evidence_ids.len() < MAX_EVIDENCE_IDS_PER_FAMILY
                    && !evidence_ids.contains(eid)
                {
                    evidence_ids.push(eid.clone());
                }
            }
        }
        if evidence_ids.is_empty() {
            evidence_ids.extend(tw.evidence_ids.iter().cloned());
        }
        return FusionDecision::AlertNow {
            trigger: TriggerRule::ApprovedCriticalTripwire,
            families: all_families.into_iter().collect(),
            domains: all_domains.into_iter().collect(),
            contributing_entities: entities.into_iter().collect(),
            effective_scope,
            evidence_ids,
            is_critical_tripwire: true,
        };
    }

    // Rule A: >= 3 distinct families across >= 2 independent domains within 60 minutes (event time).
    // Prefers windows containing unalerted families and fresher window_end over stale alerted windows!
    let rule_a_match = find_window_match(
        &points,
        Duration::seconds(THREE_FAMILY_WINDOW_SECS),
        3,
        2,
        already_alerted,
    );

    // Rule B: >= 2 distinct families in valid temporal order within 30 minutes when
    // at least one is CredentialAbuse or PrivilegeGrant.
    // Scans ALL valid pairs rather than returning on the first match so an older
    // already-alerted pair can NEVER swallow a fresh unalerted chain!
    let rule_b_match = find_best_two_family_pair(
        &points,
        Duration::seconds(TWO_FAMILY_HIGH_RISK_WINDOW_SECS),
        already_alerted,
    );

    // Choose between Rule A and Rule B:
    // - If Rule A exists and EITHER has unalerted families OR Rule B has no unalerted families, prefer Rule A.
    // - If Rule A is completely stale (all families already alerted) while Rule B introduces a fresh unalerted family, fire Rule B!
    match (rule_a_match, rule_b_match) {
        (Some(hit_a), Some(hit_b))
            if hit_a.unalerted_count == 0 && hit_b.unalerted_count > 0 =>
        {
            return FusionDecision::AlertNow {
                trigger: TriggerRule::TwoOrderedHighRisk30m,
                families: hit_b.families,
                domains: hit_b.domains,
                contributing_entities: hit_b.entities,
                effective_scope,
                evidence_ids: hit_b.evidence_ids,
                is_critical_tripwire: false,
            };
        }
        (Some(hit_a), _) => {
            return FusionDecision::AlertNow {
                trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                families: hit_a.families,
                domains: hit_a.domains,
                contributing_entities: hit_a.entities,
                effective_scope,
                evidence_ids: hit_a.evidence_ids,
                is_critical_tripwire: false,
            };
        }
        (None, Some(hit_b)) => {
            return FusionDecision::AlertNow {
                trigger: TriggerRule::TwoOrderedHighRisk30m,
                families: hit_b.families,
                domains: hit_b.domains,
                contributing_entities: hit_b.entities,
                effective_scope,
                evidence_ids: hit_b.evidence_ids,
                is_critical_tripwire: false,
            };
        }
        (None, None) => {}
    }

    // InvestigateOnly: >= 3 distinct families within 7 days of event time (no page yet).
    if let Some(hit) = find_window_match(
        &points,
        Duration::seconds(INVESTIGATE_ONLY_WINDOW_SECS),
        3,
        1,
        already_alerted,
    ) {
        return FusionDecision::InvestigateOnly {
            trigger: TriggerRule::ThreeFamiliesWithin7d,
            families: hit.families,
            domains: hit.domains,
            contributing_entities: hit.entities,
            effective_scope,
            evidence_ids: hit.evidence_ids,
        };
    }

    FusionDecision::Warm {
        families: all_families.into_iter().collect(),
        domains: all_domains.into_iter().collect(),
    }
}

struct WindowMatch {
    families: Vec<EvidenceFamily>,
    domains: Vec<String>,
    entities: Vec<EntityRef>,
    evidence_ids: Vec<String>,
    unalerted_count: usize,
    window_end: DateTime<Utc>,
}

fn is_better_window_match(cand: &WindowMatch, prev: &WindowMatch) -> bool {
    let cand_has_new = cand.unalerted_count > 0;
    let prev_has_new = prev.unalerted_count > 0;
    (
        cand_has_new,
        cand.unalerted_count,
        cand.families.len(),
        cand.domains.len(),
        cand.window_end,
    ) > (
        prev_has_new,
        prev.unalerted_count,
        prev.families.len(),
        prev.domains.len(),
        prev.window_end,
    )
}

fn find_window_match(
    sorted_points: &[EventPoint<'_>],
    max_window: Duration,
    min_families: usize,
    min_domains: usize,
    already_alerted: &BTreeSet<EvidenceFamily>,
) -> Option<WindowMatch> {
    if sorted_points.len() < min_families {
        return None;
    }
    let mut left = 0usize;
    let mut best: Option<WindowMatch> = None;

    for right in 0..sorted_points.len() {
        while sorted_points[right].event_time - sorted_points[left].event_time > max_window {
            left += 1;
        }
        let slice = &sorted_points[left..=right];
        let mut fams = BTreeSet::new();
        let mut doms = BTreeSet::new();
        for p in slice {
            fams.insert(p.family);
            doms.insert(p.domain.to_string());
        }
        if fams.len() >= min_families && doms.len() >= min_domains {
            let mut entities = BTreeSet::new();
            let mut evidence_ids = Vec::new();
            for p in slice {
                entities.insert(p.entity.clone());
                for eid in p.evidence_ids {
                    if evidence_ids.len() < MAX_EVIDENCE_IDS_PER_FAMILY
                        && !evidence_ids.contains(eid)
                    {
                        evidence_ids.push(eid.clone());
                    }
                }
            }
            let unalerted_count = fams
                .iter()
                .filter(|f| !already_alerted.contains(f))
                .count();
            let cand = WindowMatch {
                families: fams.into_iter().collect(),
                domains: doms.into_iter().collect(),
                entities: entities.into_iter().collect(),
                evidence_ids,
                unalerted_count,
                window_end: sorted_points[right].event_time,
            };
            let replace = match &best {
                None => true,
                Some(prev) => is_better_window_match(&cand, prev),
            };
            if replace {
                best = Some(cand);
            }
        }
    }
    best
}

fn find_best_two_family_pair(
    sorted_points: &[EventPoint<'_>],
    max_span: Duration,
    already_alerted: &BTreeSet<EvidenceFamily>,
) -> Option<WindowMatch> {
    let mut best: Option<WindowMatch> = None;
    for (i, earlier) in sorted_points.iter().enumerate() {
        for later in &sorted_points[i + 1..] {
            let delta = later.event_time - earlier.event_time;
            if delta > max_span {
                break;
            }
            if delta >= Duration::zero() && is_valid_two_family_pair(earlier.family, later.family) {
                let mut fams = BTreeSet::new();
                fams.insert(earlier.family);
                fams.insert(later.family);
                let mut doms = BTreeSet::new();
                doms.insert(earlier.domain.to_string());
                doms.insert(later.domain.to_string());
                let mut ents = BTreeSet::new();
                ents.insert(earlier.entity.clone());
                ents.insert(later.entity.clone());
                let mut evidence_ids = Vec::new();
                for src in [earlier.evidence_ids, later.evidence_ids] {
                    for eid in src {
                        if evidence_ids.len() < MAX_EVIDENCE_IDS_PER_FAMILY
                            && !evidence_ids.contains(eid)
                        {
                            evidence_ids.push(eid.clone());
                        }
                    }
                }
                let unalerted_count = fams
                    .iter()
                    .filter(|f| !already_alerted.contains(f))
                    .count();
                let cand = WindowMatch {
                    families: fams.into_iter().collect(),
                    domains: doms.into_iter().collect(),
                    entities: ents.into_iter().collect(),
                    evidence_ids,
                    unalerted_count,
                    window_end: later.event_time,
                };
                let replace = match &best {
                    None => true,
                    Some(prev) => is_better_window_match(&cand, prev),
                };
                if replace {
                    best = Some(cand);
                }
            }
        }
    }
    best
}

/// Composite key uniquely identifying an entity in fusion memory.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntityMemoryKey {
    pub tenant_id: String,
    pub scope_hash: String,
    pub entity: EntityRef,
}

#[derive(Debug, Clone)]
struct EntityRecord {
    state: EntityFusionState,
    buckets: BTreeMap<EvidenceFamily, FamilyObservationBucket>,
    /// Shadow-mode dedup set so repeated identical families don't emit duplicate
    /// `would_alert` shadow records.
    shadow_alerted_families: BTreeSet<EvidenceFamily>,
    /// Shadow-mode dedup flag so `would_investigate` emits once without placing
    /// non-alertable `InvestigateOnly` entities into `FusionStatus::Armed` (R3 P2-1).
    shadow_investigated: bool,
}

impl EntityRecord {
    fn compute_priority_score(&self) -> i32 {
        let fam_score: i32 = self
            .state
            .families_seen
            .iter()
            .map(|f| f.priority_weight())
            .sum();
        let dom_bonus = (self.state.domains_seen.len() as i32) * 10;
        let slow_chain_bonus = if self.state.families_seen.len() >= 3
            && self.state.status == FusionStatus::Warm
        {
            250
        } else {
            0
        };
        let status_bonus = match self.state.status {
            FusionStatus::Alerted => 1_000,
            FusionStatus::Armed => 500,
            FusionStatus::Warm => 50,
            FusionStatus::Cooldown => 10,
            FusionStatus::Cold => 0,
        };
        fam_score + dom_bonus + slow_chain_bonus + status_bonus
    }

    fn has_origin_id(&self, origin_id: &str) -> bool {
        if origin_id.trim().is_empty() {
            return false;
        }
        self.buckets.values().any(|b| {
            b.origin_id == origin_id || b.seen_origin_ids.iter().any(|o| o == origin_id)
        })
    }
}

/// Deterministic cross-family entity fusion engine managing entity buckets,
/// strict non-transitive session links, suppression/re-escalation semantics,
/// and bounded per-tenant capacity eviction.
#[derive(Debug, Clone)]
pub struct FusionEngine {
    mode: FusionMode,
    max_entities_per_tenant: usize,
    /// Global cap across all tenants derived from container RAM via `nano-budget`.
    max_global_entities: usize,
    /// When `true` (used by `EntityFusionWorker`), Active-mode alerts hold the
    /// entity at `Armed` until `confirm_alert_delivered` commits `Alerted` +
    /// `alerted_families` AFTER downstream alert/case delivery succeeds (P1-2).
    defer_alert_commit: bool,
    linker: EntityLinker,
    records: HashMap<EntityMemoryKey, EntityRecord>,
}

impl Default for FusionEngine {
    fn default() -> Self {
        Self::new(FusionMode::Active)
    }
}

impl FusionEngine {
    pub fn new(mode: FusionMode) -> Self {
        Self {
            mode,
            max_entities_per_tenant: DEFAULT_MAX_ENTITIES_PER_TENANT,
            max_global_entities: resolve_global_entity_cap_from_budget(),
            defer_alert_commit: false,
            linker: EntityLinker::new(),
            records: HashMap::new(),
        }
    }

    pub fn with_max_entities_per_tenant(mut self, cap: usize) -> Self {
        self.max_entities_per_tenant = cap.max(1);
        self
    }

    pub fn with_max_global_entities(mut self, cap: usize) -> Self {
        self.max_global_entities = cap.max(1);
        self
    }

    /// Enable deferred `Alerted` commit so `EntityFusionWorker` marks an entity
    /// `Alerted` (and persists `alerted_families`) ONLY after downstream
    /// `AlertRepository` / `CaseGroupingHook` delivery succeeds (P1-2).
    pub fn with_defer_alert_commit(mut self, defer: bool) -> Self {
        self.defer_alert_commit = defer;
        self
    }

    pub fn total_entity_count(&self) -> usize {
        self.records.len()
    }

    pub fn mode(&self) -> FusionMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: FusionMode) {
        self.mode = mode;
    }

    pub fn linker(&self) -> &EntityLinker {
        &self.linker
    }

    /// Register a verified time-valid session or federation attestation link.
    pub fn register_session_attestation(
        &mut self,
        att: &SessionAttestation,
        now: DateTime<Utc>,
    ) -> Result<VisibilityScope, LinkRejectReason> {
        let scope = self.linker.register_attestation(att, now)?;
        // Refresh cached session links on any already-tracked entities.
        let tenant = att.tenant_id.trim().to_string();
        for ent in [&att.source, &att.target] {
            let stored = self.linker.stored_links(&tenant, ent);
            for (k, rec) in &mut self.records {
                if k.tenant_id == tenant && k.entity == *ent {
                    rec.state.session_links = stored.clone();
                }
            }
        }
        Ok(scope)
    }

    /// Load or inspect the current [`EntityFusionState`] for an entity.
    pub fn get_state(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
    ) -> Option<&EntityFusionState> {
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        self.records.get(&key).map(|r| &r.state)
    }

    /// Return the current family buckets for an entity (for persistence or assertions).
    pub fn get_buckets(
        &self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
    ) -> Option<&BTreeMap<EvidenceFamily, FamilyObservationBucket>> {
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        self.records.get(&key).map(|r| &r.buckets)
    }

    /// Count tracked entities for `tenant_id`.
    pub fn tenant_entity_count(&self, tenant_id: &str) -> usize {
        let t = tenant_id.trim();
        self.records.keys().filter(|k| k.tenant_id == t).count()
    }

    /// Stamp a persisted case ID returned by `CaseGroupingHook` onto the entity state.
    pub fn link_case(
        &mut self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        case_id: Uuid,
        alerted_families: &[EvidenceFamily],
    ) {
        self.confirm_alert_delivered(
            tenant_id,
            scope_hash,
            entity,
            Some(case_id),
            alerted_families,
        );
    }

    /// Confirm that a deterministic fusion alert was durably delivered (with or
    /// without a grouped `case_id` in open-core mode), transitioning the entity
    /// to `Alerted` and recording `alerted_families` (P1-2).
    pub fn confirm_alert_delivered(
        &mut self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        case_id: Option<Uuid>,
        alerted_families: &[EvidenceFamily],
    ) {
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        if let Some(rec) = self.records.get_mut(&key) {
            if let Some(cid) = case_id {
                rec.state.linked_case_id = Some(cid);
            }
            rec.state.status = FusionStatus::Alerted;
            for f in alerted_families {
                rec.state.alerted_families.insert(*f);
            }
            rec.state.revision += 1;
            rec.state.priority_score = rec.compute_priority_score();
        }
    }

    /// Handle closure or benign/false-positive dismissal of a fusion-linked case:
    /// clears `linked_case_id` and, when `is_benign_or_fp == true`, activates
    /// 24-hour family-scoped suppression over the reviewed `alerted_families` (P2-2).
    pub fn mark_case_closed_or_dismissed(
        &mut self,
        case_id: Uuid,
        is_benign_or_fp: bool,
        at: DateTime<Utc>,
    ) -> usize {
        let mut updated = 0usize;
        for rec in self.records.values_mut() {
            if rec.state.linked_case_id == Some(case_id) {
                rec.state.linked_case_id = None;
                if is_benign_or_fp {
                    rec.state.suppressed_families = rec.state.alerted_families.clone();
                    rec.state.suppressed_until =
                        Some(at + Duration::seconds(BENIGN_SUPPRESSION_DURATION_SECS));
                    rec.state.status = FusionStatus::Cooldown;
                } else if rec.state.status == FusionStatus::Alerted {
                    rec.state.status = FusionStatus::Cooldown;
                }
                rec.state.revision += 1;
                rec.state.priority_score = rec.compute_priority_score();
                updated += 1;
            }
        }
        updated
    }

    /// Mark an entity's reviewed family set as benign-dismissed for 24 hours.
    ///
    /// Suppresses ONLY `reviewed_families` until `at + 24h`. Any NEW unreviewed
    /// family immediately breaks suppression on arrival.
    pub fn mark_benign_dismissed(
        &mut self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        reviewed_families: impl IntoIterator<Item = EvidenceFamily>,
        at: DateTime<Utc>,
    ) {
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        if let Some(rec) = self.records.get_mut(&key) {
            rec.state.suppressed_families = reviewed_families.into_iter().collect();
            rec.state.suppressed_until =
                Some(at + Duration::seconds(BENIGN_SUPPRESSION_DURATION_SECS));
            if rec.state.linked_case_id.is_none() {
                rec.state.status = FusionStatus::Cooldown;
            }
            rec.state.revision += 1;
            rec.state.priority_score = rec.compute_priority_score();
        }
    }

    /// Re-evaluate an `Armed` entity (for bounded delivery retry when a prior
    /// `deliver_evaluation` failed transiently on an isolated `CriticalTripwire`
    /// or chain, R2 P2-2). Returns `Some((EntityEvaluation, sensor_id))` ONLY when
    /// the entity is `Armed` and still produces an `AlertNow` action ready for delivery.
    pub fn evaluate_armed_retry(
        &mut self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        now: DateTime<Utc>,
    ) -> Option<(EntityEvaluation, String)> {
        if self.mode != FusionMode::Active {
            return None;
        }
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        let (incoming_family, event_time, sensor_id) = {
            let rec = self.records.get(&key)?;
            if rec.state.status != FusionStatus::Armed {
                return None;
            }
            let latest_bucket = rec
                .buckets
                .values()
                .max_by_key(|b| b.last_arrival_time)?;
            (
                latest_bucket.family,
                rec.state.last_event_time,
                latest_bucket
                    .sensor_id
                    .clone()
                    .unwrap_or_else(|| "fusion_armed_retry".to_string()),
            )
        };
        let eval = self.evaluate_entity_after_observation(&key, incoming_family, event_time, now);
        if matches!(
            eval.case_action,
            CaseAction::OpenOrAttachCase { .. } | CaseAction::UpdateExistingCase { .. }
        ) {
            Some((eval, sensor_id))
        } else {
            None
        }
    }

    /// Attach an evaluated [`LazyNoveltyOutcome`] onto the entity's most recent
    /// observation bucket metadata in memory (R2 P1-3), returning the updated
    /// bucket's [`EvidenceFamily`] and JSON payload for Postgres persistence.
    pub fn attach_lazy_novelty(
        &mut self,
        tenant_id: &str,
        scope_hash: &str,
        entity: &EntityRef,
        dim: &str,
        val: &str,
        outcome: &super::types::LazyNoveltyOutcome,
        evaluated_at: DateTime<Utc>,
    ) -> Option<(EvidenceFamily, serde_json::Value)> {
        let key = EntityMemoryKey {
            tenant_id: tenant_id.trim().to_string(),
            scope_hash: scope_hash.trim().to_string(),
            entity: entity.clone(),
        };
        let rec = self.records.get_mut(&key)?;
        let latest_family = rec
            .buckets
            .values()
            .max_by_key(|b| b.last_arrival_time)?
            .family;
        let payload = serde_json::json!({
            "dim": dim,
            "val": val,
            "outcome": outcome,
            "evaluated_at": evaluated_at.to_rfc3339(),
        });
        if let Some(bucket) = rec.buckets.get_mut(&latest_family) {
            if let Some(obj) = bucket.metadata.as_object_mut() {
                obj.insert("_nano_lazy_novelty".to_string(), payload.clone());
            } else {
                bucket.metadata = serde_json::json!({ "_nano_lazy_novelty": payload.clone() });
            }
        }
        Some((latest_family, payload))
    }

    /// Hydrate an entity's persisted state and buckets (e.g., from PostgreSQL on
    /// restart or worker tick before reducing a batch), restoring its persisted
    /// `session_links` back into [`EntityLinker`] so restarts never lose verified
    /// 1-hop edges (P1-1).
    pub fn hydrate_entity(
        &mut self,
        mut state: EntityFusionState,
        buckets: Vec<FamilyObservationBucket>,
    ) {
        // Re-hydrate persisted verified session links into the linker BEFORE storing state!
        if !state.session_links.is_empty() {
            self.linker
                .hydrate_links(&state.tenant_id, &state.entity, &state.session_links);
            state.session_links = self.linker.stored_links(&state.tenant_id, &state.entity);
        }
        let key = EntityMemoryKey {
            tenant_id: state.tenant_id.clone(),
            scope_hash: state.scope_hash.clone(),
            entity: state.entity.clone(),
        };
        let mut map = BTreeMap::new();
        for b in buckets {
            map.insert(b.family, b);
        }
        let mut rec = EntityRecord {
            state,
            buckets: map,
            shadow_alerted_families: BTreeSet::new(),
            shadow_investigated: false,
        };
        rec.state.priority_score = rec.compute_priority_score();
        self.records.insert(key, rec);
    }

    /// Ingest one normalized [`FusionObservation`] and evaluate deterministic
    /// cross-family rules for the target entity AND any direct 1-hop
    /// session-attested peer principals (strictly non-transitive, zero score
    /// forwarding).
    pub fn ingest(&mut self, obs: FusionObservation) -> IngestResult {
        if self.mode == FusionMode::Off {
            return IngestResult::Disabled;
        }
        if let Err(reason) = check_anti_loop_guard(&obs) {
            return IngestResult::RejectedLoop { reason };
        }

        let tenant_id = {
            let t = obs.tenant_id.trim();
            if t.is_empty() {
                "default".to_string()
            } else {
                t.to_string()
            }
        };
        let scope_hash = obs.scope.scope_hash();
        let key = EntityMemoryKey {
            tenant_id: tenant_id.clone(),
            scope_hash: scope_hash.clone(),
            entity: obs.entity.clone(),
        };

        // 1. Origin deduplication: 1 underlying event counts ONCE on this entity.
        if let Some(existing) = self.records.get(&key) {
            if existing.has_origin_id(&obs.origin_id) {
                return IngestResult::DuplicateOrigin {
                    entity: obs.entity,
                    origin_id: obs.origin_id,
                };
            }
        }

        // 2. Upsert (entity, family) bucket in-place (1 vote per family).
        let stored_links = self.linker.stored_links(&tenant_id, &obs.entity);
        let rec = self.records.entry(key.clone()).or_insert_with(|| {
            let mut families_seen = BTreeSet::new();
            families_seen.insert(obs.family);
            let mut domains_seen = BTreeSet::new();
            domains_seen.insert(obs.domain.as_str().to_string());
            let mut vis = obs.scope.clone();
            for st in &obs.source_types {
                let norm = st.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    vis.source_types.insert(norm);
                }
            }
            EntityRecord {
                state: EntityFusionState {
                    tenant_id: tenant_id.clone(),
                    scope_hash: scope_hash.clone(),
                    entity: obs.entity.clone(),
                    families_seen,
                    domains_seen,
                    first_event_time: obs.event_time,
                    last_event_time: obs.event_time,
                    last_arrival_time: obs.arrival_time,
                    status: FusionStatus::Cold,
                    linked_case_id: None,
                    revision: 0,
                    alerted_families: BTreeSet::new(),
                    suppressed_families: BTreeSet::new(),
                    suppressed_until: None,
                    wake_count_24h: 0,
                    last_wake_at: None,
                    session_links: stored_links.clone(),
                    visibility_scope: vis,
                    priority_score: 0,
                },
                buckets: BTreeMap::new(),
                shadow_alerted_families: BTreeSet::new(),
                shadow_investigated: false,
            }
        });

        match rec.buckets.get_mut(&obs.family) {
            Some(bucket) => bucket.merge_observation(&obs),
            None => {
                rec.buckets
                    .insert(obs.family, FamilyObservationBucket::from_observation(&obs));
            }
        }

        // Update entity state envelope.
        rec.state.families_seen.insert(obs.family);
        rec.state.domains_seen.insert(obs.domain.as_str().to_string());
        if obs.event_time < rec.state.first_event_time {
            rec.state.first_event_time = obs.event_time;
        }
        if obs.event_time > rec.state.last_event_time {
            rec.state.last_event_time = obs.event_time;
        }
        if obs.arrival_time > rec.state.last_arrival_time {
            rec.state.last_arrival_time = obs.arrival_time;
        }
        for st in &obs.source_types {
            let norm = st.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                rec.state.visibility_scope.source_types.insert(norm);
            }
        }
        rec.state.session_links = stored_links;
        rec.state.revision += 1;

        // 3. Evaluate primary entity.
        let primary = self.evaluate_entity_after_observation(&key, obs.family, obs.event_time, obs.arrival_time);

        // 4. Check direct 1-hop session-attested peer principals valid at `obs.event_time`
        //    (e.g., `workload` event re-evaluates its directly linked `user` principal,
        //    strictly 1-hop from that principal, NEVER transitive and NEVER mutating
        //    neighbor buckets!).
        let direct_peers = self
            .linker
            .direct_links_at(&tenant_id, &obs.entity, obs.event_time);
        let mut linked_evaluations = Vec::new();
        for link in direct_peers {
            // Find matching peer entity records in the same tenant whose visibility scope
            // is compatible with the link's effective scope.
            let matching_peer_keys: Vec<EntityMemoryKey> = self
                .records
                .iter()
                .filter(|(pk, prec)| {
                    pk.tenant_id == tenant_id
                        && pk.entity == link.peer
                        && intersect_visibility_scopes(
                            &prec.state.visibility_scope,
                            &link.effective_scope,
                        )
                        .is_some()
                })
                .map(|(pk, _)| pk.clone())
                .collect();

            for peer_key in matching_peer_keys {
                let eval = self.evaluate_entity_after_observation(
                    &peer_key,
                    obs.family,
                    obs.event_time,
                    obs.arrival_time,
                );
                if matches!(
                    eval.decision,
                    FusionDecision::AlertNow { .. } | FusionDecision::InvestigateOnly { .. }
                ) {
                    linked_evaluations.push(eval);
                }
            }
        }

        // 5. Enforce bounded per-tenant capacity (default 50k rows/tenant) AND global
        //    RAM-budgeted cap across all tenants, evicting lowest-priority non-armed
        //    rows and their linker edges first (P2-1).
        let evicted_entities = self.enforce_tenant_capacity(&tenant_id, &key)
            + self.enforce_global_capacity(&key);

        IngestResult::Processed {
            primary,
            linked_evaluations,
            evicted_entities,
        }
    }

    fn evaluate_entity_after_observation(
        &mut self,
        key: &EntityMemoryKey,
        incoming_family: EvidenceFamily,
        event_time: DateTime<Utc>,
        arrival_time: DateTime<Utc>,
    ) -> EntityEvaluation {
        // Gather owned buckets + strictly 1-hop direct verified session-linked neighbor buckets
        // with compatible visibility scope clamping.
        let (mut decision, active_links, incoming_domain) = {
            let rec = self
                .records
                .get(key)
                .expect("entity record exists during evaluation");

            let incoming_domain = rec
                .buckets
                .get(&incoming_family)
                .map(|b| b.domain.as_str().to_string());
            let mut effective_scope = rec.state.visibility_scope.clone();
            let mut eval_buckets: Vec<EvaluationBucket<'_>> = rec
                .buckets
                .values()
                .map(|b| EvaluationBucket {
                    entity: key.entity.clone(),
                    bucket: b,
                    session_window: None,
                })
                .collect();

            let direct_links = self.linker.stored_links(&key.tenant_id, &key.entity);
            let mut used_links = Vec::new();
            for link in &direct_links {
                // Only inspect direct 1-hop peers in the same tenant with compatible scopes.
                for (peer_key, peer_rec) in &self.records {
                    if peer_key.tenant_id != key.tenant_id || peer_key.entity != link.peer {
                        continue;
                    }
                    let Some(clamped) = intersect_visibility_scopes(
                        &effective_scope,
                        &peer_rec.state.visibility_scope,
                    )
                    .and_then(|s| intersect_visibility_scopes(&s, &link.effective_scope)) else {
                        // Fail closed: refuse incompatible cross-scope join!
                        continue;
                    };
                    let mut contributed = false;
                    for b in peer_rec.buckets.values() {
                        // Include neighbor bucket strictly within the session link's validity window.
                        if b.event_time_samples
                            .iter()
                            .any(|ts| link.is_valid_at(*ts))
                            || link.is_valid_at(b.first_event_time)
                            || link.is_valid_at(b.last_event_time)
                        {
                            eval_buckets.push(EvaluationBucket {
                                entity: peer_key.entity.clone(),
                                bucket: b,
                                session_window: Some((link.valid_from, link.valid_until)),
                            });
                            contributed = true;
                        }
                    }
                    if contributed {
                        effective_scope = clamped;
                        used_links.push(link.clone());
                    }
                }
            }

            (
                evaluate_event_time_rules_with_alerted(
                    &eval_buckets,
                    effective_scope,
                    &rec.state.alerted_families,
                ),
                used_links,
                incoming_domain,
            )
        };

        let rec = self
            .records
            .get_mut(key)
            .expect("entity record exists for transition");

        // Benign suppression check:
        // Suppresses ONLY the reviewed family set for 24h; ANY new unreviewed
        // family immediately breaks suppression!
        let mut suppression_broken = false;
        if let Some(until) = rec.state.suppressed_until {
            if arrival_time < until {
                if rec.state.suppressed_families.contains(&incoming_family) {
                    rec.state.priority_score = rec.compute_priority_score();
                    return EntityEvaluation {
                        tenant_id: rec.state.tenant_id.clone(),
                        scope_hash: rec.state.scope_hash.clone(),
                        entity: rec.state.entity.clone(),
                        decision,
                        case_action: CaseAction::SuppressedBenign {
                            suppressed_until: until,
                        },
                        status: rec.state.status,
                        revision: rec.state.revision,
                        shadow_event: None,
                    };
                } else {
                    // New unreviewed family breaks benign suppression immediately!
                    rec.state.suppressed_until = None;
                    suppression_broken = true;
                }
            } else {
                // Suppression expired naturally.
                rec.state.suppressed_until = None;
                rec.state.suppressed_families.clear();
            }
        }

        // P2-2: When a new unreviewed family breaks benign suppression, guarantee
        // `decision.families` (and `domains`) include the breaking family so alert
        // payloads, `alerted_families`, and `new_families` reflect it accurately.
        if suppression_broken {
            if let FusionDecision::AlertNow {
                ref mut families,
                ref mut domains,
                ..
            } = decision
            {
                if !families.contains(&incoming_family) {
                    families.push(incoming_family);
                    families.sort();
                }
                if let Some(ref dom) = incoming_domain {
                    if !domains.contains(dom) {
                        domains.push(dom.clone());
                        domains.sort();
                    }
                }
            }
        }

        let now_decision = Utc::now();
        let arrival_to_decision_ms = (now_decision - arrival_time).num_milliseconds().max(0);
        let mut shadow_event = None;

        let case_action = match &decision {
            FusionDecision::AlertNow {
                trigger,
                families,
                domains,
                effective_scope,
                evidence_ids,
                ..
            } => {
                if let Some(case_id) = rec.state.linked_case_id {
                    // Open case already exists for this entity:
                    // - New unalerted family -> update existing grouped case ONCE + notify once.
                    // - Repeat of already-alerted family -> quiet!
                    let new_families: Vec<EvidenceFamily> = families
                        .iter()
                        .copied()
                        .filter(|f| !rec.state.alerted_families.contains(f))
                        .collect();
                    if new_families.is_empty() && !suppression_broken {
                        CaseAction::QuietRepeat { case_id }
                    } else {
                        let effective_new = if new_families.is_empty() {
                            vec![incoming_family]
                        } else {
                            new_families
                        };
                        if self.mode == FusionMode::Shadow {
                            let shadow_new: Vec<EvidenceFamily> = effective_new
                                .iter()
                                .copied()
                                .filter(|f| !rec.shadow_alerted_families.contains(f))
                                .collect();
                            if !shadow_new.is_empty() {
                                for f in &shadow_new {
                                    rec.shadow_alerted_families.insert(*f);
                                }
                                shadow_event = Some(ShadowDecisionEvent {
                                    tenant_id: rec.state.tenant_id.clone(),
                                    scope_hash: rec.state.scope_hash.clone(),
                                    entity: rec.state.entity.clone(),
                                    decision_kind: "would_update_case".to_string(),
                                    trigger_rule: trigger.as_str().to_string(),
                                    families: families.clone(),
                                    domains: domains.clone(),
                                    arrival_to_decision_ms,
                                    evidence_ids: evidence_ids.clone(),
                                    session_links: active_links,
                                    source_types: effective_scope
                                        .source_types
                                        .iter()
                                        .cloned()
                                        .collect(),
                                    event_time,
                                    arrival_time,
                                    decided_at: now_decision,
                                });
                            }
                            CaseAction::QuietRepeat { case_id }
                        } else {
                            if !self.defer_alert_commit {
                                for f in &effective_new {
                                    rec.state.alerted_families.insert(*f);
                                }
                                rec.state.status = FusionStatus::Alerted;
                            } else if rec.state.status != FusionStatus::Alerted {
                                rec.state.status = FusionStatus::Armed;
                            }
                            CaseAction::UpdateExistingCase {
                                case_id,
                                new_families: effective_new,
                                notify_once: true,
                            }
                        }
                    }
                } else if self.mode == FusionMode::Shadow {
                    // Shadow mode: record would_alert without mutating cases!
                    let unseen: Vec<EvidenceFamily> = families
                        .iter()
                        .copied()
                        .filter(|f| !rec.shadow_alerted_families.contains(f))
                        .collect();
                    if !unseen.is_empty() {
                        for f in families {
                            rec.shadow_alerted_families.insert(*f);
                        }
                        rec.state.status = FusionStatus::Armed;
                        shadow_event = Some(ShadowDecisionEvent {
                            tenant_id: rec.state.tenant_id.clone(),
                            scope_hash: rec.state.scope_hash.clone(),
                            entity: rec.state.entity.clone(),
                            decision_kind: "would_alert".to_string(),
                            trigger_rule: trigger.as_str().to_string(),
                            families: families.clone(),
                            domains: domains.clone(),
                            arrival_to_decision_ms,
                            evidence_ids: evidence_ids.clone(),
                            session_links: active_links,
                            source_types: effective_scope.source_types.iter().cloned().collect(),
                            event_time,
                            arrival_time,
                            decided_at: now_decision,
                        });
                    }
                    CaseAction::None
                } else {
                    // Active mode: check if already alerted (no linked_case_id yet in open-core / tests).
                    let new_families: Vec<EvidenceFamily> = families
                        .iter()
                        .copied()
                        .filter(|f| !rec.state.alerted_families.contains(f))
                        .collect();
                    if rec.state.status == FusionStatus::Alerted
                        && new_families.is_empty()
                        && !suppression_broken
                    {
                        CaseAction::None
                    } else {
                        if !self.defer_alert_commit {
                            for f in families {
                                rec.state.alerted_families.insert(*f);
                            }
                            rec.state.status = FusionStatus::Alerted;
                        } else {
                            // Hold at `Armed` until `confirm_alert_delivered` succeeds (P1-2).
                            if rec.state.status != FusionStatus::Alerted {
                                rec.state.status = FusionStatus::Armed;
                            }
                        }
                        CaseAction::OpenOrAttachCase { suppression_broken }
                    }
                }
            }
            FusionDecision::InvestigateOnly {
                trigger,
                families,
                domains,
                effective_scope,
                evidence_ids,
                ..
            } => {
                // R3 P2-1: Reserve `FusionStatus::Armed` strictly for alert-ready pending
                // deliveries / Shadow would-alert so `InvestigateOnly` rows stay `Warm`
                // (with elevated `priority_score`) and NEVER starve `list_pending_armed_entities`!
                if matches!(rec.state.status, FusionStatus::Cold | FusionStatus::Cooldown) {
                    rec.state.status = FusionStatus::Warm;
                }
                if self.mode == FusionMode::Shadow
                    && !rec.shadow_investigated
                    && !matches!(rec.state.status, FusionStatus::Armed | FusionStatus::Alerted)
                {
                    rec.shadow_investigated = true;
                    shadow_event = Some(ShadowDecisionEvent {
                        tenant_id: rec.state.tenant_id.clone(),
                        scope_hash: rec.state.scope_hash.clone(),
                        entity: rec.state.entity.clone(),
                        decision_kind: "would_investigate".to_string(),
                        trigger_rule: trigger.as_str().to_string(),
                        families: families.clone(),
                        domains: domains.clone(),
                        arrival_to_decision_ms,
                        evidence_ids: evidence_ids.clone(),
                        session_links: active_links,
                        source_types: effective_scope.source_types.iter().cloned().collect(),
                        event_time,
                        arrival_time,
                        decided_at: now_decision,
                    });
                }
                CaseAction::InvestigateOnly
            }
            FusionDecision::Warm { .. } => {
                if rec.state.status == FusionStatus::Cold {
                    rec.state.status = FusionStatus::Warm;
                }
                CaseAction::None
            }
        };

        rec.state.priority_score = rec.compute_priority_score();

        EntityEvaluation {
            tenant_id: rec.state.tenant_id.clone(),
            scope_hash: rec.state.scope_hash.clone(),
            entity: rec.state.entity.clone(),
            decision,
            case_action,
            status: rec.state.status,
            revision: rec.state.revision,
            shadow_event,
        }
    }

    /// Enforce bounded capacity (`max_entities_per_tenant`, default 50k) by
    /// evicting lowest-priority non-armed (`Cold` / `Warm` / `Cooldown`) rows first.
    fn enforce_tenant_capacity(&mut self, tenant_id: &str, protect_key: &EntityMemoryKey) -> usize {
        let tenant_count = self
            .records
            .keys()
            .filter(|k| k.tenant_id == tenant_id)
            .count();
        if tenant_count <= self.max_entities_per_tenant {
            return 0;
        }
        let excess = tenant_count - self.max_entities_per_tenant;
        let mut candidates: Vec<(i32, DateTime<Utc>, EntityMemoryKey)> = self
            .records
            .iter()
            .filter(|(k, rec)| {
                k.tenant_id == tenant_id
                    && *k != protect_key
                    && !rec.state.status.is_protected_from_eviction()
            })
            .map(|(k, rec)| (rec.state.priority_score, rec.state.last_arrival_time, k.clone()))
            .collect();
        candidates.sort_by_key(|(prio, arrival, _)| (*prio, *arrival));

        let mut evicted = 0usize;
        for (_, _, k) in candidates.into_iter().take(excess) {
            if self.records.remove(&k).is_some() {
                self.linker.remove_entity_links(&k.tenant_id, &k.entity);
                evicted += 1;
            }
        }
        evicted
    }

    /// Enforce global cross-tenant memory cap (`max_global_entities`, wired to
    /// `nano-budget` container RAM) by evicting lowest-priority non-armed rows
    /// and their linker edges across all tenants (P2-1).
    fn enforce_global_capacity(&mut self, protect_key: &EntityMemoryKey) -> usize {
        if self.records.len() <= self.max_global_entities {
            return 0;
        }
        let excess = self.records.len() - self.max_global_entities;
        let mut candidates: Vec<(i32, DateTime<Utc>, EntityMemoryKey)> = self
            .records
            .iter()
            .filter(|(k, rec)| {
                *k != protect_key && !rec.state.status.is_protected_from_eviction()
            })
            .map(|(k, rec)| (rec.state.priority_score, rec.state.last_arrival_time, k.clone()))
            .collect();
        candidates.sort_by_key(|(prio, arrival, _)| (*prio, *arrival));

        let mut evicted = 0usize;
        for (_, _, k) in candidates.into_iter().take(excess) {
            if self.records.remove(&k).is_some() {
                self.linker.remove_entity_links(&k.tenant_id, &k.entity);
                evicted += 1;
            }
        }
        evicted
    }
}
