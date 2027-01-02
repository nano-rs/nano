// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic Arrival-Ordered Replay Test Suite (`NAN-6532`).
//!
//! Proves all 4 benchmark attack chains + negative control + anti-loop guard +
//! Active/Shadow/Off mode semantics + bounded capacity eviction + high-diversity
//! storm reserve survival with ZERO LLM tokens and ZERO wall-clock decay drops.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::detection::circuit_breaker::{
    classify_alert_storm_lane, FleetSensorStormDetector, StormLane,
};
use crate::extensions::{AlertCasePermissions, AlertGrouped, CaseGroupingHook, ExtensionError};
use crate::extensions::case_storm::StormRollupStore;
use crate::models::Alert;

use super::linker::{SessionAttestation, SessionAttestationKind};
use super::reducer::{FusionEngine, IngestResult};
use super::types::{
    CaseAction, EntityRef, EvidenceFamily, FusionDecision, FusionMode, FusionObservation,
    FusionStatus, TelemetryDomain, TriggerRule, VisibilityScope, FUSION_PRODUCER_LINEAGE,
};
use super::worker::{
    build_fusion_matched_events, deliver_fusion_alert_via_hook, ocsf_finding_json_to_observation,
};

fn base_time() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn make_obs(
    tenant: &str,
    entity: EntityRef,
    family: EvidenceFamily,
    domain: TelemetryDomain,
    event_time: DateTime<Utc>,
    arrival_time: DateTime<Utc>,
    origin_id: &str,
    sensor_id: &str,
    source_type: &str,
) -> FusionObservation {
    FusionObservation {
        tenant_id: tenant.to_string(),
        scope: VisibilityScope::public_with_sources([source_type]),
        entity,
        family,
        domain,
        event_time,
        arrival_time,
        origin_id: origin_id.to_string(),
        evidence_id: format!("ev-{origin_id}"),
        producer_lineage: "tier0_sensor".to_string(),
        source_class_uid: None,
        is_self_derived: false,
        severity: 2,
        critical_tripwire_approved: false,
        sensor_id: sensor_id.to_string(),
        source_types: vec![source_type.to_string()],
        metadata: serde_json::json!({}),
    }
}

struct RecordingCaseHook {
    calls: Mutex<Vec<(Alert, Option<String>, Option<AlertCasePermissions>)>>,
    fixed_case_id: Uuid,
}

impl RecordingCaseHook {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fixed_case_id: Uuid::new_v4(),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

#[async_trait]
impl CaseGroupingHook for RecordingCaseHook {
    async fn group_alert(
        &self,
        alert: &Alert,
        rule_name: Option<&str>,
        permissions: Option<AlertCasePermissions>,
    ) -> Result<Option<AlertGrouped>, ExtensionError> {
        let mut guard = self.calls.lock().unwrap();
        let is_new = guard.is_empty();
        guard.push((alert.clone(), rule_name.map(str::to_string), permissions));
        Ok(Some(AlertGrouped {
            case_id: self.fixed_case_id,
            case_number: 1001,
            is_new_case: is_new,
            notebook_id: None,
        }))
    }

    fn storm_rollup_store(&self) -> Option<Arc<dyn StormRollupStore>> {
        None
    }
}

/// Scenario 1: 15-minute certificate chain (unusual exec + logon + atypical AD CS
/// cert enrollment 4886/4887 -> deterministic `AlertNow` pre-DA with 0 LLM tokens,
/// even with 0 standalone rule fires!).
#[tokio::test]
async fn scenario_1_15min_certificate_chain_alerts_pre_da_with_zero_tokens() {
    let t0 = base_time();
    let alice = EntityRef::user("alice").unwrap();
    let mut engine = FusionEngine::new(FusionMode::Active);
    let hook = RecordingCaseHook::new();

    // T+0m: Weak observation #1 — unusual LOLBin execution (non-paging).
    let r1 = engine.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0 + Duration::seconds(5),
        "evt-exec-1",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    let IngestResult::Processed { primary: p1, .. } = r1 else {
        panic!("expected Processed");
    };
    assert!(matches!(p1.decision, FusionDecision::Warm { .. }));
    assert_eq!(p1.case_action, CaseAction::None);

    // T+6m: Weak observation #2 — remote logon (non-paging).
    let r2 = engine.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(6),
        t0 + Duration::minutes(6) + Duration::seconds(4),
        "evt-logon-2",
        "fusion_t0_remote_interactive_logon",
        "windows_event",
    ));
    let IngestResult::Processed { primary: p2, .. } = r2 else {
        panic!("expected Processed");
    };
    assert!(matches!(p2.decision, FusionDecision::Warm { .. }));
    assert_eq!(p2.case_action, CaseAction::None);

    // T+15m: Weak observation #3 — atypical AD CS 4886/4887 certificate enrollment.
    // All 3 clues are weak non-paging observations; combined across 3 families + 3 domains
    // in 15 minutes -> deterministic AlertNow pre-Domain-Admin with 0 tokens!
    let r3 = engine.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(15),
        t0 + Duration::minutes(15) + Duration::seconds(3),
        "evt-adcs-4886-3",
        "fusion_t0_adcs_cert_enrollment",
        "windows_event",
    ));
    let IngestResult::Processed { primary: p3, .. } = r3 else {
        panic!("expected Processed");
    };
    match &p3.decision {
        FusionDecision::AlertNow {
            trigger,
            families,
            domains,
            ..
        } => {
            assert_eq!(*trigger, TriggerRule::ThreeFamiliesTwoDomains60m);
            assert_eq!(families.len(), 3);
            assert!(domains.len() >= 2);
        }
        other => panic!("expected AlertNow on 15m cert chain, got {other:?}"),
    }
    assert_eq!(
        p3.case_action,
        CaseAction::OpenOrAttachCase {
            suppression_broken: false
        }
    );

    // Deliver deterministically via CaseGroupingHook (zero raw INSERT INTO cases!).
    let grouped = deliver_fusion_alert_via_hook(&hook, &p3, t0 + Duration::minutes(15))
        .await
        .expect("hook ok")
        .expect("grouped case");
    assert!(grouped.is_new_case);
    assert_eq!(hook.call_count(), 1);

    // Verify alert payload routes to HighDiversityChain storm reserve & carries fusion lineage.
    let recorded = hook.calls.lock().unwrap();
    let alert = &recorded[0].0;
    assert_eq!(classify_alert_storm_lane(alert), StormLane::HighDiversityChain);
    assert_eq!(
        alert.matched_events[0]["_nano_producer_lineage"],
        FUSION_PRODUCER_LINEAGE
    );
}

/// Scenario 2: 22-minute identity handoff across `device -> user -> workload` via
/// explicit session-attested links — AND negative control proving removing the
/// session binding MUST abstain from cross-principal merge!
#[test]
fn scenario_2_22min_identity_handoff_session_attested_and_negative_control() {
    let t0 = base_time();
    let dev = EntityRef::device("wks-eng-04").unwrap();
    let alice = EntityRef::user("alice").unwrap();
    let pod = EntityRef::workload("prod-payments-api").unwrap();

    // ---- Positive path: explicit time-valid session attestations ----
    let mut engine = FusionEngine::new(FusionMode::Active);
    let att_dev_user = SessionAttestation {
        tenant_id: "acme".to_string(),
        class_uid: 3002,
        kind: SessionAttestationKind::AuthSession3002,
        session_id: "0x3e7a99".to_string(),
        source: dev.clone(),
        target: alice.clone(),
        valid_from: t0 - Duration::minutes(5),
        valid_until: t0 + Duration::hours(1),
        evidence_id: "ev-3002-logon".to_string(),
        source_scope: VisibilityScope::public_with_sources(["windows_sysmon"]),
        target_scope: VisibilityScope::public_with_sources(["entra_id"]),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    engine
        .register_session_attestation(&att_dev_user, t0)
        .expect("device<->user session attestation valid");

    let att_user_pod = SessionAttestation {
        tenant_id: "acme".to_string(),
        class_uid: 6003,
        kind: SessionAttestationKind::Federation,
        session_id: "oidc-fed-7712".to_string(),
        source: alice.clone(),
        target: pod.clone(),
        valid_from: t0 + Duration::minutes(10),
        valid_until: t0 + Duration::hours(1),
        evidence_id: "ev-oidc-fed".to_string(),
        source_scope: VisibilityScope::public_with_sources(["entra_id"]),
        target_scope: VisibilityScope::public_with_sources(["k8s_audit"]),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    engine
        .register_session_attestation(&att_user_pod, t0 + Duration::minutes(10))
        .expect("user<->workload federation attestation valid");

    // T+0m: Execution on device `wks-eng-04`
    let _ = engine.ingest(make_obs(
        "acme",
        dev.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0 + Duration::seconds(2),
        "evt-handoff-1",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    // T+10m: IdentitySession on user `alice`
    let _ = engine.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10) + Duration::seconds(2),
        "evt-handoff-2",
        "fusion_t0_cloud_federation_token",
        "entra_id",
    ));
    // T+22m: ClusterAccess on workload `prod-payments-api`
    let res = engine.ingest(make_obs(
        "acme",
        pod.clone(),
        EvidenceFamily::ClusterAccess,
        TelemetryDomain::KubernetesCluster,
        t0 + Duration::minutes(22),
        t0 + Duration::minutes(22) + Duration::seconds(2),
        "evt-handoff-3",
        "fusion_t0_k8s_secret_or_exec_access",
        "k8s_audit",
    ));
    let IngestResult::Processed {
        primary: pod_eval,
        linked_evaluations,
        ..
    } = res
    else {
        panic!("expected Processed");
    };

    // Strict non-transitivity: `pod` ONLY has 1-hop link to `alice` (sees 2 families, NOT `dev`)!
    assert!(
        matches!(pod_eval.decision, FusionDecision::Warm { .. }),
        "pod must NOT transitively inherit device observation through alice"
    );
    // `alice` has 1-hop attested links to BOTH `dev` and `pod` -> AlertNow across 3 families/3 domains!
    let alice_alert = linked_evaluations
        .iter()
        .find(|e| e.entity == alice)
        .expect("direct attested principal alice must fire AlertNow");
    match &alice_alert.decision {
        FusionDecision::AlertNow {
            trigger,
            families,
            domains,
            contributing_entities,
            effective_scope,
            ..
        } => {
            assert_eq!(*trigger, TriggerRule::ThreeFamiliesTwoDomains60m);
            assert_eq!(families.len(), 3);
            assert_eq!(domains.len(), 3);
            assert!(contributing_entities.contains(&dev));
            assert!(contributing_entities.contains(&alice));
            assert!(contributing_entities.contains(&pod));
            // Carries merged source_types across all 3 sources for restrictive F-34 RBAC.
            assert!(effective_scope.source_types.contains("windows_sysmon"));
            assert!(effective_scope.source_types.contains("entra_id"));
            assert!(effective_scope.source_types.contains("k8s_audit"));
        }
        other => panic!("expected AlertNow on session-attested handoff, got {other:?}"),
    }

    // ---- Negative Control: remove session bindings -> MUST abstain from cross-principal merge! ----
    let mut unlinked = FusionEngine::new(FusionMode::Active);
    for (ent, fam, dom, mins, oid, src) in [
        (
            dev.clone(),
            EvidenceFamily::Execution,
            TelemetryDomain::EndpointProcess,
            0,
            "neg-1",
            "windows_sysmon",
        ),
        (
            alice.clone(),
            EvidenceFamily::IdentitySession,
            TelemetryDomain::IdentityAuth,
            10,
            "neg-2",
            "entra_id",
        ),
        (
            pod.clone(),
            EvidenceFamily::ClusterAccess,
            TelemetryDomain::KubernetesCluster,
            22,
            "neg-3",
            "k8s_audit",
        ),
    ] {
        let r = unlinked.ingest(make_obs(
            "acme",
            ent,
            fam,
            dom,
            t0 + Duration::minutes(mins),
            t0 + Duration::minutes(mins) + Duration::seconds(1),
            oid,
            "fusion_t0_unusual_lolbin_exec",
            src,
        ));
        let IngestResult::Processed {
            primary,
            linked_evaluations,
            ..
        } = r
        else {
            panic!("expected Processed");
        };
        assert!(
            matches!(primary.decision, FusionDecision::Warm { .. }),
            "without session binding, each principal has only 1 family and must stay Warm"
        );
        assert!(
            linked_evaluations.is_empty(),
            "without session binding, zero cross-principal evaluations may fire"
        );
    }
}

/// Scenario 3: 35-minute open incident — benign-reviewed family stays suppressed,
/// new unreviewed family breaks suppression & updates open case ONCE, and 1,000
/// repeats of the same family stay completely quiet!
#[test]
fn scenario_3_35min_open_incident_benign_suppression_break_and_1000_quiet_repeats() {
    let t0 = base_time();
    let bob = EntityRef::user("bob").unwrap();
    let mut engine = FusionEngine::new(FusionMode::Active);

    // Build initial 3-family chain at T+0..T+10m and link an open case.
    let _ = engine.ingest(make_obs(
        "acme",
        bob.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "s3-1",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    let _ = engine.ingest(make_obs(
        "acme",
        bob.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "s3-2",
        "fusion_t0_remote_interactive_logon",
        "windows_event",
    ));
    let r3 = engine.ingest(make_obs(
        "acme",
        bob.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10),
        "s3-3",
        "fusion_t0_adcs_cert_enrollment",
        "windows_event",
    ));
    let IngestResult::Processed { primary: p3, .. } = r3 else {
        panic!("expected Processed");
    };
    assert!(matches!(p3.decision, FusionDecision::AlertNow { .. }));

    // Link existing open case & mark initial families as benign-reviewed for 24h at T+15m.
    let open_case_id = Uuid::new_v4();
    engine.link_case(
        "acme",
        "public",
        &bob,
        open_case_id,
        &[
            EvidenceFamily::Execution,
            EvidenceFamily::IdentitySession,
            EvidenceFamily::CredentialAbuse,
        ],
    );
    engine.mark_benign_dismissed(
        "acme",
        "public",
        &bob,
        [
            EvidenceFamily::Execution,
            EvidenceFamily::IdentitySession,
            EvidenceFamily::CredentialAbuse,
        ],
        t0 + Duration::minutes(15),
    );

    // T+20m: Repeat of benign-reviewed `Execution` stays suppressed!
    let sup = engine.ingest(make_obs(
        "acme",
        bob.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::minutes(20),
        t0 + Duration::minutes(20),
        "s3-benign-repeat",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    let IngestResult::Processed {
        primary: sup_eval, ..
    } = sup
    else {
        panic!("expected Processed");
    };
    assert!(matches!(
        sup_eval.case_action,
        CaseAction::SuppressedBenign { .. }
    ));

    // T+35m: Brand-new unreviewed family (`LateralFanout`) IMMEDIATELY breaks suppression
    // and updates the existing open case ONCE!
    let brk = engine.ingest(make_obs(
        "acme",
        bob.clone(),
        EvidenceFamily::LateralFanout,
        TelemetryDomain::NetworkLateral,
        t0 + Duration::minutes(35),
        t0 + Duration::minutes(35),
        "s3-lateral-new",
        "fusion_s5m_east_west_admin_port_burst",
        "zeek_conn",
    ));
    let IngestResult::Processed {
        primary: brk_eval, ..
    } = brk
    else {
        panic!("expected Processed");
    };
    assert_eq!(
        brk_eval.case_action,
        CaseAction::UpdateExistingCase {
            case_id: open_case_id,
            new_families: vec![EvidenceFamily::LateralFanout],
            notify_once: true,
        }
    );

    // T+36m..: 1,000 repeats of `LateralFanout` (distinct origin IDs!) MUST ALL stay quiet!
    for i in 0..1_000i64 {
        let rep = engine.ingest(make_obs(
            "acme",
            bob.clone(),
            EvidenceFamily::LateralFanout,
            TelemetryDomain::NetworkLateral,
            t0 + Duration::minutes(36) + Duration::seconds(i),
            t0 + Duration::minutes(36) + Duration::seconds(i),
            &format!("s3-lateral-repeat-{i}"),
            "fusion_s5m_east_west_admin_port_burst",
            "zeek_conn",
        ));
        let IngestResult::Processed { primary, .. } = rep else {
            panic!("expected Processed");
        };
        assert_eq!(
            primary.case_action,
            CaseAction::QuietRepeat {
                case_id: open_case_id
            },
            "repeat #{i} must remain completely quiet"
        );
    }

    // Confirm 1 vote per family (4 distinct families total, evidence capped at 20).
    let buckets = engine.get_buckets("acme", "public", &bob).unwrap();
    assert_eq!(buckets.len(), 4);
    let lat = &buckets[&EvidenceFamily::LateralFanout];
    assert_eq!(lat.observation_count, 1_001);
    assert_eq!(lat.evidence_ids.len(), 20, "evidence IDs capped at 20");
}

/// Scenario 4: 45-minute noisy exercise + 4-hour late-arriving Entra sign-in:
/// - Quiet 3-family victim survives an active EDR storm via `StormLane::HighDiversityChain`
///   and fleet-storm exemption.
/// - A 4-hour-late Entra sign-in (`arrival_time = event_time + 4h`) STILL triggers
///   `AlertNow` because correlation runs on `event_time` with ZERO wall-clock decay!
#[test]
fn scenario_4_45min_noisy_exercise_and_4h_late_entra_signin_zero_decay() {
    let t0 = base_time();
    let victim = EntityRef::user("carol").unwrap();
    let mut engine = FusionEngine::new(FusionMode::Active);

    // T+0m: Weak execution clue on victim (arrives on time).
    let _ = engine.ingest(make_obs(
        "acme",
        victim.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0 + Duration::seconds(5),
        "s4-exec",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    // T+45m: Weak cloud exfil clue on victim (arrives on time; only 2 weak families so still Warm).
    let r2 = engine.ingest(make_obs(
        "acme",
        victim.clone(),
        EvidenceFamily::CloudExfil,
        TelemetryDomain::CloudDataPlane,
        t0 + Duration::minutes(45),
        t0 + Duration::minutes(45) + Duration::seconds(5),
        "s4-exfil",
        "fusion_t0_cloud_bulk_object_read",
        "aws_cloudtrail",
    ));
    let IngestResult::Processed { primary: p2, .. } = r2 else {
        panic!("expected Processed");
    };
    assert!(matches!(p2.decision, FusionDecision::Warm { .. }));

    // Simulate a noisy EDR storm firing across 6 tenants on a single non-critical sensor!
    let fleet = FleetSensorStormDetector::default();
    for idx in 1..=6 {
        let _ = fleet.record_and_check_at(
            "noisy_edr_rule",
            &format!("tenant-{idx}"),
            false,
            1,
            t0 + Duration::minutes(40),
        );
    }

    // 4 HOURS LATER (`arrival_time = t0 + 4h 20m`): Entra sign-in arrives with
    // authoritative `event_time = t0 + 20m` (inside the 60m event-time window [t0, t0+45m]!).
    // With wall-clock decay this would have decayed to ~0; with event-time families it FIRES!
    let late_arrival = t0 + Duration::hours(4) + Duration::minutes(20);
    let r3 = engine.ingest(make_obs(
        "acme",
        victim.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(20),
        late_arrival,
        "s4-entra-late",
        "fusion_t0_cloud_federation_token",
        "entra_id",
    ));
    let IngestResult::Processed { primary: p3, .. } = r3 else {
        panic!("expected Processed");
    };
    match &p3.decision {
        FusionDecision::AlertNow {
            trigger,
            families,
            domains,
            contributing_entities,
            effective_scope,
            evidence_ids,
            is_critical_tripwire,
        } => {
            assert_eq!(*trigger, TriggerRule::ThreeFamiliesTwoDomains60m);
            assert_eq!(families.len(), 3);
            assert_eq!(domains.len(), 3);

            // Victim's 3-family chain is EXEMPT from fleet storm suppression AND routes to
            // the dedicated HighDiversityChain 10/15m storm breaker reserve!
            let fleet_verdict = fleet.record_and_check_at(
                "noisy_edr_rule",
                "acme",
                *is_critical_tripwire,
                families.len(),
                late_arrival,
            );
            assert!(
                !fleet_verdict.is_suppressed(),
                "3-family victim chain must be exempt from fleet storm suppression"
            );

            let matched = build_fusion_matched_events(
                &p3,
                *trigger,
                families,
                domains,
                contributing_entities,
                effective_scope,
                evidence_ids,
                *is_critical_tripwire,
                late_arrival,
            );
            let alert = Alert {
                id: Uuid::new_v4(),
                rule_id: None,
                rule_name: Some("Fusion".to_string()),
                rule_query: None,
                severity: crate::models::Severity::High,
                status: crate::models::AlertStatus::New,
                disposition: None,
                matched_events: matched,
                matched_event_count: Some(3),
                event_hash: None,
                assigned_to: None,
                assigned_by: None,
                assigned_at: None,
                assignee_name: None,
                acknowledged_by: None,
                acknowledged_at: None,
                closed_by: None,
                closed_at: None,
                created_at: late_arrival,
                triage_verdict: None,
                triage_confidence: None,
                triage_verdict_details: None,
                case_id: None,
                kind: "risk_notable".to_string(),
                source_id: None,
                source_types: vec![],
            };
            assert_eq!(
                classify_alert_storm_lane(&alert),
                StormLane::HighDiversityChain
            );
        }
        other => panic!("expected 4h-late Entra sign-in to trigger AlertNow via event time, got {other:?}"),
    }
}

/// Scenario 5: Producer-lineage anti-loop guard & single-origin deduplication.
#[test]
fn scenario_5_producer_lineage_anti_loop_and_single_origin_dedup() {
    let t0 = base_time();
    let dave = EntityRef::user("dave").unwrap();
    let mut engine = FusionEngine::new(FusionMode::Active);

    // Every derived downstream lineage MUST be rejected.
    for lineage in [
        "fusion",
        "fusion:v2",
        "hunt_escalation",
        "shadow_investigation",
        "case_notebook",
        "soar_response",
    ] {
        let mut obs = make_obs(
            "acme",
            dave.clone(),
            EvidenceFamily::CriticalTripwire,
            TelemetryDomain::EndpointProcess,
            t0,
            t0,
            &format!("loop-{lineage}"),
            "fusion_tw_lsass_credential_dump",
            "windows_sysmon",
        );
        obs.producer_lineage = lineage.to_string();
        obs.critical_tripwire_approved = true;
        assert!(
            matches!(engine.ingest(obs), IngestResult::RejectedLoop { .. }),
            "derived lineage '{lineage}' must be rejected"
        );
    }

    // Self-derived OCSF 2004 finding (without verified sensor lineage or with fusion metadata) MUST be rejected.
    let self_2004 = ocsf_finding_json_to_observation(
        "f-loop",
        t0,
        t0,
        "ch_scheduled_finding",
        &serde_json::json!({
            "class_uid": 2004,
            "_nano_producer_lineage": "fusion",
            "finding_info": { "analytic": { "name": "Fusion Alert" } },
            "unmapped": { "risk_entity": "dave" }
        }),
        Some("acme"),
    )
    .expect("parses finding");
    assert!(matches!(
        engine.ingest(self_2004),
        IngestResult::RejectedLoop { .. }
    ));

    // Origin deduplication: a rule match + RBA delta + alert from the SAME underlying
    // event (`origin_id = "raw-evt-999"`) counts ONCE even if mapped to different families!
    let r1 = engine.ingest(make_obs(
        "acme",
        dave.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "raw-evt-999",
        "sensor_a",
        "windows_sysmon",
    ));
    assert!(matches!(r1, IngestResult::Processed { .. }));

    let r2 = engine.ingest(make_obs(
        "acme",
        dave.clone(),
        EvidenceFamily::PrivilegeGrant,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::seconds(1),
        t0 + Duration::seconds(1),
        "raw-evt-999", // SAME underlying event!
        "rba_delta",
        "windows_sysmon",
    ));
    assert!(
        matches!(r2, IngestResult::DuplicateOrigin { .. }),
        "second observation from identical underlying origin_id must be deduplicated"
    );
    let st = engine.get_state("acme", "public", &dave).unwrap();
    assert_eq!(st.families_seen.len(), 1);
}

/// Verify Active (default at GA), Shadow (audit-only without mutating cases),
/// Off, slow 7-day InvestigateOnly, 2-family 30m ordered CredAbuse/PrivGrant,
/// approved vs unapproved CriticalTripwire, and tight-cap bounded eviction!
#[test]
fn modes_active_shadow_off_two_family_order_7d_investigate_and_tight_cap_eviction() {
    let t0 = base_time();
    assert_eq!(FusionMode::default(), FusionMode::Active);
    assert_eq!(FusionMode::parse_opt(None), FusionMode::Active);
    assert_eq!(FusionMode::parse_opt(Some("shadow")), FusionMode::Shadow);
    assert_eq!(FusionMode::parse_opt(Some("off")), FusionMode::Off);

    // 1. Off mode is a pure no-op.
    let mut off = FusionEngine::new(FusionMode::Off);
    let host = EntityRef::device("wks-01").unwrap();
    assert!(matches!(
        off.ingest(make_obs(
            "acme",
            host.clone(),
            EvidenceFamily::Execution,
            TelemetryDomain::EndpointProcess,
            t0,
            t0,
            "off-1",
            "s",
            "windows_sysmon",
        )),
        IngestResult::Disabled
    ));

    // 2. Shadow mode records `would_alert` without triggering Active case actions.
    let mut shadow = FusionEngine::new(FusionMode::Shadow);
    let _ = shadow.ingest(make_obs(
        "acme",
        host.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "sh-1",
        "s1",
        "windows_sysmon",
    ));
    let r_sh = shadow.ingest(make_obs(
        "acme",
        host.clone(),
        EvidenceFamily::PrivilegeGrant,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10),
        "sh-2",
        "s2",
        "windows_event",
    ));
    let IngestResult::Processed { primary: sh_p, .. } = r_sh else {
        panic!("expected Processed");
    };
    assert!(matches!(
        sh_p.decision,
        FusionDecision::AlertNow {
            trigger: TriggerRule::TwoOrderedHighRisk30m,
            ..
        }
    ));
    assert_eq!(sh_p.case_action, CaseAction::None, "Shadow mode must NOT mutate cases");
    let sh_ev = sh_p.shadow_event.expect("Shadow mode must emit would_alert audit");
    assert_eq!(sh_ev.decision_kind, "would_alert");
    assert_eq!(sh_ev.trigger_rule, "two_ordered_high_risk_30m");

    // 3. Backwards 2-family order (CloudExfil -> PrivilegeGrant) MUST NOT trigger 30m rule!
    let mut rev = FusionEngine::new(FusionMode::Active);
    let host2 = EntityRef::device("wks-02").unwrap();
    let _ = rev.ingest(make_obs(
        "acme",
        host2.clone(),
        EvidenceFamily::CloudExfil,
        TelemetryDomain::CloudDataPlane,
        t0,
        t0,
        "rev-1",
        "s1",
        "aws_cloudtrail",
    ));
    let r_rev = rev.ingest(make_obs(
        "acme",
        host2.clone(),
        EvidenceFamily::PrivilegeGrant,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10),
        "rev-2",
        "s2",
        "windows_event",
    ));
    let IngestResult::Processed { primary: rev_p, .. } = r_rev else {
        panic!("expected Processed");
    };
    assert!(
        matches!(rev_p.decision, FusionDecision::Warm { .. }),
        "invalid backwards temporal pair CloudExfil -> PrivilegeGrant must stay Warm"
    );

    // 4. Slow/paced 3-family chain spread across 4 days -> InvestigateOnly (no page yet!).
    let mut slow = FusionEngine::new(FusionMode::Active);
    let host3 = EntityRef::device("wks-03").unwrap();
    let _ = slow.ingest(make_obs(
        "acme",
        host3.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "sl-1",
        "s1",
        "windows_sysmon",
    ));
    let _ = slow.ingest(make_obs(
        "acme",
        host3.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::days(2),
        t0 + Duration::days(2),
        "sl-2",
        "s2",
        "windows_event",
    ));
    let r_sl = slow.ingest(make_obs(
        "acme",
        host3.clone(),
        EvidenceFamily::CloudExfil,
        TelemetryDomain::CloudDataPlane,
        t0 + Duration::days(4),
        t0 + Duration::days(4),
        "sl-3",
        "s3",
        "aws_cloudtrail",
    ));
    let IngestResult::Processed { primary: sl_p, .. } = r_sl else {
        panic!("expected Processed");
    };
    assert!(matches!(
        sl_p.decision,
        FusionDecision::InvestigateOnly {
            trigger: TriggerRule::ThreeFamiliesWithin7d,
            ..
        }
    ));
    assert_eq!(sl_p.case_action, CaseAction::InvestigateOnly);
    // R3 P2-1: InvestigateOnly stays Warm (with elevated priority_score), reserving Armed
    // strictly for alert-ready pending deliveries so slow 7d chains never starve retries!
    assert_eq!(sl_p.status, FusionStatus::Warm);

    // 5. Unapproved CriticalTripwire does NOT fire immediate AlertNow; approved DOES!
    let mut tw_eng = FusionEngine::new(FusionMode::Active);
    let host4 = EntityRef::device("wks-04").unwrap();
    let mut unapproved = make_obs(
        "acme",
        host4.clone(),
        EvidenceFamily::CriticalTripwire,
        TelemetryDomain::AuditIntegrity,
        t0,
        t0,
        "tw-unapproved",
        "custom_unapproved",
        "windows_event",
    );
    unapproved.critical_tripwire_approved = false;
    let r_u = tw_eng.ingest(unapproved);
    let IngestResult::Processed { primary: u_p, .. } = r_u else {
        panic!("expected Processed");
    };
    assert!(matches!(u_p.decision, FusionDecision::Warm { .. }));

    let mut approved = make_obs(
        "acme",
        host4.clone(),
        EvidenceFamily::CriticalTripwire,
        TelemetryDomain::AuditIntegrity,
        t0 + Duration::seconds(5),
        t0 + Duration::seconds(5),
        "tw-approved",
        "fusion_tw_audit_log_tampering",
        "windows_event",
    );
    approved.critical_tripwire_approved = true;
    let r_a = tw_eng.ingest(approved);
    let IngestResult::Processed { primary: a_p, .. } = r_a else {
        panic!("expected Processed");
    };
    assert!(matches!(
        a_p.decision,
        FusionDecision::AlertNow {
            trigger: TriggerRule::ApprovedCriticalTripwire,
            is_critical_tripwire: true,
            ..
        }
    ));

    // 6. Tight-cap scale-boundary eviction test: cap = 3 entities/tenant.
    //    Armed/Alerted entities MUST survive eviction while lowest-priority Warm rows are evicted!
    let mut capped = FusionEngine::new(FusionMode::Active).with_max_entities_per_tenant(3);
    let protected = EntityRef::device("wks-alerted").unwrap();
    let mut tw = make_obs(
        "acme",
        protected.clone(),
        EvidenceFamily::CriticalTripwire,
        TelemetryDomain::AuditIntegrity,
        t0,
        t0,
        "cap-tw",
        "fusion_tw_audit_log_tampering",
        "windows_event",
    );
    tw.critical_tripwire_approved = true;
    let _ = capped.ingest(tw);

    for i in 1..=5 {
        let e = EntityRef::device(format!("wks-warm-{i}")).unwrap();
        let _ = capped.ingest(make_obs(
            "acme",
            e,
            EvidenceFamily::Execution,
            TelemetryDomain::EndpointProcess,
            t0 + Duration::seconds(i),
            t0 + Duration::seconds(i),
            &format!("cap-w-{i}"),
            "s",
            "windows_sysmon",
        ));
    }
    assert_eq!(capped.tenant_entity_count("acme"), 3);
    assert!(
        capped.get_state("acme", "public", &protected).is_some(),
        "Alerted entity MUST be protected from bounded eviction"
    );
}

/// Fable Round 1 regressions — P0-2 + P0-4:
/// 1. Real `build_ocsf_detection_finding_2004` JSON (omitting `unmapped`, storing entity
///    in `resources[0]`/`observables[0]` and origin sources in `finding_info.data_sources`,
///    with `metadata.log_source = "signals"`) parses cleanly with real entity + origin sources.
/// 2. Real ClickHouse `FindingLogger` promoted columns + `unmapped` row merges cleanly.
/// 3. `private` and `group` rules NEVER downgrade to `public` or fuse into public cases.
/// 4. `_nano_source_types` in `build_fusion_matched_events` preserves restricted F-34 origin
///    sources (and fails CLOSED with `UNRESOLVED_SOURCE_SENTINEL` when empty).
#[tokio::test]
async fn fable_p0_2_and_p0_4_ocsf_2004_ch_promoted_rbac_visibility_and_f34_source_types() {
    use super::repository::FusionInboxRow;
    use super::worker::{
        ch_signal_row_to_observation_fields, inbox_row_to_observation_and_attestation,
        merge_ch_promoted_ocsf_finding_row, ChPromotedFindingRow,
    };

    let t0 = base_time();

    // 1. Real NanoStore `build_ocsf_detection_finding_2004` shape (NO `unmapped`!).
    let nano_2004 = serde_json::json!({
        "class_uid": 2004,
        "activity_id": 1,
        "severity_id": 4,
        "severity": "High",
        "metadata": { "log_source": "signals", "uid": "finding-nano-1" },
        "finding_info": {
            "uid": "nano-uid-1",
            "title": "AD CS Certificate Request",
            "analytic": { "name": "AD CS Certificate Request" },
            "data_sources": ["windows_event", "restricted_hr_idp"]
        },
        "resources": [
            { "type": "User", "name": "alice@corp.example", "uid": "alice@corp.example" }
        ],
        "observables": [
            { "type_id": 4, "name": "user.name", "value": "alice@corp.example" }
        ],
        "evidences": [
            { "data": { "id": "raw-ev-77", "metadata": { "event_code": "4886" } } }
        ]
    });
    let obs_nano = ocsf_finding_json_to_observation(
        "nano-1",
        t0,
        t0,
        "nanostore_finding",
        &nano_2004,
        Some("acme"),
    )
    .expect("must parse real build_ocsf_detection_finding_2004 JSON without unmapped");
    assert_eq!(obs_nano.entity, EntityRef::user("alice@corp.example").unwrap());
    assert_eq!(obs_nano.origin_id, "raw-ev-77");
    assert!(obs_nano.source_types.contains(&"windows_event".to_string()));
    assert!(obs_nano.source_types.contains(&"restricted_hr_idp".to_string()));
    assert!(
        !obs_nano.source_types.contains(&"signals".to_string()),
        "must NEVER treat metadata.log_source='signals' as real origin source"
    );

    // 2. Real ClickHouse `ocsf_logs` promoted + `unmapped` row (where `event` SKIPs promoted cols!).
    let ch_row = ChPromotedFindingRow {
        id: "ch-f-1".to_string(),
        event_us: t0.timestamp_micros(),
        inserted_us: t0.timestamp_micros(),
        class_uid: 2004,
        severity: "High".to_string(),
        severity_id: 4,
        finding_title: "Kerberoasting Activity".to_string(),
        finding_uid: "ch-f-uid-1".to_string(),
        event_code: "4769".to_string(),
        device_hostname: "dc01.corp.local".to_string(),
        user_name: "svc_victim".to_string(),
        actor_user_name: "".to_string(),
        src_ip: "10.1.2.3".to_string(),
        session_uid: "".to_string(),
        unmapped_json: serde_json::json!({
            "rule_id": Uuid::new_v4().to_string(),
            "rule_name": "Kerberoasting TGS Burst",
            "risk_entity": "alice@corp.example",
            "risk_entity_type": "user",
            "origin_source_types": ["windows_dc_security", "restricted_ad_audit"],
            "matched_log_id": "ch-raw-log-55"
        })
        .to_string(),
        event_json: "{}".to_string(), // Simulates SKIP'd promoted/unmapped columns!
    };
    let merged = merge_ch_promoted_ocsf_finding_row(&ch_row);
    let obs_ch = ocsf_finding_json_to_observation(
        &ch_row.id,
        t0,
        t0,
        "ch_scheduled_finding",
        &merged,
        Some("acme"),
    )
    .expect("must reconstruct promoted + unmapped ClickHouse finding row");
    assert_eq!(obs_ch.entity, EntityRef::user("alice@corp.example").unwrap());
    assert_eq!(obs_ch.family, EvidenceFamily::CredentialAbuse);
    assert_eq!(obs_ch.origin_id, "ch-raw-log-55");
    assert!(obs_ch.source_types.contains(&"restricted_ad_audit".to_string()));
    assert!(obs_ch.source_types.contains(&"windows_dc_security".to_string()));

    // 3. `private` and `group` inbox rows NEVER downgrade to `public` or fuse into public cases!
    let group_a = Uuid::new_v4();
    let priv_rule_id = Uuid::new_v4();
    let grp_rule_id = Uuid::new_v4();
    let make_inbox = |id: i64, rule_id: Uuid, vis: &str, groups: Vec<Uuid>, fam_rule: &str, src: &str| {
        FusionInboxRow {
            id,
            tenant_id: "acme".to_string(),
            rule_id: Some(rule_id),
            rule_name: fam_rule.to_string(),
            sensor_id: None,
            producer_lineage: "nanostore_tier0".to_string(),
            event_time: t0 + Duration::minutes(id),
            arrival_time: t0 + Duration::minutes(id),
            origin_id: format!("inb-orig-{id}"),
            evidence_id: format!("inb-ev-{id}"),
            class_uid: Some(3002),
            event_code: None,
            severity: 3,
            entity_type: Some("user".to_string()),
            entity_key: Some("alice".to_string()),
            case_visibility: vis.to_string(),
            case_group_ids: groups,
            origin_source_types: vec![src.to_string()],
            payload_json: serde_json::json!({}),
            created_at: t0 + Duration::minutes(id),
        }
    };

    let (priv_obs, _) = inbox_row_to_observation_and_attestation(&make_inbox(
        1,
        priv_rule_id,
        "private",
        vec![],
        "AD CS Certificate Enrollment",
        "restricted_pki",
    ));
    let priv_obs = priv_obs.expect("private inbox obs");
    assert_eq!(priv_obs.scope.normalized_visibility(), "private");
    assert_ne!(priv_obs.scope.scope_hash(), "public");

    let (grp_obs, _) = inbox_row_to_observation_and_attestation(&make_inbox(
        2,
        grp_rule_id,
        "group",
        vec![group_a],
        "Privileged Session Grant",
        "restricted_soc_tier2",
    ));
    let grp_obs = grp_obs.expect("group inbox obs");
    assert_eq!(grp_obs.scope.normalized_visibility(), "group");
    assert!(grp_obs.scope.group_ids.contains(&group_a));
    assert_ne!(grp_obs.scope.scope_hash(), "public");

    // Empty group list on a "group" rule fails CLOSED (private partition, never public!).
    let (grp_empty_obs, _) = inbox_row_to_observation_and_attestation(&make_inbox(
        3,
        grp_rule_id,
        "group",
        vec![],
        "Privileged Session Grant",
        "restricted_soc_tier2",
    ));
    let grp_empty_obs = grp_empty_obs.expect("empty-group obs");
    assert_eq!(grp_empty_obs.scope.normalized_visibility(), "private");

    // Verify private, group, and public observations on the SAME user stay strictly isolated
    // AND CaseGroupingHook receives exact `group` permissions + `_nano_source_types` F-34 tags!
    let mut engine = FusionEngine::new(FusionMode::Active);
    let _ = engine.ingest(priv_obs);
    let _ = engine.ingest(grp_obs.clone());
    // Add a second family in the SAME group scope to fire Rule B under `group` visibility.
    let (grp_obs2, _) = inbox_row_to_observation_and_attestation(&make_inbox(
        4,
        grp_rule_id,
        "group",
        vec![group_a],
        "Remote Logon Session",
        "restricted_idp",
    ));
    let mut grp_obs2 = grp_obs2.expect("grp_obs2");
    grp_obs2.event_time = t0 + Duration::minutes(1);
    let IngestResult::Processed { primary: grp_eval, .. } = engine.ingest(grp_obs2) else {
        panic!("expected Processed");
    };
    let hook = RecordingCaseHook::new();
    let _ = deliver_fusion_alert_via_hook(&hook, &grp_eval, t0 + Duration::minutes(5))
        .await
        .expect("hook ok");
    let calls = hook.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    let (alert, _, perms) = &calls[0];
    let perms = perms.as_ref().expect("permissions set");
    assert_eq!(perms.visibility, "group");
    assert_eq!(perms.group_ids.as_deref(), Some(&[group_a][..]));
    // F-34: `AlertRepository::distinct_source_types` reads `_nano_source_types`!
    assert!(alert.source_types.contains(&"restricted_soc_tier2".to_string()));
    assert!(alert.source_types.contains(&"restricted_idp".to_string()));
    assert!(!alert.source_types.contains(&"entity_fusion".to_string()));

    // Fail-closed F-34 when effective_scope.source_types is empty: stamps UNRESOLVED_SOURCE_SENTINEL!
    let empty_matched = build_fusion_matched_events(
        &grp_eval,
        TriggerRule::TwoOrderedHighRisk30m,
        &[EvidenceFamily::IdentitySession, EvidenceFamily::PrivilegeGrant],
        &["identity_auth".to_string()],
        &[EntityRef::user("alice").unwrap()],
        &VisibilityScope::public(),
        &["ev-1".to_string()],
        false,
        t0,
    );
    let extracted_empty = crate::db::repository::alerts::distinct_source_types(&empty_matched);
    assert!(
        extracted_empty.contains(&crate::auth::UNRESOLVED_SOURCE_SENTINEL.to_string()),
        "empty source_types MUST fail closed with UNRESOLVED_SOURCE_SENTINEL, got {extracted_empty:?}"
    );
    assert!(!extracted_empty.contains(&"entity_fusion".to_string()));

    // P2-3: Nested `metadata.unmapped._nano_producer_lineage = "fusion"` rejected by anti-loop guard!
    let nested_loop_obs = ch_signal_row_to_observation_fields(
        "sig-loop",
        t0,
        t0,
        "Some Rule",
        "high",
        "alice@corp.example",
        "log-1",
        "windows_event",
        r#"{"unmapped":{"_nano_producer_lineage":"fusion"}}"#,
    )
    .expect("parses ch signal");
    assert!(matches!(
        engine.ingest(nested_loop_obs),
        IngestResult::RejectedLoop { .. }
    ));
}

/// Fable Round 1 regressions — P1-1 (Restart hydration of `session_links` + `6003` federation),
/// P1-2 (Deferred `Alerted` commit until delivery succeeds), and P1-3 (Stale-window / Rule B
/// preference + 20+ LOLBin repeats + 4h-late Entra sign-in + historical link survival).
#[test]
fn fable_p1_1_p1_2_p1_3_restart_hydration_deferred_alert_stale_window_and_4h_late_retention() {
    use super::worker::extract_session_attestation_from_json;

    let t0 = base_time();
    let dev = EntityRef::device("wks-09").unwrap();
    let alice = EntityRef::user("alice").unwrap();
    let pod = EntityRef::workload("payments-pod-1").unwrap();

    // ---- P1-1a: `class_uid = 6003` federation attestation extraction ----
    let fed_json = serde_json::json!({
        "class_uid": 6003,
        "time": t0.timestamp_millis(),
        "api": { "operation": "AssumeRoleWithWebIdentity", "request": { "uid": "fed-sess-6003" } },
        "actor": { "user": { "name": "alice" } },
        "resources": [{ "uid": "payments-pod-1" }]
    });
    let fed_att = extract_session_attestation_from_json(
        &fed_json,
        t0,
        &VisibilityScope::public_with_sources(["aws_cloudtrail"]),
        Some("acme"),
    )
    .expect("6003 federation event must produce SessionAttestation");
    assert_eq!(fed_att.class_uid, 6003);
    assert_eq!(fed_att.kind, SessionAttestationKind::Federation);
    assert_eq!(fed_att.source, alice);
    assert_eq!(fed_att.target, pod);

    // ---- P1-1b: Restart hydration preserves `session_links` in `EntityLinker`! ----
    let mut pre_restart = FusionEngine::new(FusionMode::Active);
    let att = SessionAttestation {
        tenant_id: "acme".to_string(),
        class_uid: 3002,
        kind: SessionAttestationKind::AuthSession3002,
        session_id: "sess-restart-1".to_string(),
        source: dev.clone(),
        target: alice.clone(),
        valid_from: t0,
        valid_until: t0 + Duration::hours(1),
        evidence_id: "ev-auth-restart".to_string(),
        source_scope: VisibilityScope::public_with_sources(["windows_sysmon"]),
        target_scope: VisibilityScope::public_with_sources(["entra_id"]),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    pre_restart.register_session_attestation(&att, t0).unwrap();
    let _ = pre_restart.ingest(make_obs(
        "acme",
        dev.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::minutes(1),
        t0 + Duration::minutes(1),
        "rs-1",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    let _ = pre_restart.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "rs-2",
        "fusion_t0_cloud_federation_token",
        "entra_id",
    ));
    // Snapshot persisted Postgres state & buckets, then construct a brand-new engine (restart!).
    let dev_state = pre_restart.get_state("acme", "public", &dev).unwrap().clone();
    let dev_buckets: Vec<_> = pre_restart
        .get_buckets("acme", "public", &dev)
        .unwrap()
        .values()
        .cloned()
        .collect();
    let alice_state = pre_restart.get_state("acme", "public", &alice).unwrap().clone();
    let alice_buckets: Vec<_> = pre_restart
        .get_buckets("acme", "public", &alice)
        .unwrap()
        .values()
        .cloned()
        .collect();

    let mut post_restart = FusionEngine::new(FusionMode::Active);
    post_restart.hydrate_entity(dev_state, dev_buckets);
    post_restart.hydrate_entity(alice_state, alice_buckets);

    // Confirm linker was hydrated and a 3rd family on `alice` correlates across the persisted link!
    assert_eq!(
        post_restart
            .linker()
            .direct_links_at("acme", &alice, t0 + Duration::minutes(10))
            .len(),
        1
    );
    let IngestResult::Processed { primary, .. } = post_restart.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::ClusterAccess,
        TelemetryDomain::KubernetesCluster,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10),
        "rs-3",
        "fusion_t0_k8s_secret_or_exec_access",
        "k8s_audit",
    )) else {
        panic!("expected Processed");
    };
    assert!(
        matches!(
            primary.decision,
            FusionDecision::AlertNow {
                trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                ..
            }
        ),
        "post-restart hydration must preserve session_links and fire 3-family chain"
    );

    // ---- P1-2: Deferred `Alerted` commit holds at `Armed` until delivery confirmed! ----
    let mut deferred = FusionEngine::new(FusionMode::Active).with_defer_alert_commit(true);
    let _ = deferred.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "def-1",
        "s1",
        "windows_sysmon",
    ));
    let IngestResult::Processed { primary: p_def, .. } = deferred.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "def-2",
        "s2",
        "windows_event",
    )) else {
        panic!("expected Processed");
    };
    assert!(matches!(p_def.case_action, CaseAction::OpenOrAttachCase { .. }));
    let st_before = deferred.get_state("acme", "public", &alice).unwrap();
    assert_eq!(
        st_before.status,
        FusionStatus::Armed,
        "deferred commit must NOT mark Alerted before delivery succeeds"
    );
    assert!(st_before.alerted_families.is_empty());

    // Simulate delivery failure (no confirm_alert_delivered) -> next observation retries cleanly!
    let IngestResult::Processed { primary: p_retry, .. } = deferred.ingest(make_obs(
        "acme",
        alice.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(6),
        t0 + Duration::minutes(6),
        "def-2-retry",
        "s2",
        "windows_event",
    )) else {
        panic!("expected Processed");
    };
    assert!(
        matches!(p_retry.case_action, CaseAction::OpenOrAttachCase { .. }),
        "failed delivery must allow retry instead of locking out Alerted"
    );
    // Now confirm delivery -> transitions cleanly to Alerted!
    deferred.confirm_alert_delivered(
        "acme",
        "public",
        &alice,
        None,
        &[EvidenceFamily::Execution, EvidenceFamily::CredentialAbuse],
    );
    let st_after = deferred.get_state("acme", "public", &alice).unwrap();
    assert_eq!(st_after.status, FusionStatus::Alerted);
    assert!(st_after.alerted_families.contains(&EvidenceFamily::CredentialAbuse));

    // ---- P1-3a: Stale alerted window/pair MUST NOT swallow a brand-new chain! ----
    let mut stale_eng = FusionEngine::new(FusionMode::Active);
    let user_s = EntityRef::user("eve").unwrap();
    // Wave 1 at T+0m..T+5m: Execution + CredentialAbuse -> alerts Rule B.
    let _ = stale_eng.ingest(make_obs(
        "acme",
        user_s.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "w1-1",
        "s",
        "windows_sysmon",
    ));
    let _ = stale_eng.ingest(make_obs(
        "acme",
        user_s.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "w1-2",
        "s",
        "windows_event",
    ));
    let cid = Uuid::new_v4();
    stale_eng.link_case(
        "acme",
        "public",
        &user_s,
        cid,
        &[EvidenceFamily::Execution, EvidenceFamily::CredentialAbuse],
    );
    // Wave 2 at T+2h: PrivilegeGrant + CloudExfil (brand-new unalerted families!).
    // Earlier alerted pair (Execution, CredentialAbuse) MUST NOT swallow Wave 2 as QuietRepeat!
    let _ = stale_eng.ingest(make_obs(
        "acme",
        user_s.clone(),
        EvidenceFamily::PrivilegeGrant,
        TelemetryDomain::CloudControlPlane,
        t0 + Duration::hours(2),
        t0 + Duration::hours(2),
        "w2-1",
        "s",
        "aws_cloudtrail",
    ));
    let IngestResult::Processed { primary: w2_eval, .. } = stale_eng.ingest(make_obs(
        "acme",
        user_s.clone(),
        EvidenceFamily::CloudExfil,
        TelemetryDomain::CloudDataPlane,
        t0 + Duration::hours(2) + Duration::minutes(5),
        t0 + Duration::hours(2) + Duration::minutes(5),
        "w2-2",
        "s",
        "aws_cloudtrail",
    )) else {
        panic!("expected Processed");
    };
    assert!(
        matches!(
            w2_eval.case_action,
            CaseAction::UpdateExistingCase { ref new_families, .. }
                if new_families.contains(&EvidenceFamily::PrivilegeGrant)
                    || new_families.contains(&EvidenceFamily::CloudExfil)
        ),
        "brand-new unalerted Wave 2 chain must NOT be swallowed as QuietRepeat: {w2_eval:?}"
    );

    // ---- P1-3b: 30 routine LOLBin repeats at T+1h..T+4h NEVER evict T+0m before 4h-late Entra! ----
    let mut late_eng = FusionEngine::new(FusionMode::Active);
    let user_l = EntityRef::user("frank").unwrap();
    let _ = late_eng.ingest(make_obs(
        "acme",
        user_l.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "l-exec-0",
        "s",
        "windows_sysmon",
    ));
    let _ = late_eng.ingest(make_obs(
        "acme",
        user_l.clone(),
        EvidenceFamily::CloudExfil,
        TelemetryDomain::CloudDataPlane,
        t0 + Duration::minutes(30),
        t0 + Duration::minutes(30),
        "l-exfil-0",
        "s",
        "aws_cloudtrail",
    ));
    // 30 routine Execution repeats between T+1h and T+4h!
    for i in 1..=30i64 {
        let ts = t0 + Duration::minutes(60 + i * 6);
        let _ = late_eng.ingest(make_obs(
            "acme",
            user_l.clone(),
            EvidenceFamily::Execution,
            TelemetryDomain::EndpointProcess,
            ts,
            ts,
            &format!("l-noise-{i}"),
            "s",
            "windows_sysmon",
        ));
    }
    // 4h-late Entra sign-in arrives with event_time = T+15m -> MUST still match T+0m + T+30m!
    let IngestResult::Processed { primary: late_eval, .. } = late_eng.ingest(make_obs(
        "acme",
        user_l.clone(),
        EvidenceFamily::IdentitySession,
        TelemetryDomain::IdentityAuth,
        t0 + Duration::minutes(15),
        t0 + Duration::hours(4) + Duration::minutes(15),
        "l-entra-late",
        "s",
        "entra_id",
    )) else {
        panic!("expected Processed");
    };
    assert!(
        matches!(
            late_eval.decision,
            FusionDecision::AlertNow {
                trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                ..
            }
        ),
        "T+0m sample must survive 30 routine repeats so 4h-late Entra fires AlertNow: {late_eval:?}"
    );

    // ---- P1-3c: Historical session link survives +4h late arrival even after newer session registers! ----
    let mut link_eng = FusionEngine::new(FusionMode::Active);
    let dev_new = EntityRef::device("wks-other").unwrap();
    let hist_att = SessionAttestation {
        tenant_id: "acme".to_string(),
        class_uid: 3002,
        kind: SessionAttestationKind::AuthSession3002,
        session_id: "sess-hist-1".to_string(),
        source: dev.clone(),
        target: alice.clone(),
        valid_from: t0,
        valid_until: t0 + Duration::hours(1),
        evidence_id: "ev-hist".to_string(),
        source_scope: VisibilityScope::public_with_sources(["windows_sysmon"]),
        target_scope: VisibilityScope::public_with_sources(["entra_id"]),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    link_eng.register_session_attestation(&hist_att, t0).unwrap();
    // At T+4h, a NEW session registers on `alice` (`now = t0 + 4h > hist_att.valid_until`).
    // Historical link MUST remain retained within the 24h late-arrival horizon!
    let newer_att = SessionAttestation {
        tenant_id: "acme".to_string(),
        class_uid: 3002,
        kind: SessionAttestationKind::AuthSession3002,
        session_id: "sess-new-4h".to_string(),
        source: dev_new,
        target: alice.clone(),
        valid_from: t0 + Duration::hours(4),
        valid_until: t0 + Duration::hours(5),
        evidence_id: "ev-new-4h".to_string(),
        source_scope: VisibilityScope::public_with_sources(["windows_sysmon"]),
        target_scope: VisibilityScope::public_with_sources(["entra_id"]),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    link_eng
        .register_session_attestation(&newer_att, t0 + Duration::hours(4))
        .unwrap();
    assert_eq!(
        link_eng
            .linker()
            .direct_links_at("acme", &alice, t0 + Duration::minutes(20))
            .len(),
        1,
        "historical link must still resolve for event_time inside [valid_from, valid_until]"
    );
    assert!(
        link_eng
            .linker()
            .direct_links_at("acme", &alice, t0 + Duration::hours(2))
            .is_empty(),
        "event_time outside [valid_from, valid_until] must still be refused"
    );
}

/// Fable Round 1 regressions — P0-3 (stateful sensor row conversion + curated stateless matcher),
/// P2-1 (linker eviction on capacity eviction + global cap + fleet storm key pruning),
/// P2-2 (case closure/dismissal + breaking family included in decision.families),
/// P2-3 (`system:serviceaccount:default:foo` rejected + untrusted `"critical tripwire:"` rule name
/// NEVER auto-approved as CriticalTripwire!).
#[test]
fn fable_p0_3_and_p2_linker_eviction_global_cap_case_close_and_tripwire_guard() {
    use super::linker::is_shared_or_service_account;
    use super::sensors::{
        classify_signal_observation, evaluate_curated_stateless_event, stateful_5m_sensors,
    };
    use super::worker::stateful_sensor_rows_to_observations;

    let t0 = base_time();

    // P2-3a: `system:serviceaccount:default:builder` MUST be rejected!
    assert!(is_shared_or_service_account("system:serviceaccount:default:builder"));
    assert!(is_shared_or_service_account("SYSTEM:SERVICEACCOUNT:kube-system:coredns"));
    assert!(!is_shared_or_service_account("alice@corp.example"));

    // P2-3b: Untrusted user rule named "Critical Tripwire: Foo" MUST NOT get critical_tripwire_approved=true!
    let (fam, _, approved, _) =
        classify_signal_observation("Critical Tripwire: My Custom Test", "windows_event", None, None);
    assert!(!approved, "arbitrary rule name must NEVER gain human_approved_tripwire");
    assert_ne!(fam, EvidenceFamily::CriticalTripwire);

    let (fam_admin, _, _, _) =
        classify_signal_observation("Admin Portal 404 Spike", "nginx", None, None);
    assert_ne!(
        fam_admin,
        EvidenceFamily::PrivilegeGrant,
        "benign 'admin' substring must not misclassify as PrivilegeGrant"
    );

    // Exact curated tripwire ID IS approved.
    let (fam_ok, _, approved_ok, sid) = classify_signal_observation(
        "fusion_tw_lsass_credential_dump",
        "windows_sysmon",
        Some(1007),
        None,
    );
    assert!(approved_ok);
    assert_eq!(fam_ok, EvidenceFamily::CriticalTripwire);
    assert_eq!(sid, "fusion_tw_lsass_credential_dump");

    // P0-3: Curated stateless matcher + stateful 5m sensor row conversion work end-to-end!
    let esc1_event = serde_json::json!({
        "class_uid": 3004,
        "metadata": { "event_code": "4887" },
        "unmapped": { "adcs_san": "upn=administrator@corp.example" }
    });
    let matched_sensor =
        evaluate_curated_stateless_event(&esc1_event).expect("must match curated ESC1 tripwire");
    assert_eq!(matched_sensor.id, "fusion_tw_adcs_esc1_san_impersonation");
    assert!(matched_sensor.human_approved_tripwire);

    let kubelet_sensor = stateful_5m_sensors()
        .into_iter()
        .find(|s| s.id == "fusion_s5m_kubelet_10250_fanout")
        .unwrap();
    let stateful_obs = stateful_sensor_rows_to_observations(
        &kubelet_sensor,
        &[serde_json::json!({
            "src_endpoint.ip": "10.20.30.40",
            "targets": 5,
            "source_type": "zeek_conn"
        })],
        t0,
        t0,
        "acme",
    );
    assert_eq!(stateful_obs.len(), 1);
    assert_eq!(stateful_obs[0].entity, EntityRef::ip("10.20.30.40").unwrap());
    assert_eq!(stateful_obs[0].family, EvidenceFamily::ClusterAccess);
    assert_eq!(stateful_obs[0].producer_lineage, "stateful_sensor");

    // P2-1: Capacity eviction + global RAM cap also evicts `EntityLinker::links` & fleet keys!
    let mut cap_eng = FusionEngine::new(FusionMode::Active)
        .with_max_entities_per_tenant(10)
        .with_max_global_entities(2);
    let d1 = EntityRef::device("wks-evict-1").unwrap();
    let u1 = EntityRef::user("user-evict-1").unwrap();
    let att = SessionAttestation {
        tenant_id: "t1".to_string(),
        class_uid: 3002,
        kind: SessionAttestationKind::AuthSession3002,
        session_id: "s-ev-1".to_string(),
        source: d1.clone(),
        target: u1.clone(),
        valid_from: t0,
        valid_until: t0 + Duration::hours(1),
        evidence_id: "ev-ev-1".to_string(),
        source_scope: VisibilityScope::public(),
        target_scope: VisibilityScope::public(),
        shared_ip_only: false,
        is_nat_or_jump_host: false,
    };
    cap_eng.register_session_attestation(&att, t0).unwrap();
    let _ = cap_eng.ingest(make_obs(
        "t1",
        d1.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "g-1",
        "s",
        "sysmon",
    ));
    let _ = cap_eng.ingest(make_obs(
        "t2",
        EntityRef::device("wks-t2").unwrap(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::seconds(1),
        t0 + Duration::seconds(1),
        "g-2",
        "s",
        "sysmon",
    ));
    let _ = cap_eng.ingest(make_obs(
        "t3",
        EntityRef::device("wks-t3").unwrap(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::seconds(2),
        t0 + Duration::seconds(2),
        "g-3",
        "s",
        "sysmon",
    ));
    assert_eq!(cap_eng.total_entity_count(), 2, "global cap across tenants enforced");
    assert!(cap_eng.get_state("t1", "public", &d1).is_none());
    assert_eq!(
        cap_eng.linker().tracked_entity_count(),
        0,
        "evicting entity must also prune EntityLinker::links"
    );

    let fleet = FleetSensorStormDetector::default();
    let _ = fleet.record_and_check_at("old_sensor", "t1", false, 1, t0);
    assert_eq!(fleet.tracked_sensor_count(), 1);
    let _ = fleet.record_and_check_at("new_sensor", "t1", false, 1, t0 + Duration::hours(1));
    assert_eq!(
        fleet.tracked_sensor_count(),
        1,
        "expired empty sensor keys must be pruned from FleetSensorStormDetector::hits"
    );

    // P2-2: Case closure / benign dismissal clears linked_case_id AND breaking suppression
    // includes the new unreviewed family in `decision.families`!
    let mut close_eng = FusionEngine::new(FusionMode::Active);
    let u2 = EntityRef::user("grace").unwrap();
    let _ = close_eng.ingest(make_obs(
        "acme",
        u2.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "c-1",
        "s",
        "sysmon",
    ));
    let _ = close_eng.ingest(make_obs(
        "acme",
        u2.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "c-2",
        "s",
        "windows_event",
    ));
    let case_id = Uuid::new_v4();
    close_eng.link_case(
        "acme",
        "public",
        &u2,
        case_id,
        &[EvidenceFamily::Execution, EvidenceFamily::CredentialAbuse],
    );
    assert_eq!(close_eng.mark_case_closed_or_dismissed(case_id, true, t0 + Duration::minutes(10)), 1);
    let st_closed = close_eng.get_state("acme", "public", &u2).unwrap();
    assert_eq!(st_closed.linked_case_id, None);
    assert!(st_closed.suppressed_until.is_some());

    // Brand-new unreviewed family `Tampering` arrives at T+20m -> breaks suppression AND
    // MUST be included inside `decision.families`!
    let IngestResult::Processed { primary: brk, .. } = close_eng.ingest(make_obs(
        "acme",
        u2.clone(),
        EvidenceFamily::Tampering,
        TelemetryDomain::AuditIntegrity,
        t0 + Duration::minutes(20),
        t0 + Duration::minutes(20),
        "c-3",
        "s",
        "windows_event",
    )) else {
        panic!("expected Processed");
    };
    assert_eq!(
        brk.case_action,
        CaseAction::OpenOrAttachCase {
            suppression_broken: true
        }
    );
    if let FusionDecision::AlertNow { families, .. } = &brk.decision {
        assert!(
            families.contains(&EvidenceFamily::Tampering),
            "breaking family MUST be present in decision.families: {families:?}"
        );
    } else {
        panic!("expected AlertNow on suppression break");
    }
}

/// Fable Round 2 regressions — R2 P0-2 (raw ingested OCSF sweep executing the 12
/// weak stateless sensors + 3 human-approved critical tripwires with ZERO user rules),
/// R2 P1-1 (revision-checked re-hydration of cached entities after cross-process case
/// closure/dismissal + `linked_case_id = EXCLUDED.linked_case_id`), R2 P1-2 (fail-closed
/// F-34 `UNRESOLVED_SOURCE_SENTINEL` on empty-source stateful observations + multi-tenant
/// isolation), R2 P1-3 (ClickHouse `host` entity_type + concrete `(dim, val)` + reachable
/// NanoStore `Novel` outcome + persisted novelty metadata), R2 P2-1 (`6003` restricted to
/// federation/impersonation ops), and R2 P2-2 (bounded retry sweep for stranded `Armed`
/// `CriticalTripwire` entities).
#[test]
fn fable_round2_all_seven_regression_invariants() {
    use super::sensors::{
        extract_novelty_dim_val, ocsf_dimension_agg_entity_type, stateful_5m_sensors,
        evaluate_lazy_novelty, LazyNoveltyInput,
    };
    use super::types::LazyNoveltyOutcome;
    use super::worker::{
        count_active_timechart_days, evaluate_raw_ocsf_batch_for_curated_sensors,
        extract_session_attestation_from_json, is_federation_or_impersonation_operation,
        should_rehydrate_cached_entity, stateful_sensor_rows_to_observations,
    };
    use crate::auth::UNRESOLVED_SOURCE_SENTINEL;

    let t0 = base_time();

    // ---- R2 P0-2: Raw OCSF telemetry triggers curated stateless sensors with ZERO user rules! ----
    let raw_events = vec![
        // 1. Weak Tier-0 #1: LOLBin process launch (1007)
        serde_json::json!({
            "id": "raw-1007-1",
            "class_uid": 1007,
            "activity_id": 1,
            "time": t0.timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "windows_sysmon",
            "user": { "name": "alice" },
            "device": { "hostname": "wks-01" },
            "process": { "name": "certutil.exe" }
        }),
        // 2. Weak Tier-0 #4: Remote interactive logon (3002) — ALSO extracts SessionAttestation!
        serde_json::json!({
            "id": "raw-3002-2",
            "class_uid": 3002,
            "activity_id": 1,
            "status_id": 1,
            "logon_type_id": 10,
            "time": (t0 + Duration::minutes(5)).timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "windows_event",
            "user": { "name": "alice" },
            "device": { "hostname": "wks-01" },
            "session": { "uid": "0x55aa" }
        }),
        // 3. Weak Tier-0 #7: AD CS 4886 certificate request (3004, non-SAN -> CredentialAbuse)
        serde_json::json!({
            "id": "raw-3004-3",
            "class_uid": 3004,
            "activity_id": 1,
            "time": (t0 + Duration::minutes(12)).timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "windows_event",
            "actor": { "user": { "name": "alice" } },
            "metadata": { "event_code": "4886" }
        }),
        // 4. Human-approved Critical Tripwire #1: AD CS 4887 ESC1 SAN impersonation on another user
        serde_json::json!({
            "id": "raw-3004-esc1",
            "class_uid": 3004,
            "activity_id": 1,
            "time": (t0 + Duration::minutes(13)).timestamp_millis(),
            "tenant_id": "acme",
            "source_type": "windows_event",
            "actor": { "user": { "name": "mallory" } },
            "metadata": { "event_code": "4887" },
            "unmapped": { "adcs_san": "upn=administrator@corp.example" }
        }),
    ];
    let (raw_obs, raw_atts) =
        evaluate_raw_ocsf_batch_for_curated_sensors(&raw_events, t0 + Duration::minutes(15), "acme");
    assert_eq!(raw_obs.len(), 4, "all 3 weak sensors + 1 critical tripwire must match raw OCSF");
    assert_eq!(raw_atts.len(), 1, "raw 3002 must produce SessionAttestation automatically");
    assert_eq!(raw_obs[0].sensor_id, "fusion_t0_unusual_lolbin_exec");
    assert!(!raw_obs[0].critical_tripwire_approved);
    assert_eq!(raw_obs[3].sensor_id, "fusion_tw_adcs_esc1_san_impersonation");
    assert!(raw_obs[3].critical_tripwire_approved);

    let mut raw_engine = FusionEngine::new(FusionMode::Active);
    for att in &raw_atts {
        raw_engine.register_session_attestation(att, t0 + Duration::minutes(15)).unwrap();
    }
    let mut alice_fired = false;
    let mut mallory_tripwire_fired = false;
    for obs in raw_obs {
        let IngestResult::Processed { primary, .. } = raw_engine.ingest(obs) else {
            panic!("expected Processed for raw curated sensor observation");
        };
        if primary.entity == EntityRef::user("alice").unwrap()
            && matches!(
                primary.decision,
                FusionDecision::AlertNow {
                    trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                    ..
                }
            )
        {
            alice_fired = true;
        }
        if primary.entity == EntityRef::user("mallory").unwrap()
            && matches!(
                primary.decision,
                FusionDecision::AlertNow {
                    trigger: TriggerRule::ApprovedCriticalTripwire,
                    is_critical_tripwire: true,
                    ..
                }
            )
        {
            mallory_tripwire_fired = true;
        }
    }
    assert!(alice_fired, "3 weak curated sensors on raw OCSF must fire AlertNow with ZERO user rules");
    assert!(mallory_tripwire_fired, "curated ESC1 tripwire on raw OCSF must fire ApprovedCriticalTripwire");

    // ---- R2 P1-1: Cached entity detects higher PG revision from cross-process case close/dismissal! ----
    let mut worker_cache = FusionEngine::new(FusionMode::Active);
    let user_c = EntityRef::user("heidi").unwrap();
    let _ = worker_cache.ingest(make_obs(
        "acme",
        user_c.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "p11-1",
        "s",
        "windows_sysmon",
    ));
    let _ = worker_cache.ingest(make_obs(
        "acme",
        user_c.clone(),
        EvidenceFamily::CredentialAbuse,
        TelemetryDomain::CertificatePki,
        t0 + Duration::minutes(4),
        t0 + Duration::minutes(4),
        "p11-2",
        "s",
        "windows_event",
    ));
    let closed_case_id = Uuid::new_v4();
    worker_cache.link_case(
        "acme",
        "public",
        &user_c,
        closed_case_id,
        &[EvidenceFamily::Execution, EvidenceFamily::CredentialAbuse],
    );
    let cached_rev = worker_cache.get_state("acme", "public", &user_c).unwrap().revision;

    // Simulate cross-process `CaseService::update_status` (`on_case_closed_or_dismissed` as Benign)
    // mutating Postgres state & incrementing revision by +1!
    let mut pg_state = worker_cache.get_state("acme", "public", &user_c).unwrap().clone();
    let pg_buckets: Vec<_> = worker_cache
        .get_buckets("acme", "public", &user_c)
        .unwrap()
        .values()
        .cloned()
        .collect();
    pg_state.linked_case_id = None;
    pg_state.suppressed_families = pg_state.alerted_families.clone();
    pg_state.suppressed_until = Some(t0 + Duration::hours(24));
    pg_state.status = FusionStatus::Cooldown;
    pg_state.revision += 1;

    assert!(
        should_rehydrate_cached_entity(Some(cached_rev), Some(pg_state.revision)),
        "worker MUST detect bumped PG revision on an already-cached entity"
    );
    assert!(!should_rehydrate_cached_entity(Some(cached_rev), Some(cached_rev)));
    worker_cache.hydrate_entity(pg_state, pg_buckets);

    // Repeat of benign-reviewed `Execution` must now be `SuppressedBenign`!
    let IngestResult::Processed { primary: sup_p, .. } = worker_cache.ingest(make_obs(
        "acme",
        user_c.clone(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::minutes(10),
        t0 + Duration::minutes(10),
        "p11-benign-rep",
        "s",
        "windows_sysmon",
    )) else {
        panic!("expected Processed");
    };
    assert!(matches!(sup_p.case_action, CaseAction::SuppressedBenign { .. }));

    // Brand-new unreviewed family `Tampering` opens a FRESH case (`OpenOrAttachCase`, NOT attaching to closed_case_id)!
    let IngestResult::Processed { primary: fresh_p, .. } = worker_cache.ingest(make_obs(
        "acme",
        user_c.clone(),
        EvidenceFamily::Tampering,
        TelemetryDomain::AuditIntegrity,
        t0 + Duration::minutes(20),
        t0 + Duration::minutes(20),
        "p11-fresh",
        "s",
        "windows_event",
    )) else {
        panic!("expected Processed");
    };
    assert_eq!(
        fresh_p.case_action,
        CaseAction::OpenOrAttachCase {
            suppression_broken: true
        },
        "must open a fresh case rather than attaching to already-closed case_id"
    );
    // Verify `upsert_state_in_tx` no longer uses `COALESCE(EXCLUDED.linked_case_id, ...)`!
    let repo_src = include_str!("repository.rs");
    assert!(
        repo_src.contains("linked_case_id = EXCLUDED.linked_case_id"),
        "upsert_state_in_tx must allow clearing linked_case_id to NULL"
    );

    // ---- R2 P1-2 + R3 P1-1: Fail-closed F-34 on empty-source stateful sensor + authoritative tenant pinning ----
    let stateful_sensors = stateful_5m_sensors();
    for s in &stateful_sensors {
        assert!(
            s.npl_query.contains("values(source_type) as _nano_source_types"),
            "stateful sensor {} must project origin source types",
            s.id
        );
        assert!(
            !s.npl_query.contains("metadata.tenant_uid"),
            "NAN-6312: stateful sensor {} must NOT group by spoofable metadata.tenant_uid",
            s.id
        );
    }
    let kerb_sensor = stateful_sensors
        .iter()
        .find(|s| s.id == "fusion_s5m_kerberos_tgs_spray")
        .unwrap();
    // Row 1 omits `source_type` and `_nano_source_types` -> MUST stamp UNRESOLVED_SOURCE_SENTINEL!
    // Row 2 belongs to tenant-b with real source_type, executed under authoritative tenant `"tenant-b"`.
    let s_obs_a = stateful_sensor_rows_to_observations(
        kerb_sensor,
        &[serde_json::json!({
            "user.name": "ivan",
            "unique_spns": 15
        })],
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "tenant-a",
    );
    let s_obs_b = stateful_sensor_rows_to_observations(
        kerb_sensor,
        &[serde_json::json!({
            "user.name": "ivan",
            "_nano_source_types": ["windows_dc_security"],
            "unique_spns": 12
        })],
        t0 + Duration::minutes(5),
        t0 + Duration::minutes(5),
        "tenant-b",
    );
    assert_eq!(s_obs_a.len(), 1);
    assert_eq!(s_obs_b.len(), 1);
    assert_eq!(s_obs_a[0].tenant_id, "tenant-a");
    assert_eq!(s_obs_b[0].tenant_id, "tenant-b");
    assert!(s_obs_a[0].source_types.contains(&UNRESOLVED_SOURCE_SENTINEL.to_string()));
    assert!(s_obs_a[0].scope.source_types.contains(UNRESOLVED_SOURCE_SENTINEL));

    // Fuse empty-source stateful obs (CredentialAbuse) with a PUBLIC `windows_sysmon` clue (Execution)!
    let mut f34_engine = FusionEngine::new(FusionMode::Active);
    let _ = f34_engine.ingest(make_obs(
        "tenant-a",
        EntityRef::user("ivan").unwrap(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "f34-pub-exec",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    ));
    let IngestResult::Processed { primary: f34_eval, .. } = f34_engine.ingest(s_obs_a[0].clone()) else {
        panic!("expected Processed");
    };
    let FusionDecision::AlertNow {
        trigger,
        families,
        domains,
        contributing_entities,
        effective_scope,
        evidence_ids,
        is_critical_tripwire,
    } = &f34_eval.decision
    else {
        panic!("expected AlertNow fusing Execution + stateful CredentialAbuse");
    };
    assert!(
        effective_scope.source_types.contains("windows_sysmon")
            && effective_scope.source_types.contains(UNRESOLVED_SOURCE_SENTINEL),
        "fusing empty-source stateful obs with public clue MUST preserve UNRESOLVED_SOURCE_SENTINEL: {:?}",
        effective_scope.source_types
    );
    let matched = build_fusion_matched_events(
        &f34_eval,
        *trigger,
        families,
        domains,
        contributing_entities,
        effective_scope,
        evidence_ids,
        *is_critical_tripwire,
        t0 + Duration::minutes(5),
    );
    let dist = crate::db::repository::alerts::distinct_source_types(&matched);
    assert!(
        dist.contains(&UNRESOLVED_SOURCE_SENTINEL.to_string()),
        "AlertRepository::distinct_source_types MUST preserve UNRESOLVED_SOURCE_SENTINEL: {dist:?}"
    );

    // ---- R2 P1-3: ClickHouse `host` mapping + concrete `(dim, val)` + reachable NanoStore Novel + persistence ----
    assert_eq!(ocsf_dimension_agg_entity_type(super::types::FusionEntityType::Device), "host");
    assert_eq!(ocsf_dimension_agg_entity_type(super::types::FusionEntityType::Workload), "host");
    assert_eq!(ocsf_dimension_agg_entity_type(super::types::FusionEntityType::User), "user");
    assert_eq!(ocsf_dimension_agg_entity_type(super::types::FusionEntityType::Ip), "ip");

    let mut nov_obs = make_obs(
        "acme",
        EntityRef::device("wks-nov-1").unwrap(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "nov-1",
        "fusion_t0_unusual_lolbin_exec",
        "windows_sysmon",
    );
    nov_obs.metadata = serde_json::json!({ "process": { "name": "certutil.exe" } });
    let mut nov_engine = FusionEngine::new(FusionMode::Active);
    let _ = nov_engine.ingest(nov_obs);
    let nov_buckets: Vec<_> = nov_engine
        .get_buckets("acme", "public", &EntityRef::device("wks-nov-1").unwrap())
        .unwrap()
        .values()
        .cloned()
        .collect();
    let (dim, val) = extract_novelty_dim_val(super::types::FusionEntityType::Device, &nov_buckets)
        .expect("must extract concrete (dim, val)");
    assert_eq!(dim, "process_name");
    assert_eq!(val, "certutil.exe");

    // NanoStore independent day counting reaches BOTH BaselineIncomplete (6d) and Novel (10d, 0 prior)!
    let ten_day_rows: Vec<_> = (0..10)
        .map(|d| serde_json::json!({ "time": format!("2026-08-{:02}", d + 1), "count": 5 }))
        .collect();
    let healthy_days = count_active_timechart_days(&ten_day_rows);
    assert_eq!(healthy_days, 10);
    let novel_outcome = evaluate_lazy_novelty(&LazyNoveltyInput {
        existing_clue_count: 1,
        healthy_baseline_days: healthy_days,
        prior_seen_count: 0,
    });
    assert_eq!(
        novel_outcome,
        LazyNoveltyOutcome::Novel {
            healthy_days: 10,
            novelty_weight: 1
        }
    );
    let attached = nov_engine
        .attach_lazy_novelty(
            "acme",
            "public",
            &EntityRef::device("wks-nov-1").unwrap(),
            dim,
            &val,
            &novel_outcome,
            t0,
        )
        .expect("must attach novelty metadata onto bucket");
    assert_eq!(attached.0, EvidenceFamily::Execution);
    assert_eq!(attached.1["dim"], "process_name");
    assert_eq!(attached.1["val"], "certutil.exe");
    assert_eq!(attached.1["outcome"]["status"], "novel");

    // ---- R2 P2-1: `class_uid = 6003` restricted strictly to federation/impersonation ops! ----
    assert!(!is_federation_or_impersonation_operation("GetObject"));
    assert!(!is_federation_or_impersonation_operation("ListBuckets"));
    assert!(is_federation_or_impersonation_operation("AssumeRoleWithWebIdentity"));
    assert!(is_federation_or_impersonation_operation("sts:AssumeRole"));
    assert!(is_federation_or_impersonation_operation("serviceaccounts/token"));

    let s3_get = serde_json::json!({
        "class_uid": 6003,
        "time": t0.timestamp_millis(),
        "api": { "operation": "GetObject", "request": { "uid": "req-s3-1" } },
        "actor": { "user": { "name": "alice" } },
        "resources": [{ "uid": "arn:aws:s3:::bucket-a" }]
    });
    assert!(
        extract_session_attestation_from_json(&s3_get, t0, &VisibilityScope::public(), Some("acme"))
            .is_none(),
        "routine 6003 GetObject MUST NOT create a session link and burn the 5-link cap!"
    );

    // ---- R2 P2-2: Isolated `CriticalTripwire` stranded in `Armed` retries cleanly via `evaluate_armed_retry`! ----
    let mut retry_eng = FusionEngine::new(FusionMode::Active).with_defer_alert_commit(true);
    let judy = EntityRef::user("judy").unwrap();
    let mut tw_obs = make_obs(
        "acme",
        judy.clone(),
        EvidenceFamily::CriticalTripwire,
        TelemetryDomain::AuditIntegrity,
        t0,
        t0,
        "tw-retry-1",
        "fusion_tw_audit_log_tampering",
        "windows_event",
    );
    tw_obs.critical_tripwire_approved = true;
    let IngestResult::Processed { primary: tw_p, .. } = retry_eng.ingest(tw_obs) else {
        panic!("expected Processed");
    };
    assert!(matches!(tw_p.case_action, CaseAction::OpenOrAttachCase { .. }));
    // Initial delivery failed transiently -> entity stays `Armed` with no further incoming observations!
    assert_eq!(retry_eng.get_state("acme", "public", &judy).unwrap().status, FusionStatus::Armed);

    // Next tick's bounded retry sweep evaluates the stranded `Armed` entity and gets `AlertNow`!
    let (retry_eval, retry_sensor) = retry_eng
        .evaluate_armed_retry("acme", "public", &judy, t0 + Duration::seconds(5))
        .expect("stranded Armed CriticalTripwire MUST retry on next tick");
    assert_eq!(retry_sensor, "fusion_tw_audit_log_tampering");
    assert!(matches!(
        retry_eval.decision,
        FusionDecision::AlertNow {
            trigger: TriggerRule::ApprovedCriticalTripwire,
            ..
        }
    ));
    // Once delivery succeeds, confirm transitions to Alerted and subsequent retry sweep is a no-op!
    retry_eng.confirm_alert_delivered("acme", "public", &judy, None, &[EvidenceFamily::CriticalTripwire]);
    assert_eq!(retry_eng.get_state("acme", "public", &judy).unwrap().status, FusionStatus::Alerted);
    assert!(
        retry_eng
            .evaluate_armed_retry("acme", "public", &judy, t0 + Duration::seconds(10))
            .is_none(),
        "already-Alerted entity must not retry"
    );
}

/// Fable Round 3 regressions:
/// 1. **R3 P0-1**: Selective pushdown tripwire & weak sensor queries all parse cleanly
///    (tripwires isolated first, ascending `| sort timestamp`), and truncated batch
///    watermarks advance ONLY to the last processed row's timestamp (never jumping to `upper`!).
/// 2. **R3 P1-1 (NAN-6312)**: Spoofing `"metadata": {"tenant_uid": "tenant-a"}` or
///    `"tenant_id": "tenant-a"` inside a `tenant-b` log row stays strictly pinned to `"tenant-b"`,
///    AND an Entra sign-in carrying Azure AD GUID `"72f988bf-..."` in `metadata.tenant_uid`
///    correlates cleanly with Windows/AD CS events under the authoritative deployment tenant!
/// 3. **R3 P2-1**: 40 `InvestigateOnly` entities stay `Warm` (never entering `FusionStatus::Armed`),
///    so they NEVER starve a stranded `Armed` `CriticalTripwire` retry!
#[test]
fn fable_round3_selective_pushdown_nan6312_tenant_pinning_and_armed_no_starvation() {
    use super::sensors::{
        stateful_5m_sensors, CURATED_RAW_CRITICAL_TRIPWIRE_QUERY,
        CURATED_RAW_WEAK_STATELESS_QUERIES,
    };
    use super::worker::{
        compute_raw_sweep_next_watermark, evaluate_raw_ocsf_batch_for_curated_sensors,
        stateful_sensor_rows_to_observations,
    };

    let t0 = base_time();
    let upper = t0 + Duration::minutes(10);

    // ---- R3 P0-1a: Selective pushdown queries parse cleanly & sort ascending by timestamp ----
    crate::query::parse_query(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY)
        .expect("tripwire pushdown query must parse");
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains("| sort timestamp"));
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains("4886"));
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains("lsass"));
    for (label, q) in CURATED_RAW_WEAK_STATELESS_QUERIES {
        crate::query::parse_query(q)
            .unwrap_or_else(|e| panic!("weak pushdown slice {label} failed parse: {e}"));
        assert!(q.contains("| sort timestamp"));
    }

    // ---- R3 P0-1b: Truncated batch watermark stays at last processed row timestamp! ----
    let partial_rows = vec![
        serde_json::json!({ "time": (t0 + Duration::minutes(1)).timestamp_millis() }),
        serde_json::json!({ "time": (t0 + Duration::minutes(3)).timestamp_millis() }),
    ];
    // Below limit & not truncated -> advances to `upper`.
    assert_eq!(
        compute_raw_sweep_next_watermark(t0, upper, &partial_rows, 100, false),
        Some(upper)
    );
    // Hit row limit (`len >= limit`) -> advances ONLY to T+3m (NOT T+10m `upper`!).
    assert_eq!(
        compute_raw_sweep_next_watermark(t0, upper, &partial_rows, 2, false),
        Some(t0 + Duration::minutes(3))
    );
    // Flagged `resp.truncated == true` even with fewer rows -> advances ONLY to T+3m!
    assert_eq!(
        compute_raw_sweep_next_watermark(t0, upper, &partial_rows, 100, true),
        Some(t0 + Duration::minutes(3))
    );
    // Truncated with every row at `since` -> holds watermark (`None`) rather than skipping!
    let stuck_rows = vec![serde_json::json!({ "time": t0.timestamp_millis() })];
    assert_eq!(
        compute_raw_sweep_next_watermark(t0, upper, &stuck_rows, 1, true),
        None
    );

    // ---- R3 P1-1 (NAN-6312): Spoofed `metadata.tenant_uid` rejected & Entra GUID correlates! ----
    let spoofed_raw = vec![serde_json::json!({
        "id": "spoof-1",
        "class_uid": 1007,
        "activity_id": 1,
        "time": t0.timestamp_millis(),
        "tenant_id": "tenant-a",
        "metadata": { "tenant_uid": "tenant-a" },
        "source_type": "windows_sysmon",
        "user": { "name": "attacker" },
        "process": { "name": "certutil.exe" }
    })];
    let (spoof_obs, _) = evaluate_raw_ocsf_batch_for_curated_sensors(&spoofed_raw, t0, "tenant-b");
    assert_eq!(spoof_obs.len(), 1);
    assert_eq!(
        spoof_obs[0].tenant_id, "tenant-b",
        "NAN-6312: tenant-b row spoofing metadata.tenant_uid='tenant-a' MUST stay pinned to tenant-b"
    );

    let kerb = stateful_5m_sensors()
        .into_iter()
        .find(|s| s.id == "fusion_s5m_kerberos_tgs_spray")
        .unwrap();
    let spoof_stateful = stateful_sensor_rows_to_observations(
        &kerb,
        &[serde_json::json!({
            "user.name": "attacker",
            "tenant_id": "tenant-a",
            "metadata.tenant_uid": "tenant-a",
            "_nano_source_types": ["windows_event"]
        })],
        t0,
        t0,
        "tenant-b",
    );
    assert_eq!(spoof_stateful.len(), 1);
    assert_eq!(
        spoof_stateful[0].tenant_id, "tenant-b",
        "NAN-6312: stateful sensor row spoofing tenant-a MUST stay pinned to authoritative tenant-b"
    );

    // Entra Azure AD GUID in `metadata.tenant_uid` MUST correlate cleanly with Windows + AD CS!
    let auth_tenant = crate::search::external_executor::resolve_default_gdpr_tenant_id();
    let entra_and_win = vec![
        serde_json::json!({
            "id": "win-1",
            "class_uid": 1007,
            "activity_id": 1,
            "time": t0.timestamp_millis(),
            "source_type": "windows_sysmon",
            "user": { "name": "claire" },
            "process": { "name": "powershell.exe" }
        }),
        serde_json::json!({
            "id": "entra-guid-2",
            "class_uid": 6003,
            "time": (t0 + Duration::minutes(5)).timestamp_millis(),
            "metadata": { "tenant_uid": "72f988bf-86f1-41af-91ab-2d7cd011db47" },
            "source_type": "entra_id",
            "actor": { "user": { "name": "claire" } },
            "api": { "operation": "AssumeRoleWithWebIdentity" }
        }),
        serde_json::json!({
            "id": "adcs-3",
            "class_uid": 3004,
            "activity_id": 1,
            "time": (t0 + Duration::minutes(10)).timestamp_millis(),
            "source_type": "windows_event",
            "actor": { "user": { "name": "claire" } },
            "metadata": { "event_code": "4886" }
        }),
    ];
    let (mixed_obs, _) =
        evaluate_raw_ocsf_batch_for_curated_sensors(&entra_and_win, t0 + Duration::minutes(11), &auth_tenant);
    assert_eq!(mixed_obs.len(), 3);
    for o in &mixed_obs {
        assert_eq!(
            o.tenant_id, auth_tenant,
            "Entra Azure AD GUID in metadata.tenant_uid must NOT split-brain tenant_id"
        );
    }
    let mut corr_eng = FusionEngine::new(FusionMode::Active);
    let mut fired = false;
    for o in mixed_obs {
        if let IngestResult::Processed { primary, .. } = corr_eng.ingest(o) {
            if matches!(
                primary.decision,
                FusionDecision::AlertNow {
                    trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                    ..
                }
            ) {
                fired = true;
            }
        }
    }
    assert!(fired, "Entra GUID event must correlate cleanly with Windows + AD CS under authoritative tenant");

    // ---- R3 P2-1: 40 `InvestigateOnly` entities NEVER enter `Armed` or starve a stranded tripwire! ----
    let mut eng = FusionEngine::new(FusionMode::Active).with_defer_alert_commit(true);
    for idx in 0..40i64 {
        let u = EntityRef::user(format!("slow-user-{idx}")).unwrap();
        // Spread 3 weak families across 3 days (> 60m, <= 7d) -> InvestigateOnly!
        for (day, fam, dom) in [
            (0i64, EvidenceFamily::Execution, TelemetryDomain::EndpointProcess),
            (1i64, EvidenceFamily::IdentitySession, TelemetryDomain::IdentityAuth),
            (2i64, EvidenceFamily::CloudExfil, TelemetryDomain::CloudDataPlane),
        ] {
            let ts = t0 + Duration::days(day);
            let _ = eng.ingest(make_obs(
                "acme",
                u.clone(),
                fam,
                dom,
                ts,
                ts,
                &format!("slow-{idx}-{day}"),
                "s",
                "sysmon",
            ));
        }
        let st = eng.get_state("acme", "public", &u).unwrap();
        assert_eq!(
            st.status,
            FusionStatus::Warm,
            "InvestigateOnly entity #{idx} must stay Warm and NEVER consume Armed retry slots"
        );
        assert!(
            eng.evaluate_armed_retry("acme", "public", &u, t0 + Duration::days(3))
                .is_none()
        );
    }

    // Now ingest 1 stranded CriticalTripwire -> enters Armed and retries immediately!
    let victim = EntityRef::user("stranded-victim").unwrap();
    let mut tw = make_obs(
        "acme",
        victim.clone(),
        EvidenceFamily::CriticalTripwire,
        TelemetryDomain::EndpointProcess,
        t0 + Duration::days(3),
        t0 + Duration::days(3),
        "tw-stranded",
        "fusion_tw_lsass_credential_dump",
        "windows_sysmon",
    );
    tw.critical_tripwire_approved = true;
    let _ = eng.ingest(tw);
    assert_eq!(
        eng.get_state("acme", "public", &victim).unwrap().status,
        FusionStatus::Armed
    );
    assert!(
        eng.evaluate_armed_retry("acme", "public", &victim, t0 + Duration::days(3) + Duration::seconds(5))
            .is_some(),
        "stranded CriticalTripwire must retry cleanly without starvation from 40 InvestigateOnly rows"
    );

    // Also verify `list_pending_armed_entities` SQL orders by priority_score DESC, last_arrival_time DESC
    // with a 2-hour freshness horizon!
    let repo_src = include_str!("repository.rs");
    assert!(repo_src.contains("ORDER BY priority_score DESC, last_arrival_time DESC"));
    assert!(repo_src.contains("INTERVAL '2 hours'"));
}

#[test]
fn nan_6549_flat_dotted_search_rows_with_stringified_enums_correlate_end_to_end() {
    use super::sensors::{evaluate_curated_stateless_event, extract_novelty_dim_val};
    use super::types::FamilyObservationBucket;
    use super::worker::{
        evaluate_raw_ocsf_batch_for_curated_sensors, extract_entity_from_ocsf_or_finding,
        extract_real_origin_sources, extract_session_attestation_from_json,
    };

    let t0 = base_time();
    let enclave_tenant = "01a2d34d-ea87-76a4-8e10-e10c2a9604f2";

    // Exact shape returned by NanoStore `SearchService::search` on `| sort timestamp`:
    // flat dotted OCSF keys + stringified `activity_id`/`status_id`/`logon_type_id` + empty `user.name`.
    let raw_rows = vec![
        serde_json::json!({
            "id": "flat-evt-1",
            "class_uid": 1007,
            "activity_id": "1",
            "status_id": "1",
            "time": t0.timestamp_millis(),
            "metadata.log_source": "mizan_windows",
            "user.name": "",
            "actor.user.name": "r.cruz",
            "device.hostname": "ws01",
            "process.name": "powershell.exe",
            "process.cmd_line": "powershell.exe -NoP -File C:\\Temp\\stage.ps1"
        }),
        serde_json::json!({
            "id": "flat-evt-2",
            "class_uid": 3002,
            "activity_id": "1",
            "status_id": "1",
            "logon_type_id": "10",
            "time": (t0 + Duration::minutes(4)).timestamp_millis(),
            "source_type": "mizan_windows",
            "user.name": "r.cruz",
            "device.hostname": "dc01",
            "session.uid": "sess-flat-01"
        }),
        serde_json::json!({
            "id": "flat-evt-3",
            "class_uid": 6003,
            "activity_id": "1",
            "status_id": "1",
            "time": (t0 + Duration::minutes(8)).timestamp_millis(),
            "source_type": "mizan_k8s",
            "actor.user.name": "r.cruz",
            "api.operation": "get:secrets",
            "api.request.uid": "req-k8s-01"
        }),
    ];

    let (obs, atts) = evaluate_raw_ocsf_batch_for_curated_sensors(
        &raw_rows,
        t0 + Duration::minutes(9),
        enclave_tenant,
    );
    assert_eq!(obs.len(), 3, "all 3 flat-dotted piped rows must yield observations");
    assert_eq!(atts.len(), 1, "flat-dotted 3002 logon row must yield a session attestation");
    assert_eq!(atts[0].session_id, "sess-flat-01");
    assert_eq!(obs[0].entity, EntityRef::user("r.cruz").unwrap());
    assert_eq!(obs[0].source_types, vec!["mizan_windows".to_string()]);
    assert_eq!(obs[2].sensor_id, "fusion_t0_k8s_secret_or_exec_access");

    // Verify LSASS dump & AD CS ESC1 tripwires + unknown-user device fallback on flat-dotted rows.
    let flat_lsass = serde_json::json!({
        "id": "flat-lsass-1",
        "class_uid": 1007,
        "activity_id": "3",
        "actor.user.name": "unknown",
        "device.hostname": "ws02",
        "process.cmd_line": "procdump64.exe -accepteula -ma lsass.exe C:\\Temp\\l.dmp",
        "metadata.log_source": "mizan_windows"
    });
    assert_eq!(
        evaluate_curated_stateless_event(&flat_lsass).map(|s| s.id),
        Some("fusion_tw_lsass_credential_dump")
    );
    assert_eq!(
        extract_entity_from_ocsf_or_finding(&flat_lsass),
        Some(EntityRef::device("ws02").unwrap())
    );
    assert_eq!(extract_real_origin_sources(&flat_lsass), vec!["mizan_windows"]);

    let flat_esc1 = serde_json::json!({
        "id": "flat-esc1-1",
        "class_uid": 3004,
        "activity_id": "1",
        "metadata.event_code": "4886",
        "unmapped.adcs_san": "upn=administrator@mizanchain.local",
        "actor.user.name": "r.cruz",
        "source_type": "mizan_windows"
    });
    assert_eq!(
        evaluate_curated_stateless_event(&flat_esc1).map(|s| s.id),
        Some("fusion_tw_adcs_esc1_san_impersonation")
    );

    // Verify 6003 flat-dotted federation attestation extraction.
    let flat_fed = serde_json::json!({
        "id": "flat-fed-1",
        "class_uid": "6003",
        "api.operation": "create:serviceaccounts/token",
        "api.request.uid": "req-fed-77",
        "actor.user.name": "r.cruz",
        "api.service.name": "k8s-api",
        "time": t0.timestamp_millis().to_string()
    });
    let fed_att = extract_session_attestation_from_json(
        &flat_fed,
        t0,
        &VisibilityScope::public(),
        Some(enclave_tenant),
    )
    .expect("flat-dotted 6003 create:serviceaccounts/token must yield federation attestation");
    assert_eq!(fed_att.session_id, "req-fed-77");
    assert_eq!(fed_att.target, EntityRef::workload("k8s-api").unwrap());

    // Verify lazy novelty dimension extraction works on flat-dotted metadata.
    let flat_bucket = FamilyObservationBucket::from_observation(&obs[0]);
    assert_eq!(
        extract_novelty_dim_val(super::types::FusionEntityType::Device, &[flat_bucket]),
        Some(("process_name", "powershell.exe".to_string()))
    );

    // End-to-end 3-family / 3-domain correlation from ONLY flat-dotted raw search rows fires AlertNow!
    let mut eng = FusionEngine::new(FusionMode::Active);
    let mut alerted = false;
    for o in obs {
        if let IngestResult::Processed { primary, .. } = eng.ingest(o) {
            if matches!(
                primary.decision,
                FusionDecision::AlertNow {
                    trigger: TriggerRule::ThreeFamiliesTwoDomains60m,
                    ..
                }
            ) {
                alerted = true;
            }
        }
    }
    assert!(
        alerted,
        "3-family attack in flat-dotted SearchService rows must fire deterministic AlertNow"
    );

    // Fable R1 regression checks:
    // 1. Hybrid empty flat key MUST NOT shadow populated nested sibling (entity, sources, anti-loop).
    let hybrid = serde_json::json!({
        "actor.user.name": "",
        "actor": { "user": { "name": "alice" } },
        "unmapped.origin_source_types": [],
        "unmapped": { "origin_source_types": ["restricted_hr"], "_nano_producer_lineage": "fusion" },
        "metadata.log_source": "public_sysmon"
    });
    assert_eq!(
        extract_entity_from_ocsf_or_finding(&hybrid),
        Some(EntityRef::user("alice").unwrap())
    );
    let srcs = extract_real_origin_sources(&hybrid);
    assert!(srcs.contains(&"restricted_hr".to_string()));
    assert!(srcs.contains(&"public_sysmon".to_string()));
    let mut hybrid_obs = make_obs(
        "acme",
        EntityRef::user("alice").unwrap(),
        EvidenceFamily::Execution,
        TelemetryDomain::EndpointProcess,
        t0,
        t0,
        "hyb-1",
        "s",
        "public_sysmon",
    );
    hybrid_obs.metadata = serde_json::json!({
        "_nano_producer_lineage": "tier0_sensor",
        "unmapped._nano_producer_lineage": "",
        "unmapped": { "_nano_producer_lineage": "fusion" }
    });
    assert!(
        super::types::check_anti_loop_guard(&hybrid_obs).is_err(),
        "nested derived lineage must still be rejected even when outer flat lineage is benign"
    );

    // 2. Stringified timechart `"0"` MUST NOT be counted as an active healthy baseline day.
    let tc_rows = vec![
        serde_json::json!({ "count": "0" }),
        serde_json::json!({ "count()": "0" }),
        serde_json::json!({ "count": "5" }),
    ];
    assert_eq!(super::worker::count_active_timechart_days(&tc_rows), 1);

    // 3. Flat-dotted `observables.0.*` with stringified `type_id` resolves cleanly.
    let flat_finding = serde_json::json!({
        "observables.0.value": "bob",
        "observables.0.type_id": "4"
    });
    assert_eq!(
        extract_entity_from_ocsf_or_finding(&flat_finding),
        Some(EntityRef::user("bob").unwrap())
    );

    // 4. Case-insensitive 6003 K8s op & 1009 script.script_content pushdown parity.
    assert!(super::sensors::CURATED_RAW_WEAK_ENDPOINT_QUERY.contains("script.script_content CONTAINS"));
    let upper_k8s = serde_json::json!({
        "class_uid": 6003,
        "api.operation": "GET:secrets"
    });
    assert_eq!(
        evaluate_curated_stateless_event(&upper_k8s).map(|s| s.id),
        Some("fusion_t0_k8s_secret_or_exec_access")
    );
}

#[test]
fn nan6551_ocsf_lsass_comsvcs_tripwire_alignment_and_monotonic_late_catchup() {
    use super::sensors::{evaluate_curated_stateless_event, CURATED_RAW_CRITICAL_TRIPWIRE_QUERY};
    use super::worker::{
        plan_raw_late_catchup_window, settled_late_watermark_fast_forward,
        RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS, RAW_STATELESS_LATE_CATCHUP_DELAY_SECS,
    };
    use crate::query::{parse_query, ClickHouseSqlGenerator, QueryOptions, TimeRange};
    use crate::schema::OcsfProfile;
    use std::sync::Arc;

    // 1. Aligned pushdown query parses cleanly and generates index-prunable
    //    case-insensitive ClickHouse `lower(...) LIKE '%...%'` SQL under `OcsfProfile`.
    let parsed = parse_query(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY)
        .expect("aligned tripwire query must parse");
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains(r#"process.cmd_line="*lsass*""#));
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains(r#"process.cmd_line="*minidump*""#));
    assert!(CURATED_RAW_CRITICAL_TRIPWIRE_QUERY.contains(r#"process.cmd_line="*comsvcs*""#));

    let sql = ClickHouseSqlGenerator::new()
        .with_profile(Arc::new(OcsfProfile::new()))
        .generate_with_options(
            &parsed,
            &TimeRange {
                start: base_time(),
                end: base_time() + Duration::minutes(5),
            },
            &QueryOptions {
                limit: Some(100),
                ..Default::default()
            },
        )
        .expect("tripwire query must generate ClickHouse OCSF SQL");
    assert!(
        sql.contains(r#"lower("process.cmd_line") LIKE '%lsass%'"#),
        "expected index-prunable lsass predicate in SQL: {sql}"
    );
    assert!(
        sql.contains(r#"lower("process.cmd_line") LIKE '%comsvcs%'"#),
        "expected index-prunable comsvcs predicate in SQL: {sql}"
    );
    assert!(
        sql.contains(r#"lower("process.cmd_line") LIKE '%minidump%'"#),
        "expected index-prunable minidump predicate in SQL: {sql}"
    );

    // 2. OCSF `class_uid=1007` evaluator catches `rundll32 comsvcs.dll, MiniDump <pid>`
    //    (without literal `lsass`) and ignores harmless process lines mentioning `lsass`.
    let comsvcs = serde_json::json!({
        "class_uid": 1007,
        "activity_id": "1",
        "process.name": "rundll32.exe",
        "process.cmd_line": r"C:\Windows\System32\rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 648 C:\Temp\dump.bin full"
    });
    assert_eq!(
        evaluate_curated_stateless_event(&comsvcs).map(|s| s.id),
        Some("fusion_tw_lsass_credential_dump")
    );
    let benign_lsass_access = serde_json::json!({
        "class_uid": 1007,
        "activity_id": 1,
        "process.name": "MsMpEng.exe",
        "process.cmd_line": r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe --scan lsass.exe"
    });
    assert_eq!(evaluate_curated_stateless_event(&benign_lsass_access), None);

    // 3. Monotonic `:late_2m` catch-up window planning (including 15m clamp & future wm).
    let now = base_time() + Duration::minutes(30);
    let fast_upper = now - Duration::seconds(5);
    let expected_late_upper = now - Duration::seconds(RAW_STATELESS_LATE_CATCHUP_DELAY_SECS);

    // Uninitialized/errored fast pass -> holds off rather than racing ahead.
    assert_eq!(
        plan_raw_late_catchup_window(now, fast_upper, None, None),
        None
    );

    // Steady state first tick -> runs `[now - 150s, now - 120s]`.
    assert_eq!(
        plan_raw_late_catchup_window(now, fast_upper, Some(fast_upper), None),
        Some((
            expected_late_upper - Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS),
            expected_late_upper
        ))
    );

    // 10s later (< 30s cadence) -> skips cleanly to keep query load low.
    assert_eq!(
        plan_raw_late_catchup_window(
            now + Duration::seconds(10),
            fast_upper + Duration::seconds(10),
            Some(fast_upper + Duration::seconds(10)),
            Some(expected_late_upper)
        ),
        None
    );

    // 30s later (>= 30s cadence) -> advances monotonically from previous late watermark.
    assert_eq!(
        plan_raw_late_catchup_window(
            now + Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS),
            fast_upper + Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS),
            Some(fast_upper + Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS)),
            Some(expected_late_upper)
        ),
        Some((
            expected_late_upper,
            expected_late_upper + Duration::seconds(RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS)
        ))
    );

    // Stale `existing_late_wm` older than 15m -> clamped cleanly to `late_upper - 15m`.
    assert_eq!(
        plan_raw_late_catchup_window(
            now,
            fast_upper,
            Some(fast_upper),
            Some(expected_late_upper - Duration::minutes(45))
        ),
        Some((expected_late_upper - Duration::minutes(15), expected_late_upper))
    );

    // `existing_late_wm` already past `late_upper` -> skips cleanly (`None`).
    assert_eq!(
        plan_raw_late_catchup_window(
            now,
            fast_upper,
            Some(fast_upper),
            Some(expected_late_upper + Duration::seconds(15))
        ),
        None
    );

    // Fast pass lagging 5m behind during a burst -> late pass clamps to committed `fast_wm`.
    let lagging_fast_wm = now - Duration::minutes(5);
    assert_eq!(
        plan_raw_late_catchup_window(
            now,
            fast_upper,
            Some(lagging_fast_wm),
            Some(lagging_fast_wm - Duration::seconds(45))
        ),
        Some((lagging_fast_wm - Duration::seconds(45), lagging_fast_wm))
    );

    // 4. `settled_late_watermark_fast_forward` prevents burst & outage-recovery double-scans.
    // Steady state (`fast_since` within last 10s, newer than `now - 120s`) -> no fast-forward.
    assert_eq!(
        settled_late_watermark_fast_forward(
            now,
            now - Duration::seconds(10),
            fast_upper,
            Some(expected_late_upper - Duration::seconds(30)),
        ),
        None
    );
    // Outage recovery (`fast_since = now - 10m`, Pass 1 swept to `now - 5s`, `late_wm = now - 10m`)
    // -> fast-forwards `:late_2m` directly to `now - 120s` (no duplicate scan of `[now - 10m, now - 2m]`).
    assert_eq!(
        settled_late_watermark_fast_forward(
            now,
            now - Duration::minutes(10),
            fast_upper,
            Some(now - Duration::minutes(10)),
        ),
        Some(expected_late_upper)
    );
    // Active burst (`fast_since = now - 5m`, Pass 1 advanced to `now - 4m30s`, `late_wm = now - 5m`)
    // -> fast-forwards `:late_2m` directly to `now - 4m30s` (zero double-scan during burst!).
    assert_eq!(
        settled_late_watermark_fast_forward(
            now,
            now - Duration::minutes(5),
            now - Duration::seconds(270),
            Some(now - Duration::minutes(5)),
        ),
        Some(now - Duration::seconds(270))
    );
    // Older unscanned gap (`late_wm = now - 12m < fast_since = now - 10m`) -> preserves gap (`None`).
    assert_eq!(
        settled_late_watermark_fast_forward(
            now,
            now - Duration::minutes(10),
            fast_upper,
            Some(now - Duration::minutes(12)),
        ),
        None
    );
}
