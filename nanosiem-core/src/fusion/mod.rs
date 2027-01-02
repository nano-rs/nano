// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-LLM Cross-Family Entity Fusion Memory & Deterministic Case Delivery (`NAN-6532`).
//!
//! Open-core (`AGPL-3.0-or-later`) so deterministic cross-family correlation,
//! session-attested entity linking, curated Tier-0/stateful sensors, and
//! Postgres-backed storm protection work across ALL tiers including open-core
//! and Included-AI hosted plans with zero LLM tokens.

pub mod linker;
pub mod reducer;
pub mod repository;
pub mod sensors;
pub mod settings;
pub mod types;
pub mod worker;

#[cfg(test)]
mod replay_tests;

pub use settings::{
    apply_nrt_settings_update, NrtDeterministicDailyStats, NrtFusionSettings,
    UpdateNrtFusionSettingsRequest, DEFAULT_CRITICAL_RESERVE_PCT, DEFAULT_MAX_GATE_CALLS_PER_DAY,
    DEFAULT_MAX_WAKES_PER_DAY, DEFAULT_MAX_WAKES_PER_ENTITY_24H, DEFAULT_MODE_CACHE_TTL_SECS,
    DEFAULT_NRT_AI_DAILY_BUDGET_CENTS, DEFAULT_NRT_BLIND_AUDIT_SAMPLE_PCT,
    MAX_CRITICAL_RESERVE_PCT, MAX_GATE_CALLS_PER_DAY_CEILING, MAX_NRT_AI_DAILY_BUDGET_CENTS,
    MAX_NRT_BLIND_AUDIT_SAMPLE_PCT, MAX_WAKES_PER_DAY_CEILING, MAX_WAKES_PER_ENTITY_24H_CEILING,
};

pub use linker::{
    intersect_visibility_scopes, is_nat_or_jump_host_name, is_shared_or_service_account,
    EntityLinker, LinkRejectReason, SessionAttestation, SessionAttestationKind,
    LATE_ARRIVAL_LINK_RETENTION_SECS, MAX_SESSION_VALIDITY_SECS,
};
pub use reducer::{
    evaluate_event_time_rules, evaluate_event_time_rules_with_alerted, is_valid_two_family_pair,
    EntityEvaluation, EntityMemoryKey, EvaluationBucket, FusionEngine, IngestResult,
};
pub use repository::{
    EntityFusionRepository, FusionInboxInsert, FusionInboxRow, FusionRetentionPruneStats,
    FusionWatermark,
};
pub use sensors::{
    all_curated_sensors, check_stateful_scan_budget, classify_signal_observation,
    classify_signal_observation_with_sensor, clickhouse_late_arrival_windows,
    clickhouse_lazy_novelty_sql, clickhouse_lazy_novelty_sql_for_table, critical_tripwire_sensors,
    curated_stateless_rule_specs, evaluate_curated_stateless_event, evaluate_lazy_novelty,
    extract_novelty_dim_val, find_curated_sensor, find_curated_sensor_exact,
    nanostore_backcheck_cutoff, ocsf_dimension_agg_entity_type, stateful_5m_sensors,
    weak_stateless_tier0_sensors, CuratedFusionSensor, CuratedSensorRuleSpec, LateArrivalSchedule,
    LazyNoveltyInput, ScanBudgetVerdict, SensorKind, CURATED_RAW_CRITICAL_TRIPWIRE_QUERY,
    CURATED_RAW_STATELESS_SWEEP_QUERY, CURATED_RAW_WEAK_ENDPOINT_QUERY,
    CURATED_RAW_WEAK_IDENTITY_CLOUD_QUERY, CURATED_RAW_WEAK_STATELESS_QUERIES,
    DEFAULT_STATEFUL_LATE_SCHEDULE,
};
pub use types::{
    check_anti_loop_guard, is_derived_producer_lineage, json_field, json_field_all,
    json_field_i64, json_field_str, json_value_as_i64, normalize_entity_key,
    resolve_global_entity_cap_from_budget, CaseAction, EntityFusionState, EntityRef,
    EvidenceFamily, FamilyObservationBucket, FusionDecision, FusionEntityType, FusionMode,
    FusionObservation, FusionStatus, LazyNoveltyOutcome, SessionLink, ShadowDecisionEvent,
    TelemetryDomain, TriggerRule, VisibilityScope, BENIGN_SUPPRESSION_DURATION_SECS,
    DEFAULT_FUSION_TICK_SECS, DEFAULT_MAX_ENTITIES_PER_TENANT, DEFAULT_MAX_GLOBAL_ENTITIES,
    DEFAULT_MAX_OBSERVATIONS_PER_TX, ENV_FUSION_MODE, FORBIDDEN_DERIVED_LINEAGES,
    FUSION_PRODUCER_LINEAGE, INVESTIGATE_ONLY_WINDOW_SECS, LAZY_NOVELTY_MIN_BASELINE_DAYS,
    MAX_EVIDENCE_IDS_PER_FAMILY, MAX_EVENT_TIME_SAMPLES_PER_FAMILY, MAX_SESSION_LINKS_PER_ENTITY,
    MAX_TRACKED_ORIGINS_PER_FAMILY, STATEFUL_SENSOR_DAILY_TENANT_CEILING_BYTES,
    STATEFUL_SENSOR_MAX_BYTES_PER_RUN, THREE_FAMILY_WINDOW_SECS, TWO_FAMILY_HIGH_RISK_WINDOW_SECS,
};
pub use worker::{
    build_fusion_alert_title, build_fusion_matched_events, ch_signal_row_to_observation_fields,
    compute_raw_sweep_next_watermark, count_active_timechart_days, deliver_fusion_alert_via_hook,
    ensure_fail_closed_sources, evaluate_raw_ocsf_batch_for_curated_sensors,
    extract_entity_from_ocsf_or_finding, extract_real_origin_sources,
    extract_session_attestation_from_json, inbox_row_to_observation_and_attestation,
    is_federation_or_impersonation_operation, merge_ch_promoted_ocsf_finding_row,
    nanostore_tier0_json_to_observation, ocsf_finding_json_to_observation,
    ocsf_finding_json_to_observation_with_scope, permissions_from_scope,
    plan_raw_late_catchup_window, raw_ocsf_event_to_curated_observation,
    settled_late_watermark_fast_forward, should_rehydrate_cached_entity, stateful_sensor_rows_to_observations, ChPromotedFindingRow,
    EntityFusionWorker, FusionBackend, FusionTickReport, FusionWorkerConfig,
    RAW_STATELESS_LATE_CATCHUP_CADENCE_SECS, RAW_STATELESS_LATE_CATCHUP_DELAY_SECS,
    STREAM_CH_FINDINGS, STREAM_CH_SIGNALS, STREAM_CURATED_RAW_STATELESS, STREAM_FUSION_INBOX,
    STREAM_NANO_FINDINGS, STREAM_NANO_TIER0,
};
