// SPDX-License-Identifier: AGPL-3.0-or-later

//! Storage-agnostic Tier-0/Tier-1 detection signal engine (NAN-6143).
//!
//! Separates rule decision logic from NanoStore query / `nano-spool` storage & transport adapters:
//! - [`finding_2004`]: pure OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) construction,
//!   evidence bounding, risk entity attribution, and origin `source_type` extraction.
//! - [`scope`]: rule Tier-0 metadata eligibility, tenant scoping, deterministic dedup hashing,
//!   suppression window calculation, gap start estimation, and processor configuration.
//! - [`evaluator`]: pure database-free [`NanoSignalEvaluator`] handling mode gating, weighted risk
//!   scoring (`ScoreCalculator` + query `| risk`), dedup/suppression cache, and finding output.
//! - [`hooks`]: alert & review record construction, coalesced rule stats, connected-component
//!   case-grouping lane partitioning, webhook pre-filtering, and per-batch hook cache.
//! - [`transport`]: storage-agnostic [`NanoSignalEndpointTransport`] trait + drain/status DTOs
//!   and findings retry/chunking/truncation helpers.
//! - [`pg_store`]: PostgreSQL persistence helpers for alerts, review rows, outboxes, and GDPR
//!   batch snapshots.
//! - [`alerted`]: the per-event alert key and the lookup of matches that already have an alert.
//! - [`engine`]: [`NanoSignalEngine`] orchestrating Tier-0/Tier-1 rule decisions, PG alert &
//!   outbox commits, crash recovery, GDPR fencing, gap reconciliation, case grouping / shadow
//!   investigation / webhook hooks, [`crate::detection::finding_breaker::FindingRateBreaker`],
//!   and findings `2004` delivery over [`NanoSignalEndpointTransport`].

pub mod alerted;
pub mod engine;
pub mod evaluator;
pub mod finding_2004;
pub mod hooks;
pub mod pg_store;
pub mod scope;
pub mod transport;

#[cfg(test)]
mod drain_integration_tests;
#[cfg(test)]
pub(crate) mod tests;

pub use alerted::{
    compute_alert_dedup_hash, compute_per_event_alert_dedup_hash, find_alerted, AlertKey,
    AlreadyAlerted, PgAlreadyAlerted, EVENT_ID_COLUMN,
};
pub use engine::{
    NanoSignalDrainReport, NanoSignalEngine, NanoTier1BatchReport, PendingTier0Gap,
};
pub use evaluator::{
    NanoDetectionAlert, NanoSignalEvaluator, NanoSignalOutcome, NanoSignalPlan, Tier0SignalRecord,
};
pub use finding_2004::{
    build_bounded_finding_evidence, build_ocsf_detection_finding_2004,
    default_risk_score_for_severity, extract_origin_source_types, extract_risk_entity_from_alert,
    infer_risk_entity_type, infer_risk_entity_type_for_rows, json_value_to_i64,
    lookup_json_field_str, map_subject_kind_to_risk_entity_type, map_udm_to_ocsf_field,
    ocsf_analytic_state_for_rule_mode, ocsf_observable_type_for_entity, ocsf_risk_level_for_score,
    stamp_alert_uid_on_finding, stamp_finding_uid_str, stamp_scan_truncated,
    DetectionFinding2004Input, MAX_FINDING_EVIDENCE_ITEM_BYTES, OCSF_CLASS_DETECTION_FINDING,
};
pub use pg_store::{load_global_risk_weight, store_nano_detection_match};
pub use scope::{
    bucket_floor_ms, compute_per_event_signal_dedup_hash, compute_signal_dedup_hash,
    effective_suppression_window_secs, estimate_tier0_gap_start_ms,
    is_tier0_realtime_eligible_with, is_tier0_realtime_rule_eligible, live_finding_dedup_key,
    parse_nano_ocsf_ingest_urls, resolve_nano_ocsf_ingest_urls, rule_tenant_scope,
    rule_tenant_scope_with_fallback, rule_uuid_to_tier0_id, severity_label,
    signal_tenant_in_rule_scope, NanoSignalProcessorConfig, DEFAULT_FINDINGS_RETRY_ATTEMPTS,
    DEFAULT_FINDINGS_RETRY_BASE_BACKOFF_MS, DEFAULT_NANO_OCSF_INGEST_URL,
    DEFAULT_PENDING_FINDINGS_RETRY_CAP, DEFAULT_PENDING_FINDINGS_RETRY_MAX_BYTES,
    DEFAULT_SIGNAL_DEDUP_CACHE_CAPACITY, DEFAULT_SIGNAL_POLL_INTERVAL_MS,
    DEFAULT_SUPPRESSION_WINDOW_SECS, DEFAULT_TIER0_DRAIN_LIMIT, DEFAULT_TIER0_RULE_SYNC_SECS,
    MAX_TIER0_DRAIN_LIMIT, TIER0_THROTTLE_WARNING_RULE_UID,
};
pub use transport::{
    chunk_findings_by_count_and_bytes, chunk_outbox_items_with_per_finding_idempotency,
    findings_retry_delay_ms, retry_floor_ms_for_ingest_error, NanoSignalEndpointTransport,
    OutboxChunkItem, Tier0BreakerStatus, Tier0DrainPage, Tier0EndpointStatus,
};
