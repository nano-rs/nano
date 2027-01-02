// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection contracts shared below the rule engine: the error type, the risk
//! modifier stored on a rule, the event envelope, rule health reads, the
//! detections source used by nPL, and the scheduler settings.
//!
//! The engine itself (rule service, scheduler, real-time views, findings,
//! scoring) is in `nanosiem-rules`, which re-exports this module as part of
//! `nanosiem_rules::detection`.

pub use nanosiem_query::detections_source;
pub mod canary;
pub mod circuit_breaker;
pub mod error;
pub mod event_envelope;
pub mod health;
pub mod late_event;
pub mod query_enrichment;
pub mod risk;
pub mod scheduler_config;

pub use canary::{
    digest_canary_events, evaluate_canary_events, CanaryReplayItem, CanaryReplaySummary,
    CANARY_SAFETY_CHECK_NAME,
};
pub use error::DetectionError;
pub use event_envelope::{
    normalize_match_event, normalize_match_events_for_query, normalize_match_events_with_entity_field,
    risk_entity_field_for_query,
};
pub use risk::{RiskError, RiskModifier};
