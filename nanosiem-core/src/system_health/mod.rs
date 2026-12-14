// SPDX-License-Identifier: AGPL-3.0-or-later

//! Normalized system-health lifecycle events and durable outbound delivery.
//!
//! Producers publish conditions here without knowing whether an owner chose a
//! generic webhook, Slack, Teams, or PagerDuty. The repository groups repeated
//! failures under a stable dedup key and transactionally fans lifecycle changes
//! into an outbox. The dispatcher rides the existing encrypted, HMAC-signed,
//! SSRF-pinned notification-channel delivery spine.

pub mod auth_circuit;
mod dispatcher;
pub mod freshness;
pub mod headroom;
mod repository;
mod types;

pub use auth_circuit::{
    auth_circuit_dedup_key, evaluate_credential_expiry, extract_auth_status_from_error,
    global_auth_circuit_registry, global_health_pool, install_global_health_pool,
    is_auth_status_code, publish_auth_circuit_if_opened, resolve_auth_circuit_if_closed,
    resolve_auth_circuit_prefix, resolve_auth_circuits, validate_auth_circuit_resolve_prefix,
    AuthCircuitBreaker, AuthCircuitConfig,
    AuthCircuitDecision, AuthCircuitRegistry, AuthCircuitSnapshot, AuthFailureOutcome,
    CredentialExpiryConfig, CredentialExpiryEvaluation, CredentialExpiryStatus,
    CredentialExpiryTarget, PoisonPillTracker, PoisonVerdict, DEFAULT_AUTH_CIRCUIT_COOLDOWN_SECS,
    DEFAULT_AUTH_CIRCUIT_THRESHOLD, DEFAULT_CREDENTIAL_ALERT_HOURS,
    DEFAULT_CREDENTIAL_POST_EXPIRY_GRACE_DAYS, DEFAULT_CREDENTIAL_SHORT_LIVED_SUPPRESS_HOURS,
    DEFAULT_CREDENTIAL_WARN_DAYS, DEFAULT_POISON_MAX_ATTEMPTS,
};
pub use dispatcher::SystemHealthDispatcher;
pub use freshness::{
    check_feed_format_regression, evaluate_feed, feed_format_regression_dedup_key,
    global_feed_freshness_tracker, publish_format_regression_event,
    resolve_format_regression_event, sanitize_metric_label, FeedEvaluation, FeedFreshnessState,
    FeedFreshnessTracker, FeedKind, FeedRecord, FeedSlaConfig, FormatGuardInput,
    FormatGuardVerdict, FormatRegression, DEFAULT_CUSTOM_ENRICHMENT_SLA_SECS,
    DEFAULT_EMPTY_WITHDRAWAL_THRESHOLD, DEFAULT_GEOIP_SLA_SECS, DEFAULT_IOC_SLA_SECS,
    DEFAULT_MITRE_SLA_SECS, DEFAULT_REPO_SLA_SECS,
};
pub use headroom::{
    bounded_dir_used_bytes, build_headroom_report, parse_cgroup_memory_limit_bytes,
    parse_human_byte_size, parse_proc_status_vm_rss_bytes, read_local_process_memory,
    read_process_memory_from_paths, resolve_compaction_backlog_cap_from_env,
    resolve_duckdb_max_temp_bytes_from_env, resolve_max_cached_segment_readers_from_env,
    resolve_max_open_readers_from_env, DiskHeadroomInput, HeadroomCategory, HeadroomInputs,
    HeadroomItem, HeadroomReport, HeadroomStatus, PgPoolHeadroomInput, ProcessMemorySample,
    QueryLaneSnapshot, SpillHeadroomInput, SpoolSegmentsInput, HEADROOM_ALERT_PCT,
    HEADROOM_CRITICAL_PCT, HEADROOM_WARN_PCT,
};
pub use repository::{
    ActiveReliabilityCondition, ReliabilityStatusSnapshot, SystemHealthError,
    SystemHealthRepository,
};
pub use types::{
    ClaimedHealthDelivery, HealthBusSummary, HealthCategory, HealthDelivery, HealthEventList,
    HealthSeverity, PublishHealthEvent, SystemHealthEvent, DEFAULT_TENANT_ID,
    SYSTEM_HEALTH_EVENT_TYPE,
};

#[cfg(test)]
#[path = "reminder_tests.rs"]
mod reminder_tests;
