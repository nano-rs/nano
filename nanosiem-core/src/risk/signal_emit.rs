// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bounded cross-domain Risk Signal Contract, Deterministic Scoring, Durable
//! Transactional Outbox Dual-Backend Emission (`nano/spool` + ClickHouse), and
//! Non-Derived Live Entity Risk Context (`v2.7.3-rc.5` Risk <-> Baselines <-> Hunts).
//!
//! # Core Invariants
//! 1. **Bounded contributions:**
//!    - Baseline episodes: `30..=45` for escalated / human `true_positive`,
//!      `15..=25` for qualifying `needs_review`, `20..=35` for open-core / no-AI
//!      correlator escalation bar. Zero points for `shadow`, `dismissed`,
//!      `auto_suppressed`, or `benign` episodes.
//!    - Hunt leads (`#[cfg(feature = "enterprise")]`): `20..=35` scaled by severity
//!      (`critical=35, high=30, medium=25, low=20`) for escalated leads or human
//!      `true_positive` rulings (human TP overrides AI-benign/dismissed).
//! 2. **Zero feedback loops (P1-1 & P1-2):**
//!    - `LiveEntityRiskContext` (feeding correlator boost, shadow promotion, and AI
//!      triage anti-suppression guardrails) computes `score_24h` / `score_7d` strictly
//!      from **non-derived detection rule findings**, excluding `baseline_episode` and
//!      `hunt_lead` signals so derived risk can NEVER self-trigger `>= 70 / >= 150`.
//!    - Both baseline-origin and hunt-origin `2004` findings carry canonical
//!      `finding_info.analytic.category`, `finding_info.types`, and `"Baseline: "` /
//!      `"Hunt: "` rule-name prefixes, rejected by weak-signal fusion and
//!      `FORBIDDEN_BASELINE_CLASS_UIDS`.
//!    - Cumulative AI-derived risk per `(tenant_id, entity)` within 24h is hard-capped
//!      at [`MAX_DERIVED_RISK_PER_ENTITY_24H`] (`90` points); human `true_positive`
//!      rulings bypass the AI cap while still emitting exact monotonic deltas.
//! 3. **Durable transactional outbox (P1-3):**
//!    - Enqueues upsert monotonically into `risk_signal_outbox` (`UNIQUE (tenant_id,
//!      source_kind, source_id)`), and a retrying `FOR UPDATE SKIP LOCKED` drainer
//!      delivers exact positive deltas (`target_score - emitted_score`) with
//!      exponential backoff so zero emissions are lost on crash or timeout.
//! 4. **Fail-closed RBAC & multi-tenant parity (P1-4 & P1-5):**
//!    - Every emitted finding preserves exact normalized `origin_source_types` (or
//!      [`UNRESOLVED_SOURCE_SENTINEL`] if unattributed).
//!    - All enterprise Hunt scorers/builders and `risk_watchlists` / `risk_clears`
//!      SQL are strictly gated under `#[cfg(feature = "enterprise")]` and bound by
//!      tenant UUID.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;
use sqlx::{PgExecutor, PgPool};
use uuid::Uuid;

use crate::auth::{is_local_enclave_tenant, ScopeSet, UNRESOLVED_SOURCE_SENTINEL};
use crate::behavior::format_npl_quoted_literal;
use crate::db::pg_text::{pg_safe_json, pg_safe_str};
use crate::db::DualPool;
use crate::detection::findings::{FindingEvent, FindingLogger, FindingType};
use crate::mitre::attack_names::{tactic_name, technique_name, technique_tactics};
use crate::models::{RuleMode, Severity};
use crate::nanostore_control_plane::{is_undefined_column_error, is_undefined_table_error};
use crate::risk::score_weights::weighted_score;
use crate::risk::types::{canonical_risk_entity_type, RiskDecayConfig, RiskLevel};
use crate::search::external_executor::{resolve_default_gdpr_tenant_id, with_gdpr_tenant};
use crate::search::{SearchRequest, SearchService, TimeRangeInput};

/// Fixed UUID v5 namespace for deterministic synthetic Baseline risk `rule_id`s.
pub const BASELINE_RISK_RULE_NAMESPACE: Uuid =
    uuid::uuid!("6f4c1a90-2b3d-4e8a-9c71-5a2d8f0e1101");

/// Fixed UUID v5 namespace for deterministic synthetic Hunt risk `rule_id`s.
#[cfg(feature = "enterprise")]
pub const HUNT_RISK_RULE_NAMESPACE: Uuid =
    uuid::uuid!("6f4c1a90-2b3d-4e8a-9c71-5a2d8f0e1102");

/// Fixed UUID v5 namespace for deterministic risk-signal `finding_uid`s.
pub const RISK_FINDING_UID_NAMESPACE: Uuid =
    uuid::uuid!("6f4c1a90-2b3d-4e8a-9c71-5a2d8f0e1103");

/// Signal type / analytic category for Baseline-origin risk findings.
pub const SIGNAL_TYPE_BASELINE_EPISODE: &str = "baseline_episode";

/// Signal type / analytic category for Hunt-origin risk findings.
#[cfg(feature = "enterprise")]
pub const SIGNAL_TYPE_HUNT_LEAD: &str = "hunt_lead";

/// Hard 24-hour cap on cumulative AI-derived (`baseline_episode` + `hunt_lead`)
/// risk points emitted for any single `(tenant_id, entity)`. Human-confirmed
/// `true_positive` rulings bypass this AI cap while still emitting exact deltas.
pub const MAX_DERIVED_RISK_PER_ENTITY_24H: i32 = 90;

/// Periodic background drain interval for `risk_signal_outbox` (seconds).
pub const RISK_SIGNAL_OUTBOX_DRAIN_INTERVAL_SECS: u64 = 15;

/// Default batch size per periodic `risk_signal_outbox` drain tick.
pub const RISK_SIGNAL_OUTBOX_BATCH_LIMIT: i64 = 50;

/// Maximum transient delivery retries before marking an outbox row `'failed'`.
pub const RISK_SIGNAL_OUTBOX_MAX_ATTEMPTS: i32 = 20;

/// Sentinel recorded in `risk_signal_outbox.last_error` when an AI-derived
/// emission is partially or fully capped by [`MAX_DERIVED_RISK_PER_ENTITY_24H`].
pub const RISK_SIGNAL_OUTBOX_CAPPED_REASON: &str = "capped_24h_entity_limit";

/// Default `nano/spool` HTTP ingest endpoint when `NANO_OCSF_DATA_DIR` is active
/// and no explicit ingest URL override is configured.
pub const DEFAULT_RISK_SIGNAL_INGEST_URL: &str = "http://127.0.0.1:18080/ingest";

/// Risk -> Baselines thresholds for correlator priority boosts and shadow promotion.
pub const RISK_BOOST_MEDIUM_24H: i64 = 50;
pub const RISK_BOOST_MEDIUM_7D: i64 = 100;
pub const RISK_BOOST_HIGH_24H: i64 = 70;
pub const RISK_BOOST_HIGH_7D: i64 = 150;
pub const RISK_PRIORITY_BOOST_MEDIUM: f64 = 4.0;
pub const RISK_PRIORITY_BOOST_HIGH: f64 = 8.0;
pub const RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS: f64 = 5.0;

/// Risk -> Baselines AI triage anti-suppression thresholds: entities at or above
/// these non-derived accumulated scores are treated as High/Critical risk and
/// must NEVER be autonomously auto-suppressed by AI triage.
pub const RISK_ANTI_SUPPRESSION_24H: i64 = 70;
pub const RISK_ANTI_SUPPRESSION_7D: i64 = 150;

/// HTTP client timeout for `nano/spool` `/ingest` emission.
const RISK_SIGNAL_HTTP_TIMEOUT_SECS: u64 = 5;

/// Fixed compatibility tenant UUID matching `nanosiem_enterprise::risk::watchlist_rules::DEDICATED_TENANT_ID`.
#[cfg(feature = "enterprise")]
pub const RISK_WATCHLIST_DEDICATED_TENANT_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_0000_0000_0000_0000_0100);

/// Monotonic transactional upsert into `risk_signal_outbox` (`migration 442`).
///
/// - Raises `target_score` monotonically (`GREATEST`).
/// - Refreshes `payload_json` and resets retry state to `'pending'` ONLY when:
///   - `target_score` strictly increases, OR
///   - a human `true_positive` confirmation upgrades a previously AI-origin row
///     (allowing previously 24h-capped AI rows to deliver their remaining delta), OR
///   - a previously `'failed'` row still has undelivered points (`target_score > emitted_score`).
pub const ENQUEUE_RISK_SIGNAL_OUTBOX_SQL: &str = "\
    INSERT INTO risk_signal_outbox ( \
        id, tenant_id, source_kind, source_id, entity, \
        target_score, emitted_score, payload_json, status, \
        attempts, next_attempt_at, last_error, created_at, updated_at \
    ) \
    VALUES ($1, $2, $3, $4, $5, $6, 0, $7, 'pending', 0, NOW(), NULL, NOW(), NOW()) \
    ON CONFLICT (tenant_id, source_kind, source_id) DO UPDATE \
       SET entity = EXCLUDED.entity, \
           target_score = GREATEST(risk_signal_outbox.target_score, EXCLUDED.target_score), \
           payload_json = CASE \
               WHEN EXCLUDED.target_score > risk_signal_outbox.target_score \
                 OR ( \
                     COALESCE((EXCLUDED.payload_json->>'is_human_tp')::boolean, FALSE) = TRUE \
                     AND COALESCE((risk_signal_outbox.payload_json->>'is_human_tp')::boolean, FALSE) = FALSE \
                 ) \
               THEN EXCLUDED.payload_json \
               ELSE risk_signal_outbox.payload_json \
           END, \
           status = CASE \
               WHEN GREATEST(risk_signal_outbox.target_score, EXCLUDED.target_score) > risk_signal_outbox.emitted_score \
                    AND ( \
                        EXCLUDED.target_score > risk_signal_outbox.target_score \
                        OR risk_signal_outbox.status = 'failed' \
                        OR ( \
                            COALESCE((EXCLUDED.payload_json->>'is_human_tp')::boolean, FALSE) = TRUE \
                            AND COALESCE((risk_signal_outbox.payload_json->>'is_human_tp')::boolean, FALSE) = FALSE \
                        ) \
                    ) \
               THEN 'pending' \
               ELSE risk_signal_outbox.status \
           END, \
           attempts = CASE \
               WHEN EXCLUDED.target_score > risk_signal_outbox.target_score \
                 OR risk_signal_outbox.status = 'failed' \
                 OR ( \
                     COALESCE((EXCLUDED.payload_json->>'is_human_tp')::boolean, FALSE) = TRUE \
                     AND COALESCE((risk_signal_outbox.payload_json->>'is_human_tp')::boolean, FALSE) = FALSE \
                 ) \
               THEN 0 \
               ELSE risk_signal_outbox.attempts \
           END, \
           next_attempt_at = CASE \
               WHEN EXCLUDED.target_score > risk_signal_outbox.target_score \
                 OR risk_signal_outbox.status = 'failed' \
                 OR ( \
                     COALESCE((EXCLUDED.payload_json->>'is_human_tp')::boolean, FALSE) = TRUE \
                     AND COALESCE((risk_signal_outbox.payload_json->>'is_human_tp')::boolean, FALSE) = FALSE \
                 ) \
               THEN NOW() \
               ELSE risk_signal_outbox.next_attempt_at \
           END, \
           last_error = CASE \
               WHEN EXCLUDED.target_score > risk_signal_outbox.target_score \
                 OR risk_signal_outbox.status = 'failed' \
                 OR ( \
                     COALESCE((EXCLUDED.payload_json->>'is_human_tp')::boolean, FALSE) = TRUE \
                     AND COALESCE((risk_signal_outbox.payload_json->>'is_human_tp')::boolean, FALSE) = FALSE \
                 ) \
               THEN NULL \
               ELSE risk_signal_outbox.last_error \
           END, \
           updated_at = NOW() \
    RETURNING id";

// ============================================================================
// 1. Deterministic UUID v5 & Readable Contributor Naming
// ============================================================================

/// Compute an RFC 4122 §4.3 UUID v5 (SHA-1) deterministically from `namespace`
/// and `name`. Uses `sha1::Sha1` directly so no extra `uuid` crate feature flag
/// is required.
pub fn deterministic_uuid_v5(namespace: Uuid, name: &str) -> Uuid {
    let mut hasher = Sha1::new();
    hasher.update(namespace.as_bytes());
    hasher.update(name.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set version = 5 (0101) and RFC 4122 variant (10xx).
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Deterministic UUID v5 synthetic `rule_id` for a baseline episode relation or
/// primary behavioral family so related baseline episodes group cleanly in
/// `RiskDetailSheet`.
pub fn baseline_risk_rule_id(primary_relation_or_family: &str) -> Uuid {
    let norm = primary_relation_or_family.trim().to_ascii_lowercase();
    let key = if norm.is_empty() {
        "behavioral_episode"
    } else {
        norm.as_str()
    };
    deterministic_uuid_v5(BASELINE_RISK_RULE_NAMESPACE, key)
}

/// Deterministic UUID v5 synthetic `rule_id` for a Hunt playbook so all leads
/// from the same hunt group cleanly in `RiskDetailSheet`.
#[cfg(feature = "enterprise")]
pub fn hunt_risk_rule_id(hunt_id: Uuid) -> Uuid {
    deterministic_uuid_v5(HUNT_RISK_RULE_NAMESPACE, &hunt_id.to_string())
}

/// Deterministic UUID v5 `finding_uid` for idempotent retries of a specific
/// `(kind, source_id, cumulative_score)` emission.
pub fn deterministic_risk_finding_uid(kind: &str, source_id: Uuid, cumulative_score: i32) -> Uuid {
    let key = format!(
        "{}:{}:{}",
        kind.trim().to_ascii_lowercase(),
        source_id,
        cumulative_score
    );
    deterministic_uuid_v5(RISK_FINDING_UID_NAMESPACE, &key)
}

fn sanitize_rule_display_tail(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    for ch in raw.trim().chars() {
        if ch.is_control() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        out.push(ch);
        prev_space = false;
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out.trim().to_string()
}

/// Readable contributor name for Baseline risk findings (`"Baseline: <relation_or_title>"`).
pub fn baseline_risk_rule_name(relation_or_title: &str) -> String {
    let stripped = relation_or_title
        .trim()
        .strip_prefix("Baseline:")
        .or_else(|| relation_or_title.trim().strip_prefix("baseline:"))
        .unwrap_or(relation_or_title);
    let clean = sanitize_rule_display_tail(stripped, 160);
    if clean.is_empty() {
        "Baseline: Behavioral anomaly".to_string()
    } else {
        format!("Baseline: {clean}")
    }
}

/// Readable contributor name for Hunt risk findings (`"Hunt: <hunt_name>"`).
#[cfg(feature = "enterprise")]
pub fn hunt_risk_rule_name(hunt_name: &str) -> String {
    let stripped = hunt_name
        .trim()
        .strip_prefix("Hunt:")
        .or_else(|| hunt_name.trim().strip_prefix("hunt:"))
        .unwrap_or(hunt_name);
    let clean = sanitize_rule_display_tail(stripped, 160);
    if clean.is_empty() {
        "Hunt: Escalated finding".to_string()
    } else {
        format!("Hunt: {clean}")
    }
}

// ============================================================================
// 2. Bounded Pure Deterministic Risk Score Mappers
// ============================================================================

/// Inputs for [`compute_baseline_episode_risk_score`].
#[derive(Debug, Clone)]
pub struct BaselineEpisodeRiskInput<'a> {
    pub shadow: bool,
    pub status: &'a str,
    pub triage_verdict: Option<&'a str>,
    pub human_verdict: Option<&'a str>,
    pub priority_score: f64,
    pub privileged: bool,
    pub max_surprise_bits: f64,
    pub distinct_families: usize,
    /// True when evaluated by the open-core / no-AI correlator escalation bar path.
    pub correlator_escalated: bool,
}

/// Deterministic bounded risk score decision for a baseline episode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineRiskSignal {
    pub score: i32,
    pub severity: &'static str,
    pub tier: &'static str,
}

/// Pure deterministic risk score mapping for Baseline Episodes -> Risk.
///
/// - NEVER emits for `shadow == true`, `status == "dismissed"`,
///   `triage_verdict == "auto_suppressed"`, or `triage_verdict == "benign"`
///   (unless explicitly overridden by a human `true_positive` ruling).
/// - `escalated` or human `true_positive` -> bounded `30..=45` (strict cap `45`).
/// - `needs_review` (non-shadow AND (`distinct_families >= 2` OR
///   `max_surprise_bits >= 12.0` OR `privileged`)) -> bounded `15..=25` (strict cap `25`).
/// - Open-core / no-AI correlator escalation bar -> bounded `20..=35` (strict cap `35`).
pub fn compute_baseline_episode_risk_score(
    input: &BaselineEpisodeRiskInput<'_>,
) -> Option<BaselineRiskSignal> {
    if input.shadow {
        return None;
    }

    let status = input.status.trim().to_ascii_lowercase();
    let triage_verdict = input
        .triage_verdict
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let human_verdict = input
        .human_verdict
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if status == "dismissed" || matches!(human_verdict.as_deref(), Some("benign")) {
        return None;
    }

    let is_human_tp = matches!(human_verdict.as_deref(), Some("true_positive"));
    if !is_human_tp
        && matches!(
            triage_verdict.as_deref(),
            Some("auto_suppressed" | "benign")
        )
    {
        return None;
    }

    let surprise = if input.max_surprise_bits.is_finite() {
        input.max_surprise_bits.max(0.0)
    } else {
        0.0
    };
    let priority = if input.priority_score.is_finite() {
        input.priority_score.max(0.0)
    } else {
        0.0
    };

    // Tier 1: AI-escalated or human true_positive ruling -> 30..=45 (human TP starts at 35).
    if is_human_tp
        || matches!(triage_verdict.as_deref(), Some("escalated"))
        || status == "escalated"
    {
        let base = if is_human_tp { 35 } else { 30 };
        let priv_bonus = if input.privileged { 5 } else { 0 };
        let surprise_bonus = if surprise >= 16.0 {
            5
        } else if surprise >= 12.0 {
            3
        } else if surprise >= 8.0 {
            2
        } else {
            0
        };
        let priority_bonus = if priority >= 40.0 {
            5
        } else if priority >= 25.0 {
            3
        } else if priority >= 15.0 {
            1
        } else {
            0
        };
        let min_floor = if is_human_tp { 35 } else { 30 };
        let score = (base + priv_bonus + surprise_bonus + priority_bonus).clamp(min_floor, 45);
        let severity = if score >= 38 || input.privileged {
            "high"
        } else {
            "medium"
        };
        return Some(BaselineRiskSignal {
            score,
            severity,
            tier: if is_human_tp {
                "human_true_positive"
            } else {
                "escalated"
            },
        });
    }

    // Tier 2: Qualifying `needs_review` (multi-family, >= 12 bits surprise, or privileged) -> 15..=25.
    if matches!(triage_verdict.as_deref(), Some("needs_review")) {
        let qualifies = input.distinct_families >= 2 || surprise >= 12.0 || input.privileged;
        if !qualifies {
            return None;
        }
        let priv_bonus = if input.privileged { 4 } else { 0 };
        let family_bonus = if input.distinct_families >= 3 {
            5
        } else if input.distinct_families >= 2 {
            3
        } else {
            0
        };
        let surprise_bonus = if surprise >= 14.0 {
            3
        } else if surprise >= 12.0 {
            1
        } else {
            0
        };
        let score = (15 + priv_bonus + family_bonus + surprise_bonus).clamp(15, 25);
        let severity = if score >= 21 { "medium" } else { "low" };
        return Some(BaselineRiskSignal {
            score,
            severity,
            tier: "needs_review",
        });
    }

    // Tier 3: Open-core / no-AI correlator escalation bar fallback -> 20..=35.
    if input.correlator_escalated {
        let meets_bar =
            input.privileged || input.distinct_families >= 2 || surprise >= 10.0 || priority >= 25.0;
        if !meets_bar {
            return None;
        }
        let priv_bonus = if input.privileged { 6 } else { 0 };
        let family_bonus = if input.distinct_families >= 3 {
            6
        } else if input.distinct_families >= 2 {
            4
        } else {
            0
        };
        let surprise_bonus = if surprise >= 14.0 {
            4
        } else if surprise >= 10.0 {
            2
        } else {
            0
        };
        let priority_bonus = if priority >= 35.0 {
            3
        } else if priority >= 25.0 {
            1
        } else {
            0
        };
        let score = (20 + priv_bonus + family_bonus + surprise_bonus + priority_bonus).clamp(20, 35);
        let severity = if score >= 32 || input.privileged {
            "high"
        } else {
            "medium"
        };
        return Some(BaselineRiskSignal {
            score,
            severity,
            tier: "correlator_escalated",
        });
    }

    None
}

/// Inputs for [`compute_hunt_lead_risk_score`].
#[cfg(feature = "enterprise")]
#[derive(Debug, Clone)]
pub struct HuntLeadRiskInput<'a> {
    pub lead_class: &'a str,
    pub lead_state: &'a str,
    pub suppressed_by_agent: bool,
    pub disposition: Option<&'a str>,
    pub escalated: bool,
    pub severity: &'a str,
}

/// Deterministic bounded risk score decision for a hunt lead.
#[cfg(feature = "enterprise")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HuntRiskSignal {
    pub score: i32,
    pub severity: &'static str,
    pub tier: &'static str,
}

/// Pure deterministic risk score mapping for Hunt Leads -> Risk.
///
/// - Human `true_positive` rulings ALWAYS override prior AI `benign` / `dismissed`
///   / `suppressed_by_agent` classifications (Area 1 P2 #3).
/// - NEVER emits for explicit non-TP dispositions (`benign`, `false_positive`,
///   `duplicate`, `dismissed`, `not_actionable`) or unoverridden AI-dismissed /
///   AI-benign / duplicate / suppressed leads.
/// - Escalated lead or human `true_positive` ruling -> bounded `20..=35` scaled
///   strictly by severity (`critical=35, high=30, medium=25, low=20`).
#[cfg(feature = "enterprise")]
pub fn compute_hunt_lead_risk_score(input: &HuntLeadRiskInput<'_>) -> Option<HuntRiskSignal> {
    let lead_class = input.lead_class.trim().to_ascii_lowercase();
    let lead_state = input.lead_state.trim().to_ascii_lowercase();
    let disposition = input
        .disposition
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let is_human_tp = matches!(disposition.as_deref(), Some("true_positive"));

    if matches!(
        disposition.as_deref(),
        Some("benign" | "false_positive" | "duplicate" | "dismissed" | "not_actionable")
    ) {
        return None;
    }

    // Check `is_human_tp` BEFORE rejecting AI-assigned benign/dismissed/suppressed
    // state so an analyst overriding an AI-benign or dismissed lead to TP emits risk.
    if !is_human_tp {
        if matches!(lead_class.as_str(), "benign" | "duplicate" | "suppressed") {
            return None;
        }
        if lead_state == "dismissed" || input.suppressed_by_agent {
            return None;
        }
    }

    let qualifies = input.escalated || lead_class == "escalated" || is_human_tp;
    if !qualifies {
        return None;
    }

    let (score, norm_sev) = match input.severity.trim().to_ascii_lowercase().as_str() {
        "critical" => (35, "critical"),
        "high" => (30, "high"),
        "medium" => (25, "medium"),
        "low" | "info" | "informational" | _ => (20, "low"),
    };

    Some(HuntRiskSignal {
        score,
        severity: norm_sev,
        tier: if is_human_tp {
            "human_true_positive"
        } else {
            "escalated"
        },
    })
}

// ============================================================================
// 3. Entity Type, Origin RBAC Provenance & MITRE Helpers
// ============================================================================

/// Normalize a baseline `primary_subject_kind` or hunt `entity_type` into the
/// canonical Risk entity type vocabulary (`hostname`, `ip`, `user`, `email`,
/// `domain`, `hash`, `cloud_account`).
pub fn normalize_risk_signal_entity_type(raw_kind: &str, entity: &str) -> String {
    let trimmed_entity = entity.trim();
    if trimmed_entity.contains('@') {
        return "email".to_string();
    }
    match raw_kind.trim().to_ascii_lowercase().as_str() {
        "host" | "hostname" | "device" | "computer" | "endpoint" | "fqdn" | "server" | "node"
        | "workload" | "asset" | "machine" => "hostname".to_string(),
        "ip" | "src_ip" | "dst_ip" | "dest_ip" | "ip_address" | "ipaddress" | "address" => {
            "ip".to_string()
        }
        "domain" | "dns_domain" => "domain".to_string(),
        "email" | "email_addr" | "email_address" => "email".to_string(),
        "hash" | "file_hash" | "sha256" | "sha1" | "md5" => "hash".to_string(),
        "cloud_account" | "aws_account" | "gcp_project" | "azure_subscription" => {
            "cloud_account".to_string()
        }
        "user" | "username" | "user_name" | "principal" | "account" | "actor" | "identity"
        | "role" | "service" | "service_account" => "user".to_string(),
        other => {
            let mapped = canonical_risk_entity_type(other);
            if matches!(
                mapped.as_str(),
                "hostname" | "ip" | "user" | "email" | "hash" | "domain" | "cloud_account"
            ) {
                mapped
            } else if trimmed_entity.parse::<IpAddr>().is_ok() {
                "ip".to_string()
            } else if trimmed_entity.len() >= 32
                && trimmed_entity.chars().all(|c| c.is_ascii_hexdigit())
            {
                "hash".to_string()
            } else if trimmed_entity.contains('.')
                && !trimmed_entity.chars().all(|c| c.is_ascii_digit() || c == '.')
            {
                "hostname".to_string()
            } else {
                "user".to_string()
            }
        }
    }
}

/// Normalize `origin_source_types` for an emitted risk finding, stamping
/// [`UNRESOLVED_SOURCE_SENTINEL`] when empty/unattributed so fail-closed
/// restricted RBAC viewers NEVER see unattributed findings.
pub fn normalize_risk_signal_origins(origin_source_types: &[String]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for raw in origin_source_types {
        let norm = raw.trim().to_ascii_lowercase();
        if norm.is_empty() || norm == "unknown" {
            continue;
        }
        out.insert(norm);
    }
    if out.is_empty() {
        vec![UNRESOLVED_SOURCE_SENTINEL.to_string()]
    } else {
        out.into_iter().collect()
    }
}

/// Infer unambiguous MITRE ATT&CK `(tactics, techniques)` from baseline episode
/// relations/families. Only returns canonical ATT&CK IDs when unambiguous.
pub fn infer_baseline_mitre_tags(
    relations: &[String],
    families: &[String],
) -> (Vec<String>, Vec<String>) {
    let mut tactics = BTreeSet::new();
    let mut techniques = BTreeSet::new();

    for raw in relations {
        let r = raw.trim().to_ascii_lowercase();
        if r.contains("lsass") {
            tactics.insert("TA0006".to_string());
            techniques.insert("T1003.001".to_string());
        } else if r.contains("mfa") || r.contains("spn") || r.contains("auth_path") {
            tactics.insert("TA0006".to_string());
        } else if r.contains("lateral") || r.contains("remote_logon") {
            tactics.insert("TA0008".to_string());
        } else if r.contains("persistence") || r.contains("driver") || r.contains("registry") {
            tactics.insert("TA0003".to_string());
        } else if r.contains("iam") || r.contains("privileged_group") || r.contains("privesc") {
            tactics.insert("TA0004".to_string());
        } else if r.contains("dns") && r.contains("rare") {
            tactics.insert("TA0011".to_string());
        } else if r.contains("export") || r.contains("exfil") || r.contains("secret") {
            tactics.insert("TA0010".to_string());
        } else if r.contains("pod_exec") || r.contains("proc_") || r.contains("process") {
            tactics.insert("TA0002".to_string());
        }
    }

    if tactics.is_empty() {
        for fam in families {
            match fam.trim().to_ascii_lowercase().as_str() {
                "auth" | "identity" => {
                    tactics.insert("TA0006".to_string());
                }
                "process" | "endpoint" => {
                    tactics.insert("TA0002".to_string());
                }
                "network" | "dns" => {
                    tactics.insert("TA0011".to_string());
                }
                "cloud" | "iam" => {
                    tactics.insert("TA0004".to_string());
                }
                _ => {}
            }
        }
    }

    (
        tactics.into_iter().collect(),
        techniques.into_iter().collect(),
    )
}

/// Strict MITRE ATT&CK technique validator matching `^T\d{4}(?:\.\d{3})?$`
/// (no trailing path/query characters can ever reach `attack.mitre.org` links).
#[cfg(feature = "enterprise")]
pub fn is_valid_mitre_technique_id(norm: &str) -> bool {
    let b = norm.as_bytes();
    match b.len() {
        5 => b[0] == b'T' && b[1..5].iter().all(u8::is_ascii_digit),
        9 => {
            b[0] == b'T'
                && b[1..5].iter().all(u8::is_ascii_digit)
                && b[5] == b'.'
                && b[6..9].iter().all(u8::is_ascii_digit)
        }
        _ => false,
    }
}

#[cfg(feature = "enterprise")]
fn is_valid_mitre_tactic_id(norm: &str) -> bool {
    let b = norm.as_bytes();
    b.len() == 6 && b[0] == b'T' && b[1] == b'A' && b[2..6].iter().all(u8::is_ascii_digit)
}

/// Resolve canonical ATT&CK `(tactics, techniques)` from a hunt lead's optional
/// `mitre_technique` string (e.g. `"T1003.001"`). Strictly enforces
/// `^T\d{4}(?:\.\d{3})?$` for techniques and `^TA\d{4}$` for tactics.
#[cfg(feature = "enterprise")]
pub fn resolve_hunt_mitre_tags(mitre_technique: Option<&str>) -> (Vec<String>, Vec<String>) {
    let mut tactics = BTreeSet::new();
    let mut techniques = BTreeSet::new();
    if let Some(raw) = mitre_technique {
        for part in raw.split([',', ';', ' ']) {
            let norm = part.trim().to_ascii_uppercase();
            if is_valid_mitre_technique_id(&norm) {
                for ta in technique_tactics(&norm) {
                    tactics.insert(ta.to_string());
                }
                techniques.insert(norm);
            } else if is_valid_mitre_tactic_id(&norm) {
                tactics.insert(norm);
            }
        }
    }
    (
        tactics.into_iter().collect(),
        techniques.into_iter().collect(),
    )
}

// ============================================================================
// 4. Unified Risk Signal Spec & Dual-Backend Builders (OCSF 2004 + ClickHouse)
// ============================================================================

/// Canonical risk finding specification emitted by Baselines or Hunts.
#[derive(Debug, Clone)]
pub struct RiskSignalFindingSpec {
    pub finding_uid: String,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub signal_type: &'static str,
    pub analytic_category: &'static str,
    pub tier: &'static str,
    pub severity: &'static str,
    pub risk_score: i32,
    pub target_score: i32,
    pub risk_entity: String,
    pub risk_entity_type: String,
    pub risk_entity_field: String,
    pub dedup_hash: String,
    pub source_ref_id: Uuid,
    pub event_time: DateTime<Utc>,
    pub origin_source_types: Vec<String>,
    pub mitre_tactics: Vec<String>,
    pub mitre_techniques: Vec<String>,
    pub risk_factors: Vec<String>,
    pub tenant_id: Option<String>,
    pub match_count: u64,
}

impl RiskSignalFindingSpec {
    /// True when this risk signal was confirmed by a human `true_positive` ruling.
    pub fn is_human_tp(&self) -> bool {
        self.tier == "human_true_positive"
    }

    /// Produce a copy emitting only the positive upgrade `delta_score` while
    /// anchoring `finding_uid` and `dedup_hash` to the new cumulative emitted score
    /// so retries of the same delivery stay idempotent while future upgrades get a
    /// distinct `Idempotency-Key`.
    pub fn with_delta_score(&self, delta_score: i32) -> Self {
        self.with_delta_at_cumulative(delta_score, self.target_score)
    }

    /// Produce a copy emitting `delta_score` for the delivery reaching
    /// `cumulative_score`.
    pub fn with_delta_at_cumulative(&self, delta_score: i32, cumulative_score: i32) -> Self {
        let mut copy = self.clone();
        copy.risk_score = delta_score.max(1);
        copy.finding_uid =
            deterministic_risk_finding_uid(self.signal_type, self.source_ref_id, cumulative_score)
                .to_string();
        copy.dedup_hash = format!(
            "{}_risk:{}:{}:{}",
            self.signal_type, self.source_ref_id, self.tier, cumulative_score
        );
        if delta_score < self.target_score {
            copy.risk_factors.push(format!(
                "score_upgrade_delta={delta_score}/{}",
                self.target_score
            ));
        }
        copy
    }
}

/// Build a [`RiskSignalFindingSpec`] for a baseline episode, returning `None`
/// if the episode does not qualify for risk emission or has an empty/unknown entity.
#[allow(clippy::too_many_arguments)]
pub fn build_baseline_risk_signal_spec(
    episode_id: Uuid,
    tenant_id: Option<&str>,
    primary_subject: &str,
    primary_subject_kind: &str,
    primary_relation_or_title: &str,
    relations: &[String],
    families: &[String],
    origin_source_types: &[String],
    deviation_count: i32,
    event_time: DateTime<Utc>,
    score_input: &BaselineEpisodeRiskInput<'_>,
) -> Option<RiskSignalFindingSpec> {
    let entity = primary_subject.trim();
    if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let signal = compute_baseline_episode_risk_score(score_input)?;
    let grouping_key = relations
        .first()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| families.first().map(String::as_str).filter(|s| !s.trim().is_empty()))
        .unwrap_or(primary_relation_or_title);
    let rule_id = baseline_risk_rule_id(grouping_key);
    let rule_name = baseline_risk_rule_name(if !primary_relation_or_title.trim().is_empty() {
        primary_relation_or_title
    } else {
        grouping_key
    });
    let entity_type = normalize_risk_signal_entity_type(primary_subject_kind, entity);
    let origins = normalize_risk_signal_origins(origin_source_types);
    let (mitre_tactics, mitre_techniques) = infer_baseline_mitre_tags(relations, families);
    let finding_uid =
        deterministic_risk_finding_uid(SIGNAL_TYPE_BASELINE_EPISODE, episode_id, signal.score)
            .to_string();
    let dedup_hash = format!("baseline_episode_risk:{episode_id}:{}:{}", signal.tier, signal.score);
    let mut risk_factors = vec![
        format!("signal_type={SIGNAL_TYPE_BASELINE_EPISODE}"),
        format!("episode_id={episode_id}"),
        format!("tier={}", signal.tier),
    ];
    if score_input.privileged {
        risk_factors.push("privileged=true".to_string());
    }
    if score_input.max_surprise_bits.is_finite() && score_input.max_surprise_bits > 0.0 {
        risk_factors.push(format!("max_surprise_bits={:.1}", score_input.max_surprise_bits));
    }

    Some(RiskSignalFindingSpec {
        finding_uid,
        rule_id,
        rule_name,
        signal_type: SIGNAL_TYPE_BASELINE_EPISODE,
        analytic_category: SIGNAL_TYPE_BASELINE_EPISODE,
        tier: signal.tier,
        severity: signal.severity,
        risk_score: signal.score,
        target_score: signal.score,
        risk_entity: entity.to_string(),
        risk_entity_type: entity_type,
        risk_entity_field: "baseline.primary_subject".to_string(),
        dedup_hash,
        source_ref_id: episode_id,
        event_time,
        origin_source_types: origins,
        mitre_tactics,
        mitre_techniques,
        risk_factors,
        tenant_id: tenant_id
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string),
        match_count: u64::try_from(deviation_count.max(1)).unwrap_or(1),
    })
}

/// Build a [`RiskSignalFindingSpec`] for a hunt lead, returning `None` if the
/// lead does not qualify for risk emission or has an empty/unknown entity.
#[cfg(feature = "enterprise")]
#[allow(clippy::too_many_arguments)]
pub fn build_hunt_lead_risk_signal_spec(
    lead_id: Uuid,
    hunt_id: Uuid,
    hunt_name: &str,
    tenant_id: Option<&str>,
    entity_value: &str,
    entity_type: &str,
    mitre_technique: Option<&str>,
    origin_source_types: &[String],
    source_types_complete: bool,
    event_time: DateTime<Utc>,
    score_input: &HuntLeadRiskInput<'_>,
) -> Option<RiskSignalFindingSpec> {
    let entity = entity_value.trim();
    if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let signal = compute_hunt_lead_risk_score(score_input)?;
    let rule_id = hunt_risk_rule_id(hunt_id);
    let rule_name = hunt_risk_rule_name(hunt_name);
    let norm_entity_type = normalize_risk_signal_entity_type(entity_type, entity);
    let origins = if source_types_complete {
        normalize_risk_signal_origins(origin_source_types)
    } else {
        // Fail closed when the lead's source provenance manifest is incomplete.
        let mut combined = normalize_risk_signal_origins(origin_source_types);
        if !combined.iter().any(|s| s == UNRESOLVED_SOURCE_SENTINEL) {
            combined.push(UNRESOLVED_SOURCE_SENTINEL.to_string());
        }
        combined
    };
    let (mitre_tactics, mitre_techniques) = resolve_hunt_mitre_tags(mitre_technique);
    let finding_uid =
        deterministic_risk_finding_uid(SIGNAL_TYPE_HUNT_LEAD, lead_id, signal.score).to_string();
    let dedup_hash = format!("hunt_lead_risk:{lead_id}:{}:{}", signal.tier, signal.score);
    let risk_factors = vec![
        format!("signal_type={SIGNAL_TYPE_HUNT_LEAD}"),
        format!("lead_id={lead_id}"),
        format!("hunt_id={hunt_id}"),
        format!("tier={}", signal.tier),
    ];

    Some(RiskSignalFindingSpec {
        finding_uid,
        rule_id,
        rule_name,
        signal_type: SIGNAL_TYPE_HUNT_LEAD,
        analytic_category: SIGNAL_TYPE_HUNT_LEAD,
        tier: signal.tier,
        severity: signal.severity,
        risk_score: signal.score,
        target_score: signal.score,
        risk_entity: entity.to_string(),
        risk_entity_type: norm_entity_type,
        risk_entity_field: "hunt.entity_value".to_string(),
        dedup_hash,
        source_ref_id: lead_id,
        event_time,
        origin_source_types: origins,
        mitre_tactics,
        mitre_techniques,
        risk_factors,
        tenant_id: tenant_id
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string),
        match_count: 1,
    })
}

fn severity_enum_from_str(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Informational,
    }
}

/// Build a ClickHouse [`FindingEvent`] from a [`RiskSignalFindingSpec`], ready
/// for [`FindingLogger::log_finding`]. Emits as [`FindingType::DetectionMatch`]
/// with `alert_id: None` so `is_alert` is `false` and no dead `/alerts/<id>`
/// link is fabricated (matching the `nano/spool` `2004` payload, Area 1 P2 #4).
pub fn build_clickhouse_finding_event(spec: &RiskSignalFindingSpec) -> FindingEvent {
    let origins = normalize_risk_signal_origins(&spec.origin_source_types);
    FindingEvent {
        finding_type: FindingType::DetectionMatch,
        rule_id: spec.rule_id,
        rule_name: spec.rule_name.clone(),
        rule_query: format!("risk_signal:{}:{}", spec.signal_type, spec.source_ref_id),
        severity: severity_enum_from_str(spec.severity),
        rule_mode: RuleMode::Alerting,
        mitre_tactics: spec.mitre_tactics.clone(),
        mitre_techniques: spec.mitre_techniques.clone(),
        alert_id: None,
        matched_event_count: usize::try_from(spec.match_count.max(1)).unwrap_or(1),
        matched_events_sample: Vec::new(),
        realtime: false,
        detected_at: spec.event_time,
        raw_risk_score: spec.risk_score,
        risk_score: spec.risk_score,
        risk_entity: spec.risk_entity.clone(),
        risk_entity_field: Some(spec.risk_entity_field.clone()),
        risk_entity_type: spec.risk_entity_type.clone(),
        risk_factors: spec.risk_factors.clone(),
        origin_source_types: origins,
        matched_events_redacted: false,
        first_seen_at: Some(spec.event_time),
        last_seen_at: Some(spec.event_time),
    }
}

fn ocsf_risk_level_for_score(score: i32) -> (i64, &'static str) {
    match score {
        ..=0 => (0, "Info"),
        1..=30 => (1, "Low"),
        31..=50 => (2, "Medium"),
        51..=70 => (3, "High"),
        _ => (4, "Critical"),
    }
}

fn ocsf_observable_type_for_entity(entity_type: &str) -> (i64, &'static str) {
    match entity_type.trim().to_ascii_lowercase().as_str() {
        "hostname" | "host" | "domain" => (1, "Hostname"),
        "ip" => (2, "IP Address"),
        "user" => (4, "User Name"),
        "email" => (5, "Email Address"),
        "hash" => (8, "Hash"),
        "cloud_account" => (10, "Resource UID"),
        _ => (99, "Other"),
    }
}

fn build_ocsf_attacks(mitre_tactics: &[String], mitre_techniques: &[String]) -> Vec<Value> {
    let clean_unique = |items: &[String]| -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for raw in items {
            let norm = raw.trim().to_ascii_uppercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
        out
    };
    let build_tactic = |uid: &str| -> Value {
        let mut obj = Map::new();
        obj.insert("uid".to_string(), json!(uid));
        if let Some(name) = tactic_name(uid) {
            obj.insert("name".to_string(), json!(name));
        }
        Value::Object(obj)
    };
    let build_tech = |uid: &str| -> Value {
        let mut obj = Map::new();
        obj.insert("uid".to_string(), json!(uid));
        if let Some(name) = technique_name(uid) {
            obj.insert("name".to_string(), json!(name));
        }
        Value::Object(obj)
    };

    let tactics = clean_unique(mitre_tactics);
    let techniques = clean_unique(mitre_techniques);
    let mut paired_tactics = BTreeSet::new();
    let mut attacks = Vec::new();

    for tech_uid in &techniques {
        let catalog_tactics = technique_tactics(tech_uid);
        let paired: Vec<&String> = tactics
            .iter()
            .filter(|t| catalog_tactics.iter().any(|k| k.eq_ignore_ascii_case(t)))
            .collect();
        let mut attack = Map::new();
        if let Some((parent, sub)) = tech_uid.split_once('.') {
            if !parent.is_empty() && !sub.is_empty() {
                attack.insert("technique".to_string(), build_tech(parent));
                attack.insert("sub_technique".to_string(), build_tech(tech_uid));
            } else {
                attack.insert("technique".to_string(), build_tech(tech_uid));
            }
        } else {
            attack.insert("technique".to_string(), build_tech(tech_uid));
        }
        if let Some(first) = paired.first() {
            attack.insert("tactic".to_string(), build_tactic(first));
            attack.insert(
                "tactics".to_string(),
                Value::Array(paired.iter().map(|t| build_tactic(t)).collect()),
            );
            for t in paired {
                paired_tactics.insert(t.clone());
            }
        }
        attacks.push(Value::Object(attack));
    }

    for tactic_uid in &tactics {
        if !paired_tactics.contains(tactic_uid) {
            let t_obj = build_tactic(tactic_uid);
            let mut attack = Map::new();
            attack.insert("tactic".to_string(), t_obj.clone());
            attack.insert("tactics".to_string(), Value::Array(vec![t_obj]));
            attacks.push(Value::Object(attack));
        }
    }

    attacks
}

/// Build a canonical OCSF `1.10.0` `class_uid = 2004` (`Detection Finding`) JSON
/// payload matching `nanosiem_search::nano_ocsf::risk_audit::build_ocsf_detection_finding_2004`,
/// with `finding_info.analytic.category` and `risk_details` populated and zero
/// `unmapped` spill.
pub fn build_nano_ocsf_2004_payload(spec: &RiskSignalFindingSpec) -> Value {
    let (severity_id, severity_title) = match spec.severity.trim().to_ascii_lowercase().as_str() {
        "critical" => (5i64, "Critical"),
        "high" => (4i64, "High"),
        "medium" => (3i64, "Medium"),
        "low" => (2i64, "Low"),
        "info" | "informational" => (1i64, "Informational"),
        _ => (0i64, "Unknown"),
    };

    const CLASS_UID: i64 = 2004;
    const ACTIVITY_ID: i64 = 1;

    let entity = spec.risk_entity.trim();
    let entity_type = spec.risk_entity_type.trim().to_ascii_lowercase();
    let origins = normalize_risk_signal_origins(&spec.origin_source_types);
    let attacks = build_ocsf_attacks(&spec.mitre_tactics, &spec.mitre_techniques);
    let (risk_level_id, risk_level) = ocsf_risk_level_for_score(spec.risk_score);
    let count = spec.match_count.max(1);

    let resources = if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
        Vec::new()
    } else {
        let mut res = Map::new();
        res.insert("uid".to_string(), json!(entity));
        res.insert("name".to_string(), json!(entity));
        if !entity_type.is_empty() {
            res.insert("type".to_string(), json!(entity_type));
        }
        match entity_type.as_str() {
            "hostname" | "host" => {
                res.insert("hostname".to_string(), json!(entity));
            }
            "ip" => {
                if entity.parse::<IpAddr>().is_ok() {
                    res.insert("ip".to_string(), json!(entity));
                }
            }
            "email" => {
                res.insert(
                    "user".to_string(),
                    json!({ "name": entity, "email_addr": entity }),
                );
            }
            "user" => {
                res.insert("user".to_string(), json!({ "name": entity }));
            }
            _ => {}
        }
        vec![Value::Object(res)]
    };

    let observables = if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
        Vec::new()
    } else {
        let (obs_type_id, obs_type_name) = ocsf_observable_type_for_entity(&entity_type);
        vec![json!({
            "name": spec.risk_entity_field,
            "value": entity,
            "type_id": obs_type_id,
            "type": obs_type_name,
        })]
    };

    let mut metadata = Map::new();
    metadata.insert("version".to_string(), json!("1.10.0"));
    metadata.insert("uid".to_string(), json!(spec.finding_uid));
    metadata.insert("log_source".to_string(), json!("signals"));
    metadata.insert("log_name".to_string(), json!("signals"));
    metadata.insert(
        "product".to_string(),
        json!({ "name": "nano", "vendor_name": "nano" }),
    );
    if !spec.dedup_hash.trim().is_empty() {
        metadata.insert("correlation_uid".to_string(), json!(spec.dedup_hash.trim()));
    }
    if let Some(tid) = spec
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        metadata.insert("tenant_uid".to_string(), json!(tid));
    }
    if !attacks.is_empty() {
        metadata.insert("profiles".to_string(), json!(["security_control"]));
    }

    let mut analytic = Map::new();
    analytic.insert("uid".to_string(), json!(spec.rule_id.to_string()));
    analytic.insert("name".to_string(), json!(spec.rule_name));
    analytic.insert("category".to_string(), json!(spec.analytic_category));
    analytic.insert("type_id".to_string(), json!(1));
    analytic.insert("type".to_string(), json!("Rule"));
    // Active (state_id = 1) so `is_live_bakein_finding` NEVER drops it.
    analytic.insert("state_id".to_string(), json!(1));
    analytic.insert("state".to_string(), json!("Active"));
    analytic.insert(
        "algorithm".to_string(),
        json!(format!("risk_signal_{}", spec.signal_type)),
    );

    let mut finding_info = Map::new();
    finding_info.insert("uid".to_string(), json!(spec.finding_uid));
    finding_info.insert("title".to_string(), json!(spec.rule_name));
    finding_info.insert("types".to_string(), json!([spec.signal_type]));
    finding_info.insert("data_sources".to_string(), json!(origins));
    finding_info.insert("related_events_count".to_string(), json!(count));
    finding_info.insert("analytic".to_string(), Value::Object(analytic));

    let message = format!(
        "{} [{}] - {}={} ({} event(s))",
        spec.rule_name, spec.signal_type, spec.risk_entity_field, entity, count
    );

    let mut root = Map::new();
    root.insert("class_uid".to_string(), json!(CLASS_UID));
    root.insert("class_name".to_string(), json!("Detection Finding"));
    root.insert("category_uid".to_string(), json!(2));
    root.insert("category_name".to_string(), json!("Findings"));
    root.insert("activity_id".to_string(), json!(ACTIVITY_ID));
    root.insert("activity_name".to_string(), json!("Create"));
    root.insert("type_uid".to_string(), json!(CLASS_UID * 100 + ACTIVITY_ID));
    root.insert("time".to_string(), json!(spec.event_time.timestamp_millis()));
    root.insert("severity_id".to_string(), json!(severity_id));
    root.insert("severity".to_string(), json!(severity_title));
    root.insert("status_id".to_string(), json!(1));
    root.insert("status".to_string(), json!("New"));
    root.insert("is_alert".to_string(), json!(false));
    root.insert("risk_score".to_string(), json!(spec.risk_score));
    root.insert("risk_level_id".to_string(), json!(risk_level_id));
    root.insert("risk_level".to_string(), json!(risk_level));
    if !spec.risk_factors.is_empty() {
        root.insert("risk_details".to_string(), json!(spec.risk_factors.join("; ")));
    }
    root.insert("count".to_string(), json!(count));
    root.insert("source_type".to_string(), json!("signals"));
    root.insert("message".to_string(), json!(message));
    root.insert("metadata".to_string(), Value::Object(metadata));
    root.insert("finding_info".to_string(), Value::Object(finding_info));
    if !attacks.is_empty() {
        root.insert("attacks".to_string(), Value::Array(attacks));
    }
    if !resources.is_empty() {
        root.insert("resources".to_string(), Value::Array(resources));
    }
    if !observables.is_empty() {
        root.insert("observables".to_string(), Value::Array(observables));
    }
    Value::Object(root)
}

// ============================================================================
// 5. Durable Transactional Outbox & 24h Per-Entity Derived-Risk Cap (P1-3)
// ============================================================================

/// Durable JSON payload persisted in `risk_signal_outbox.payload_json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskSignalOutboxPayload {
    pub finding_uid: String,
    pub rule_id: Uuid,
    pub rule_name: String,
    pub signal_type: String,
    pub analytic_category: String,
    pub tier: String,
    pub severity: String,
    pub risk_score: i32,
    pub target_score: i32,
    pub risk_entity: String,
    pub risk_entity_type: String,
    pub risk_entity_field: String,
    pub dedup_hash: String,
    pub source_ref_id: Uuid,
    pub event_time: DateTime<Utc>,
    #[serde(default)]
    pub origin_source_types: Vec<String>,
    #[serde(default)]
    pub mitre_tactics: Vec<String>,
    #[serde(default)]
    pub mitre_techniques: Vec<String>,
    #[serde(default)]
    pub risk_factors: Vec<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default = "default_match_count")]
    pub match_count: u64,
    #[serde(default)]
    pub is_human_tp: bool,
}

fn default_match_count() -> u64 {
    1
}

fn canonical_signal_type(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "baseline_episode" => Ok(SIGNAL_TYPE_BASELINE_EPISODE),
        #[cfg(feature = "enterprise")]
        "hunt_lead" => Ok(SIGNAL_TYPE_HUNT_LEAD),
        other => Err(format!("unsupported risk signal_type in outbox: {other}")),
    }
}

fn canonical_tier(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "human_true_positive" => "human_true_positive",
        "escalated" => "escalated",
        "needs_review" => "needs_review",
        "correlator_escalated" => "correlator_escalated",
        _ => "escalated",
    }
}

fn canonical_severity(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "medium",
    }
}

impl RiskSignalOutboxPayload {
    pub fn from_spec(spec: &RiskSignalFindingSpec) -> Self {
        Self {
            finding_uid: spec.finding_uid.clone(),
            rule_id: spec.rule_id,
            rule_name: spec.rule_name.clone(),
            signal_type: spec.signal_type.to_string(),
            analytic_category: spec.analytic_category.to_string(),
            tier: spec.tier.to_string(),
            severity: spec.severity.to_string(),
            risk_score: spec.risk_score,
            target_score: spec.target_score,
            risk_entity: spec.risk_entity.clone(),
            risk_entity_type: spec.risk_entity_type.clone(),
            risk_entity_field: spec.risk_entity_field.clone(),
            dedup_hash: spec.dedup_hash.clone(),
            source_ref_id: spec.source_ref_id,
            event_time: spec.event_time,
            origin_source_types: spec.origin_source_types.clone(),
            mitre_tactics: spec.mitre_tactics.clone(),
            mitre_techniques: spec.mitre_techniques.clone(),
            risk_factors: spec.risk_factors.clone(),
            tenant_id: spec.tenant_id.clone(),
            match_count: spec.match_count.max(1),
            is_human_tp: spec.is_human_tp(),
        }
    }

    pub fn to_spec(&self) -> Result<RiskSignalFindingSpec, String> {
        let signal_type = canonical_signal_type(&self.signal_type)?;
        let analytic_category = canonical_signal_type(&self.analytic_category).unwrap_or(signal_type);
        let tier = if self.is_human_tp {
            "human_true_positive"
        } else {
            canonical_tier(&self.tier)
        };
        let severity = canonical_severity(&self.severity);
        Ok(RiskSignalFindingSpec {
            finding_uid: self.finding_uid.clone(),
            rule_id: self.rule_id,
            rule_name: self.rule_name.clone(),
            signal_type,
            analytic_category,
            tier,
            severity,
            risk_score: self.risk_score,
            target_score: self.target_score,
            risk_entity: self.risk_entity.clone(),
            risk_entity_type: self.risk_entity_type.clone(),
            risk_entity_field: self.risk_entity_field.clone(),
            dedup_hash: self.dedup_hash.clone(),
            source_ref_id: self.source_ref_id,
            event_time: self.event_time,
            origin_source_types: self.origin_source_types.clone(),
            mitre_tactics: self.mitre_tactics.clone(),
            mitre_techniques: self.mitre_techniques.clone(),
            risk_factors: self.risk_factors.clone(),
            tenant_id: self.tenant_id.clone(),
            match_count: self.match_count.max(1),
        })
    }
}

/// Pure calculation of the exact delta to deliver for an outbox row under the
/// 24-hour per-entity derived-risk cap ([`MAX_DERIVED_RISK_PER_ENTITY_24H`]).
///
/// - Human `true_positive` rulings (`is_human_tp == true`) bypass the AI cap and
///   deliver the full remaining `target_score - emitted_score`.
/// - AI-derived emissions are clamped to `max(0, cap_24h - emitted_24h)`.
pub fn compute_capped_outbox_delta(
    target_score: i32,
    emitted_score: i32,
    is_human_tp: bool,
    emitted_24h: i64,
    cap_24h: i32,
) -> i32 {
    let raw_delta = target_score.saturating_sub(emitted_score.max(0));
    if raw_delta <= 0 {
        return 0;
    }
    if is_human_tp {
        return raw_delta;
    }
    let remaining = i64::from(cap_24h.max(0)).saturating_sub(emitted_24h.max(0));
    if remaining <= 0 {
        return 0;
    }
    raw_delta.min(i32::try_from(remaining).unwrap_or(i32::MAX))
}

/// Exponential retry backoff (seconds) for transient `risk_signal_outbox`
/// delivery failures: 15s, 30s, 60s, 120s, 240s, 480s, capped at 900s (15 min).
pub fn risk_signal_outbox_backoff_secs(attempt: i32) -> i64 {
    let shift = u32::try_from(attempt.saturating_sub(1).clamp(0, 6)).unwrap_or(6);
    (15i64.saturating_mul(1i64 << shift)).min(900)
}

fn normalized_outbox_tenant_id(tenant_id: Option<&str>) -> String {
    tenant_id
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .unwrap_or_else(|| {
            let def = resolve_default_gdpr_tenant_id().trim().to_ascii_lowercase();
            if def.is_empty() {
                "default".to_string()
            } else {
                def
            }
        })
}

/// Atomically enqueue or monotonically upgrade a risk signal in
/// `risk_signal_outbox`. Accepts either `&PgPool` or an active transaction
/// (`&mut *tx` / `&mut *savepoint`) so callers can commit the outbox row in the
/// exact same transaction as their ruling/triage write!
pub async fn enqueue_risk_signal_outbox<'e, E>(
    executor: E,
    spec: &RiskSignalFindingSpec,
) -> Result<Uuid, sqlx::Error>
where
    E: PgExecutor<'e>,
{
    let id = Uuid::now_v7();
    let tenant_id = normalized_outbox_tenant_id(spec.tenant_id.as_deref());
    let safe_tenant = pg_safe_str(&tenant_id);
    let safe_entity = pg_safe_str(spec.risk_entity.trim());
    let payload = RiskSignalOutboxPayload::from_spec(spec);
    let raw_json = serde_json::to_value(&payload).unwrap_or_else(|_| json!({}));
    let safe_json = pg_safe_json(&raw_json).into_owned();

    sqlx::query_scalar::<_, Uuid>(ENQUEUE_RISK_SIGNAL_OUTBOX_SQL)
        .bind(id)
        .bind(safe_tenant.as_ref())
        .bind(spec.signal_type)
        .bind(spec.source_ref_id)
        .bind(safe_entity.as_ref())
        .bind(spec.target_score.max(1))
        .bind(&safe_json)
        .fetch_one(executor)
        .await
}

/// Outcome metrics from a single `drain_risk_signal_outbox*` pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RiskSignalOutboxDrainSummary {
    pub claimed: usize,
    pub delivered: usize,
    pub capped: usize,
    pub failed: usize,
    pub total_delta: i32,
    pub last_error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct ClaimedOutboxRow {
    id: Uuid,
    tenant_id: String,
    source_kind: String,
    source_id: Uuid,
    entity: String,
    target_score: i32,
    emitted_score: i32,
    payload_json: Value,
    attempts: i32,
}

#[cfg(feature = "enterprise")]
const CLAIM_NEXT_OUTBOX_ROW_SQL: &str = "\
    SELECT id, tenant_id, source_kind, source_id, entity, \
           target_score, emitted_score, payload_json, attempts \
      FROM risk_signal_outbox \
     WHERE status = 'pending' \
       AND target_score > emitted_score \
       AND next_attempt_at <= NOW() \
     ORDER BY next_attempt_at ASC, created_at ASC \
     LIMIT 1 \
     FOR UPDATE SKIP LOCKED";

#[cfg(not(feature = "enterprise"))]
const CLAIM_NEXT_OUTBOX_ROW_SQL: &str = "\
    SELECT id, tenant_id, source_kind, source_id, entity, \
           target_score, emitted_score, payload_json, attempts \
      FROM risk_signal_outbox \
     WHERE status = 'pending' \
       AND source_kind = 'baseline_episode' \
       AND target_score > emitted_score \
       AND next_attempt_at <= NOW() \
     ORDER BY next_attempt_at ASC, created_at ASC \
     LIMIT 1 \
     FOR UPDATE SKIP LOCKED";

#[cfg(feature = "enterprise")]
const CLAIM_OUTBOX_ROW_BY_ID_SQL: &str = "\
    SELECT id, tenant_id, source_kind, source_id, entity, \
           target_score, emitted_score, payload_json, attempts \
      FROM risk_signal_outbox \
     WHERE id = $1 \
       AND status = 'pending' \
       AND target_score > emitted_score \
       AND next_attempt_at <= NOW() \
     FOR UPDATE SKIP LOCKED";

#[cfg(not(feature = "enterprise"))]
const CLAIM_OUTBOX_ROW_BY_ID_SQL: &str = "\
    SELECT id, tenant_id, source_kind, source_id, entity, \
           target_score, emitted_score, payload_json, attempts \
      FROM risk_signal_outbox \
     WHERE id = $1 \
       AND source_kind = 'baseline_episode' \
       AND status = 'pending' \
       AND target_score > emitted_score \
       AND next_attempt_at <= NOW() \
     FOR UPDATE SKIP LOCKED";

/// Claim and deliver up to `limit` due rows from `risk_signal_outbox` (or one
/// specific row when `target_outbox_id` is `Some`) using caller-supplied
/// transport closure `deliver`.
///
/// Each row is drained in its own short `FOR UPDATE SKIP LOCKED` transaction
/// serialized per `(tenant_id, lower(entity))` via `pg_advisory_xact_lock`,
/// guaranteeing:
/// - Zero double-delivery across concurrent API replicas.
/// - Linearizable 24-hour per-entity AI-derived risk cap enforcement.
/// - Exponential retry backoff on transient transport/timeout errors.
/// - Graceful no-op on pre-442 N-1 Postgres databases.
pub async fn drain_risk_signal_outbox_with<F, Fut>(
    pool: &PgPool,
    limit: i64,
    target_outbox_id: Option<Uuid>,
    mut deliver: F,
) -> Result<RiskSignalOutboxDrainSummary, String>
where
    F: FnMut(RiskSignalFindingSpec) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let max_iters = if target_outbox_id.is_some() {
        1
    } else {
        limit.clamp(1, 200)
    };
    let mut summary = RiskSignalOutboxDrainSummary::default();

    for _ in 0..max_iters {
        let mut tx = pool
            .begin()
            .await
            .map_err(|e| format!("begin risk_signal_outbox drain tx: {e}"))?;

        let claimed_res: Result<Option<ClaimedOutboxRow>, sqlx::Error> = match target_outbox_id {
            Some(row_id) => sqlx::query_as(CLAIM_OUTBOX_ROW_BY_ID_SQL)
                .bind(row_id)
                .fetch_optional(&mut *tx)
                .await,
            None => sqlx::query_as(CLAIM_NEXT_OUTBOX_ROW_SQL)
                .fetch_optional(&mut *tx)
                .await,
        };

        let row = match claimed_res {
            Ok(Some(r)) => r,
            Ok(None) => {
                let _ = tx.commit().await;
                break;
            }
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
                let _ = tx.rollback().await;
                return Ok(summary);
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(format!("claim risk_signal_outbox row: {err}"));
            }
        };

        summary.claimed += 1;

        // Serialize per `(tenant_id, lower(entity))` inside this single-row tx
        // so concurrent replicas draining rows for the same entity observe an
        // exact linearizable 24h emitted_score total.
        let lock_key = format!("{}|{}", row.tenant_id, row.entity.to_ascii_lowercase());
        if let Err(err) =
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(&lock_key)
                .execute(&mut *tx)
                .await
        {
            let _ = tx.rollback().await;
            return Err(format!("acquire outbox entity advisory lock: {err}"));
        }

        let parsed_payload: Result<RiskSignalOutboxPayload, String> =
            serde_json::from_value::<RiskSignalOutboxPayload>(row.payload_json.clone())
                .map_err(|e| format!("invalid outbox payload_json: {e}"));
        let spec = match parsed_payload.and_then(|p| p.to_spec().map(|s| (p.is_human_tp, s))) {
            Ok((is_human_tp, spec)) => (is_human_tp, spec),
            Err(err) => {
                let safe_err = pg_safe_str(&err);
                let _ = sqlx::query(
                    "UPDATE risk_signal_outbox \
                        SET status = 'failed', \
                            attempts = attempts + 1, \
                            last_error = left($2, 1000), \
                            updated_at = NOW() \
                      WHERE id = $1",
                )
                .bind(row.id)
                .bind(safe_err.as_ref())
                .execute(&mut *tx)
                .await;
                let _ = tx.commit().await;
                summary.failed += 1;
                summary.last_error = Some(err);
                continue;
            }
        };
        let (is_human_tp, base_spec) = spec;

        let emitted_24h: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(emitted_score), 0)::bigint \
               FROM risk_signal_outbox \
              WHERE tenant_id = $1 \
                AND lower(entity) = lower($2) \
                AND emitted_score > 0 \
                AND updated_at >= NOW() - INTERVAL '24 hours'",
        )
        .bind(&row.tenant_id)
        .bind(&row.entity)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| format!("sum 24h entity derived risk: {e}"))?;

        let delta = compute_capped_outbox_delta(
            row.target_score,
            row.emitted_score,
            is_human_tp,
            emitted_24h,
            MAX_DERIVED_RISK_PER_ENTITY_24H,
        );

        if delta <= 0 {
            let reason = if row.emitted_score >= row.target_score {
                None
            } else {
                summary.capped += 1;
                Some(RISK_SIGNAL_OUTBOX_CAPPED_REASON)
            };
            sqlx::query(
                "UPDATE risk_signal_outbox \
                    SET status = 'delivered', \
                        last_error = $2, \
                        updated_at = NOW() \
                  WHERE id = $1",
            )
            .bind(row.id)
            .bind(reason)
            .execute(&mut *tx)
            .await
            .map_err(|e| format!("finalize capped risk_signal_outbox row: {e}"))?;
            tx.commit()
                .await
                .map_err(|e| format!("commit capped risk_signal_outbox tx: {e}"))?;
            continue;
        }

        let new_emitted = row.emitted_score.saturating_add(delta);
        let delta_spec = base_spec.with_delta_at_cumulative(delta, new_emitted);

        match deliver(delta_spec).await {
            Ok(()) => {
                let capped_partial = !is_human_tp && new_emitted < row.target_score;
                let final_status = if new_emitted >= row.target_score || capped_partial {
                    "delivered"
                } else {
                    "pending"
                };
                let final_err = if capped_partial {
                    summary.capped += 1;
                    Some(RISK_SIGNAL_OUTBOX_CAPPED_REASON)
                } else {
                    None
                };
                sqlx::query(
                    "UPDATE risk_signal_outbox \
                        SET emitted_score = $2, \
                            status = $3, \
                            last_error = $4, \
                            updated_at = NOW() \
                      WHERE id = $1",
                )
                .bind(row.id)
                .bind(new_emitted)
                .bind(final_status)
                .bind(final_err)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("mark risk_signal_outbox delivered: {e}"))?;

                // Keep informational `triage_packet_json` risk stamp accurate
                // for baseline episodes without blocking delivery on schema drift.
                if row.source_kind == SIGNAL_TYPE_BASELINE_EPISODE {
                    if let Ok(mut sp) = sqlx::Connection::begin(&mut *tx).await {
                        let stamp_res = sqlx::query(
                            "UPDATE baseline_episodes \
                                SET triage_packet_json = COALESCE(triage_packet_json, '{}'::jsonb) \
                                    || jsonb_build_object( \
                                           'risk_signal_score', $2::int, \
                                           'risk_signal_tier', $3::text, \
                                           'risk_signal_emitted_at', NOW() \
                                       ), \
                                    updated_at = NOW() \
                              WHERE id = $1",
                        )
                        .bind(row.source_id)
                        .bind(new_emitted)
                        .bind(base_spec.tier)
                        .execute(&mut *sp)
                        .await;
                        if stamp_res.is_ok() {
                            let _ = sp.commit().await;
                        } else {
                            let _ = sp.rollback().await;
                        }
                    }
                }

                tx.commit()
                    .await
                    .map_err(|e| format!("commit delivered risk_signal_outbox tx: {e}"))?;
                summary.delivered += 1;
                summary.total_delta = summary.total_delta.saturating_add(delta);
            }
            Err(err) => {
                let next_attempts = row.attempts.saturating_add(1);
                let exhausted = next_attempts >= RISK_SIGNAL_OUTBOX_MAX_ATTEMPTS;
                let next_status = if exhausted { "failed" } else { "pending" };
                let backoff_secs = risk_signal_outbox_backoff_secs(next_attempts);
                let safe_err = pg_safe_str(&err);
                sqlx::query(
                    "UPDATE risk_signal_outbox \
                        SET attempts = $2, \
                            status = $3, \
                            next_attempt_at = NOW() + make_interval(secs => $4::double precision), \
                            last_error = left($5, 1000), \
                            updated_at = NOW() \
                      WHERE id = $1",
                )
                .bind(row.id)
                .bind(next_attempts)
                .bind(next_status)
                .bind(backoff_secs as f64)
                .bind(safe_err.as_ref())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("reschedule risk_signal_outbox row: {e}"))?;
                tx.commit()
                    .await
                    .map_err(|e| format!("commit rescheduled risk_signal_outbox tx: {e}"))?;
                summary.failed += 1;
                summary.last_error = Some(err);
            }
        }
    }

    // Periodic retention cleanup (30d) for terminal delivered/failed rows so
    // `risk_signal_outbox` stays bounded and never accumulates identifiers forever.
    if target_outbox_id.is_none() {
        let _ = sqlx::query(
            "DELETE FROM risk_signal_outbox \
              WHERE status IN ('delivered', 'failed') \
                AND updated_at < NOW() - INTERVAL '30 days'",
        )
        .execute(pool)
        .await;
    }

    Ok(summary)
}

/// Drain due rows from `risk_signal_outbox` through `nanosiem-core`'s dual
/// backend (`nano/spool` + ClickHouse `FindingLogger`).
pub async fn drain_risk_signal_outbox(
    pool: &PgPool,
    dual_pool: &DualPool,
    limit: i64,
) -> Result<RiskSignalOutboxDrainSummary, String> {
    drain_risk_signal_outbox_with(pool, limit, None, |spec| async move {
        emit_risk_signal_dual_backend(dual_pool, &spec).await
    })
    .await
}

/// Best-effort immediate drain kick for a single just-enqueued outbox row.
pub async fn drain_risk_signal_outbox_row(
    pool: &PgPool,
    dual_pool: &DualPool,
    outbox_id: Uuid,
) -> Result<RiskSignalOutboxDrainSummary, String> {
    drain_risk_signal_outbox_with(pool, 1, Some(outbox_id), |spec| async move {
        emit_risk_signal_dual_backend(dual_pool, &spec).await
    })
    .await
}

// ============================================================================
// 6. Dual-Backend Transport (`nano/spool` `/ingest` + ClickHouse `FindingLogger`)
// ============================================================================

fn normalize_ingest_endpoint(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.ends_with("/ingest") {
        Some(trimmed.to_string())
    } else if let Some(base) = trimmed.strip_suffix("/health") {
        Some(format!("{base}/ingest"))
    } else {
        Some(format!("{trimmed}/ingest"))
    }
}

/// Resolve all configured `nano/spool` `/ingest` URLs from environment variables.
///
/// Precedence:
/// 1. `NANO_SPOOL_INGEST_URL` (explicit spool ingest URL)
/// 2. `NANO_OCSF_INGEST_URLS` (comma/whitespace-separated multi-VM list)
/// 3. `NANO_OCSF_INGEST_URL`
/// 4. `http://127.0.0.1:18080/ingest` when `NANO_OCSF_DATA_DIR` is set and non-empty
/// 5. Empty `Vec` (ClickHouse mode)
pub fn resolve_risk_signal_ingest_urls() -> Vec<String> {
    resolve_risk_signal_ingest_urls_with(|k| std::env::var(k).ok())
}

pub(crate) fn resolve_risk_signal_ingest_urls_with(
    env_get: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut urls = Vec::new();
    let mut push_unique = |u: String| {
        if !urls.iter().any(|existing| existing == &u) {
            urls.push(u);
        }
    };
    if let Some(spool_url) = env_get("NANO_SPOOL_INGEST_URL") {
        if let Some(norm) = normalize_ingest_endpoint(&spool_url) {
            push_unique(norm);
        }
    }
    if let Some(raw_list) = env_get("NANO_OCSF_INGEST_URLS") {
        for part in raw_list.split(|c: char| c == ',' || c.is_whitespace()) {
            if let Some(norm) = normalize_ingest_endpoint(part) {
                push_unique(norm);
            }
        }
    }
    if let Some(single) = env_get("NANO_OCSF_INGEST_URL") {
        if let Some(norm) = normalize_ingest_endpoint(&single) {
            push_unique(norm);
        }
    }
    if !urls.is_empty() {
        return urls;
    }
    if let Some(dir) = env_get("NANO_OCSF_DATA_DIR") {
        if !dir.trim().is_empty() {
            urls.push(DEFAULT_RISK_SIGNAL_INGEST_URL.to_string());
        }
    }
    urls
}

fn risk_signal_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(StdDuration::from_secs(RISK_SIGNAL_HTTP_TIMEOUT_SECS))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

fn resolve_ingest_auth_tokens() -> (Option<String>, Option<String>) {
    let ingest_token = std::env::var("NANO_INGEST_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("NANO_INGEST_TOKENS")
                .ok()
                .and_then(|raw| {
                    raw.split([',', ';', ' ', '\n'])
                        .map(str::trim)
                        .find(|s| !s.is_empty())
                        .map(str::to_string)
                })
        });
    let internal_token = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    (ingest_token, internal_token)
}

/// Deterministic `Idempotency-Key` header for a `nano/spool` `2004` risk finding.
pub fn risk_signal_idempotency_key(tenant_id: Option<&str>, finding_uid: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"signals|");
    hasher.update(tenant_id.unwrap_or("default").trim().as_bytes());
    hasher.update(b"|");
    hasher.update(finding_uid.trim().as_bytes());
    format!("risk-sig-{}", hex::encode(hasher.finalize()))
}

/// POST a single canonical OCSF `1.10.0` `2004` risk finding to `nano/spool`
/// `/ingest` (`x-source-type: signals`, matching `Tier0IngestClient::ingest_ocsf_findings`
/// and `risk_audit.rs` / `risk_aggregate.rs`).
pub async fn post_nano_ocsf_2004_finding(
    ingest_urls: &[String],
    tenant_id: Option<&str>,
    finding_uid: &str,
    payload: &Value,
) -> Result<(), String> {
    if ingest_urls.is_empty() {
        return Err("no nano/spool ingest URL configured".to_string());
    }
    let client = risk_signal_http_client();
    let (ingest_token, internal_token) = resolve_ingest_auth_tokens();
    let idemp_key = risk_signal_idempotency_key(tenant_id, finding_uid);
    let body = serde_json::to_vec(&[payload])
        .map_err(|e| format!("serialize OCSF 2004 risk signal failed: {e}"))?;

    let mut last_err = String::new();
    for url in ingest_urls {
        let mut req = client
            .post(url)
            .header("x-source-type", "signals")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("idempotency-key", &idemp_key);
        if let Some(tid) = tenant_id.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header("x-tenant-id", tid);
        }
        if let Some(ref tok) = ingest_token {
            req = req.header("x-nano-ingest-token", tok);
        }
        if let Some(ref tok) = internal_token {
            req = req.header("x-nano-internal-token", tok);
        }
        match req.body(body.clone()).send().await {
            Ok(resp) if resp.status().is_success() => return Ok(()),
            Ok(resp) => {
                let status = resp.status();
                let resp_body = resp.text().await.unwrap_or_default();
                let preview: String = resp_body.chars().take(256).collect();
                last_err = format!("POST {url} returned HTTP {status}: {preview}");
            }
            Err(e) => {
                last_err = format!("POST {url} failed: {e}");
            }
        }
    }
    Err(last_err)
}

/// Emit a [`RiskSignalFindingSpec`] to the active storage backend:
/// - `nano/spool` mode (when `resolve_risk_signal_ingest_urls()` is non-empty):
///   POSTs canonical OCSF `1.10.0` `2004` JSON to `/ingest`.
/// - ClickHouse mode: writes via [`FindingLogger::log_finding`] with full RBAC
///   origin redaction parity.
pub async fn emit_risk_signal_dual_backend(
    dual_pool: &DualPool,
    spec: &RiskSignalFindingSpec,
) -> Result<(), String> {
    let ingest_urls = resolve_risk_signal_ingest_urls();
    if !ingest_urls.is_empty() {
        let payload = build_nano_ocsf_2004_payload(spec);
        post_nano_ocsf_2004_finding(
            &ingest_urls,
            spec.tenant_id.as_deref(),
            &spec.finding_uid,
            &payload,
        )
        .await
    } else {
        let finding = build_clickhouse_finding_event(spec);
        FindingLogger::with_dual_pool(dual_pool)
            .log_finding(&finding)
            .await
            .map_err(|e| format!("ClickHouse FindingLogger failed: {e}"))
    }
}

/// Durably enqueue a Baseline episode risk finding into `risk_signal_outbox`
/// and perform a best-effort immediate delivery kick. If immediate delivery
/// fails, the row remains durably pending for the periodic outbox drainer.
pub async fn emit_baseline_episode_risk_signal(
    pool: &PgPool,
    dual_pool: &DualPool,
    spec: RiskSignalFindingSpec,
) -> Result<Option<i32>, String> {
    let outbox_id = match enqueue_risk_signal_outbox(pool, &spec).await {
        Ok(id) => id,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return Ok(None);
        }
        Err(err) => return Err(format!("enqueue baseline risk signal outbox: {err}")),
    };
    let summary = drain_risk_signal_outbox_row(pool, dual_pool, outbox_id).await?;
    if summary.total_delta > 0 {
        Ok(Some(summary.total_delta))
    } else if let Some(err) = summary.last_error {
        Err(err)
    } else {
        Ok(None)
    }
}

/// Durably enqueue a Hunt lead risk finding into `risk_signal_outbox` and
/// perform a best-effort immediate delivery kick. If immediate delivery fails,
/// the row remains durably pending for the periodic outbox drainer (ZERO silent
/// loss, P1-3).
#[cfg(feature = "enterprise")]
pub async fn emit_hunt_lead_risk_signal(
    pool: &PgPool,
    dual_pool: &DualPool,
    spec: RiskSignalFindingSpec,
) -> Result<Option<i32>, String> {
    let outbox_id = match enqueue_risk_signal_outbox(pool, &spec).await {
        Ok(id) => id,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return Ok(None);
        }
        Err(err) => return Err(format!("enqueue hunt lead risk signal outbox: {err}")),
    };
    let summary = drain_risk_signal_outbox_row(pool, dual_pool, outbox_id).await?;
    if summary.total_delta > 0 {
        Ok(Some(summary.total_delta))
    } else if let Some(err) = summary.last_error {
        Err(err)
    } else {
        Ok(None)
    }
}

// ============================================================================
// 7. Risk -> Baselines: Non-Derived Live Entity Risk Context & Guardrails
// ============================================================================

/// Compact live **non-derived** Risk summary for an entity, used by the Baseline
/// episode correlator (priority boost + shadow promotion) and AI triage (fenced
/// context + high-risk anti-suppression guardrail).
///
/// `score_24h` and `score_7d` strictly exclude AI-derived `baseline_episode` and
/// `hunt_lead` findings so derived risk can NEVER self-trigger correlator boosts
/// or `>= 70 / >= 150` anti-suppression escalation loops (P1-1).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveEntityRiskContext {
    pub entity: String,
    pub entity_type: String,
    pub score_24h: i64,
    pub score_7d: i64,
    pub risk_band: String,
    pub distinct_rules_24h: i64,
    pub distinct_rules_7d: i64,
    pub distinct_tactics_7d: i64,
    #[serde(default)]
    pub top_tactics: Vec<String>,
    #[serde(default)]
    pub top_rules: Vec<String>,
    pub watch_weight: f64,
}

impl LiveEntityRiskContext {
    /// True when the entity carries elevated non-derived risk (`score_24h >= 50 || score_7d >= 100`).
    pub fn is_elevated(&self) -> bool {
        self.score_24h >= RISK_BOOST_MEDIUM_24H || self.score_7d >= RISK_BOOST_MEDIUM_7D
    }

    /// True when the entity carries High/Critical accumulated non-derived risk
    /// (`score_24h >= 70 || score_7d >= 150`).
    pub fn is_high_or_critical(&self) -> bool {
        is_high_risk_anti_suppression_entity(self)
    }
}

/// True when an entity's non-derived accumulated risk is High/Critical
/// (`score_24h >= 70` or `score_7d >= 150`), requiring autonomous AI
/// auto-suppression to be blocked!
pub fn is_high_risk_anti_suppression_entity(ctx: &LiveEntityRiskContext) -> bool {
    ctx.score_24h >= RISK_ANTI_SUPPRESSION_24H || ctx.score_7d >= RISK_ANTI_SUPPRESSION_7D
}

/// Apply bounded `Risk -> Baselines` correlator priority boost and shadow
/// promotion for an already-hot entity (strictly from non-derived detection
/// rule risk):
/// - `score_24h >= 70 || score_7d >= 150` -> `+8.0` priority boost
/// - `score_24h >= 50 || score_7d >= 100` -> `+4.0` priority boost
/// - When elevated AND `max_surprise_bits >= 5.0` -> promotes `*shadow = false`
///   so non-trivial anomalies on hot hosts surface immediately.
///
/// Returns the priority boost applied (`0.0`, `4.0`, or `8.0`).
pub fn apply_entity_risk_to_baseline_episode(
    ctx: &LiveEntityRiskContext,
    priority_score: &mut f64,
    shadow: &mut bool,
    max_surprise_bits: f64,
) -> f64 {
    let boost = if ctx.score_24h >= RISK_BOOST_HIGH_24H || ctx.score_7d >= RISK_BOOST_HIGH_7D {
        RISK_PRIORITY_BOOST_HIGH
    } else if ctx.score_24h >= RISK_BOOST_MEDIUM_24H || ctx.score_7d >= RISK_BOOST_MEDIUM_7D {
        RISK_PRIORITY_BOOST_MEDIUM
    } else {
        0.0
    };
    if boost <= 0.0 {
        return 0.0;
    }
    if priority_score.is_finite() {
        *priority_score = ((*priority_score + boost) * 100.0).round() / 100.0;
    }
    if max_surprise_bits.is_finite() && max_surprise_bits >= RISK_SHADOW_PROMOTE_MIN_SURPRISE_BITS {
        *shadow = false;
    }
    boost
}

fn json_i64_field(row: &Value, key: &str) -> i64 {
    row.get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
                .or_else(|| v.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64))
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .unwrap_or(0)
}

fn json_f64_field(row: &Value, key: &str) -> Option<f64> {
    row.get(key).and_then(|v| {
        v.as_f64()
            .filter(|f| f.is_finite())
            .or_else(|| v.as_i64().map(|n| n as f64))
            .or_else(|| v.as_u64().map(|n| n as f64))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()).filter(|f| f.is_finite()))
    })
}

fn json_str_field(row: &Value, key: &str) -> Option<String> {
    row.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_str_at_path<'a>(row: &'a Value, dot_key: &str, pointer: &str) -> Option<&'a str> {
    row.get(dot_key)
        .or_else(|| row.pointer(pointer))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_derived_signal_kind_str(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "baseline_episode" | "hunt_lead")
        || lower.starts_with("risk_signal_")
}

fn is_derived_rule_name_prefix(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("baseline:") || lower.starts_with("hunt:")
}

/// Returns `true` if a `dataset=signals` / OCSF `2004` finding row originated
/// from a derived Baseline episode (`baseline_episode`) or Hunt lead (`hunt_lead`)
/// risk signal rather than an independent detection rule.
///
/// Used by [`compute_non_derived_entity_risk_context`] to ensure derived risk
/// can NEVER self-trigger correlator boosts or AI triage anti-suppression (P1-1).
pub fn is_derived_risk_signal_row(row: &Value) -> bool {
    for (dot_key, pointer) in [
        ("signal_type", "/signal_type"),
        ("unmapped.signal_type", "/unmapped/signal_type"),
        ("finding_info.analytic.category", "/finding_info/analytic/category"),
        ("finding_info.analytic.type", "/finding_info/analytic/type"),
        ("finding_info.analytic.algorithm", "/finding_info/analytic/algorithm"),
        ("detection_path", "/detection_path"),
        ("unmapped.detection_path", "/unmapped/detection_path"),
    ] {
        if let Some(val) = json_str_at_path(row, dot_key, pointer) {
            if is_derived_signal_kind_str(val) {
                return true;
            }
        }
    }

    for types_val in [
        row.get("finding_info.types"),
        row.pointer("/finding_info/types"),
    ]
    .into_iter()
    .flatten()
    {
        match types_val {
            Value::String(s) if is_derived_signal_kind_str(s) => return true,
            Value::Array(arr)
                if arr
                    .iter()
                    .filter_map(Value::as_str)
                    .any(is_derived_signal_kind_str) =>
            {
                return true;
            }
            _ => {}
        }
    }

    for (dot_key, pointer) in [
        ("rule_name", "/rule_name"),
        ("finding_info.analytic.name", "/finding_info/analytic/name"),
        ("finding_info.title", "/finding_info/title"),
        ("unmapped.rule_name", "/unmapped/rule_name"),
    ] {
        if let Some(val) = json_str_at_path(row, dot_key, pointer) {
            if is_derived_rule_name_prefix(val) {
                return true;
            }
        }
    }

    for (dot_key, pointer) in [
        ("rule_query", "/rule_query"),
        ("unmapped.rule_query", "/unmapped/rule_query"),
    ] {
        if let Some(val) = json_str_at_path(row, dot_key, pointer) {
            if val.to_ascii_lowercase().starts_with("risk_signal:") {
                return true;
            }
        }
    }

    if let Some(details) = json_str_at_path(row, "risk_details", "/risk_details") {
        let lower = details.to_ascii_lowercase();
        if lower.contains("signal_type=baseline_episode")
            || lower.contains("signal_type=hunt_lead")
        {
            return true;
        }
    }

    if let Some(arr) = row
        .get("risk_factors")
        .or_else(|| row.pointer("/unmapped/risk_factors"))
        .and_then(Value::as_array)
    {
        for factor in arr.iter().filter_map(Value::as_str) {
            let lower = factor.trim().to_ascii_lowercase();
            if lower == "signal_type=baseline_episode" || lower == "signal_type=hunt_lead" {
                return true;
            }
        }
    }

    false
}

fn parse_signal_row_timestamp(row: &Value) -> Option<DateTime<Utc>> {
    for key in ["timestamp", "time", "detected_at"] {
        let Some(v) = row.get(key) else {
            continue;
        };
        if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                return Some(dt.with_timezone(&Utc));
            }
            if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S%.f") {
                return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
            }
            if let Ok(num) = s.parse::<i64>() {
                if let Some(dt) = epoch_int_to_utc(num) {
                    return Some(dt);
                }
            }
        } else if let Some(num) = v.as_i64() {
            if let Some(dt) = epoch_int_to_utc(num) {
                return Some(dt);
            }
        }
    }
    None
}

fn epoch_int_to_utc(num: i64) -> Option<DateTime<Utc>> {
    if num > 1_000_000_000_000_000 {
        DateTime::from_timestamp_micros(num)
    } else if num > 1_000_000_000_000 {
        DateTime::from_timestamp_millis(num)
    } else if num > 0 {
        DateTime::from_timestamp(num, 0)
    } else {
        None
    }
}

fn signal_row_entity(row: &Value) -> Option<&str> {
    json_str_at_path(row, "risk_entity", "/risk_entity")
        .or_else(|| json_str_at_path(row, "unmapped.risk_entity", "/unmapped/risk_entity"))
        .or_else(|| {
            row.pointer("/resources/0/uid")
                .or_else(|| row.pointer("/resources/0/name"))
                .or_else(|| row.pointer("/observables/0/value"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
}

fn extract_row_tactics(row: &Value, tactics: &mut BTreeSet<String>) {
    if let Some(arr) = row.get("attacks").and_then(Value::as_array) {
        for atk in arr {
            if let Some(uid) = atk.pointer("/tactic/uid").and_then(Value::as_str) {
                let norm = uid.trim().to_ascii_uppercase();
                if !norm.is_empty() {
                    tactics.insert(norm);
                }
            }
            if let Some(t_arr) = atk.get("tactics").and_then(Value::as_array) {
                for t in t_arr {
                    if let Some(uid) = t.get("uid").and_then(Value::as_str) {
                        let norm = uid.trim().to_ascii_uppercase();
                        if !norm.is_empty() {
                            tactics.insert(norm);
                        }
                    }
                }
            }
        }
    }
    if let Some(arr) = row
        .get("mitre_tactics")
        .or_else(|| row.pointer("/unmapped/mitre_tactics"))
        .and_then(Value::as_array)
    {
        for t in arr {
            if let Some(s) = t.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                tactics.insert(s.to_ascii_uppercase());
            }
        }
    }
}

/// Compute a strictly **non-derived** [`LiveEntityRiskContext`] from
/// `dataset=signals` rows by excluding ALL [`is_derived_risk_signal_row`] rows
/// (`baseline_episode` and `hunt_lead`), applying standard decay buckets,
/// optional `cleared_at` boundary, watchlist weight multiplier, and optional
/// upper bounds from `dataset=risk`.
#[allow(clippy::too_many_arguments)]
pub fn compute_non_derived_entity_risk_context(
    entity: &str,
    entity_type_hint: Option<&str>,
    signal_rows: &[Value],
    now: DateTime<Utc>,
    decay: &RiskDecayConfig,
    cleared_at: Option<DateTime<Utc>>,
    watch_weight: f64,
    total_cap_24h: Option<i64>,
    total_cap_7d: Option<i64>,
) -> Option<LiveEntityRiskContext> {
    let trimmed = entity.trim();
    let needle = trimmed.to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }

    let safe_weight = if watch_weight.is_finite() && watch_weight > 0.0 {
        watch_weight
    } else {
        0.0
    };

    let cutoff_24h = now - Duration::hours(24);
    let cutoff_3d = now - Duration::days(3);
    let cutoff_5d = now - Duration::days(5);
    let cutoff_7d = now - Duration::days(7);

    let mut raw_decayed_24h = 0.0f64;
    let mut raw_decayed_7d = 0.0f64;
    let mut rules_24h: BTreeSet<String> = BTreeSet::new();
    let mut rules_7d: BTreeSet<String> = BTreeSet::new();
    let mut rule_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut tactics: BTreeSet<String> = BTreeSet::new();
    let mut resolved_entity: Option<String> = None;
    let mut resolved_entity_type: Option<String> = entity_type_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    for row in signal_rows {
        let Some(row_ent) = signal_row_entity(row) else {
            continue;
        };
        if row_ent.to_ascii_lowercase() != needle {
            continue;
        }
        // P1-1: STRICTLY exclude derived baseline & hunt risk signals!
        if is_derived_risk_signal_row(row) {
            continue;
        }

        let ts = parse_signal_row_timestamp(row).unwrap_or(now);
        if ts < cutoff_7d {
            continue;
        }
        if let Some(clear_ts) = cleared_at {
            if ts <= clear_ts {
                continue;
            }
        }

        let score = json_f64_field(row, "risk_score")
            .or_else(|| row.pointer("/unmapped/risk_score").and_then(Value::as_f64))
            .unwrap_or(0.0);
        if score <= 0.0 {
            continue;
        }

        let factor = if ts >= cutoff_24h {
            decay.decay_0_24h
        } else if ts >= cutoff_3d {
            decay.decay_1_3d
        } else if ts >= cutoff_5d {
            decay.decay_3_5d
        } else {
            decay.decay_5_7d
        };
        if factor <= 0.0 {
            continue;
        }

        if resolved_entity.is_none() {
            resolved_entity = Some(row_ent.to_string());
        }
        if resolved_entity_type.is_none() {
            resolved_entity_type = json_str_field(row, "entity_type")
                .or_else(|| json_str_at_path(row, "unmapped.risk_entity_type", "/unmapped/risk_entity_type").map(str::to_string))
                .or_else(|| row.pointer("/resources/0/type").and_then(Value::as_str).map(str::to_string));
        }

        let contrib = score * factor;
        raw_decayed_7d += contrib;
        if ts >= cutoff_24h {
            raw_decayed_24h += contrib;
        }

        let rule_name = json_str_at_path(row, "rule_name", "/rule_name")
            .or_else(|| json_str_at_path(row, "finding_info.analytic.name", "/finding_info/analytic/name"))
            .or_else(|| json_str_at_path(row, "finding_info.title", "/finding_info/title"));
        let rule_key = json_str_at_path(row, "rule_id", "/rule_id")
            .or_else(|| json_str_at_path(row, "finding_info.analytic.uid", "/finding_info/analytic/uid"))
            .or(rule_name)
            .map(|s| s.to_ascii_lowercase());
        if let Some(rk) = rule_key {
            rules_7d.insert(rk.clone());
            if ts >= cutoff_24h {
                rules_24h.insert(rk);
            }
        }
        if let Some(rn) = rule_name {
            *rule_counts.entry(rn.to_string()).or_insert(0) += 1;
        }
        extract_row_tactics(row, &mut tactics);
    }

    let base_24h = raw_decayed_24h.round_ties_even() as i64;
    let base_7d = raw_decayed_7d.round_ties_even() as i64;
    let mut score_24h = weighted_score(base_24h.max(0), safe_weight);
    let mut score_7d = weighted_score(base_7d.max(0), safe_weight);
    if let Some(cap) = total_cap_24h {
        score_24h = score_24h.min(cap.max(0));
    }
    if let Some(cap) = total_cap_7d {
        score_7d = score_7d.min(cap.max(0));
    }
    score_7d = score_7d.max(score_24h);

    if score_24h <= 0 && score_7d <= 0 && safe_weight <= 0.0 {
        return None;
    }

    let mut ranked_rules: Vec<(String, usize)> = rule_counts.into_iter().collect();
    ranked_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let top_rules: Vec<String> = ranked_rules
        .into_iter()
        .take(5)
        .map(|(name, _)| name)
        .collect();
    let distinct_tactics_7d = i64::try_from(tactics.len()).unwrap_or(0);
    let top_tactics: Vec<String> = tactics.into_iter().take(8).collect();
    let headline = score_24h.max(score_7d).clamp(0, i64::from(i32::MAX)) as i32;

    Some(LiveEntityRiskContext {
        entity: resolved_entity.unwrap_or_else(|| trimmed.to_string()),
        entity_type: resolved_entity_type.unwrap_or_else(|| "unknown".to_string()),
        score_24h,
        score_7d,
        risk_band: RiskLevel::from_score(headline).to_string(),
        distinct_rules_24h: i64::try_from(rules_24h.len()).unwrap_or(0),
        distinct_rules_7d: i64::try_from(rules_7d.len()).unwrap_or(0),
        distinct_tactics_7d,
        top_tactics,
        top_rules,
        watch_weight: safe_weight,
    })
}

/// Resolve an episode/caller `tenant_id` string into an optional explicit
/// multi-tenant scope key (`None` for single-tenant `"default"`, empty, or
/// local MSSP enclave ID; `Some(lowercased)` for explicit multi-tenant tenants).
pub fn explicit_risk_tenant_from_str(tenant_id: &str) -> Option<String> {
    let trimmed = tenant_id.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "default" || is_local_enclave_tenant(&trimmed) {
        None
    } else {
        Some(trimmed)
    }
}

/// Deterministic watchlist tenant UUID matching
/// `nanosiem_enterprise::risk::watchlist_rules::watchlist_tenant_uuid` so
/// tenant A's watchlists can NEVER leak into tenant B's triage prompt or
/// `entity_risk_context` (P1-5).
#[cfg(feature = "enterprise")]
pub fn risk_watchlist_tenant_uuid(explicit_tenant: Option<&str>) -> Uuid {
    use sha2::Digest as _;
    let Some(tenant) = explicit_tenant.map(str::trim).filter(|t| !t.is_empty()) else {
        return RISK_WATCHLIST_DEDICATED_TENANT_ID;
    };
    let tenant = tenant.to_ascii_lowercase();
    let tenant = tenant.as_str();
    if let Ok(uuid) = Uuid::parse_str(tenant) {
        if uuid != RISK_WATCHLIST_DEDICATED_TENANT_ID && !uuid.is_nil() {
            return uuid;
        }
    }
    let digest = Sha256::digest(format!("nanosiem:risk-watchlists:tenant:{tenant}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

/// Tenant-scoped best-effort lookup of an entity's watchlist weight from
/// Postgres (`risk_watchlists` + `risk_watchlist_members`). Strictly gated under
/// `#[cfg(feature = "enterprise")]` (P1-4) and tenant-bound via
/// [`risk_watchlist_tenant_uuid`] (P1-5).
#[cfg(feature = "enterprise")]
async fn lookup_entity_watch_weight_pg(
    pool: &PgPool,
    explicit_tenant: Option<&str>,
    entity: &str,
) -> f64 {
    let norm = entity.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return 0.0;
    }
    let tenant_uuid = risk_watchlist_tenant_uuid(explicit_tenant);
    let res: Result<Option<f64>, sqlx::Error> = sqlx::query_scalar(
        "SELECT MAX(w.weight)::float8 \
           FROM risk_watchlist_members m \
           JOIN risk_watchlists w \
             ON w.tenant_id = m.tenant_id AND w.id = m.watchlist_id \
          WHERE m.tenant_id = $1 \
            AND w.tenant_id = $1 \
            AND w.enabled = TRUE \
            AND w.weight > 0 \
            AND lower(btrim(m.entity_value)) = $2",
    )
    .bind(tenant_uuid)
    .bind(&norm)
    .fetch_optional(pool)
    .await;
    match res {
        Ok(Some(w)) if w.is_finite() && w > 0.0 => w,
        _ => 0.0,
    }
}

/// Open-core stub: watchlists are enterprise-only, so open core never queries
/// `risk_watchlists` / `risk_watchlist_members` (P1-4).
#[cfg(not(feature = "enterprise"))]
async fn lookup_entity_watch_weight_pg(
    _pool: &PgPool,
    _explicit_tenant: Option<&str>,
    _entity: &str,
) -> f64 {
    0.0
}

#[cfg(feature = "enterprise")]
async fn lookup_entity_cleared_at_pg(
    pool: &PgPool,
    explicit_tenant: Option<&str>,
    entity: &str,
) -> Option<DateTime<Utc>> {
    let norm = entity.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return None;
    }
    let clear_tenant = crate::auth::risk_clear_tenant_key(explicit_tenant);
    if clear_tenant == crate::auth::INVALID_TENANT_SENTINEL {
        return Some(Utc::now());
    }
    let cutoff = Utc::now() - Duration::days(7);
    if clear_tenant == crate::auth::UNSCOPED_RISK_CLEAR_TENANT {
        let union_res: Result<Option<DateTime<Utc>>, sqlx::Error> = sqlx::query_scalar(
            "SELECT MAX(cleared_at) \
               FROM ( \
                   SELECT cleared_at FROM risk_tenant_clears \
                    WHERE tenant_id = $1 AND lower(entity) = $2 AND cleared_at >= $3 \
                   UNION ALL \
                   SELECT cleared_at FROM risk_clears \
                    WHERE lower(entity) = $2 AND cleared_at >= $3 \
               ) combined",
        )
        .bind(&clear_tenant)
        .bind(&norm)
        .bind(cutoff)
        .fetch_optional(pool)
        .await;
        match union_res {
            Ok(dt) => dt,
            Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
                sqlx::query_scalar(
                    "SELECT MAX(cleared_at) FROM risk_clears \
                      WHERE lower(entity) = $1 AND cleared_at >= $2",
                )
                .bind(&norm)
                .bind(cutoff)
                .fetch_optional(pool)
                .await
                .ok()
                .flatten()
            }
            Err(_) => None,
        }
    } else {
        sqlx::query_scalar(
            "SELECT MAX(cleared_at) FROM risk_tenant_clears \
              WHERE tenant_id = $1 AND lower(entity) = $2 AND cleared_at >= $3",
        )
        .bind(&clear_tenant)
        .bind(&norm)
        .bind(cutoff)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
    }
}

#[cfg(not(feature = "enterprise"))]
async fn lookup_entity_cleared_at_pg(
    _pool: &PgPool,
    _explicit_tenant: Option<&str>,
    _entity: &str,
) -> Option<DateTime<Utc>> {
    None
}

async fn lookup_risk_decay_config_pg(pool: &PgPool) -> RiskDecayConfig {
    let row: Result<Option<(f64, f64, f64, f64)>, sqlx::Error> = sqlx::query_as(
        "SELECT COALESCE(decay_0_24h, 1.0)::float8, \
                COALESCE(decay_1_3d, 0.7)::float8, \
                COALESCE(decay_3_5d, 0.4)::float8, \
                COALESCE(decay_5_7d, 0.2)::float8 \
           FROM system_settings \
          WHERE id = 'default'",
    )
    .fetch_optional(pool)
    .await;
    match row {
        Ok(Some((d0, d1, d3, d5))) => RiskDecayConfig {
            decay_0_24h: d0,
            decay_1_3d: d1,
            decay_3_5d: d3,
            decay_5_7d: d5,
        },
        _ => RiskDecayConfig::default(),
    }
}

struct RiskDatasetTotals {
    entity: String,
    entity_type: Option<String>,
    score_24h: i64,
    score_7d: i64,
}

fn find_risk_dataset_totals(entity: &str, rows: &[Value]) -> Option<RiskDatasetTotals> {
    let needle = entity.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return None;
    }
    let mut best: Option<RiskDatasetTotals> = None;
    for row in rows {
        let row_entity = json_str_field(row, "entity")
            .or_else(|| json_str_field(row, "risk_entity"))
            .unwrap_or_default();
        if row_entity.to_ascii_lowercase() != needle {
            continue;
        }
        let score_24h = json_i64_field(row, "score_24h");
        let score_7d = json_i64_field(row, "score_7d").max(score_24h);
        if score_24h <= 0 && score_7d <= 0 {
            continue;
        }
        let cand = RiskDatasetTotals {
            entity: row_entity,
            entity_type: json_str_field(row, "entity_type"),
            score_24h,
            score_7d,
        };
        if best
            .as_ref()
            .is_none_or(|prev| (cand.score_7d, cand.score_24h) > (prev.score_7d, prev.score_24h))
        {
            best = Some(cand);
        }
    }
    best
}

/// Lookup an entity's live **non-derived** Risk summary (`score_24h`,
/// `score_7d`, risk band, distinct rules/tactics, top rules/tactics,
/// tenant-bound watchlist weight) with a bounded timeout.
///
/// Strictly excludes derived `baseline_episode` and `hunt_lead` findings so
/// derived signals can NEVER self-trigger correlator boosts or AI triage
/// anti-suppression (P1-1). If the `dataset=signals` breakdown lookup fails or
/// times out, returns `None` rather than falling back to unfiltered total risk.
pub async fn lookup_live_entity_risk_context(
    search_service: &SearchService,
    pool: &PgPool,
    tenant_id: &str,
    entity: &str,
    denied_sources: Option<&BTreeSet<String>>,
    timeout: StdDuration,
) -> Option<LiveEntityRiskContext> {
    let trimmed = entity.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let norm_tenant = {
        let t = tenant_id.trim().to_ascii_lowercase();
        if t.is_empty() {
            resolve_default_gdpr_tenant_id()
                .trim()
                .to_ascii_lowercase()
        } else {
            t
        }
    };
    let explicit_tenant = explicit_risk_tenant_from_str(&norm_tenant);
    let exact_lit = format_npl_quoted_literal(trimmed)?;
    let lower = trimmed.to_ascii_lowercase();
    let where_clause = if lower != trimmed {
        if let Some(lower_lit) = format_npl_quoted_literal(&lower) {
            format!("entity = {exact_lit} OR entity = {lower_lit}")
        } else {
            format!("entity = {exact_lit}")
        }
    } else {
        format!("entity = {exact_lit}")
    };
    let query = format!("* | where {where_clause} | head 5");
    let now = Utc::now();
    let req = SearchRequest {
        query,
        time_range: TimeRangeInput::new(now - Duration::days(7), now + Duration::minutes(1)),
        limit: Some(5),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        dataset: Some("risk".to_string()),
    };
    let build_scope = || {
        let base = match denied_sources {
            Some(denied) if !denied.is_empty() => ScopeSet::from_denied(denied.clone()),
            _ => ScopeSet::unrestricted(),
        };
        base.with_watch_tenant(explicit_tenant.clone())
    };
    let risk_scope = build_scope();

    let search_fut = with_gdpr_tenant(norm_tenant.clone(), async move {
        search_service.search(req, &risk_scope).await
    });
    let resp = match tokio::time::timeout(timeout, search_fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            tracing::debug!(
                entity = %trimmed,
                error = %err,
                "risk_signal: live entity risk lookup failed; continuing fail-open"
            );
            return None;
        }
        Err(_) => {
            tracing::debug!(
                entity = %trimmed,
                timeout_ms = timeout.as_millis(),
                "risk_signal: live entity risk lookup timed out; continuing fail-open"
            );
            return None;
        }
    };

    let totals = find_risk_dataset_totals(trimmed, &resp.results)?;

    // Query `dataset=signals` with the exact entity (plus canonical casing from
    // `dataset=risk`) so we compute strictly non-derived detection-rule risk on
    // BOTH ClickHouse (`SIGNALS_COLUMNS` has `risk_entity`) and `nano/spool`.
    let mut entity_terms = vec![format!("risk_entity = {exact_lit}")];
    if lower != trimmed {
        if let Some(lower_lit) = format_npl_quoted_literal(&lower) {
            entity_terms.push(format!("risk_entity = {lower_lit}"));
        }
    }
    if totals.entity != trimmed && totals.entity != lower {
        if let Some(canon_lit) = format_npl_quoted_literal(&totals.entity) {
            entity_terms.push(format!("risk_entity = {canon_lit}"));
        }
    }
    let sig_query = format!("{} | head 500", entity_terms.join(" OR "));
    let sig_req = SearchRequest {
        query: sig_query,
        time_range: TimeRangeInput::new(now - Duration::days(7), now + Duration::minutes(1)),
        limit: Some(500),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: Some("background".to_string()),
        dataset: Some("signals".to_string()),
    };
    let sig_scope = build_scope();
    let sig_resp = match tokio::time::timeout(
        timeout,
        with_gdpr_tenant(norm_tenant, async move {
            search_service.search(sig_req, &sig_scope).await
        }),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => {
            tracing::debug!(
                entity = %trimmed,
                error = %err,
                "risk_signal: non-derived signals lookup failed; refusing unfiltered total risk fallback"
            );
            return None;
        }
        Err(_) => {
            tracing::debug!(
                entity = %trimmed,
                "risk_signal: non-derived signals lookup timed out; refusing unfiltered total risk fallback"
            );
            return None;
        }
    };

    let (watch_weight, cleared_at, decay_config) = tokio::join!(
        async {
            tokio::time::timeout(
                StdDuration::from_millis(500),
                lookup_entity_watch_weight_pg(pool, explicit_tenant.as_deref(), trimmed),
            )
            .await
            .unwrap_or(0.0)
        },
        async {
            tokio::time::timeout(
                StdDuration::from_millis(500),
                lookup_entity_cleared_at_pg(pool, explicit_tenant.as_deref(), trimmed),
            )
            .await
            .ok()
            .flatten()
        },
        async {
            tokio::time::timeout(
                StdDuration::from_millis(500),
                lookup_risk_decay_config_pg(pool),
            )
            .await
            .unwrap_or_default()
        }
    );

    compute_non_derived_entity_risk_context(
        &totals.entity,
        totals.entity_type.as_deref(),
        &sig_resp.results,
        now,
        &decay_config,
        cleared_at,
        watch_weight,
        Some(totals.score_24h),
        Some(totals.score_7d),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_ep_input<'a>() -> BaselineEpisodeRiskInput<'a> {
        BaselineEpisodeRiskInput {
            shadow: false,
            status: "open",
            triage_verdict: None,
            human_verdict: None,
            priority_score: 18.0,
            privileged: false,
            max_surprise_bits: 9.0,
            distinct_families: 1,
            correlator_escalated: false,
        }
    }

    #[test]
    fn baseline_episode_scoring_rejects_shadow_dismissed_benign_and_auto_suppressed() {
        let mut inp = base_ep_input();
        inp.shadow = true;
        inp.triage_verdict = Some("escalated");
        assert_eq!(compute_baseline_episode_risk_score(&inp), None);

        let mut inp = base_ep_input();
        inp.status = "dismissed";
        inp.triage_verdict = Some("escalated");
        assert_eq!(compute_baseline_episode_risk_score(&inp), None);

        let mut inp = base_ep_input();
        inp.triage_verdict = Some("auto_suppressed");
        assert_eq!(compute_baseline_episode_risk_score(&inp), None);

        let mut inp = base_ep_input();
        inp.triage_verdict = Some("benign");
        assert_eq!(compute_baseline_episode_risk_score(&inp), None);

        let mut inp = base_ep_input();
        inp.human_verdict = Some("benign");
        inp.triage_verdict = Some("escalated");
        assert_eq!(compute_baseline_episode_risk_score(&inp), None);
    }

    #[test]
    fn baseline_episode_scoring_bounds_needs_review_escalated_tp_and_correlator() {
        // Low-signal needs_review (single family, <12 bits, non-privileged) -> None
        let mut nr_low = base_ep_input();
        nr_low.triage_verdict = Some("needs_review");
        nr_low.max_surprise_bits = 7.0;
        nr_low.distinct_families = 1;
        assert_eq!(compute_baseline_episode_risk_score(&nr_low), None);

        // Qualifying needs_review (multi-family) -> 15..=25
        let mut nr_ok = nr_low.clone();
        nr_ok.distinct_families = 2;
        let sig = compute_baseline_episode_risk_score(&nr_ok).expect("qualifies");
        assert!((15..=25).contains(&sig.score), "score={}", sig.score);
        assert_eq!(sig.tier, "needs_review");

        // Qualifying needs_review maxed out -> strictly capped at 25
        let mut nr_max = nr_low.clone();
        nr_max.privileged = true;
        nr_max.distinct_families = 5;
        nr_max.max_surprise_bits = 30.0;
        let sig_max = compute_baseline_episode_risk_score(&nr_max).expect("qualifies");
        assert_eq!(sig_max.score, 25);

        // Escalated -> 30..=45
        let mut esc = base_ep_input();
        esc.triage_verdict = Some("escalated");
        esc.priority_score = 5.0;
        esc.max_surprise_bits = 4.0;
        let esc_min = compute_baseline_episode_risk_score(&esc).expect("escalated");
        assert_eq!(esc_min.score, 30);

        esc.privileged = true;
        esc.priority_score = 100.0;
        esc.max_surprise_bits = 25.0;
        let esc_max = compute_baseline_episode_risk_score(&esc).expect("escalated");
        assert_eq!(esc_max.score, 45);

        // Human true_positive -> 35..=45 even if AI previously auto_suppressed
        let mut tp = base_ep_input();
        tp.triage_verdict = Some("auto_suppressed");
        tp.human_verdict = Some("true_positive");
        tp.priority_score = 10.0;
        tp.max_surprise_bits = 5.0;
        let tp_sig = compute_baseline_episode_risk_score(&tp).expect("human TP overrides");
        assert!((35..=45).contains(&tp_sig.score));
        assert_eq!(tp_sig.tier, "human_true_positive");

        // Open-core / no-AI correlator escalation bar -> 20..=35
        let mut corr = base_ep_input();
        corr.correlator_escalated = true;
        corr.max_surprise_bits = 11.0;
        let corr_sig = compute_baseline_episode_risk_score(&corr).expect("correlator bar");
        assert!((20..=35).contains(&corr_sig.score));
        assert_eq!(corr_sig.tier, "correlator_escalated");

        corr.privileged = true;
        corr.distinct_families = 4;
        corr.max_surprise_bits = 20.0;
        corr.priority_score = 60.0;
        let corr_max = compute_baseline_episode_risk_score(&corr).expect("correlator max");
        assert_eq!(corr_max.score, 35);
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn hunt_lead_scoring_rejects_noise_scales_severity_and_allows_human_tp_override() {
        let base = HuntLeadRiskInput {
            lead_class: "lead",
            lead_state: "unreviewed",
            suppressed_by_agent: false,
            disposition: None,
            escalated: false,
            severity: "high",
        };
        assert_eq!(compute_hunt_lead_risk_score(&base), None);

        // AI benign / dismissed / duplicate / suppressed or non-TP human disposition -> None
        for bad in [
            HuntLeadRiskInput { lead_class: "benign", escalated: true, ..base.clone() },
            HuntLeadRiskInput { lead_class: "duplicate", escalated: true, ..base.clone() },
            HuntLeadRiskInput { lead_state: "dismissed", escalated: true, ..base.clone() },
            HuntLeadRiskInput { suppressed_by_agent: true, escalated: true, ..base.clone() },
            HuntLeadRiskInput { disposition: Some("false_positive"), escalated: true, ..base.clone() },
            HuntLeadRiskInput { disposition: Some("benign"), escalated: true, ..base.clone() },
            HuntLeadRiskInput { disposition: Some("dismissed"), escalated: true, ..base.clone() },
        ] {
            assert_eq!(compute_hunt_lead_risk_score(&bad), None);
        }

        // Area 1 P2 #3: Human TP MUST override prior AI-benign, dismissed, or agent-suppressed state!
        for overridden in [
            HuntLeadRiskInput {
                lead_class: "benign",
                disposition: Some("true_positive"),
                severity: "high",
                ..base.clone()
            },
            HuntLeadRiskInput {
                lead_state: "dismissed",
                disposition: Some("true_positive"),
                severity: "critical",
                ..base.clone()
            },
            HuntLeadRiskInput {
                lead_class: "suppressed",
                suppressed_by_agent: true,
                disposition: Some("true_positive"),
                severity: "medium",
                ..base.clone()
            },
        ] {
            let sig = compute_hunt_lead_risk_score(&overridden)
                .expect("human TP must override AI-benign / dismissed / suppressed lead");
            assert_eq!(sig.tier, "human_true_positive");
        }

        // Severity scaling: critical=35, high=30, medium=25, low=20
        for (sev, expected) in [
            ("critical", 35),
            ("high", 30),
            ("medium", 25),
            ("low", 20),
            ("info", 20),
        ] {
            let esc = HuntLeadRiskInput {
                lead_class: "escalated",
                escalated: true,
                severity: sev,
                ..base.clone()
            };
            let sig = compute_hunt_lead_risk_score(&esc).expect("escalated scores");
            assert_eq!(sig.score, expected, "sev={sev}");

            let tp = HuntLeadRiskInput {
                disposition: Some("true_positive"),
                severity: sev,
                ..base.clone()
            };
            let tp_sig = compute_hunt_lead_risk_score(&tp).expect("human TP scores");
            assert_eq!(tp_sig.score, expected, "tp sev={sev}");
            assert_eq!(tp_sig.tier, "human_true_positive");
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn resolve_hunt_mitre_tags_strictly_validates_attack_ids() {
        let (tactics, techniques) = resolve_hunt_mitre_tags(Some(
            "T1003.001, T1059, TA0006, T1003../../../evil, T1059?x=1, T1059.01, T1059.0012, T1059#frag",
        ));
        assert_eq!(techniques, vec!["T1003.001".to_string(), "T1059".to_string()]);
        assert!(tactics.contains(&"TA0006".to_string()));
        assert!(!techniques.iter().any(|t| t.contains("..") || t.contains('?') || t.contains('#')));
    }

    #[test]
    fn clickhouse_finding_event_emits_detection_match_without_fake_alert_url() {
        let ep_id = Uuid::now_v7();
        let mut inp = base_ep_input();
        inp.triage_verdict = Some("escalated");
        let spec = build_baseline_risk_signal_spec(
            ep_id,
            Some("default"),
            "dc01",
            "host",
            "auth.rare_logon",
            &["auth.rare_logon".into()],
            &["auth".into()],
            &["windows_security".into()],
            2,
            Utc::now(),
            &inp,
        )
        .expect("spec");
        let finding = build_clickhouse_finding_event(&spec);
        assert_eq!(finding.finding_type, FindingType::DetectionMatch);
        assert_eq!(finding.alert_id, None);
        let log_json = finding.to_log_json();
        assert_eq!(log_json["is_alert"], json!(false));
        assert!(log_json["alert_url"].is_null());
        assert_eq!(log_json["signal_type"], json!("detection_match"));
    }

    #[test]
    fn deterministic_uuid_v5_and_rule_names_are_stable_and_clean() {
        let a1 = baseline_risk_rule_id("network.host_internal_lateral");
        let a2 = baseline_risk_rule_id("  NETWORK.HOST_INTERNAL_LATERAL ");
        assert_eq!(a1, a2);
        assert_eq!(a1.get_version(), Some(uuid::Version::Sha1));

        assert_eq!(
            baseline_risk_rule_name("network.host_internal_lateral"),
            "Baseline: network.host_internal_lateral"
        );
        assert_eq!(
            baseline_risk_rule_name("Baseline: already prefixed"),
            "Baseline: already prefixed"
        );

        #[cfg(feature = "enterprise")]
        {
            let hunt_id = Uuid::now_v7();
            let h1 = hunt_risk_rule_id(hunt_id);
            let h2 = hunt_risk_rule_id(hunt_id);
            assert_eq!(h1, h2);
            assert_ne!(h1, a1);
            assert_eq!(h1.get_version(), Some(uuid::Version::Sha1));
            assert_eq!(hunt_risk_rule_name("LSASS Access Sweep"), "Hunt: LSASS Access Sweep");
            assert_eq!(hunt_risk_rule_name("Hunt: Already Prefixed"), "Hunt: Already Prefixed");
        }
    }

    #[test]
    fn outbox_cap_and_backoff_enforce_24h_ai_limit_while_allowing_human_tp() {
        // Under 90 cap: full delta delivered
        assert_eq!(compute_capped_outbox_delta(35, 0, false, 0, MAX_DERIVED_RISK_PER_ENTITY_24H), 35);
        // Partial cap remaining (80 of 90 used): only 10 delivered
        assert_eq!(compute_capped_outbox_delta(35, 0, false, 80, MAX_DERIVED_RISK_PER_ENTITY_24H), 10);
        // Exhausted cap (90 of 90 used): 0 delivered for AI
        assert_eq!(compute_capped_outbox_delta(35, 0, false, 90, MAX_DERIVED_RISK_PER_ENTITY_24H), 0);
        // Human TP bypasses 24h AI cap and emits exact remaining delta (35 - 10 = 25)!
        assert_eq!(compute_capped_outbox_delta(35, 10, true, 90, MAX_DERIVED_RISK_PER_ENTITY_24H), 25);
        // Already emitted full target -> 0
        assert_eq!(compute_capped_outbox_delta(35, 35, true, 0, MAX_DERIVED_RISK_PER_ENTITY_24H), 0);

        // Exponential backoff progression capped at 900s
        assert_eq!(risk_signal_outbox_backoff_secs(1), 15);
        assert_eq!(risk_signal_outbox_backoff_secs(2), 30);
        assert_eq!(risk_signal_outbox_backoff_secs(3), 60);
        assert_eq!(risk_signal_outbox_backoff_secs(7), 900);
        assert_eq!(risk_signal_outbox_backoff_secs(20), 900);
    }

    #[test]
    fn non_derived_entity_risk_context_excludes_baseline_and_hunt_signals() {
        let now = Utc::now();
        let decay = RiskDecayConfig::default();

        // Derived-only rows (2 baselines + 1 hunt = 120 pts total) MUST produce None (0 non-derived risk)!
        let derived_only = vec![
            json!({
                "timestamp": (now - Duration::minutes(10)).to_rfc3339(),
                "risk_entity": "dc01",
                "entity_type": "hostname",
                "rule_id": "11111111-1111-1111-1111-111111111111",
                "rule_name": "Baseline: proc.rare_exec",
                "signal_type": "baseline_episode",
                "risk_score": 45,
                "finding_info": {
                    "types": ["baseline_episode"],
                    "analytic": { "category": "baseline_episode", "name": "Baseline: proc.rare_exec" }
                }
            }),
            json!({
                "timestamp": (now - Duration::minutes(8)).to_rfc3339(),
                "risk_entity": "dc01",
                "entity_type": "hostname",
                "rule_id": "22222222-2222-2222-2222-222222222222",
                "rule_name": "Hunt: LSASS Sweep",
                "signal_type": "hunt_lead",
                "risk_score": 35,
                "finding_info": {
                    "types": ["hunt_lead"],
                    "analytic": { "category": "hunt_lead", "name": "Hunt: LSASS Sweep" }
                }
            }),
            // Even a ClickHouse-style row without `finding_info` is excluded by `"Baseline: "` / `"Hunt: "` prefix
            json!({
                "timestamp": (now - Duration::minutes(5)).to_rfc3339(),
                "risk_entity": "dc01",
                "rule_id": "33333333-3333-3333-3333-333333333333",
                "rule_name": "Baseline: auth.rare_logon",
                "detection_path": "scheduled",
                "risk_score": 40
            }),
        ];
        assert!(derived_only.iter().all(is_derived_risk_signal_row));
        assert_eq!(
            compute_non_derived_entity_risk_context(
                "dc01",
                Some("hostname"),
                &derived_only,
                now,
                &decay,
                None,
                0.0,
                Some(120),
                Some(120),
            ),
            None,
            "AI-derived baseline/hunt risk must NEVER trigger correlator boost or anti-suppression"
        );

        // Mixed rows: ONLY real detection rules contribute to LiveEntityRiskContext!
        let mut mixed = derived_only;
        mixed.push(json!({
            "timestamp": (now - Duration::minutes(15)).to_rfc3339(),
            "risk_entity": "dc01",
            "entity_type": "hostname",
            "rule_id": "44444444-4444-4444-4444-444444444444",
            "rule_name": "LSASS Memory Read Detected",
            "signal_type": "alert",
            "detection_path": "scheduled",
            "risk_score": 50,
            "attacks": [{ "tactic": { "uid": "TA0006" } }]
        }));
        mixed.push(json!({
            "timestamp": (now - Duration::days(2)).to_rfc3339(),
            "risk_entity": "dc01",
            "entity_type": "hostname",
            "rule_id": "55555555-5555-5555-5555-555555555555",
            "rule_name": "Lateral SMB Execution",
            "signal_type": "detection_match",
            "detection_path": "realtime",
            "risk_score": 40,
            "attacks": [{ "tactic": { "uid": "TA0008" } }]
        }));

        let ctx = compute_non_derived_entity_risk_context(
            "dc01",
            Some("hostname"),
            &mixed,
            now,
            &decay,
            None,
            0.0,
            Some(210),
            Some(250),
        )
        .expect("real rules produce non-derived context");
        assert_eq!(ctx.score_24h, 50);
        // 50 * 1.0 + 40 * 0.7 = 78
        assert_eq!(ctx.score_7d, 78);
        assert_eq!(ctx.distinct_rules_24h, 1);
        assert_eq!(ctx.distinct_rules_7d, 2);
        assert_eq!(ctx.distinct_tactics_7d, 2);
        assert!(!ctx.top_rules.iter().any(|r| r.starts_with("Baseline:") || r.starts_with("Hunt:")));
        assert!(!is_high_risk_anti_suppression_entity(&ctx));

        // Cleared boundary excludes pre-clear real rule findings too!
        let cleared_ctx = compute_non_derived_entity_risk_context(
            "dc01",
            Some("hostname"),
            &mixed,
            now,
            &decay,
            Some(now - Duration::minutes(1)),
            0.0,
            Some(40),
            Some(40),
        );
        assert_eq!(cleared_ctx, None);
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn watchlist_tenant_uuid_isolates_tenants_and_matches_dedicated_default() {
        assert_eq!(
            risk_watchlist_tenant_uuid(None),
            RISK_WATCHLIST_DEDICATED_TENANT_ID
        );
        assert_eq!(
            risk_watchlist_tenant_uuid(Some("   ")),
            RISK_WATCHLIST_DEDICATED_TENANT_ID
        );
        let acme_a = risk_watchlist_tenant_uuid(Some("Acme"));
        let acme_b = risk_watchlist_tenant_uuid(Some(" acme "));
        let globex = risk_watchlist_tenant_uuid(Some("globex"));
        assert_eq!(acme_a, acme_b);
        assert_ne!(acme_a, globex);
        assert_ne!(acme_a, RISK_WATCHLIST_DEDICATED_TENANT_ID);

        assert_eq!(explicit_risk_tenant_from_str("default"), None);
        assert_eq!(explicit_risk_tenant_from_str(""), None);
        assert_eq!(explicit_risk_tenant_from_str("Acme"), Some("acme".to_string()));
    }

    #[test]
    fn risk_to_baselines_boost_and_shadow_promotion_and_anti_suppression_guardrail() {
        let low = LiveEntityRiskContext {
            entity: "ws-01".into(),
            entity_type: "hostname".into(),
            score_24h: 20,
            score_7d: 40,
            risk_band: "medium".into(),
            ..Default::default()
        };
        let mut prio = 10.0;
        let mut shadow = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&low, &mut prio, &mut shadow, 6.0),
            0.0
        );
        assert_eq!(prio, 10.0);
        assert!(shadow);
        assert!(!is_high_risk_anti_suppression_entity(&low));

        let med_high = LiveEntityRiskContext {
            entity: "ws-01".into(),
            entity_type: "hostname".into(),
            score_24h: 55,
            score_7d: 80,
            risk_band: "high".into(),
            ..Default::default()
        };
        let mut prio = 10.0;
        let mut shadow = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&med_high, &mut prio, &mut shadow, 4.9),
            4.0
        );
        assert_eq!(prio, 14.0);
        assert!(shadow, "trivial <5.0 bits deviation stays in shadow");
        assert!(!is_high_risk_anti_suppression_entity(&med_high));

        // Non-trivial >=5.0 bits promotes out of shadow
        let mut shadow2 = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&med_high, &mut prio, &mut shadow2, 5.0),
            4.0
        );
        assert!(!shadow2, ">=5.0 bits deviation promotes out of shadow on hot entity");

        // High/critical risk -> +8.0 boost + anti-suppression guardrail active
        let high = LiveEntityRiskContext {
            entity: "dc-01".into(),
            entity_type: "hostname".into(),
            score_24h: 75,
            score_7d: 160,
            risk_band: "critical".into(),
            ..Default::default()
        };
        let mut prio = 12.0;
        let mut shadow3 = true;
        assert_eq!(
            apply_entity_risk_to_baseline_episode(&high, &mut prio, &mut shadow3, 5.5),
            8.0
        );
        assert_eq!(prio, 20.0);
        assert!(!shadow3);
        assert!(is_high_risk_anti_suppression_entity(&high));
    }

    #[test]
    fn origin_provenance_fails_closed_when_empty_or_unknown() {
        assert_eq!(
            normalize_risk_signal_origins(&[]),
            vec![UNRESOLVED_SOURCE_SENTINEL.to_string()]
        );
        assert_eq!(
            normalize_risk_signal_origins(&["  ".into(), "unknown".into()]),
            vec![UNRESOLVED_SOURCE_SENTINEL.to_string()]
        );
        assert_eq!(
            normalize_risk_signal_origins(&["EDR_Events".into(), "edr_events".into(), "sysmon".into()]),
            vec!["edr_events".to_string(), "sysmon".to_string()]
        );
    }

    #[test]
    fn resolve_ingest_urls_honors_spool_and_ocsf_env_precedence() {
        let urls = resolve_risk_signal_ingest_urls_with(|k| match k {
            "NANO_SPOOL_INGEST_URL" => Some("http://spool-1:18080".into()),
            "NANO_OCSF_INGEST_URLS" => Some("http://spool-2:18080/ingest".into()),
            _ => None,
        });
        assert_eq!(
            urls,
            vec![
                "http://spool-1:18080/ingest".to_string(),
                "http://spool-2:18080/ingest".to_string(),
            ]
        );
        let fallback = resolve_risk_signal_ingest_urls_with(|k| match k {
            "NANO_OCSF_DATA_DIR" => Some("/var/lib/nano".into()),
            _ => None,
        });
        assert_eq!(fallback, vec![DEFAULT_RISK_SIGNAL_INGEST_URL.to_string()]);
        let clickhouse = resolve_risk_signal_ingest_urls_with(|_| None);
        assert!(clickhouse.is_empty());
    }
}
