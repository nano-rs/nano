// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure-Rust bounded non-transitive, hub-safe behavioral episode correlator,
//! deterministic server-verified benign checks catalog, and measurement-only
//! behavioral rule query builder (`2.7.3-rc.1` WS-D).
//!
//! # Core Invariants
//! 1. **Non-transitive matching:** A new deviation may join an open episode
//!    ONLY if it matches the episode's **original immutable anchor keys**
//!    (within 15m idle / 2h max episode window). Keys added by later deviations
//!    NEVER become merge anchors, preventing `A-B` + `B-C` chaining into `A-C`.
//! 2. **Hub-degree defense:** Rolling multi-day distinct-subject degree is
//!    tracked per link key (IP / ASN / host / service-account). Keys at or above
//!    [`DEFAULT_HUB_DEGREE_THRESHOLD`] lose cross-subject merge rights and split
//!    by `(session / host / workload / subject)`.
//! 3. **`DimScope::Actor` NEVER loses self-merge:** Even if an actor touches
//!    hundreds of targets, that actor's own deviations within the window ALWAYS
//!    correlate together into that actor's episode.
//! 4. **Zero PII copies in Postgres:** Episodes persist ONLY compact statistical
//!    measurement summaries + `exemplar_event_uids` (capped at 32) — raw log
//!    bodies are hydrated on demand under the caller's RBAC `SourceScope`.
//! 5. **Human-only benign precedents:** `prior_human_ruling` ONLY accepts human
//!    analyst rulings (`ruled_by != SYSTEM_AI_USER_ID`), never AI-closed cases.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::canon::{is_privileged_operation, is_privileged_operation_ascii};
use super::episode_index::EpisodeIndex;
use super::packet::{BenignCheckKind, BenignCheckOutcome, ServerBenignCheck};
use super::temporal::{
    build_cross_source_evidence_with_warmup, classify_security_plane, CrossSourceCorrelator,
    CrossSourceEvidence, CrossSourceObservation, CrossSourceStep, CROSS_SOURCE_MIN_WARMUP_DAYS,
    MAX_CROSS_SOURCE_ENTITIES,
};
use super::BEHAVIOR_BASELINE_VERSION;

/// Idle gap after which an open episode stops absorbing new deviations (15 min).
pub const EPISODE_IDLE_WINDOW_SECS: i64 = 15 * 60;
/// Hard maximum duration of a single correlated episode (2 hours).
pub const EPISODE_MAX_WINDOW_SECS: i64 = 2 * 3600;
/// Maximum exemplar event UID references stored per episode (zero raw PII bodies).
pub const MAX_EXEMPLARS_PER_EPISODE: usize = 32;
/// Maximum measurement summaries stored per episode.
pub const MAX_MEASUREMENTS_PER_EPISODE: usize = 64;
/// Maximum distinct raw device hostnames retained per episode (for folded K8s pod EDR lookups).
pub const MAX_RAW_HOSTNAMES_PER_EPISODE: usize = 8;
/// Maximum weak-signal low-severity detection findings fused per episode.
pub const MAX_FUSED_SIGNALS_PER_EPISODE: usize = 16;
/// Hard ceiling on concurrently open in-memory episodes.
pub const MAX_OPEN_EPISODES: usize = 16_384;
/// Late-arrival overlap re-scan window (30 min) for CloudTrail / pull-connector lag.
pub const LATE_ARRIVAL_OVERLAP_SECS: i64 = 30 * 60;
/// Default distinct-subject degree threshold above which a shared link key
/// (NAT IP, CDN, high-fanout service account) loses cross-subject merge rights.
pub const DEFAULT_HUB_DEGREE_THRESHOLD: usize = 16;
/// Rolling history window (days) used by [`HubDegreeTracker`].
pub const HUB_HISTORY_DAYS: i64 = 7;
/// Minimum strictly prior distinct days (`d < epoch_day`) a link key must be
/// observed before it can promote to a shared hub (prevents a single-day IP
/// spray from splitting its own intrusion into disconnected episodes).
pub const MIN_HUB_PRIOR_DAYS: usize = 3;
/// Maximum distinct link keys tracked in memory by [`HubDegreeTracker`].
pub const MAX_HUB_TRACKER_KEYS: usize = 65_536;

/// Dimensional scope of a correlation anchor key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DimScope {
    /// Primary actor identity (user / IAM role / principal).
    /// NEVER loses self-merge rights regardless of target fan-out.
    Actor,
    /// Shared infrastructure or link key (IP, ASN, host, service account, route).
    /// Subject to [`HubDegreeTracker`] cross-subject merge suppression.
    LinkKey,
}

/// Immutable anchor key captured when an episode opens.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AnchorKey {
    pub scope: DimScope,
    pub kind: String,
    pub value: String,
}

impl AnchorKey {
    pub fn actor(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            scope: DimScope::Actor,
            kind: kind.into().trim().to_ascii_lowercase(),
            value: value.into().trim().to_ascii_lowercase(),
        }
    }

    pub fn link(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            scope: DimScope::LinkKey,
            kind: kind.into().trim().to_ascii_lowercase(),
            value: value.into().trim().to_ascii_lowercase(),
        }
    }

    fn hub_key_string(&self) -> String {
        format!("{}:{}", self.kind, self.value)
    }
}

/// Normalized input deviation row parsed from `dataset="deviations"` (`class_uid = 2099`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeviationInput {
    pub deviation_uid: String,
    pub tenant_id: String,
    pub relation: String,
    pub family: String,
    pub subject: String,
    pub subject_kind: String,
    pub object: String,
    pub observed: f64,
    pub expected: f64,
    pub peer_expected: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
    pub coverage: String,
    pub baseline_version: u32,
    pub shadow: bool,
    pub privileged: bool,
    pub origin_source_type: String,
    pub parser_quarantined: bool,
    pub fast_lane_ewma: f64,
    pub lexical_perplexity_bits: f64,
    pub privileged_budget_30d: u32,
    pub event_time: DateTime<Utc>,
    pub ingest_time: DateTime<Utc>,
    pub exemplar_event_uids: Vec<String>,
    /// Additional non-actor link keys (`(kind, value)`, e.g. `("src_ip", "10.0.0.5")`).
    pub link_keys: Vec<(String, String)>,
    /// Raw pre-folded `device.hostname` (e.g. Kubernetes pod name) for EDR/DNS/Net lookups.
    #[serde(default)]
    pub raw_device_hostname: Option<String>,
    /// Behavioral peer cohort identifier (e.g. derived hostname shape or explicit tag cohort).
    #[serde(default)]
    pub cohort_id: Option<String>,
}

/// Low-severity detection finding (`class_uid = 2004`, `severity_id <= 3`) fused as a
/// weak corroborating signal alongside a behavioral episode.
///
/// Kept strictly separate from `measurements` so `prior_human_ruling` behavior tokens
/// and `build_recommended_rule_query` are never polluted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct FusedRuleSignal {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_uid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    /// Complete Unicode-normalized set of originating sources contributing to
    /// this fused detection finding (`Fable P0-2`). When present, RBAC filters
    /// MUST verify EVERY entry is visible (not just `source_type`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contributing_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_at: Option<DateTime<Utc>>,
}

/// Compact measurement summary persisted inside `baseline_episodes.measurements_json`.
/// Wire-identical to `nanosiem-web/src/lib/api/baselines.ts::BaselineMeasurementSummary`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineMeasurementRecord {
    pub deviation_uid: String,
    pub relation: String,
    pub family: String,
    pub subject: String,
    pub object: String,
    pub observed: f64,
    pub expected: f64,
    pub peer_expected: f64,
    pub surprise_bits: f64,
    pub active_days: u32,
    pub coverage: String,
    pub baseline_version: u32,
    pub shadow: bool,
    #[serde(default)]
    pub privileged: bool,
    pub origin_source_type: String,
    pub parser_quarantined: bool,
    pub fast_lane_ewma: f64,
    pub lexical_perplexity_bits: f64,
    pub privileged_budget_30d: u32,
    pub event_time: DateTime<Utc>,
    pub exemplar_event_uids: Vec<String>,
}

/// UI-facing server benign check entry persisted in `baseline_episodes.benign_checks_json`.
/// Wire-identical to `nanosiem-web/src/lib/api/baselines.ts::BaselineBenignCheck`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineBenignCheckRecord {
    /// One of `prior_human_ruling | tenured_peer_rollout | idp_new_account | analyst_window | deploy_marker | agent_suppression`.
    pub check_type: String,
    /// One of `confirmed | refuted | not_checkable`.
    pub outcome: String,
    pub summary: String,
    pub checked_at: DateTime<Utc>,
    /// Exact `(relation::object)` behaviors verified by this server check
    /// (populated for `tenured_peer_rollout` so benign coverage NEVER widens
    /// to unverified relations or objects in the episode).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verified_behaviors: Vec<String>,
}

/// Canonical `(relation::object)` behavior identifier used to scope server
/// benign check coverage precisely to the exact verified behavior(s).
pub fn format_behavior_scope_token(relation: &str, object: &str) -> String {
    let rel = relation.trim().to_ascii_lowercase();
    let obj = object.trim().to_ascii_lowercase();
    if obj.is_empty() {
        rel
    } else {
        format!("{rel}::{obj}")
    }
}

/// Check whether a relation name contains `needle` as a whole delimiter-separated
/// segment (splitting on `.`, `_`, `-`, `:`), preventing substring false positives
/// such as `"private"` matching `"priv"` or `"diamond"` matching `"iam"`.
fn has_relation_segment(rel: &str, needle: &str) -> bool {
    rel.split(['.', '_', '-', ':']).any(|seg| seg == needle)
}

/// Trim ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) identically to PostgreSQL
/// `btrim(s, E' \t\r\n')` so Rust and PostgreSQL agree on every UTF-8 input (`P1-13`).
#[inline]
fn trim_ascii_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

/// Core privileged/sensitive relation classification operating on already-normalized lowercase
/// `(rel, obj)` components (shared by [`is_privileged_or_sensitive_relation`] and
/// [`is_measurement_rank_privileged`]).
fn is_privileged_or_sensitive_relation_parts(rel: &str, obj: &str) -> bool {
    rel.starts_with("cloud.principal_")
        || rel.starts_with("cloud.privileged_")
        || rel.starts_with("cloud.iam_")
        || rel.starts_with("iam.")
        || matches!(
            rel,
            "auth.user_mfa_method"
                | "user_mfa_method"
                | "auth.user_auth_path"
                | "auth.src_ip_saas_fanout"
                | "auth.user_spn_fanout"
                | "auth.privileged_group_change"
                | "temporal.off_hours_privileged"
                | "file.host_sensitive_or_burst"
                | "registry.host_persistence"
                | "dns.host_rare_query_type"
                | "cloud.denied_ops"
                | "denied_ops"
                | "priv_budget"
                | "privileged_op"
                | "sequence.access_denied_then_priv_success"
                | "access_denied_then_priv_success"
        )
        || (matches!(
            rel,
            "sequence.rare_op_transition" | "rare_op_transition"
        ) && obj
            .rsplit_once("->")
            .is_some_and(|(_, cur)| is_privileged_operation_ascii(cur)))
        || (rel == "network.host_internal_lateral"
            && (obj.starts_with("imds:") || obj.starts_with("lateral_fanout:")))
        || rel.ends_with(".mfa_method")
        || rel.ends_with("_mfa_method")
        || has_relation_segment(rel, "privileged")
        || has_relation_segment(rel, "priv")
        || has_relation_segment(rel, "iam")
        || has_relation_segment(rel, "denied")
}

/// Relations that are privileged or sensitive and MUST NEVER be covered by
/// `deploy_marker`, `tenured_peer_rollout`, or generic `analyst_window` checks.
pub fn is_privileged_or_sensitive_relation(relation: &str) -> bool {
    let r = trim_ascii_ws(relation).to_ascii_lowercase();
    // Strip optional `::object` suffix when checking scoped tokens.
    let (rel, obj) = match r.split_once("::") {
        Some((a, b)) => (trim_ascii_ws(a), trim_ascii_ws(b)),
        None => (r.as_str(), ""),
    };
    is_privileged_or_sensitive_relation_parts(rel, obj)
}

/// Returns `true` if a persisted [`BaselineMeasurementRecord`] carries an
/// explicit `privileged` flag (including privileged custom baseline definitions),
/// consumed privileged novelty budget, matches a privileged classification, or
/// matches a privileged/sensitive relation token.
pub fn is_privileged_or_sensitive_measurement(m: &BaselineMeasurementRecord) -> bool {
    m.privileged
        || m.privileged_budget_30d > 0
        || classify_deviation_relation(&m.relation, &m.subject, &m.object).2
        || is_privileged_or_sensitive_relation(&format_behavior_scope_token(
            &m.relation,
            &m.object,
        ))
}

/// Canonical privileged operation/object tokens recognized directly by Rust
/// [`is_measurement_rank_privileged`] and `baseline_correlator`'s transactional episode merge (`P1-13`).
pub const CANONICAL_PRIVILEGED_OBJECTS: &[&str] = &[
    "audit:tamper",
    "iam:trust_policy_write",
    "iam:policy_write",
    "iam:credential_create",
    "iam:mfa_change",
    "iam:oauth_grant",
    "iam:role_assignment",
    "iam:role_escalation",
    "iam:role_assume",
    "iam:account_admin",
    "secret:read",
    "secrets:read",
    "kms:key_admin",
    "k8s:privileged_workload",
    "compute:exec",
    "network:exposure",
    "scm:protection_change",
];

/// Authoritative deterministic privilege tier for top-64 measurement ranking & eviction,
/// shared directly with `baseline_correlator`'s transactional episode merge (`P1-13`, `NAN-6184`).
///
/// Preserves previously recognized privileged object classifications (e.g. `iam:policy_write`,
/// `audit:tamper`, `secret:read`) and normalizes scoped `relation::object` suffixes and ASCII
/// whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) identically to PostgreSQL `strpos`/`substr` +
/// `btrim(..., E' \t\r\n')` so Rust and PostgreSQL ALWAYS compute the exact same
/// `(rank_priv DESC, surprise DESC, uid ASC)` order!
pub fn is_measurement_rank_privileged(m: &BaselineMeasurementRecord) -> bool {
    if m.privileged || m.privileged_budget_30d > 0 {
        return true;
    }
    let raw_rel = trim_ascii_ws(&m.relation).to_ascii_lowercase();
    let (rel, inline_obj) = match raw_rel.split_once("::") {
        Some((a, b)) => (trim_ascii_ws(a), trim_ascii_ws(b)),
        None => (raw_rel.as_str(), ""),
    };
    let raw_obj = trim_ascii_ws(&m.object).to_ascii_lowercase();
    let obj = if !raw_obj.is_empty() {
        raw_obj.as_str()
    } else {
        inline_obj
    };
    if CANONICAL_PRIVILEGED_OBJECTS.contains(&obj) {
        return true;
    }
    if is_privileged_or_sensitive_relation_parts(rel, obj) {
        return true;
    }
    rel.starts_with("registry.")
        || (rel.starts_with("file.")
            && (obj.starts_with("sensitive:") || obj == "file_mutation_burst"))
}

/// Infer `(family, subject_kind, privileged)` deterministically from a WS-B
/// deviation relation, subject, and object.
///
/// Uses explicit exact/prefix/segment matching (NEVER raw substring checks like
/// `"priv"` / `"iam"` that misclassify `"private"` or `"diamond"`), and NEVER
/// marks routine non-privileged deviations as privileged merely because a
/// subject name contains `"system"`, `"root"`, or `"admin"`.
pub fn classify_deviation_relation(
    relation: &str,
    subject: &str,
    object: &str,
) -> (&'static str, &'static str, bool) {
    let rel = relation.trim().to_ascii_lowercase();
    let obj_tail = object.rsplit(':').next().unwrap_or(object);
    let obj_lower = object.trim().to_ascii_lowercase();
    let obj_priv = is_privileged_operation(None, object)
        || is_privileged_operation(None, obj_tail)
        || matches!(
            obj_lower.as_str(),
            "audit:tamper"
                | "iam:trust_policy_write"
                | "iam:policy_write"
                | "iam:credential_create"
                | "iam:role_escalation"
                | "iam:role_assume"
                | "iam:account_admin"
                | "secrets:read"
                | "secret:read"
                | "kms:key_admin"
                | "k8s:privileged_workload"
        );

    let is_priv_relation_seg =
        has_relation_segment(&rel, "privileged") || has_relation_segment(&rel, "priv");

    if matches!(
        rel.as_str(),
        "sequence.access_denied_then_priv_success" | "access_denied_then_priv_success"
    ) {
        return ("cloud_iam", "principal", true);
    }
    if matches!(
        rel.as_str(),
        "sequence.rare_op_transition" | "rare_op_transition"
    ) {
        let cur_op = object
            .rsplit_once("->")
            .map(|(_, cur)| trim_ascii_ws(cur))
            .unwrap_or(object);
        let cur_priv = obj_priv || is_privileged_operation_ascii(cur_op);
        return ("cloud_iam", "principal", cur_priv);
    }

    if rel.starts_with("cloud.")
        || rel.starts_with("iam.")
        || has_relation_segment(&rel, "cloud")
        || has_relation_segment(&rel, "iam")
        || matches!(rel.as_str(), "principal_op" | "denied_ops" | "priv_budget")
        || rel.ends_with(".denied_ops")
        || rel.ends_with(".priv_budget")
        || rel.ends_with(".principal_op")
    {
        (
            "cloud_iam",
            "principal",
            obj_priv
                || is_priv_relation_seg
                || rel == "cloud.denied_ops"
                || rel == "denied_ops"
                || rel.ends_with(".denied_ops")
                || rel == "cloud.principal_src_ip",
        )
    } else if rel == "temporal.off_hours_privileged"
        || rel.starts_with("auth.")
        || rel.starts_with("identity.")
        || has_relation_segment(&rel, "auth")
        || has_relation_segment(&rel, "login")
        || has_relation_segment(&rel, "logon")
        || has_relation_segment(&rel, "spray")
        || has_relation_segment(&rel, "stuffing")
        || has_relation_segment(&rel, "identity")
        || has_relation_segment(&rel, "mfa")
        || has_relation_segment(&rel, "session")
    {
        let subject_kind = if rel == "auth.src_ip_saas_fanout" || rel == "auth.password_spray" {
            "src_ip"
        } else if rel == "auth.nonstandard_device_name" {
            "host"
        } else if rel == "auth.nonexistent_user_probe" {
            if subject.trim().parse::<std::net::IpAddr>().is_ok() {
                "src_ip"
            } else {
                "host"
            }
        } else {
            "user"
        };
        let mfa_priv = rel == "auth.user_mfa_method"
            || rel == "user_mfa_method"
            || rel.ends_with("_mfa_method");
        let auth_path_priv = rel == "auth.user_auth_path"
            && (obj_lower.contains("local_password")
                || obj_lower.contains("direct_basic")
                || obj_lower.contains("bypass_sso")
                || obj_lower.contains("no_mfa"));
        let high_sig_auth = matches!(
            rel.as_str(),
            "auth.src_ip_saas_fanout"
                | "auth.user_spn_fanout"
                | "auth.privileged_group_change"
                | "temporal.off_hours_privileged"
        ) || is_priv_relation_seg;
        (
            "identity",
            subject_kind,
            obj_priv || mfa_priv || auth_path_priv || high_sig_auth,
        )
    } else if rel.starts_with("registry.") {
        ("registry", "host", true)
    } else if rel.starts_with("file.") {
        let file_priv =
            obj_lower.starts_with("sensitive:") || obj_lower == "file_mutation_burst";
        ("file", "host", obj_priv || file_priv)
    } else if rel.starts_with("network.") || rel.starts_with("dns.") {
        let net_priv = (rel == "network.host_internal_lateral"
            && (obj_lower.starts_with("imds:") || obj_lower.starts_with("lateral_fanout:")))
            || (rel == "dns.host_rare_query_type"
                && matches!(obj_lower.as_str(), "null" | "axfr" | "ixfr"));
        ("network", "host", obj_priv || net_priv)
    } else if rel == "process.cadence_automation_burst"
        || rel == "sequence.transition_rare"
        || rel.starts_with("sequence.")
        || rel.starts_with("process.")
        || rel.starts_with("proc.")
        || has_relation_segment(&rel, "proc")
        || has_relation_segment(&rel, "process")
        || has_relation_segment(&rel, "cmdline")
        || rel.contains("parent_child")
        || has_relation_segment(&rel, "exec")
    {
        ("process", "host", obj_priv)
    } else if rel.starts_with("web.")
        || rel.starts_with("http.")
        || rel.starts_with("api.")
        || has_relation_segment(&rel, "route")
        || has_relation_segment(&rel, "http")
        || has_relation_segment(&rel, "web")
        || has_relation_segment(&rel, "api")
        || has_relation_segment(&rel, "url")
        || has_relation_segment(&rel, "waf")
        || has_relation_segment(&rel, "bot")
        || has_relation_segment(&rel, "idor")
        || has_relation_segment(&rel, "enum")
    {
        let kind = if has_relation_segment(&rel, "principal") {
            "principal"
        } else if has_relation_segment(&rel, "client") {
            "client_cluster"
        } else {
            "route"
        };
        ("web_api", kind, obj_priv)
    } else if rel == "temporal.source_absence" {
        ("network", "source", false)
    } else if has_relation_segment(&rel, "dns")
        || has_relation_segment(&rel, "beacon")
        || has_relation_segment(&rel, "net")
        || has_relation_segment(&rel, "network")
    {
        let net_priv = (rel == "network.host_internal_lateral"
            && (obj_lower.starts_with("imds:") || obj_lower.starts_with("lateral_fanout:")))
            || (rel == "dns.host_rare_query_type"
                && matches!(obj_lower.as_str(), "null" | "axfr" | "ixfr"));
        ("network", "host", obj_priv || net_priv)
    } else {
        ("behavior", "entity", obj_priv)
    }
}

/// Normalize coverage string into the frontend vocabulary
/// (`none | thin | warming | established`).
pub fn normalize_coverage_label(raw: &str, active_days: u32) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" | "no_history" => "none",
        "thin" => "thin",
        "warming" => "warming",
        "established" | "sufficient" => "established",
        "ready" => {
            if active_days >= 14 {
                "established"
            } else if active_days >= 3 {
                "warming"
            } else if active_days >= 1 {
                "thin"
            } else {
                "none"
            }
        }
        _ => {
            if active_days == 0 {
                "none"
            } else if active_days < 3 {
                "thin"
            } else if active_days < 14 {
                "warming"
            } else {
                "established"
            }
        }
    }
}

fn json_nested_or_flat<'a>(row: &'a serde_json::Value, dotted: &str) -> Option<&'a serde_json::Value> {
    if let Some(v) = row.get(dotted) {
        if !v.is_null() {
            return Some(v);
        }
    }
    let mut cur = row;
    for part in dotted.split('.') {
        cur = cur.get(part)?;
    }
    (!cur.is_null()).then_some(cur)
}

fn json_str(row: &serde_json::Value, dotted: &str) -> Option<String> {
    json_nested_or_flat(row, dotted)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn json_f64(row: &serde_json::Value, dotted: &str) -> f64 {
    json_nested_or_flat(row, dotted)
        .and_then(|v| v.as_f64().or_else(|| v.as_i64().map(|i| i as f64)))
        .filter(|v| v.is_finite())
        .unwrap_or(0.0)
}

fn json_u32(row: &serde_json::Value, dotted: &str) -> u32 {
    json_nested_or_flat(row, dotted)
        .and_then(|v| v.as_u64().or_else(|| v.as_i64().and_then(|i| u64::try_from(i).ok())))
        .and_then(|u| u32::try_from(u).ok())
        .unwrap_or(0)
}

fn json_bool(row: &serde_json::Value, dotted: &str) -> bool {
    json_nested_or_flat(row, dotted)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

fn parse_row_timestamp(row: &serde_json::Value) -> DateTime<Utc> {
    if let Some(v) = json_nested_or_flat(row, "time").or_else(|| json_nested_or_flat(row, "timestamp")) {
        if let Some(ms) = v.as_i64() {
            // Epoch millis vs seconds heuristic
            if ms.abs() > 10_000_000_000 {
                if let Some(dt) = Utc.timestamp_millis_opt(ms).single() {
                    return dt;
                }
            } else if let Some(dt) = Utc.timestamp_opt(ms, 0).single() {
                return dt;
            }
        }
        if let Some(s) = v.as_str() {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
                return dt.with_timezone(&Utc);
            }
        }
    }
    Utc::now()
}

impl DeviationInput {
    /// Parse a single `dataset="deviations"` (`class_uid = 2099`) row returned
    /// by `SearchService` (handling both nested JSON and flattened dotted keys).
    pub fn from_search_row(row: &serde_json::Value, default_tenant: &str) -> Option<Self> {
        let relation = json_str(row, "deviation.relation")?;
        let subject = json_str(row, "deviation.subject")?;
        let object = json_str(row, "deviation.object").unwrap_or_default();

        // P0-2: Validate raw source identifiers BEFORE trimming using the shared strict
        // canonicalizer so leading/trailing control chars, commas, or >100-byte raw values
        // never silently normalize into a different source identity (malformed non-empty
        // values fail closed to `UNRESOLVED_SOURCE_SENTINEL` for restricted viewers!).
        let resolve_raw_source = |dotted: &str, skip_meta: bool| -> Option<Result<String, ()>> {
            let raw = json_nested_or_flat(row, dotted).and_then(|v| v.as_str())?;
            if raw.trim().is_empty() {
                return None;
            }
            if skip_meta {
                let low = raw.trim().to_ascii_lowercase();
                if low == "unknown" || low == "deviations" || low == "behavior_deviations" {
                    return None;
                }
            }
            match super::ocsf_outcome::canonicalize_strict_source_name(raw) {
                Some(canon) => Some(Ok(canon)),
                None => Some(Err(())),
            }
        };
        let origin_source_type = match resolve_raw_source("source_type", true)
            .or_else(|| resolve_raw_source("metadata.log_source", true))
            .or_else(|| resolve_raw_source("deviation.origin_source_type", false))
        {
            Some(Ok(canon)) => canon,
            Some(Err(())) => nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL.to_string(),
            None => "unknown".to_string(),
        };

        let active_days = json_u32(row, "deviation.active_days");
        let coverage_raw = json_str(row, "deviation.coverage").unwrap_or_default();
        let coverage = normalize_coverage_label(&coverage_raw, active_days).to_string();
        let baseline_version = {
            let v = json_u32(row, "deviation.baseline_version");
            if v == 0 {
                BEHAVIOR_BASELINE_VERSION
            } else {
                v
            }
        };

        let event_time = parse_row_timestamp(row);
        let deviation_uid = json_str(row, "metadata.uid")
            .or_else(|| json_str(row, "id"))
            .unwrap_or_else(|| {
                let mut h = Sha256::new();
                h.update(relation.as_bytes());
                h.update(b"|");
                h.update(subject.as_bytes());
                h.update(b"|");
                h.update(object.as_bytes());
                h.update(b"|");
                h.update(event_time.timestamp_millis().to_be_bytes());
                hex::encode(&h.finalize()[..16])
            });

        let exemplar_event_uids: Vec<String> = json_nested_or_flat(row, "deviation.exemplar_event_uids")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))
                    .take(MAX_EXEMPLARS_PER_EPISODE)
                    .collect()
            })
            .unwrap_or_default();

        let (inferred_family, subject_kind, inferred_privileged) =
            classify_deviation_relation(&relation, &subject, &object);
        let family = json_str(row, "deviation.family")
            .map(|f| f.to_ascii_lowercase())
            .unwrap_or_else(|| inferred_family.to_string());
        let explicit_privileged = json_nested_or_flat(row, "deviation.privileged")
            .and_then(|v| v.as_bool());
        let privileged_budget_30d = json_u32(row, "deviation.privileged_budget_30d");
        let privileged = match explicit_privileged {
            Some(p) => p,
            None => inferred_privileged || privileged_budget_30d > 0,
        };

        let tenant_id = json_str(row, "deviation.tenant_id")
            .or_else(|| json_str(row, "_tenant_id"))
            .or_else(|| json_str(row, "metadata.tenant_uid"))
            .or_else(|| json_str(row, "tenant_id"))
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_else(|| default_tenant.trim().to_ascii_lowercase());

        let mut link_keys = Vec::new();
        // Domain-wide HLL rollups (`network.domain_subdomain_cardinality`) carry only an arbitrary
        // sample host from across the fleet — never attach that bystander host/IP as a cross-subject
        // merge anchor or unrelated workstation process deviations will contaminate the domain episode.
        if relation != "network.domain_subdomain_cardinality" {
            let mut has_src_ip = false;
            let mut has_host = false;
            if let Some(ip) = json_str(row, "src_endpoint.ip") {
                link_keys.push(("src_ip".to_string(), ip));
                has_src_ip = true;
            }
            if let Some(host) = json_str(row, "device.hostname") {
                link_keys.push(("host".to_string(), host));
                has_host = true;
            }
            // Cross-family IP-keyed auth probes (`auth.src_ip_saas_fanout`, `auth.password_spray`,
            // `auth.nonexistent_user_probe`) carry the attacker IP as `subject` — mirror into
            // `src_ip` link key when absent so they stitch cleanly to upstream `web_api` deviations.
            if !has_src_ip
                && matches!(
                    relation.as_str(),
                    "auth.src_ip_saas_fanout"
                        | "auth.password_spray"
                        | "auth.nonexistent_user_probe"
                )
                && subject.trim().parse::<std::net::IpAddr>().is_ok()
            {
                link_keys.push(("src_ip".to_string(), subject.trim().to_ascii_lowercase()));
            }
            // Non-standard device name deviations encode `shape:<shape>|host:<raw_host>` in object;
            // ensure `host` link key is attached even if `device.hostname` was omitted on the row.
            if !has_host && relation == "auth.nonstandard_device_name" {
                if let Some((_, raw_h)) = object.split_once("|host:") {
                    let h = raw_h.trim();
                    if !h.is_empty() {
                        link_keys.push(("host".to_string(), h.to_ascii_lowercase()));
                    }
                }
            }
            // External attacker C2 IP in `network.host_destination` or `network.process_destination`
            // stitches hub-safely with stolen-credential `cloud.principal_src_ip` / `cloud.privileged_op`
            // from the same IP.
            let dst_ip_candidate = if relation == "network.host_destination" {
                Some(object.trim())
            } else if relation == "network.process_destination" {
                object.split_once("->").map(|(_, dst)| dst.trim())
            } else {
                None
            };
            if let Some(ip_str) = dst_ip_candidate {
                if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                    let is_public = match ip {
                        std::net::IpAddr::V4(v4) => {
                            let o = v4.octets();
                            !(o[0] == 0
                                || o[0] == 10
                                || (o[0] == 100 && (o[1] & 0xC0) == 64)
                                || o[0] == 127
                                || (o[0] == 169 && o[1] == 254)
                                || (o[0] == 172 && (o[1] & 0xF0) == 16)
                                || (o[0] == 192 && o[1] == 168)
                                || o[0] >= 224)
                        }
                        std::net::IpAddr::V6(v6) => {
                            let segs = v6.segments();
                            !(v6.is_loopback()
                                || v6.is_unspecified()
                                || v6.is_multicast()
                                || (segs[0] & 0xFE00) == 0xFC00
                                || (segs[0] & 0xFFC0) == 0xFE80)
                        }
                    };
                    if is_public {
                        link_keys.push(("src_ip".to_string(), ip.to_string()));
                    }
                }
            }
        }

        let raw_device_hostname = if relation != "network.domain_subdomain_cardinality" {
            json_str(row, "deviation.raw_device_hostname")
                .or_else(|| json_str(row, "device.hostname"))
        } else {
            None
        };
        let cohort_id = json_str(row, "deviation.cohort_id")
            .or_else(|| json_str(row, "deviation.entity_cohort"));

        Some(Self {
            deviation_uid,
            tenant_id,
            relation,
            family,
            subject,
            subject_kind: subject_kind.to_string(),
            object,
            observed: json_f64(row, "deviation.observed"),
            expected: json_f64(row, "deviation.expected"),
            peer_expected: json_f64(row, "deviation.peer_expected"),
            surprise_bits: json_f64(row, "deviation.surprise_bits").clamp(0.0, 40.0),
            active_days,
            coverage,
            baseline_version,
            shadow: json_bool(row, "deviation.shadow"),
            privileged,
            origin_source_type,
            parser_quarantined: json_bool(row, "deviation.parser_quarantined"),
            fast_lane_ewma: json_f64(row, "deviation.fast_lane_ewma"),
            lexical_perplexity_bits: json_f64(row, "deviation.lexical_perplexity_bits"),
            privileged_budget_30d,
            event_time,
            ingest_time: Utc::now(),
            exemplar_event_uids,
            link_keys,
            raw_device_hostname,
            cohort_id,
        })
    }

    pub fn to_measurement_record(&self) -> BaselineMeasurementRecord {
        BaselineMeasurementRecord {
            deviation_uid: self.deviation_uid.clone(),
            relation: self.relation.clone(),
            family: self.family.clone(),
            subject: self.subject.clone(),
            object: self.object.clone(),
            observed: self.observed,
            expected: self.expected,
            peer_expected: self.peer_expected,
            surprise_bits: self.surprise_bits,
            active_days: self.active_days,
            coverage: self.coverage.clone(),
            baseline_version: self.baseline_version,
            shadow: self.shadow,
            privileged: self.privileged,
            origin_source_type: self.origin_source_type.clone(),
            parser_quarantined: self.parser_quarantined,
            fast_lane_ewma: self.fast_lane_ewma,
            lexical_perplexity_bits: self.lexical_perplexity_bits,
            privileged_budget_30d: self.privileged_budget_30d,
            event_time: self.event_time,
            exemplar_event_uids: self.exemplar_event_uids.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct HubKeyState {
    /// `canonical_subject -> (first_seen_epoch_day, last_seen_epoch_day)`
    subjects: BTreeMap<String, (i64, i64)>,
    /// Distinct epoch days this link key was observed within [`HUB_HISTORY_DAYS`].
    seen_days: BTreeSet<i64>,
    /// The key's rank in [`EvictionIndex::order`], once that exists.
    rank: Option<EvictionRank>,
}

impl HubKeyState {
    fn last_seen_day(&self) -> i64 {
        self.seen_days
            .iter()
            .next_back()
            .copied()
            .unwrap_or(i64::MIN)
    }

    fn active_degree(&self, cutoff: i64) -> usize {
        self.subjects
            .values()
            .filter(|&&(_, last)| last >= cutoff)
            .count()
    }

    fn prior_days(&self, cutoff: i64, epoch_day: i64) -> usize {
        self.seen_days
            .iter()
            .filter(|&&d| d >= cutoff && d < epoch_day)
            .count()
    }

    fn is_hub_at(&self, epoch_day: i64, threshold: usize) -> bool {
        let cutoff = epoch_day - HUB_HISTORY_DAYS;
        if self.prior_days(cutoff, epoch_day) < MIN_HUB_PRIOR_DAYS {
            return false;
        }
        let prior_subjects = self
            .subjects
            .values()
            .filter(|&&(first, last)| last >= cutoff && first < epoch_day)
            .count();
        prior_subjects >= threshold
    }
}

/// Rolling multi-day distinct-subject degree tracker for link keys
/// (NAT IPs, CDNs, shared hosts, high-fanout service accounts).
#[derive(Debug, Clone)]
pub struct HubDegreeTracker {
    threshold: usize,
    max_keys: usize,
    entries: BTreeMap<Arc<str>, HubKeyState>,
    /// Built when the tracker first needs room, kept up to date from then on.
    eviction: Option<EvictionIndex>,
}

/// What decides which key makes room, smallest first: established hub, subjects in the window,
/// last day seen, prior days in the window.
type EvictionRank = (bool, usize, i64, usize);

/// Every tracked key in eviction order, so that a flood of new keys does not search all of
/// them for each victim (NAN-6181).
#[derive(Debug, Clone)]
struct EvictionIndex {
    /// The day the ranks are as of.
    ref_day: i64,
    /// Equal ranks go by key.
    order: BTreeSet<(EvictionRank, Arc<str>)>,
    /// How many keys were last seen on each day.
    last_days: BTreeMap<i64, usize>,
}

impl EvictionIndex {
    fn build(
        ref_day: i64,
        threshold: usize,
        entries: &mut BTreeMap<Arc<str>, HubKeyState>,
    ) -> Self {
        let mut index = Self { ref_day, order: BTreeSet::new(), last_days: BTreeMap::new() };
        for (key, state) in entries {
            state.rank = None;
            index.update(key, state, threshold);
        }
        index
    }

    /// Move `key` to the place its state now has.
    fn update(&mut self, key: &Arc<str>, state: &mut HubKeyState, threshold: usize) {
        let cutoff = self.ref_day - HUB_HISTORY_DAYS;
        let rank = (
            state.is_hub_at(self.ref_day, threshold),
            state.active_degree(cutoff),
            state.last_seen_day(),
            state.prior_days(cutoff, self.ref_day),
        );
        if state.rank == Some(rank) {
            return;
        }
        if let Some(old) = state.rank.replace(rank) {
            self.order.remove(&(old, key.clone()));
            self.forget_day(old.2);
        }
        self.order.insert((rank, key.clone()));
        *self.last_days.entry(rank.2).or_default() += 1;
    }

    fn forget_day(&mut self, day: i64) {
        if let Some(count) = self.last_days.get_mut(&day) {
            *count -= 1;
            if *count == 0 {
                self.last_days.remove(&day);
            }
        }
    }
}

impl Default for HubDegreeTracker {
    fn default() -> Self {
        Self::new(DEFAULT_HUB_DEGREE_THRESHOLD)
    }
}

impl HubDegreeTracker {
    pub fn new(threshold: usize) -> Self {
        Self::with_capacity(threshold, MAX_HUB_TRACKER_KEYS)
    }

    /// Construct a [`HubDegreeTracker`] with an explicit capacity ceiling.
    pub fn with_capacity(threshold: usize, max_keys: usize) -> Self {
        Self {
            threshold: threshold.max(2),
            max_keys: max_keys.max(1),
            entries: BTreeMap::new(),
            eviction: None,
        }
    }

    /// Number of tracked link keys currently held in memory.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if no link keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record `(link_key, subject)` on `epoch_day` and prune stale subjects older
    /// than [`HUB_HISTORY_DAYS`].
    pub fn observe(&mut self, link_key: &str, subject: &str, epoch_day: i64) {
        let key = link_key.trim().to_ascii_lowercase();
        let subj = subject.trim().to_ascii_lowercase();
        if key.is_empty() || subj.is_empty() {
            return;
        }
        if !self.entries.contains_key(key.as_str()) {
            if self.entries.len() >= self.max_keys {
                self.make_room(epoch_day);
            }
            self.entries.insert(Arc::from(key.as_str()), HubKeyState::default());
        }
        let Some((key, state)) = self
            .entries
            .range_mut::<str, _>((Bound::Included(key.as_str()), Bound::Included(key.as_str())))
            .next()
        else {
            return;
        };
        let max_day = state
            .seen_days
            .iter()
            .next_back()
            .copied()
            .unwrap_or(epoch_day)
            .max(epoch_day);
        let cutoff = max_day - HUB_HISTORY_DAYS;
        state.subjects.retain(|_, (_, last)| *last >= cutoff);
        state.seen_days.retain(|&d| d >= cutoff);
        state.seen_days.insert(epoch_day);
        // Cap per-key map slightly above threshold so a global CDN IP never grows unbounded.
        if state.subjects.len() <= self.threshold.saturating_mul(2)
            || state.subjects.contains_key(&subj)
        {
            state
                .subjects
                .entry(subj)
                .and_modify(|(first, last)| {
                    if epoch_day < *first {
                        *first = epoch_day;
                    }
                    if epoch_day > *last {
                        *last = epoch_day;
                    }
                })
                .or_insert((epoch_day, epoch_day));
        }
        if let Some(index) = &mut self.eviction {
            index.update(key, state, self.threshold);
        }
    }

    /// Drop the keys that left the rolling window. If the tracker is still full, evict the
    /// lowest-degree / oldest-last-seen non-hub key (NEVER the lexicographically smallest key,
    /// which would allow low-degree flooding to evict established NAT/CDN hubs!).
    fn make_room(&mut self, epoch_day: i64) {
        let newest = match &self.eviction {
            Some(index) => index.last_days.keys().next_back().copied(),
            None => self.entries.values().map(HubKeyState::last_seen_day).max(),
        };
        let ref_day = newest.unwrap_or(epoch_day).max(epoch_day);
        let mut index = match self.eviction.take() {
            Some(index) if index.ref_day == ref_day => index,
            _ => EvictionIndex::build(ref_day, self.threshold, &mut self.entries),
        };
        let cutoff = ref_day - HUB_HISTORY_DAYS;
        // Expired keys come first: they are no hubs, have no subjects in the window and were
        // last seen before every other key.
        while let Some((rank, _)) = index.order.first() {
            if rank.2 >= cutoff && self.entries.len() < self.max_keys {
                break;
            }
            if let Some((rank, key)) = index.order.pop_first() {
                index.forget_day(rank.2);
                self.entries.remove(&key);
            }
        }
        self.eviction = Some(index);
    }

    /// True if `link_key` has been observed across `>= MIN_HUB_PRIOR_DAYS` (3)
    /// **strictly prior** days (`d < epoch_day`) AND `>= threshold` distinct
    /// prior-day subjects within the rolling [`HUB_HISTORY_DAYS`] window — i.e.
    /// an established shared hub (NAT/CDN/service-account) that MUST NOT perform
    /// cross-subject merges. A single-day spray across 16+ targets can NEVER
    /// promote itself into a hub and split its own intrusion!
    pub fn is_hub(&self, link_key: &str, epoch_day: i64) -> bool {
        let key = link_key.trim().to_ascii_lowercase();
        self.entries
            .get(key.as_str())
            .map(|st| st.is_hub_at(epoch_day, self.threshold))
            .unwrap_or(false)
    }

    /// Distinct subject count for `link_key` within the active rolling window.
    pub fn distinct_degree(&self, link_key: &str, epoch_day: i64) -> usize {
        let key = link_key.trim().to_ascii_lowercase();
        let cutoff = epoch_day - HUB_HISTORY_DAYS;
        self.entries
            .get(key.as_str())
            .map(|st| st.active_degree(cutoff))
            .unwrap_or(0)
    }
}

/// Deterministic episode fingerprint over `(tenant_id, primary_subject, sorted_relations, 2h_bucket)`.
pub fn compute_episode_fingerprint(
    tenant_id: &str,
    primary_subject: &str,
    relations: &BTreeSet<String>,
    first_seen: DateTime<Utc>,
) -> String {
    let bucket = first_seen.timestamp().div_euclid(EPISODE_MAX_WINDOW_SECS);
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    hasher.update(primary_subject.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"|");
    for rel in relations {
        hasher.update(rel.trim().to_ascii_lowercase().as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"|");
    hasher.update(bucket.to_be_bytes());
    hex::encode(&hasher.finalize()[..16])
}

/// Deterministic composite priority score for **queue ranking ONLY**.
/// NEVER passed to the LLM triage prompt (rank-blind invariant!).
/// Cold-start (`none`/`thin`) coverage is damped rather than boosted.
pub fn compute_episode_priority_score(
    max_surprise_bits: f64,
    family_count: usize,
    privileged: bool,
    coverage: &str,
    max_fast_lane_ewma: f64,
    max_priv_budget_30d: u32,
    shadow: bool,
) -> f64 {
    let base = if max_surprise_bits.is_finite() {
        max_surprise_bits.clamp(0.0, 40.0)
    } else {
        0.0
    };
    let family_bonus = ((family_count.saturating_sub(1)) as f64) * 3.5;
    let priv_mult = if privileged { 1.35 } else { 1.0 };
    let coverage_factor = match coverage {
        "established" => 1.0,
        "warming" => 0.85,
        "thin" => 0.60,
        _ => 0.45, // Absence of history is NEVER an anomaly bonus.
    };
    let fast_lane_bonus = if max_fast_lane_ewma.is_finite() && max_fast_lane_ewma > 3.0 {
        (max_fast_lane_ewma - 3.0).min(8.0) * 0.75
    } else {
        0.0
    };
    let budget_bonus = (max_priv_budget_30d.min(16) as f64) * 0.4;
    let shadow_factor = if shadow { 0.35 } else { 1.0 };
    let score = (base + family_bonus + fast_lane_bonus + budget_bonus)
        * priv_mult
        * coverage_factor
        * shadow_factor;
    if score.is_finite() {
        (score * 100.0).round() / 100.0
    } else {
        0.0
    }
}

/// Build a concise analyst-readable episode title.
pub fn build_episode_title(
    primary_subject: &str,
    families: &BTreeSet<String>,
    relations: &BTreeSet<String>,
    privileged: bool,
) -> String {
    if relations.iter().any(|r| {
        matches!(
            r.trim().to_ascii_lowercase().as_str(),
            "sequence.access_denied_then_priv_success" | "access_denied_then_priv_success"
        )
    }) {
        return format!(
            "Probe followed by privileged success on {primary_subject} (access_denied_then_priv_success)"
        )
        .chars()
        .take(240)
        .collect();
    }
    if relations.iter().any(|r| {
        matches!(
            r.trim().to_ascii_lowercase().as_str(),
            "sequence.rare_op_transition" | "rare_op_transition"
        )
    }) {
        let prefix = if privileged { "Privileged rare " } else { "Rare " };
        return format!(
            "{prefix}operation transition sequence on {primary_subject} (rare_op_transition)"
        )
        .chars()
        .take(240)
        .collect();
    }
    let family_str = if families.is_empty() {
        "behavior".to_string()
    } else {
        families.iter().cloned().collect::<Vec<_>>().join(" + ")
    };
    let primary_rel = relations
        .iter()
        .next()
        .cloned()
        .unwrap_or_else(|| "deviation".to_string());
    let prefix = if privileged { "Privileged " } else { "" };
    format!(
        "{prefix}{family_str} deviation on {primary_subject} ({primary_rel})"
    )
    .chars()
    .take(240)
    .collect()
}

fn default_noisy_subject_damping() -> f64 {
    1.0
}

/// A single correlated behavioral episode (zero raw event payloads).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CorrelatedEpisode {
    pub id: Uuid,
    pub tenant_id: String,
    pub fingerprint: String,
    pub title: String,
    pub primary_subject: String,
    pub primary_subject_kind: String,
    /// Immutable anchor keys from the opening deviation ONLY (non-transitive!).
    pub anchor_keys: BTreeSet<AnchorKey>,
    pub families: BTreeSet<String>,
    pub relations: BTreeSet<String>,
    pub origin_source_types: BTreeSet<String>,
    pub exemplar_event_uids: Vec<String>,
    pub seen_deviation_uids: BTreeSet<String>,
    pub measurements: Vec<BaselineMeasurementRecord>,
    /// Deviation UIDs among `measurements` that carried `privileged = true`
    /// (tracked out-of-band so `BaselineMeasurementRecord` wire schema stays unchanged).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub privileged_measurement_uids: BTreeSet<String>,
    pub deviation_count: i32,
    pub max_surprise_bits: f64,
    pub max_fast_lane_ewma: f64,
    pub max_priv_budget_30d: u32,
    pub priority_score: f64,
    pub coverage: String,
    pub active_days: i32,
    pub shadow: bool,
    pub privileged: bool,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Most recent ingest/correlation activity timestamp (epoch ms) when a deviation
    /// opened or merged into this episode. Used for in-memory retention/pruning so
    /// late-arriving historical deviations (`event_time < now - 2.5h`, ingested now)
    /// are NOT immediately pruned and re-formed on every overlap tick.
    #[serde(default)]
    pub last_touched_ms: i64,
    pub baseline_version: i32,
    /// Distinct raw pre-folded device hostnames seen on folded deviations (capped at 8).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub raw_hostnames: BTreeSet<String>,
    /// True when the episode's primary subject is a Tier-0 crown-jewel asset.
    #[serde(default)]
    pub tier0_asset: bool,
    /// Behavioral peer cohort identifier (derived shape or explicit tag override).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity_cohort: Option<String>,
    /// Weak corroborating low-severity detection signals (`class_uid = 2004`, `severity_id <= 3`),
    /// capped at 16 and kept strictly separate from `measurements`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fused_signals: Vec<FusedRuleSignal>,
    /// Queue-ranking damping multiplier (`0.5..=1.0`, default `1.0`) for noisy non-privileged,
    /// non-Tier-0 subjects. Adjusts `priority_score` for queue ordering ONLY — NEVER exposed
    /// in rank-blind `BaselineEvidencePacket`.
    #[serde(default = "default_noisy_subject_damping")]
    pub noisy_subject_damping: f64,
    /// Glass-box multi-source correlation evidence (`Okta -> M365 -> AWS`, etc.) populated
    /// automatically whenever `>= 2` distinct non-empty sources correlate within the episode window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_source_evidence: Option<CrossSourceEvidence>,
    /// True once `EpisodeCorrelator` (or a persisted `PersistedCrossSourceDecision`) has
    /// authoritatively evaluated cross-source evidence for this episode, so rehydration preserves
    /// explicit `None` (routine-suppressed) decisions without resurrecting them (`P1-13`).
    #[serde(default)]
    pub cross_source_evaluated: bool,
    /// Last authoritative PostgreSQL `baseline_episodes.revision` observed by this writer
    /// (populated on rehydration or confirmed uncontested persist), used for CAS-protected
    /// `cross_source_evidence_json` stamping even at the 64-measurement cap (`P1-13`).
    #[serde(default, skip_serializing)]
    pub persisted_revision: Option<i64>,
}

/// Convert episode measurements into chronological [`CrossSourceStep`] inputs.
pub fn measurements_to_cross_source_steps(
    measurements: &[BaselineMeasurementRecord],
) -> Vec<CrossSourceStep> {
    measurements
        .iter()
        .map(|m| CrossSourceStep {
            source_type: m.origin_source_type.clone(),
            plane: classify_security_plane(&m.origin_source_type, &m.family, &m.relation)
                .to_string(),
            relation: m.relation.clone(),
            object: m.object.clone(),
            event_time: m.event_time,
            deviation_uid: Some(m.deviation_uid.clone()),
            delta_from_prev_secs: 0,
            surprise_bits: m.surprise_bits,
            privileged: m.privileged,
        })
        .collect()
}

/// Build warm-up-gated glass-box [`CrossSourceEvidence`] directly from persisted episode
/// measurements (used by API responses after RBAC `denied_sources` redaction and by standalone
/// episode recomputation).
pub fn build_cross_source_evidence_from_measurements(
    measurements: &[BaselineMeasurementRecord],
    active_days: u32,
) -> Option<CrossSourceEvidence> {
    let steps = measurements_to_cross_source_steps(measurements);
    build_cross_source_evidence_with_warmup(
        &steps,
        EPISODE_MAX_WINDOW_SECS,
        active_days,
        CROSS_SOURCE_MIN_WARMUP_DAYS,
    )
}

impl CorrelatedEpisode {
    fn insert_raw_hostname(raw_hostnames: &mut BTreeSet<String>, raw: Option<&str>) {
        if raw_hostnames.len() >= MAX_RAW_HOSTNAMES_PER_EPISODE {
            return;
        }
        if let Some(h) = raw.map(str::trim).filter(|s| !s.is_empty()) {
            if !raw_hostnames
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(h))
            {
                raw_hostnames.insert(h.to_string());
            }
        }
    }

    /// Append a fused low-severity rule signal (deduplicated by `rule_id`, capped at 16).
    /// Kept separate from `measurements` so behavior scope tokens are never polluted.
    pub fn push_fused_signal(&mut self, sig: FusedRuleSignal) -> bool {
        if self.fused_signals.len() >= MAX_FUSED_SIGNALS_PER_EPISODE {
            return false;
        }
        let key = if !sig.rule_id.trim().is_empty() {
            sig.rule_id.trim().to_ascii_lowercase()
        } else {
            sig.rule_name.trim().to_ascii_lowercase()
        };
        if key.is_empty() {
            return false;
        }
        let already_present = self.fused_signals.iter().any(|existing| {
            let ex_key = if !existing.rule_id.trim().is_empty() {
                existing.rule_id.trim().to_ascii_lowercase()
            } else {
                existing.rule_name.trim().to_ascii_lowercase()
            };
            ex_key == key
        });
        if already_present {
            return false;
        }
        self.fused_signals.push(sig);
        true
    }

    /// Apply queue-ranking noisy-subject damping (clamped to `0.5..=1.0`) and recompute
    /// `priority_score` for queue ordering ONLY (NEVER exposed in `BaselineEvidencePacket`).
    pub fn apply_noisy_subject_damping(&mut self, damping: f64) {
        let clamped = if damping.is_finite() {
            damping.clamp(0.5, 1.0)
        } else {
            1.0
        };
        self.noisy_subject_damping = clamped;
        let base = compute_episode_priority_score(
            self.max_surprise_bits,
            self.families.len(),
            self.privileged,
            &self.coverage,
            self.max_fast_lane_ewma,
            self.max_priv_budget_30d,
            self.shadow,
        );
        self.priority_score = ((base * clamped) * 100.0).round() / 100.0;
    }

    /// Effective last-touched epoch ms for in-memory pruning/eviction (falls back to
    /// `last_seen` only for legacy deserialized instances where `last_touched_ms == 0`).
    pub fn effective_last_touched_ms(&self) -> i64 {
        if self.last_touched_ms > 0 {
            self.last_touched_ms
        } else {
            self.last_seen.timestamp_millis()
        }
    }

    fn open_from(
        dev: &DeviationInput,
        non_hub_anchors: BTreeSet<AnchorKey>,
        touched_ms: i64,
    ) -> Self {
        let mut families = BTreeSet::new();
        families.insert(dev.family.clone());
        let mut relations = BTreeSet::new();
        relations.insert(dev.relation.clone());
        let mut origin_source_types = BTreeSet::new();
        origin_source_types.insert(dev.origin_source_type.clone());
        let mut seen_deviation_uids = BTreeSet::new();
        seen_deviation_uids.insert(dev.deviation_uid.clone());
        let mut privileged_measurement_uids = BTreeSet::new();
        if dev.privileged {
            privileged_measurement_uids.insert(dev.deviation_uid.clone());
        }
        let mut raw_hostnames = BTreeSet::new();
        Self::insert_raw_hostname(&mut raw_hostnames, dev.raw_device_hostname.as_deref());
        let entity_cohort = dev
            .cohort_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut exemplar_event_uids = Vec::new();
        for uid in &dev.exemplar_event_uids {
            if exemplar_event_uids.len() >= MAX_EXEMPLARS_PER_EPISODE {
                break;
            }
            let trimmed = uid.trim();
            if !trimmed.is_empty() && !exemplar_event_uids.iter().any(|u| u == trimmed) {
                exemplar_event_uids.push(trimmed.to_string());
            }
        }

        let fingerprint = compute_episode_fingerprint(
            &dev.tenant_id,
            &dev.subject,
            &relations,
            dev.event_time,
        );
        let priority_score = compute_episode_priority_score(
            dev.surprise_bits,
            families.len(),
            dev.privileged,
            &dev.coverage,
            dev.fast_lane_ewma,
            dev.privileged_budget_30d,
            dev.shadow,
        );
        let title = build_episode_title(&dev.subject, &families, &relations, dev.privileged);

        Self {
            id: Uuid::now_v7(),
            tenant_id: dev.tenant_id.clone(),
            fingerprint,
            title,
            primary_subject: dev.subject.clone(),
            primary_subject_kind: dev.subject_kind.clone(),
            anchor_keys: non_hub_anchors,
            families,
            relations,
            origin_source_types,
            exemplar_event_uids,
            seen_deviation_uids,
            measurements: vec![dev.to_measurement_record()],
            privileged_measurement_uids,
            deviation_count: 1,
            max_surprise_bits: dev.surprise_bits,
            max_fast_lane_ewma: dev.fast_lane_ewma,
            max_priv_budget_30d: dev.privileged_budget_30d,
            priority_score,
            coverage: dev.coverage.clone(),
            active_days: i32::try_from(dev.active_days).unwrap_or(i32::MAX),
            shadow: dev.shadow,
            privileged: dev.privileged,
            first_seen: dev.event_time,
            last_seen: dev.event_time,
            last_touched_ms: touched_ms,
            baseline_version: i32::try_from(dev.baseline_version).unwrap_or(1),
            raw_hostnames,
            tier0_asset: false,
            entity_cohort,
            fused_signals: Vec::new(),
            noisy_subject_damping: 1.0,
            cross_source_evidence: None,
            cross_source_evaluated: false,
            persisted_revision: None,
        }
    }

    /// Merge a deviation into this episode. `ranks` must belong to this episode.
    ///
    /// Leaves `cross_source_evidence` stale: callers must follow a `true` result with
    /// [`EpisodeCorrelator::record_and_evaluate_cross_source`], which rebuilds it.
    fn absorb(&mut self, dev: &DeviationInput, touched_ms: i64, ranks: &mut RankFlags) -> bool {
        if !self.seen_deviation_uids.insert(dev.deviation_uid.clone()) {
            return false;
        }
        self.families.insert(dev.family.clone());
        self.relations.insert(dev.relation.clone());
        self.origin_source_types.insert(dev.origin_source_type.clone());
        Self::insert_raw_hostname(&mut self.raw_hostnames, dev.raw_device_hostname.as_deref());
        if self.entity_cohort.is_none() {
            self.entity_cohort = dev
                .cohort_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        let outcome = Self::insert_strongest_measurement(
            &mut self.measurements,
            &mut self.privileged_measurement_uids,
            dev.to_measurement_record(),
            ranks,
        );
        if let Some(evicted) = outcome.evicted {
            let surviving_uids = self.positive_provenance_uid_set(&[]);
            self.exemplar_event_uids.retain(|u| {
                let trimmed = u.trim();
                !evicted
                    .exemplar_event_uids
                    .iter()
                    .any(|eu| eu.trim() == trimmed)
                    || surviving_uids.contains(trimmed)
            });
        }
        if outcome.admitted {
            for uid in &dev.exemplar_event_uids {
                if self.exemplar_event_uids.len() >= MAX_EXEMPLARS_PER_EPISODE {
                    break;
                }
                let trimmed = uid.trim();
                if !trimmed.is_empty() && !self.exemplar_event_uids.iter().any(|u| u == trimmed) {
                    self.exemplar_event_uids.push(trimmed.to_string());
                }
            }
            self.deviation_count = self.deviation_count.saturating_add(1);
        }
        if dev.surprise_bits > self.max_surprise_bits {
            self.max_surprise_bits = dev.surprise_bits;
        }
        if dev.fast_lane_ewma > self.max_fast_lane_ewma {
            self.max_fast_lane_ewma = dev.fast_lane_ewma;
        }
        if dev.privileged_budget_30d > self.max_priv_budget_30d {
            self.max_priv_budget_30d = dev.privileged_budget_30d;
        }
        if dev.event_time < self.first_seen {
            self.first_seen = dev.event_time;
        }
        if dev.event_time > self.last_seen {
            self.last_seen = dev.event_time;
        }
        if touched_ms > self.last_touched_ms {
            self.last_touched_ms = touched_ms;
        }
        // Any non-shadow deviation promotes the episode out of shadow-only.
        self.shadow = self.shadow && dev.shadow;
        self.privileged = self.privileged || dev.privileged;
        let dev_days = i32::try_from(dev.active_days).unwrap_or(i32::MAX);
        if dev_days > self.active_days {
            self.active_days = dev_days;
            self.coverage = dev.coverage.clone();
        }
        // Notice: `self.anchor_keys` and `self.fingerprint` are NEVER mutated here:
        // - `anchor_keys` stay immutable (non-transitive correlation invariant).
        // - `fingerprint` stays immutable across absorbs so Postgres `ON CONFLICT
        //   (tenant_id, fingerprint)` updates the exact same episode row without
        //   primary-key collisions on `id` or duplicate episodes on leader restart.
        let damping = if self.noisy_subject_damping.is_finite() {
            self.noisy_subject_damping.clamp(0.5, 1.0)
        } else {
            1.0
        };
        self.noisy_subject_damping = damping;
        let base_score = compute_episode_priority_score(
            self.max_surprise_bits,
            self.families.len(),
            self.privileged,
            &self.coverage,
            self.max_fast_lane_ewma,
            self.max_priv_budget_30d,
            self.shadow,
        );
        self.priority_score = ((base_score * damping) * 100.0).round() / 100.0;
        self.title = build_episode_title(
            &self.primary_subject,
            &self.families,
            &self.relations,
            self.privileged,
        );
        true
    }

    fn positive_provenance_uid_set(&self, extra_authorized_uids: &[String]) -> BTreeSet<String> {
        let mut authorized = BTreeSet::new();
        for m in &self.measurements {
            for uid in &m.exemplar_event_uids {
                let trimmed = uid.trim();
                if !trimmed.is_empty() {
                    authorized.insert(trimmed.to_string());
                }
            }
        }
        for sig in &self.fused_signals {
            if let Some(uid) = sig.event_uid.as_deref() {
                let trimmed = uid.trim();
                if !trimmed.is_empty() {
                    authorized.insert(trimmed.to_string());
                }
            }
        }
        for uid in extra_authorized_uids {
            let trimmed = uid.trim();
            if !trimmed.is_empty() {
                authorized.insert(trimmed.to_string());
            }
        }
        authorized
    }

    /// Reconcile `exemplar_event_uids` against ONLY positive authoritative provenance:
    /// surviving `self.measurements`, surviving `self.fused_signals`, and any caller-supplied
    /// `extra_authorized_uids` (such as front-door `trigger_event_uids`), preserving arrival
    /// order and capping at [`MAX_EXEMPLARS_PER_EPISODE`] (32).
    pub fn reconciled_exemplar_event_uids(&self, extra_authorized_uids: &[String]) -> Vec<String> {
        let authorized = self.positive_provenance_uid_set(extra_authorized_uids);
        let mut out =
            Vec::with_capacity(self.exemplar_event_uids.len().min(MAX_EXEMPLARS_PER_EPISODE));
        let mut seen = BTreeSet::new();
        for uid in &self.exemplar_event_uids {
            if out.len() >= MAX_EXEMPLARS_PER_EPISODE {
                break;
            }
            let trimmed = uid.trim();
            if !trimmed.is_empty()
                && authorized.contains(trimmed)
                && seen.insert(trimmed.to_string())
            {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    /// Canonical deterministic top-64 measurement ranking order matching `baseline_correlator`'s
    /// transactional merge (`(m_priv DESC, m_surprise DESC, m_uid C-ASC)`):
    /// `Ordering::Less` = higher rank (retained first); `Ordering::Greater` = lower rank (evicted first).
    pub fn measurement_rank_cmp(
        a: &BaselineMeasurementRecord,
        b: &BaselineMeasurementRecord,
    ) -> std::cmp::Ordering {
        Self::measurement_rank_cmp_with(
            a,
            is_measurement_rank_privileged(a),
            b,
            is_measurement_rank_privileged(b),
        )
    }

    /// [`Self::measurement_rank_cmp`] with both privilege flags already known.
    fn measurement_rank_cmp_with(
        a: &BaselineMeasurementRecord,
        a_privileged: bool,
        b: &BaselineMeasurementRecord,
        b_privileged: bool,
    ) -> std::cmp::Ordering {
        b_privileged
            .cmp(&a_privileged)
            .then_with(|| b.surprise_bits.total_cmp(&a.surprise_bits))
            .then_with(|| a.deviation_uid.cmp(&b.deviation_uid))
    }

    /// Sort `measurements` into canonical strongest-first order, truncate strictly from the tail
    /// above [`MAX_MEASUREMENTS_PER_EPISODE`] (64), and synchronize `privileged_uids` (`P1-13`).
    pub fn sort_and_truncate_measurements(
        measurements: &mut Vec<BaselineMeasurementRecord>,
        privileged_uids: &mut BTreeSet<String>,
    ) {
        measurements.sort_by(Self::measurement_rank_cmp);
        if measurements.len() > MAX_MEASUREMENTS_PER_EPISODE {
            measurements.truncate(MAX_MEASUREMENTS_PER_EPISODE);
        }
        privileged_uids.clear();
        for m in measurements.iter() {
            if is_measurement_rank_privileged(m) {
                privileged_uids.insert(m.deviation_uid.clone());
            }
        }
    }

    /// Keep the top [`MAX_MEASUREMENTS_PER_EPISODE`] (64) strongest measurements ordered by
    /// `(rank_privileged DESC, surprise_bits DESC, deviation_uid ASC)`, evicting strictly from
    /// the tail so Rust and PostgreSQL agree 100% on ties and sensitive relations (`P1-13`),
    /// and returning exact admission/eviction provenance for exemplar & count reconciliation.
    ///
    /// `ranks` remembers each stored measurement's privilege flag, so only the incoming record
    /// is classified and the list is searched rather than re-sorted (NAN-6181).
    fn insert_strongest_measurement(
        measurements: &mut Vec<BaselineMeasurementRecord>,
        privileged_uids: &mut BTreeSet<String>,
        rec: BaselineMeasurementRecord,
        ranks: &mut RankFlags,
    ) -> MeasurementInsertOutcome {
        let flags = ranks.sorted_flags(measurements, privileged_uids);
        let rec_privileged = is_measurement_rank_privileged(&rec);
        // Insert after equal ranks, as the stable sort of an appended record did.
        let (mut lo, mut hi) = (0, measurements.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let order =
                Self::measurement_rank_cmp_with(&measurements[mid], flags[mid], &rec, rec_privileged);
            if order == std::cmp::Ordering::Greater {
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
        if lo == measurements.len() && lo >= MAX_MEASUREMENTS_PER_EPISODE {
            return MeasurementInsertOutcome {
                admitted: false,
                evicted: None,
            };
        }
        if rec_privileged {
            privileged_uids.insert(rec.deviation_uid.clone());
        }
        measurements.insert(lo, rec);
        flags.insert(lo, rec_privileged);
        if measurements.len() <= MAX_MEASUREMENTS_PER_EPISODE {
            return MeasurementInsertOutcome {
                admitted: true,
                evicted: None,
            };
        }
        let evicted = measurements.pop();
        let evicted_privileged = flags.pop().unwrap_or(false);
        if let Some(ev) = evicted.as_ref().filter(|_| evicted_privileged) {
            // A rehydrated episode can hold two measurements with one uid; keep it while either
            // privileged one survives.
            let still_held = measurements
                .iter()
                .zip(flags.iter())
                .any(|(m, privileged)| *privileged && m.deviation_uid == ev.deviation_uid);
            if !still_held {
                privileged_uids.remove(&ev.deviation_uid);
            }
        }
        // The incoming record replaced an older measurement with the same uid: nothing new.
        if evicted.as_ref().is_some_and(|ev| ev.deviation_uid == measurements[lo].deviation_uid) {
            return MeasurementInsertOutcome {
                admitted: false,
                evicted: None,
            };
        }
        MeasurementInsertOutcome {
            admitted: true,
            evicted,
        }
    }

    fn within_window(&self, ts: DateTime<Utc>) -> bool {
        let idle_ok = if ts >= self.last_seen {
            (ts - self.last_seen).num_seconds() <= EPISODE_IDLE_WINDOW_SECS
        } else {
            (self.first_seen - ts).num_seconds() <= EPISODE_IDLE_WINDOW_SECS
        };
        let min_ts = self.first_seen.min(ts);
        let max_ts = self.last_seen.max(ts);
        let max_ok = (max_ts - min_ts).num_seconds() <= EPISODE_MAX_WINDOW_SECS;
        idle_ok && max_ok
    }
}

/// Cached [`is_measurement_rank_privileged`] result for each entry of one episode's
/// `measurements`, held beside the episode so the wire and database types stay unchanged.
/// `None` means unknown: the next insert classifies and sorts the list once.
#[derive(Debug, Clone, Default)]
struct RankFlags(Option<Vec<bool>>);

impl RankFlags {
    /// Flags for `measurements`, which this leaves in rank order with `privileged_uids` in sync.
    fn sorted_flags(
        &mut self,
        measurements: &mut Vec<BaselineMeasurementRecord>,
        privileged_uids: &mut BTreeSet<String>,
    ) -> &mut Vec<bool> {
        self.0.get_or_insert_with(|| {
            let mut ranked: Vec<(bool, BaselineMeasurementRecord)> = std::mem::take(measurements)
                .into_iter()
                .map(|m| (is_measurement_rank_privileged(&m), m))
                .collect();
            ranked.sort_by(|(ap, a), (bp, b)| {
                CorrelatedEpisode::measurement_rank_cmp_with(a, *ap, b, *bp)
            });
            privileged_uids.clear();
            let mut flags = Vec::with_capacity(ranked.len() + 1);
            for (privileged, m) in ranked {
                if privileged {
                    privileged_uids.insert(m.deviation_uid.clone());
                }
                flags.push(privileged);
                measurements.push(m);
            }
            flags
        })
    }
}

struct MeasurementInsertOutcome {
    admitted: bool,
    evicted: Option<BaselineMeasurementRecord>,
}

/// Outcome of feeding a deviation into [`EpisodeCorrelator`].
/// Carries the stable [`CorrelatedEpisode::id`] (`Uuid`) rather than a transient
/// `Vec` index so `swap_remove` eviction can never invalidate caller references.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CorrelateOutcome {
    /// Opened a brand-new episode with stable `id`.
    Opened(Uuid),
    /// Merged into an existing episode with stable `id`.
    Merged(Uuid),
    /// Duplicate `deviation_uid` already absorbed into episode `id`.
    Duplicate(Uuid),
}

impl CorrelateOutcome {
    pub fn episode_id(self) -> Uuid {
        match self {
            Self::Opened(id) | Self::Merged(id) | Self::Duplicate(id) => id,
        }
    }
}

/// Bounded non-transitive, hub-safe episode correlator.
#[derive(Debug, Clone)]
pub struct EpisodeCorrelator {
    /// Matching picks the first episode in this order. Change it only through
    /// `push_episode`, `remove_episode_at`, `replace_episode_at` and `prune_expired`.
    episodes: Vec<CorrelatedEpisode>,
    /// `rank_flags[i]` belongs to `episodes[i]`.
    rank_flags: Vec<RankFlags>,
    /// Finds episodes in `episodes` without scanning it.
    index: EpisodeIndex,
    hub_tracker: HubDegreeTracker,
    cross_source: CrossSourceCorrelator,
    max_open_episodes: usize,
}

impl Default for EpisodeCorrelator {
    fn default() -> Self {
        Self::new(MAX_OPEN_EPISODES, DEFAULT_HUB_DEGREE_THRESHOLD)
    }
}

impl EpisodeCorrelator {
    pub fn new(max_open_episodes: usize, hub_degree_threshold: usize) -> Self {
        Self {
            episodes: Vec::new(),
            rank_flags: Vec::new(),
            index: EpisodeIndex::default(),
            hub_tracker: HubDegreeTracker::new(hub_degree_threshold),
            cross_source: CrossSourceCorrelator::new(
                MAX_CROSS_SOURCE_ENTITIES,
                EPISODE_MAX_WINDOW_SECS,
                CROSS_SOURCE_MIN_WARMUP_DAYS,
            ),
            max_open_episodes: max_open_episodes.max(1),
        }
    }

    fn push_episode(&mut self, ep: CorrelatedEpisode) {
        self.index.push(&ep);
        self.episodes.push(ep);
        self.rank_flags.push(RankFlags::default());
    }

    /// Remove the episode at `idx`; the last episode takes its place.
    fn remove_episode_at(&mut self, idx: usize) {
        let removed = self.episodes.swap_remove(idx);
        self.rank_flags.swap_remove(idx);
        self.index.swap_remove(idx, &removed);
    }

    fn replace_episode_at(&mut self, idx: usize, ep: CorrelatedEpisode) {
        self.index.replace(idx, &self.episodes[idx], &ep);
        self.episodes[idx] = ep;
        self.rank_flags[idx] = RankFlags::default();
    }

    /// Merge `dev` into the episode at `idx`, recording its prior state in `undo`.
    fn merge_into(
        &mut self,
        idx: usize,
        dev: &DeviationInput,
        touched_ms: i64,
        undo: Option<&mut HashMap<Uuid, Option<CorrelatedEpisode>>>,
    ) -> CorrelateOutcome {
        let ep = &mut self.episodes[idx];
        let id = ep.id;
        if let Some(map) = undo {
            map.entry(id).or_insert_with(|| Some(ep.clone()));
        }
        if !ep.absorb(dev, touched_ms, &mut self.rank_flags[idx]) {
            return CorrelateOutcome::Duplicate(id);
        }
        self.index.absorbed(idx, ep, &dev.deviation_uid);
        Self::record_and_evaluate_cross_source(&mut self.cross_source, ep, dev);
        CorrelateOutcome::Merged(id)
    }

    pub fn cross_source(&self) -> &CrossSourceCorrelator {
        &self.cross_source
    }

    pub fn cross_source_mut(&mut self) -> &mut CrossSourceCorrelator {
        &mut self.cross_source
    }

    pub fn hub_tracker(&self) -> &HubDegreeTracker {
        &self.hub_tracker
    }

    pub fn hub_tracker_mut(&mut self) -> &mut HubDegreeTracker {
        &mut self.hub_tracker
    }

    pub fn episodes(&self) -> &[CorrelatedEpisode] {
        &self.episodes
    }

    /// Look up an open episode by its stable [`CorrelatedEpisode::id`].
    pub fn episode_by_id(&self, id: Uuid) -> Option<&CorrelatedEpisode> {
        self.index
            .find_id(&self.episodes, id)
            .map(|idx| &self.episodes[idx])
    }

    /// Record the confirmed authoritative PostgreSQL `revision` for an open episode after an
    /// uncontested persist (or `None` to force fail-closed CAS if a concurrent writer intervened).
    pub fn set_episode_persisted_revision(&mut self, id: Uuid, rev: Option<i64>) {
        if let Some(idx) = self.index.find_id(&self.episodes, id) {
            self.episodes[idx].persisted_revision = rev;
        }
    }

    pub fn into_episodes(self) -> Vec<CorrelatedEpisode> {
        self.episodes
    }

    /// Prune closed/expired episodes whose `last_touched_ms` (activity/ingest recency,
    /// NOT historical `event_time`) is older than
    /// `now - (EPISODE_MAX_WINDOW_SECS + LATE_ARRIVAL_OVERLAP_SECS)` (2.5h),
    /// ensuring long-running correlators never saturate at `MAX_OPEN_EPISODES`
    /// with dead historical rows while late-arriving deviations (`event_time` >2.5h old
    /// ingested now) are NEVER immediately pruned and re-formed on overlap ticks!
    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> usize {
        let cutoff_ms = (now
            - Duration::seconds(EPISODE_MAX_WINDOW_SECS + LATE_ARRIVAL_OVERLAP_SECS))
            .timestamp_millis();
        let before = self.episodes.len();
        let mut flags = std::mem::take(&mut self.rank_flags).into_iter();
        let kept_flags = &mut self.rank_flags;
        self.episodes.retain(|ep| {
            let flag = flags.next().unwrap_or_default();
            let keep = ep.effective_last_touched_ms() >= cutoff_ms;
            if keep {
                kept_flags.push(flag);
            }
            keep
        });
        let pruned = before.saturating_sub(self.episodes.len());
        if pruned > 0 {
            self.index.rebuild(&self.episodes);
        }
        pruned
    }

    /// Rehydrate an episode loaded from persistent storage (e.g. Postgres on startup /
    /// leader failover) into in-memory state so overlap re-scans immediately recognize
    /// already-persisted `seen_deviation_uids` as `Duplicate` instead of re-forming
    /// episodes and thrashing `revision`.
    ///
    /// Returns `true` if inserted, `false` if an episode with the same `id` or
    /// `(tenant_id, fingerprint)` is already present or capacity is full.
    pub fn rehydrate_episode(&mut self, ep: CorrelatedEpisode) -> bool {
        if self.episodes.len() >= self.max_open_episodes {
            return false;
        }
        let already_present = self.index.find_id(&self.episodes, ep.id).is_some()
            || self
                .index
                .find_fingerprint(&self.episodes, &ep.tenant_id, &ep.fingerprint)
                .is_some();
        if already_present {
            return false;
        }
        let mut ep = ep;
        let steps = measurements_to_cross_source_steps(&ep.measurements);
        let seeded_ev = self.cross_source.seed_from_steps(
            &ep.tenant_id,
            &ep.primary_subject,
            &steps,
            ep.active_days.max(0) as u32,
        );
        if !ep.cross_source_evaluated {
            ep.cross_source_evidence = seeded_ev;
            ep.cross_source_evaluated = true;
        }
        self.push_episode(ep);
        true
    }

    /// Ingest a single deviation into the correlator, enforcing:
    /// - `deviation_uid` deduplication (idempotent 30m late-arrival overlap)
    /// - `DimScope::Actor` unconditional self-merge within window
    /// - Non-transitive link-key matching ONLY against each episode's original `anchor_keys`
    /// - Hub-degree suppression for high-fanout link keys
    /// - Hard `max_open_episodes` memory cap
    pub fn ingest(&mut self, dev: DeviationInput) -> CorrelateOutcome {
        let touched_ms = dev.ingest_time.timestamp_millis();
        self.ingest_inner(dev, touched_ms, None)
    }

    /// Ingest a single deviation stamping episode activity recency (`last_touched_ms`)
    /// with `max(dev.ingest_time, now)` so backlog catch-up deviations whose `ingest_time`
    /// is older than 2.5h also stay warm across overlap ticks after correlation.
    pub fn ingest_at(&mut self, dev: DeviationInput, now: DateTime<Utc>) -> CorrelateOutcome {
        let touched_ms = dev.ingest_time.timestamp_millis().max(now.timestamp_millis());
        self.ingest_inner(dev, touched_ms, None)
    }

    /// Ingest a deviation while recording a per-episode pre-mutation snapshot
    /// into `undo` (`None` = newly opened episode, `Some(prev)` = state before
    /// first mutation in this batch) so callers can roll back failed DB writes
    /// via [`Self::rollback_episode`] without leaving deviations permanently deduped.
    pub fn ingest_tracking_undo(
        &mut self,
        dev: DeviationInput,
        undo: &mut HashMap<Uuid, Option<CorrelatedEpisode>>,
    ) -> CorrelateOutcome {
        let touched_ms = dev.ingest_time.timestamp_millis();
        self.ingest_inner(dev, touched_ms, Some(undo))
    }

    /// Wall-clock-aware variant of [`Self::ingest_tracking_undo`] that sets
    /// `last_touched_ms = max(dev.ingest_time, now)`.
    pub fn ingest_tracking_undo_at(
        &mut self,
        dev: DeviationInput,
        now: DateTime<Utc>,
        undo: &mut HashMap<Uuid, Option<CorrelatedEpisode>>,
    ) -> CorrelateOutcome {
        let touched_ms = dev.ingest_time.timestamp_millis().max(now.timestamp_millis());
        self.ingest_inner(dev, touched_ms, Some(undo))
    }

    /// Restore an episode to its pre-batch snapshot (`Some(prev)`) or remove it
    /// (`None`) after a failed DB persistence, so the next poll retries cleanly.
    pub fn rollback_episode(&mut self, episode_id: Uuid, previous: Option<CorrelatedEpisode>) {
        if let Some(idx) = self.index.find_id(&self.episodes, episode_id) {
            match previous {
                Some(prev) => self.replace_episode_at(idx, prev),
                None => self.remove_episode_at(idx),
            }
        } else if let Some(prev) = previous {
            if self.episodes.len() < self.max_open_episodes {
                self.push_episode(prev);
            }
        }
    }

    /// Forget specific `deviation_uids` from an open episode (e.g. on partial
    /// persistence failure), removing the episode if no seen deviations remain.
    pub fn forget_deviations(&mut self, episode_id: Uuid, deviation_uids: &[String]) {
        if deviation_uids.is_empty() {
            return;
        }
        let drop_set: BTreeSet<&str> = deviation_uids.iter().map(String::as_str).collect();
        if let Some(idx) = self.index.find_id(&self.episodes, episode_id) {
            self.rank_flags[idx] = RankFlags::default();
            let ep = &mut self.episodes[idx];
            let mut removed_seen = 0usize;
            for uid in &drop_set {
                if ep.seen_deviation_uids.remove(*uid) {
                    self.index.forgot(idx, &ep.tenant_id, uid);
                    removed_seen += 1;
                }
                ep.privileged_measurement_uids.remove(*uid);
            }
            if ep.seen_deviation_uids.is_empty() {
                self.remove_episode_at(idx);
            } else if removed_seen > 0 {
                let before_len = ep.measurements.len();
                ep.measurements
                    .retain(|m| !drop_set.contains(m.deviation_uid.as_str()));
                let removed_measurements =
                    i32::try_from(before_len.saturating_sub(ep.measurements.len()))
                        .unwrap_or(i32::MAX);
                let retained_floor = i32::try_from(ep.measurements.len()).unwrap_or(i32::MAX);
                ep.deviation_count = ep
                    .deviation_count
                    .saturating_sub(removed_measurements)
                    .max(retained_floor)
                    .max(1);
                let steps = measurements_to_cross_source_steps(&ep.measurements);
                ep.cross_source_evidence = self.cross_source.evaluate_steps_for_entity(
                    &ep.tenant_id,
                    &ep.primary_subject,
                    &steps,
                    ep.active_days.max(0) as u32,
                );
            }
        }
    }

    fn ingest_inner(
        &mut self,
        dev: DeviationInput,
        touched_ms: i64,
        undo: Option<&mut HashMap<Uuid, Option<CorrelatedEpisode>>>,
    ) -> CorrelateOutcome {
        let epoch_day = dev.event_time.timestamp().div_euclid(86_400);
        let actor_key = AnchorKey::actor(&dev.subject_kind, &dev.subject);

        // Observe all link keys in the rolling hub-degree tracker first.
        let mut candidate_non_hub_links: BTreeSet<AnchorKey> = BTreeSet::new();
        for (k, v) in &dev.link_keys {
            let link = AnchorKey::link(k, v);
            if link.value.is_empty() {
                continue;
            }
            let hub_id = link.hub_key_string();
            self.hub_tracker.observe(&hub_id, &dev.subject, epoch_day);
            if !self.hub_tracker.is_hub(&hub_id, epoch_day) {
                candidate_non_hub_links.insert(link);
            }
        }

        // Check duplicate `deviation_uid` across open episodes first.
        if let Some(idx) =
            self.index
                .find_deviation(&self.episodes, &dev.tenant_id, &dev.deviation_uid)
        {
            return CorrelateOutcome::Duplicate(self.episodes[idx].id);
        }

        // Priority 1: `DimScope::Actor` self-merge ALWAYS wins (never suppressed by hub degree!).
        let actor_match_idx =
            self.index
                .find_subject(&self.episodes, &dev.tenant_id, &dev.subject, |ep| {
                    ep.within_window(dev.event_time)
                });

        if let Some(idx) = actor_match_idx {
            return self.merge_into(idx, &dev, touched_ms, undo);
        }

        // Priority 2: Non-transitive non-hub link-key match against ORIGINAL `anchor_keys` only!
        if !candidate_non_hub_links.is_empty() {
            let hub_tracker = &self.hub_tracker;
            let links = candidate_non_hub_links
                .iter()
                .filter(|k| !hub_tracker.is_hub(&k.hub_key_string(), epoch_day));
            let link_match_idx =
                self.index
                    .find_link(&self.episodes, &dev.tenant_id, links, |ep| {
                        ep.within_window(dev.event_time)
                    });

            if let Some(idx) = link_match_idx {
                return self.merge_into(idx, &dev, touched_ms, undo);
            }
        }

        // No match -> open a new episode with immutable opening anchors.
        if self.episodes.len() >= self.max_open_episodes {
            // Evict the least-recently-touched idle episode to maintain bounded memory
            // without prematurely evicting freshly-ingested late-arriving historical episodes.
            if let Some(evict_idx) = self.index.least_recent() {
                self.remove_episode_at(evict_idx);
            }
        }

        let mut opening_anchors = candidate_non_hub_links;
        opening_anchors.insert(actor_key);
        let mut ep = CorrelatedEpisode::open_from(&dev, opening_anchors, touched_ms);
        Self::record_and_evaluate_cross_source(&mut self.cross_source, &mut ep, &dev);
        let id = ep.id;
        if let Some(map) = undo {
            map.entry(id).or_insert(None);
        }
        self.push_episode(ep);
        CorrelateOutcome::Opened(id)
    }

    fn record_and_evaluate_cross_source(
        cross_source: &mut CrossSourceCorrelator,
        ep: &mut CorrelatedEpisode,
        dev: &DeviationInput,
    ) {
        let active_days = ep.active_days.max(0) as u32;
        let obs = CrossSourceObservation {
            tenant_id: ep.tenant_id.clone(),
            entity: ep.primary_subject.clone(),
            source_type: dev.origin_source_type.clone(),
            family: dev.family.clone(),
            relation: dev.relation.clone(),
            object: dev.object.clone(),
            event_time_utc_sec: dev.event_time.timestamp(),
            deviation_uid: Some(dev.deviation_uid.clone()),
            surprise_bits: dev.surprise_bits,
            privileged: dev.privileged,
            entity_active_days: active_days,
        };
        // Only the learned history is needed: the evidence is built from the measurements below.
        let _ = cross_source.learn(&obs);
        let steps = measurements_to_cross_source_steps(&ep.measurements);
        ep.cross_source_evidence = cross_source.evaluate_steps_for_entity(
            &ep.tenant_id,
            &ep.primary_subject,
            &steps,
            active_days,
        );
        ep.cross_source_evaluated = true;
    }
}

// =============================================================================
// Server-Verified Benign Checks Catalog (5 deterministic checks)
// =============================================================================

/// Deterministic inputs gathered from Postgres / `nano/spool` for evaluating
/// the deterministic server-verified benign checks on an episode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenignCheckInputs {
    pub episode_subject: String,
    pub resource_scope: String,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub coverage: String,
    pub active_days: u32,
    pub relations: Vec<String>,
    /// Human-only prior ruling (`ruled_by != SYSTEM_AI_USER_ID`):
    /// `(verdict, ruling_id, reason)`.
    pub prior_human_ruling: Option<(String, Uuid, Option<String>)>,
    /// Count of tenured peer subjects (`active_days >= 14`) exhibiting the same
    /// `(relation, object)` in the last 48h (`None` if not checkable).
    pub tenured_peer_rollout_count: Option<u32>,
    /// Exact `(relation::object)` behavior tokens verified to have `>= 3`
    /// tenured peers in the last 48h. `tenured_peer_rollout` `covered_behaviors`
    /// is scoped STRICTLY to these verified, non-privileged behaviors (NEVER
    /// blindly covering all relations in the episode!).
    pub tenured_peer_rollout_verified_behaviors: Vec<String>,
    /// Whether an active analyst maintenance / suppression window covers this
    /// subject (`Some(ref)` = confirmed, `None` = not_checkable).
    pub active_analyst_window_ref: Option<String>,
    /// Recent deploy / CI marker reference if observed (`Some(ref)` = confirmed).
    pub deploy_marker_ref: Option<String>,
    /// Timestamp when checks were evaluated.
    pub checked_at: DateTime<Utc>,
    /// True when the episode's subject is a Tier-0 crown-jewel asset.
    /// Blocks automated closure via `tenured_peer_rollout`, `deploy_marker`,
    /// and `agent_suppression` (Tier-0 requires `prior_human_ruling` or
    /// explicit human `analyst_window`).
    #[serde(default)]
    pub is_tier0_asset: bool,
    /// Reference ID of an active, unrevoked, unexpired, exact-behavior-matched
    /// AI suppression in `hunt_suppressions` (`origin = 'agent'`,
    /// `origin_episode_id IS NOT NULL`). Strictly blocked on privileged,
    /// auth-sensitive, or Tier-0 episodes.
    #[serde(default)]
    pub active_agent_suppression_ref: Option<String>,
}

/// Safely quote a string literal for nPL queries (`nanosiem-core/src/query/parser/values.rs`).
///
/// nPL double-quoted and single-quoted strings do NOT treat `\"` / `\'` as quote
/// escapes (a backslash is literal, and `\\` collapses to `\` only when every
/// backslash run has even length). Therefore:
/// - Values with control characters (`\r`, `\n`, `\0`, etc.) return `None`.
/// - Values without `"` are emitted as double-quoted with doubled backslashes.
/// - Values with `"` but without `'` are emitted as single-quoted with doubled backslashes.
/// - Values containing BOTH `"` and `'` cannot be represented verbatim without
///   quote breakout and return `None` (fail closed!).
pub fn format_npl_quoted_literal(raw: &str) -> Option<String> {
    if raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let doubled = raw.replace('\\', "\\\\");
    if !raw.contains('"') {
        Some(format!("\"{doubled}\""))
    } else if !raw.contains('\'') {
        Some(format!("'{doubled}'"))
    } else {
        None
    }
}

/// Strict exact-match variant of [`format_npl_quoted_literal`] that additionally
/// rejects nPL wildcard metacharacters (`*`, `?`) so untrusted values cannot
/// widen `field="value"` equality filters into wildcard `LIKE` / existence checks.
pub fn format_npl_exact_literal(raw: &str) -> Option<String> {
    if raw.contains('*') || raw.contains('?') {
        return None;
    }
    format_npl_quoted_literal(raw)
}

/// Compute the exact `(relation::object)` behavior tokens covered by a prior
/// human ruling.
///
/// - Never matches on bare `relation` tokens lacking `::object` (fails closed
///   if ANY current behavior token lacks `::object`)!
/// - NO fingerprint-only short-circuit: even when `_exact_fingerprint_match` is
///   `true`, EVERY current `(relation::object)` behavior MUST be present in the
///   human ruling's snapshotted token set — a ruling on a live episode can NEVER
///   pre-clear new behaviors absorbed over the rest of the 2-hour window!
pub fn match_prior_ruling_behaviors(
    current_behaviors: &[String],
    prior_behaviors: &[String],
    _exact_fingerprint_match: bool,
) -> Vec<String> {
    let mut current_set = BTreeSet::new();
    for s in current_behaviors {
        let norm = s.trim().to_ascii_lowercase();
        if norm.is_empty() {
            continue;
        }
        match norm.split_once("::") {
            Some((rel, obj)) if !rel.trim().is_empty() && !obj.trim().is_empty() => {
                current_set.insert(norm);
            }
            // Any bare / un-scoped behavior cannot be proven covered -> fail closed!
            _ => return Vec::new(),
        }
    }

    let prior_set: BTreeSet<String> = prior_behaviors
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| {
            s.split_once("::")
                .is_some_and(|(rel, obj)| !rel.trim().is_empty() && !obj.trim().is_empty())
        })
        .collect();

    if current_set.is_empty() || prior_set.is_empty() {
        return Vec::new();
    }

    if current_set.is_subset(&prior_set) {
        current_set.into_iter().collect()
    } else {
        Vec::new()
    }
}

/// Parse an optional relation scope suffix encoded on a change/deploy window
/// reference (e.g. `change_window:<uuid>|relation:process.host_process` or
/// `deploy_window:<uuid>|relation:process.host_process,file.host_file`).
///
/// Returns `(base_ref, Some(allowed_scopes))` when a relation scope filter is
/// present (an empty list fails closed and covers zero behaviors), or
/// `(win_ref, None)` for entity/cohort/tenant-scoped windows without a relation filter.
pub fn parse_window_ref_relation_scope(win_ref: &str) -> (&str, Option<Vec<String>>) {
    let split = win_ref
        .split_once("|relation:")
        .or_else(|| win_ref.split_once(";relation="));
    let Some((base, raw_rels)) = split else {
        return (win_ref, None);
    };
    let scopes: Vec<String> = raw_rels
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (base.trim(), Some(scopes))
}

/// True when a normalized behavior token (`relation::object` or bare `relation`)
/// is explicitly covered by a relation-scoped change/deploy window.
/// Fails closed (`false`) when `allowed_scopes` is empty.
fn behavior_matches_relation_scope(behavior_lower: &str, allowed_scopes: &[String]) -> bool {
    if allowed_scopes.is_empty() || behavior_lower.is_empty() {
        return false;
    }
    let rel = behavior_lower.split("::").next().unwrap_or(behavior_lower);
    allowed_scopes.iter().any(|scope| {
        scope == behavior_lower || (!scope.contains("::") && scope == rel)
    })
}

/// Evaluate the 5 deterministic server benign checks:
/// 1. `prior_human_ruling`
/// 2. `tenured_peer_rollout`
/// 3. `idp_new_account`
/// 4. `analyst_window`
/// 5. `deploy_marker`
///
/// Returns `(ui_checks, packet_server_checks)`. ONLY server-confirmed checks
/// produce `BenignCheckOutcome::Confirmed` entries for `verify_benign_closure`.
pub fn evaluate_server_benign_checks(
    input: &BenignCheckInputs,
) -> (Vec<BaselineBenignCheckRecord>, Vec<ServerBenignCheck>) {
    evaluate_server_benign_checks_with_ruling_scope(input, None)
}

/// Variant of [`evaluate_server_benign_checks`] accepting the exact matched
/// `(relation::object)` behaviors covered by `input.prior_human_ruling` so
/// `prior_human_ruling` NEVER blanket-covers brand-new unrelated behaviors.
pub fn evaluate_server_benign_checks_with_ruling_scope(
    input: &BenignCheckInputs,
    prior_ruling_matched_behaviors: Option<&[String]>,
) -> (Vec<BaselineBenignCheckRecord>, Vec<ServerBenignCheck>) {
    evaluate_server_benign_checks_for_measurements(input, &[], prior_ruling_matched_behaviors)
}

/// Full variant of [`evaluate_server_benign_checks`] that ALSO inspects each
/// persisted [`BaselineMeasurementRecord`]'s `privileged` flag (ensuring
/// privileged **custom** baseline definitions are NEVER eligible for
/// `tenured_peer_rollout`, `prior_human_ruling`, `analyst_window`, or
/// `deploy_marker` auto-suppression).
pub fn evaluate_server_benign_checks_for_measurements(
    input: &BenignCheckInputs,
    measurements: &[BaselineMeasurementRecord],
    prior_ruling_matched_behaviors: Option<&[String]>,
) -> (Vec<BaselineBenignCheckRecord>, Vec<ServerBenignCheck>) {
    let mut ui_checks = Vec::with_capacity(6);
    let mut packet_checks = Vec::with_capacity(6);
    let window_start = input.first_seen - Duration::minutes(30);
    let window_end = input.last_seen + Duration::minutes(30);

    let mut privileged_tokens: BTreeSet<String> = BTreeSet::new();
    for m in measurements {
        if is_privileged_or_sensitive_measurement(m) {
            let scoped = format_behavior_scope_token(&m.relation, &m.object);
            if !scoped.is_empty() {
                privileged_tokens.insert(scoped);
            }
            let rel_only = m.relation.trim().to_ascii_lowercase();
            if !rel_only.is_empty() {
                privileged_tokens.insert(rel_only);
            }
        }
    }
    let is_blocked_behavior = |token: &str| -> bool {
        let norm = token.trim().to_ascii_lowercase();
        let rel_only = norm.split("::").next().unwrap_or(&norm);
        is_privileged_or_sensitive_relation(&norm)
            || privileged_tokens.contains(&norm)
            || privileged_tokens.contains(rel_only)
    };
    let is_auth_sensitive_behavior = |token: &str| -> bool {
        let norm = token.trim().to_ascii_lowercase();
        let rel = norm.split("::").next().unwrap_or(&norm);
        rel.starts_with("auth.")
            || rel.starts_with("identity.")
            || rel.starts_with("temporal.")
            || has_relation_segment(rel, "auth")
            || has_relation_segment(rel, "mfa")
            || has_relation_segment(rel, "login")
            || has_relation_segment(rel, "logon")
            || has_relation_segment(rel, "identity")
    };
    let has_privileged = !privileged_tokens.is_empty()
        || input.relations.iter().any(|r| is_blocked_behavior(r));
    let has_auth_sensitive = input.relations.iter().any(|r| is_auth_sensitive_behavior(r))
        || measurements.iter().any(|m| {
            is_auth_sensitive_behavior(&format_behavior_scope_token(&m.relation, &m.object))
                || m.family.eq_ignore_ascii_case("identity")
                || m.family.eq_ignore_ascii_case("cloud_iam")
        });

    // 1. prior_human_ruling (STRICTLY human-only — never AI-closed precedents!)
    //    Fail closed when `prior_ruling_matched_behaviors` is `None`: EVERY
    //    current non-privileged `(relation::object)` behavior MUST be explicitly
    //    covered by the human ruling's snapshotted token set!
    match &input.prior_human_ruling {
        Some((verdict, ruling_id, reason)) if verdict == "benign" => {
            let matched_covered: Vec<String> = match prior_ruling_matched_behaviors {
                Some(explicit_matched) => {
                    let allowed: BTreeSet<String> = explicit_matched
                        .iter()
                        .map(|b| b.trim().to_ascii_lowercase())
                        .filter(|b| {
                            b.split_once("::").is_some_and(|(rel, obj)| {
                                !rel.trim().is_empty() && !obj.trim().is_empty()
                            }) && !is_blocked_behavior(b)
                        })
                        .collect();
                    let mut current_tokens = BTreeSet::new();
                    let mut all_valid_and_unblocked = true;
                    for raw in &input.relations {
                        let norm = raw.trim().to_ascii_lowercase();
                        if norm.is_empty() {
                            continue;
                        }
                        let is_scoped = norm.split_once("::").is_some_and(|(rel, obj)| {
                            !rel.trim().is_empty() && !obj.trim().is_empty()
                        });
                        if !is_scoped || is_blocked_behavior(&norm) {
                            all_valid_and_unblocked = false;
                            break;
                        }
                        current_tokens.insert(norm);
                    }
                    if all_valid_and_unblocked
                        && !current_tokens.is_empty()
                        && current_tokens.is_subset(&allowed)
                    {
                        current_tokens.into_iter().collect()
                    } else {
                        Vec::new()
                    }
                }
                // Fail closed: never blanket-cover `input.relations` without an
                // explicit snapshotted behavior set from the human ruling!
                None => Vec::new(),
            };
            if matched_covered.is_empty() {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "prior_human_ruling".into(),
                    outcome: "not_checkable".into(),
                    summary: "Prior human ruling does not cover current episode behaviors".into(),
                    checked_at: input.checked_at,
                    verified_behaviors: Vec::new(),
                });
            } else {
                let reason_note = reason
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("prior analyst benign ruling");
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "prior_human_ruling".into(),
                    outcome: "confirmed".into(),
                    summary: format!(
                        "Human analyst previously ruled matching pattern benign ({reason_note})"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: matched_covered.clone(),
                });
                packet_checks.push(ServerBenignCheck {
                    check_id: format!("chk_human_ruling_{ruling_id}"),
                    kind: BenignCheckKind::HumanAnalystPrecedent,
                    outcome: BenignCheckOutcome::Confirmed,
                    subject: input.episode_subject.clone(),
                    resource_scope: input.resource_scope.clone(),
                    interval_start: window_start,
                    interval_end: window_end,
                    covered_behaviors: matched_covered,
                    evidence_ref: format!("human_ruling:{ruling_id}"),
                });
            }
        }
        Some((verdict, ruling_id, _)) if verdict == "true_positive" => {
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "prior_human_ruling".into(),
                outcome: "refuted".into(),
                summary: "Prior human analyst ruling marked matching pattern true_positive".into(),
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
            packet_checks.push(ServerBenignCheck {
                check_id: format!("chk_human_ruling_{ruling_id}"),
                kind: BenignCheckKind::HumanAnalystPrecedent,
                outcome: BenignCheckOutcome::Refuted,
                subject: input.episode_subject.clone(),
                resource_scope: input.resource_scope.clone(),
                interval_start: window_start,
                interval_end: window_end,
                covered_behaviors: Vec::new(),
                evidence_ref: format!("human_ruling:{ruling_id}"),
            });
        }
        _ => {
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "prior_human_ruling".into(),
                outcome: "not_checkable".into(),
                summary: "No prior human analyst ruling on record for this pattern".into(),
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
        }
    }

    // 2. tenured_peer_rollout (>= 3 tenured peer subjects with active_days >= 14 in 48h)
    // Strictly scoped ONLY to the exact `(relation::object)` behaviors actually
    // queried and verified, excluding privileged/sensitive relations, any custom
    // measurement carrying `privileged = true`, AND all Tier-0 crown-jewel assets!
    let rollout_covered: Vec<String> = input
        .tenured_peer_rollout_verified_behaviors
        .iter()
        .map(|b| b.trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty() && !is_blocked_behavior(b))
        .collect();
    if input.is_tier0_asset {
        let (outcome, summary) = match input.tenured_peer_rollout_count {
            Some(n) => (
                "refuted",
                format!(
                    "Tier-0 crown-jewel asset blocks automated tenured peer rollout closure ({n} peer(s) observed; requires prior human ruling or approved change window)"
                ),
            ),
            None => (
                "not_checkable",
                "Tier-0 crown-jewel asset is ineligible for automated tenured peer rollout closure"
                    .to_string(),
            ),
        };
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "tenured_peer_rollout".into(),
            outcome: outcome.into(),
            summary,
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    } else {
        match input.tenured_peer_rollout_count {
            Some(n) if n >= 3 && !rollout_covered.is_empty() => {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "tenured_peer_rollout".into(),
                    outcome: "confirmed".into(),
                    summary: format!(
                        "{n} tenured peers (active_days >= 14) exhibited the same behavior in the last 48h"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: rollout_covered.clone(),
                });
                packet_checks.push(ServerBenignCheck {
                    check_id: "chk_tenured_peer_rollout".into(),
                    kind: BenignCheckKind::KnownMaintenanceTask,
                    outcome: BenignCheckOutcome::Confirmed,
                    subject: input.episode_subject.clone(),
                    resource_scope: input.resource_scope.clone(),
                    interval_start: window_start,
                    interval_end: window_end,
                    covered_behaviors: rollout_covered,
                    evidence_ref: format!("tenured_peers_48h:{n}"),
                });
            }
            Some(n) => {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "tenured_peer_rollout".into(),
                    outcome: "refuted".into(),
                    summary: format!(
                        "Only {n} tenured peer(s) observed with non-privileged verified behavior in the last 48h (threshold: 3)"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: Vec::new(),
                });
            }
            None => {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "tenured_peer_rollout".into(),
                    outcome: "not_checkable".into(),
                    summary: "Tenured peer cohort comparison unavailable for this window".into(),
                    checked_at: input.checked_at,
                    verified_behaviors: Vec::new(),
                });
            }
        }
    }

    // 3. idp_new_account (cold-start coverage in none/thin AND active_days < 3)
    if matches!(input.coverage.as_str(), "none" | "thin") && input.active_days < 3 {
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "idp_new_account".into(),
            outcome: "confirmed".into(),
            summary: format!(
                "Subject is in cold-start coverage ({}, active_days={}); absence of history is not anomalous on its own",
                input.coverage, input.active_days
            ),
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    } else {
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "idp_new_account".into(),
            outcome: "refuted".into(),
            summary: format!(
                "Subject has established baseline history ({}, active_days={})",
                input.coverage, input.active_days
            ),
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    }

    // 4. analyst_window (active analyst-origin maintenance / suppression window)
    //    Strictly respects optional `|relation:<rel>` scoping on `active_analyst_window_ref`
    //    so a relation-scoped change window NEVER blanket-covers unrelated relations in the
    //    same episode, and NEVER emits a Confirmed check when zero eligible behaviors match!
    if let Some(ref win_ref) = input.active_analyst_window_ref {
        let (base_ref, rel_scope) = parse_window_ref_relation_scope(win_ref);
        let covered: Vec<String> = input
            .relations
            .iter()
            .filter(|r| {
                let lower = r.trim().to_ascii_lowercase();
                if lower.is_empty() || is_blocked_behavior(&lower) {
                    return false;
                }
                match rel_scope.as_deref() {
                    Some(allowed) => behavior_matches_relation_scope(&lower, allowed),
                    None => true,
                }
            })
            .cloned()
            .collect();
        if covered.is_empty() {
            let reason_detail = if rel_scope.is_some() {
                format!(
                    "Matched relation-scoped change window ({base_ref}), but no eligible non-privileged episode behaviors fall within its relation scope"
                )
            } else {
                format!(
                    "Matched analyst maintenance window ({base_ref}), but no eligible non-privileged episode behaviors can be covered"
                )
            };
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "analyst_window".into(),
                outcome: "not_checkable".into(),
                summary: reason_detail,
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
        } else {
            let summary = match rel_scope.as_deref() {
                Some(allowed) => format!(
                    "Matched active analyst change window ({base_ref}) scoped strictly to relation(s): {}",
                    allowed.join(", ")
                ),
                None => format!(
                    "Matched active analyst suppression/maintenance window ({base_ref})"
                ),
            };
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "analyst_window".into(),
                outcome: "confirmed".into(),
                summary,
                checked_at: input.checked_at,
                verified_behaviors: covered.clone(),
            });
            packet_checks.push(ServerBenignCheck {
                check_id: format!("chk_analyst_window_{base_ref}"),
                kind: BenignCheckKind::ApprovedChangeWindow,
                outcome: BenignCheckOutcome::Confirmed,
                subject: input.episode_subject.clone(),
                resource_scope: input.resource_scope.clone(),
                interval_start: window_start,
                interval_end: window_end,
                covered_behaviors: covered,
                evidence_ref: win_ref.clone(),
            });
        }
    } else {
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "analyst_window".into(),
            outcome: "not_checkable".into(),
            summary: "No active maintenance or suppression window configured for this subject".into(),
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    }

    // 5. deploy_marker (CI/CD deployment correlation — blocked on Tier-0 crown jewels,
    //    strictly respects optional `|relation:<rel>` scoping!)
    if let Some(ref deploy_ref) = input.deploy_marker_ref {
        if input.is_tier0_asset {
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "deploy_marker".into(),
                outcome: "refuted".into(),
                summary: format!(
                    "Tier-0 crown-jewel asset blocks automated deploy marker closure ({deploy_ref}); requires prior human ruling or approved change window"
                ),
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
        } else {
            let (base_ref, rel_scope) = parse_window_ref_relation_scope(deploy_ref);
            // Deploy marker covers process/web changes ONLY — NEVER cloud IAM,
            // `cloud.principal_*`, `auth.user_mfa_method`, auth mutations, or
            // privileged custom measurements, and strictly respects relation scoping!
            let covered: Vec<String> = input
                .relations
                .iter()
                .filter(|r| {
                    let lower = r.trim().to_ascii_lowercase();
                    if lower.is_empty() {
                        return false;
                    }
                    let rel = lower.split("::").next().unwrap_or(&lower);
                    if is_blocked_behavior(&lower) || rel.contains("auth") {
                        return false;
                    }
                    match rel_scope.as_deref() {
                        Some(allowed) => behavior_matches_relation_scope(&lower, allowed),
                        None => true,
                    }
                })
                .cloned()
                .collect();
            if covered.is_empty() {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "deploy_marker".into(),
                    outcome: "not_checkable".into(),
                    summary: format!(
                        "Deployment marker ({base_ref}) does not cover any eligible non-privileged, non-auth behaviors in this episode"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: Vec::new(),
                });
            } else {
                let summary = match rel_scope.as_deref() {
                    Some(allowed) => format!(
                        "Correlated with deployment marker ({base_ref}) scoped strictly to relation(s): {}",
                        allowed.join(", ")
                    ),
                    None => format!("Correlated with recent deployment marker ({base_ref})"),
                };
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "deploy_marker".into(),
                    outcome: "confirmed".into(),
                    summary,
                    checked_at: input.checked_at,
                    verified_behaviors: covered.clone(),
                });
                packet_checks.push(ServerBenignCheck {
                    check_id: format!("chk_deploy_{base_ref}"),
                    kind: BenignCheckKind::VerifiedDeployment,
                    outcome: BenignCheckOutcome::Confirmed,
                    subject: input.episode_subject.clone(),
                    resource_scope: input.resource_scope.clone(),
                    interval_start: window_start,
                    interval_end: window_end,
                    covered_behaviors: covered,
                    evidence_ref: deploy_ref.clone(),
                });
            }
        }
    } else {
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "deploy_marker".into(),
            outcome: "not_checkable".into(),
            summary: "No CI/CD deployment telemetry available for this subject".into(),
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    }

    // 6. agent_suppression (active AI-authored suppression in `hunt_suppressions`
    //    strictly blocked on Tier-0 assets, privileged behaviors, or auth-sensitive behaviors!)
    let active_supp_id = input
        .active_agent_suppression_ref
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(id) = active_supp_id {
        if input.is_tier0_asset {
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "agent_suppression".into(),
                outcome: "refuted".into(),
                summary: format!(
                    "Tier-0 crown-jewel asset blocks AI suppression ({id}); requires prior human ruling or approved change window"
                ),
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
        } else if has_privileged || has_auth_sensitive {
            ui_checks.push(BaselineBenignCheckRecord {
                check_type: "agent_suppression".into(),
                outcome: "refuted".into(),
                summary: format!(
                    "Privileged or authentication-sensitive behaviors are ineligible for AI suppression ({id})"
                ),
                checked_at: input.checked_at,
                verified_behaviors: Vec::new(),
            });
        } else {
            let covered: Vec<String> = input
                .relations
                .iter()
                .map(|r| r.trim().to_ascii_lowercase())
                .filter(|r| !r.is_empty() && !is_blocked_behavior(r) && !is_auth_sensitive_behavior(r))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if covered.is_empty() {
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "agent_suppression".into(),
                    outcome: "not_checkable".into(),
                    summary: format!(
                        "AI suppression ({id}) has no eligible non-privileged behaviors to cover"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: Vec::new(),
                });
            } else {
                let bare_id = id.strip_prefix("agent_suppression:").unwrap_or(id);
                let evidence_ref = if id.starts_with("agent_suppression:") {
                    id.to_string()
                } else {
                    format!("agent_suppression:{id}")
                };
                ui_checks.push(BaselineBenignCheckRecord {
                    check_type: "agent_suppression".into(),
                    outcome: "confirmed".into(),
                    summary: format!(
                        "Matched active AI-authored suppression ({bare_id}) covering exact non-privileged behaviors"
                    ),
                    checked_at: input.checked_at,
                    verified_behaviors: covered.clone(),
                });
                packet_checks.push(ServerBenignCheck {
                    check_id: format!("chk_agent_suppression_{bare_id}"),
                    kind: BenignCheckKind::AgentSuppression,
                    outcome: BenignCheckOutcome::Confirmed,
                    subject: input.episode_subject.clone(),
                    resource_scope: input.resource_scope.clone(),
                    interval_start: window_start,
                    interval_end: window_end,
                    covered_behaviors: covered,
                    evidence_ref,
                });
            }
        }
    } else {
        ui_checks.push(BaselineBenignCheckRecord {
            check_type: "agent_suppression".into(),
            outcome: "not_checkable".into(),
            summary: "No active AI-authored suppression covers this episode".into(),
            checked_at: input.checked_at,
            verified_behaviors: Vec::new(),
        });
    }

    (ui_checks, packet_checks)
}

/// Build a reproducible, measurement-only nPL detection query for a baseline
/// episode (NEVER references `rank` or `priority_score`, and avoids hardcoding
/// a brittle `deviation.baseline_version=N` predicate in nPL text since
/// `detection_rules.baseline_version` tracks the pinned version cleanly).
pub fn build_recommended_rule_query(
    primary_subject: &str,
    measurements: &[BaselineMeasurementRecord],
    _baseline_version: u32,
    prefer_logs_dataset: bool,
) -> String {
    // Strip nPL wildcard metacharacters (`*`, `?`) and control chars from
    // untrusted subject/source/relation values before quoting so a malicious
    // value like `"*"` or `"alice*"` can NEVER widen an exact equality filter
    // into a match-all / LIKE wildcard rule!
    let safe_lit = |s: &str| -> Option<String> {
        let stripped: String = s
            .chars()
            .filter(|c| !c.is_control() && *c != '*' && *c != '?')
            .collect();
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(lit) = format_npl_exact_literal(trimmed) {
            return Some(lit);
        }
        let no_quotes: String = trimmed
            .chars()
            .filter(|c| *c != '"' && *c != '\'')
            .collect();
        let cleaned = no_quotes.trim();
        if cleaned.is_empty() {
            return None;
        }
        Some(format!("\"{}\"", cleaned.replace('\\', "\\\\")))
    };
    if prefer_logs_dataset {
        let subj = safe_lit(primary_subject)
            .unwrap_or_else(|| "\"__invalid_subject__\"".to_string());
        let src_clause = measurements
            .first()
            .and_then(|m| safe_lit(&m.origin_source_type))
            .map(|lit| format!("metadata.log_source={lit} "))
            .unwrap_or_default();
        return format!(
            "{src_clause}(actor.user.name={subj} OR user.name={subj} OR device.hostname={subj})"
        );
    }

    let strongest = measurements.iter().max_by(|a, b| {
        is_privileged_or_sensitive_measurement(a)
            .cmp(&is_privileged_or_sensitive_measurement(b))
            .then_with(|| a.surprise_bits.total_cmp(&b.surprise_bits))
    });
    let rel_clause = strongest
        .and_then(|m| safe_lit(&m.relation))
        .map(|lit| format!("deviation.relation={lit} "))
        .unwrap_or_default();
    let surprise_floor = strongest
        .map(|m| (m.surprise_bits * 0.80).clamp(6.0, 20.0))
        .unwrap_or(8.0);
    let min_days = strongest
        .map(|m| if m.active_days >= 3 { 3 } else { 1 })
        .unwrap_or(3);

    format!(
        "{rel_clause}deviation.surprise_bits>={surprise_floor:.1} deviation.active_days>={min_days} deviation.shadow=false"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_dev(
        uid: &str,
        subject: &str,
        relation: &str,
        object: &str,
        ts: DateTime<Utc>,
        links: Vec<(&str, &str)>,
    ) -> DeviationInput {
        let (family, subject_kind, privileged) =
            classify_deviation_relation(relation, subject, object);
        DeviationInput {
            deviation_uid: uid.to_string(),
            tenant_id: "default".to_string(),
            relation: relation.to_string(),
            family: family.to_string(),
            subject: subject.to_string(),
            subject_kind: subject_kind.to_string(),
            object: object.to_string(),
            observed: 1.0,
            expected: 0.01,
            peer_expected: 0.02,
            surprise_bits: 9.5,
            active_days: 20,
            coverage: "established".to_string(),
            baseline_version: BEHAVIOR_BASELINE_VERSION,
            shadow: false,
            privileged,
            origin_source_type: "aws_cloudtrail".to_string(),
            parser_quarantined: false,
            fast_lane_ewma: 0.0,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: if privileged { 1 } else { 0 },
            event_time: ts,
            ingest_time: ts,
            exemplar_event_uids: vec![format!("evt_{uid}")],
            link_keys: links
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            raw_device_hostname: None,
            cohort_id: None,
        }
    }

    #[test]
    fn non_transitive_anchor_matching_prevents_ab_bc_chaining() {
        let t0 = Utc::now();
        let mut corr = EpisodeCorrelator::new(100, 16);

        // Event 1 opens Episode 0 with anchor (actor=alice, link host=h1).
        let o1 = corr.ingest(mk_dev(
            "d1",
            "alice",
            "principal_op",
            "s3:GetObject",
            t0,
            vec![("host", "h1")],
        ));
        let ep0_id = match o1 {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };

        // Event 2 for bob matches original anchor host=h1 AND also carries host=h2.
        // It merges into Episode 0, but host=h2 MUST NOT become an anchor of Episode 0!
        let o2 = corr.ingest(mk_dev(
            "d2",
            "bob",
            "proc_parent_child",
            "bash->curl",
            t0 + Duration::minutes(2),
            vec![("host", "h1"), ("host", "h2")],
        ));
        assert_eq!(o2, CorrelateOutcome::Merged(ep0_id));

        // Event 3 for charlie shares ONLY host=h2 (NOT h1, NOT alice).
        // Because matching is strictly non-transitive against original anchor keys,
        // charlie MUST open a separate Episode 1 instead of chaining into Episode 0!
        let o3 = corr.ingest(mk_dev(
            "d3",
            "charlie",
            "proc_parent_child",
            "python->nc",
            t0 + Duration::minutes(3),
            vec![("host", "h2")],
        ));
        match o3 {
            CorrelateOutcome::Opened(ep1_id) => assert_ne!(ep1_id, ep0_id),
            other => panic!("expected Opened(new_id), got {other:?}"),
        }
        assert_eq!(corr.episodes().len(), 2);
    }

    #[test]
    fn hub_degree_suppresses_nat_ip_cross_subject_merge_but_preserves_actor_self_merge() {
        let t0 = Utc::now();
        let day = t0.timestamp().div_euclid(86_400);
        let mut corr = EpisodeCorrelator::new(100, 3);

        // Pre-seed corporate NAT IP across >= 3 strictly prior days (`day - 3`, `day - 2`, `day - 1`)
        // with 3 distinct subjects -> now an established hub on `day`!
        for (offset, u) in [(3, "u1"), (2, "u2"), (1, "u3")] {
            corr.hub_tracker_mut()
                .observe("src_ip:203.0.113.10", u, day - offset);
        }
        assert!(corr.hub_tracker().is_hub("src_ip:203.0.113.10", day));

        // Alice and Bob both come from the corporate NAT IP -> MUST NOT merge!
        let alice_ep = match corr.ingest(mk_dev(
            "n1",
            "alice",
            "auth_new_asn",
            "AS64512",
            t0,
            vec![("src_ip", "203.0.113.10")],
        )) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened for alice, got {other:?}"),
        };
        let bob_ep = match corr.ingest(mk_dev(
            "n2",
            "bob",
            "auth_new_asn",
            "AS64512",
            t0 + Duration::minutes(1),
            vec![("src_ip", "203.0.113.10")],
        )) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened for bob, got {other:?}"),
        };
        assert_ne!(alice_ep, bob_ep);

        // Alice's OWN second deviation on the same NAT IP MUST still self-merge
        // (`DimScope::Actor` NEVER loses self-merge!), and `fingerprint` MUST
        // stay immutable across absorbs so Postgres upserts never collide on `id`.
        let fp_before = corr.episode_by_id(alice_ep).unwrap().fingerprint.clone();
        assert_eq!(
            corr.ingest(mk_dev(
                "n3",
                "alice",
                "principal_op",
                "iam:AttachRolePolicy",
                t0 + Duration::minutes(4),
                vec![("src_ip", "203.0.113.10")]
            )),
            CorrelateOutcome::Merged(alice_ep)
        );
        let ep = corr.episode_by_id(alice_ep).unwrap();
        assert_eq!(ep.deviation_count, 2);
        assert_eq!(ep.fingerprint, fp_before);
        assert!(ep.privileged);
        assert_eq!(corr.episodes().len(), 2);
    }

    #[test]
    fn idle_and_max_windows_and_dedup_and_exemplar_caps_and_stable_eviction_ids() {
        let t0 = Utc::now();
        let mut corr = EpisodeCorrelator::new(2, 16);

        let mut d1 = mk_dev("u1", "alice", "principal_op", "s3:List", t0, vec![]);
        d1.exemplar_event_uids = (0..40).map(|i| format!("evt_{i}")).collect();
        let id1 = match corr.ingest(d1.clone()) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };
        // Capped strictly at 32 exemplar UIDs.
        assert_eq!(
            corr.episode_by_id(id1).unwrap().exemplar_event_uids.len(),
            MAX_EXEMPLARS_PER_EPISODE
        );

        // Exact duplicate `deviation_uid` (from 30m late-arrival re-scan) is idempotent.
        assert_eq!(corr.ingest(d1), CorrelateOutcome::Duplicate(id1));
        assert_eq!(corr.episode_by_id(id1).unwrap().deviation_count, 1);

        // After 16 minutes idle (> 15m), alice opens a new episode.
        let id2 = match corr.ingest(mk_dev(
            "u2",
            "alice",
            "principal_op",
            "s3:Get",
            t0 + Duration::minutes(16),
            vec![],
        )) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };
        assert_ne!(id1, id2);

        // Hard cap `max_open_episodes = 2` evicts oldest idle episode (id1) via swap_remove;
        // stable ID lookup for id2 and id3 MUST NOT be corrupted by swap_remove!
        let id3 = match corr.ingest(mk_dev(
            "u3",
            "charlie",
            "principal_op",
            "ec2:RunInstances",
            t0 + Duration::minutes(20),
            vec![],
        )) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };
        assert_eq!(corr.episodes().len(), 2);
        assert!(corr.episode_by_id(id1).is_none());
        assert_eq!(corr.episode_by_id(id2).unwrap().primary_subject, "alice");
        assert_eq!(corr.episode_by_id(id3).unwrap().primary_subject, "charlie");
    }

    #[test]
    fn coverage_ready_mfa_privileged_and_benign_check_scoping_enforced() {
        // L3-P0-1: "ready" coverage normalizes cleanly by active_days.
        assert_eq!(normalize_coverage_label("ready", 0), "none");
        assert_eq!(normalize_coverage_label("ready", 2), "thin");
        assert_eq!(normalize_coverage_label("ready", 7), "warming");
        assert_eq!(normalize_coverage_label("ready", 14), "established");
        assert_eq!(normalize_coverage_label("READY", 30), "established");

        // L2-P1-5: `auth.user_mfa_method` is ALWAYS classified privileged.
        let (fam, kind, priv_flag) =
            classify_deviation_relation("auth.user_mfa_method", "alice", "totp_new");
        assert_eq!(fam, "identity");
        assert_eq!(kind, "user");
        assert!(priv_flag, "auth.user_mfa_method must be privileged");

        // L2-P2-1 / L2-P2-4: `cloud.principal_*` and `auth.user_mfa_method` are
        // excluded from `deploy_marker` and `tenured_peer_rollout`, and
        // `tenured_peer_rollout` covers ONLY the specific verified `(relation::object)`.
        let now = Utc::now();
        let inputs = BenignCheckInputs {
            episode_subject: "alice".into(),
            resource_scope: "tenant:default/subject:alice".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 20,
            relations: vec![
                "proc.host_binary".into(),
                "net.host_dst".into(),
                "cloud.principal_op_family".into(),
                "auth.user_mfa_method".into(),
            ],
            prior_human_ruling: None,
            tenured_peer_rollout_count: Some(5),
            tenured_peer_rollout_verified_behaviors: vec![
                format_behavior_scope_token("proc.host_binary", "curl"),
                format_behavior_scope_token("cloud.principal_op_family", "sts"),
                format_behavior_scope_token("auth.user_mfa_method", "fido2"),
            ],
            active_analyst_window_ref: Some("hsup_1".into()),
            deploy_marker_ref: Some("deploy_1".into()),
            checked_at: now,
            is_tier0_asset: false,
            active_agent_suppression_ref: None,
        };
        let (ui_checks, packet_checks) = evaluate_server_benign_checks(&inputs);

        let rollout = packet_checks
            .iter()
            .find(|c| c.check_id == "chk_tenured_peer_rollout")
            .expect("rollout check");
        assert_eq!(rollout.covered_behaviors, vec!["proc.host_binary::curl"]);
        let rollout_ui = ui_checks
            .iter()
            .find(|c| c.check_type == "tenured_peer_rollout")
            .unwrap();
        assert_eq!(rollout_ui.verified_behaviors, vec!["proc.host_binary::curl"]);

        let deploy = packet_checks
            .iter()
            .find(|c| c.check_id == "chk_deploy_deploy_1")
            .expect("deploy check");
        assert!(!deploy.covered_behaviors.iter().any(|b| b.contains("cloud.principal_")));
        assert!(!deploy.covered_behaviors.iter().any(|b| b.contains("auth.user_mfa_method")));
        assert!(deploy.covered_behaviors.contains(&"proc.host_binary".to_string()));
    }

    #[test]
    fn priority_score_damps_cold_start_and_recommended_query_omits_rank() {
        let est = compute_episode_priority_score(10.0, 2, true, "established", 0.0, 1, false);
        let cold = compute_episode_priority_score(10.0, 2, true, "none", 0.0, 1, false);
        assert!(est > cold, "cold-start coverage must be damped, never boosted");

        // `prune_expired` evicts closed episodes older than 2.5h while retaining active ones.
        let mut corr = EpisodeCorrelator::default();
        let now = Utc::now();
        let _ = corr.ingest(mk_dev("old1", "alice", "process.host_process", "curl", now - Duration::hours(4), vec![]));
        let _ = corr.ingest(mk_dev("cur1", "bob", "process.host_process", "curl", now - Duration::minutes(5), vec![]));
        assert_eq!(corr.episodes().len(), 2);
        let pruned = corr.prune_expired(now);
        assert_eq!(pruned, 1);
        assert_eq!(corr.episodes().len(), 1);
        assert_eq!(corr.episodes()[0].primary_subject, "bob");

        let m = mk_dev("q1", "alice", "principal_op", "iam:CreateAccessKey", Utc::now(), vec![])
            .to_measurement_record();
        let q = build_recommended_rule_query("alice", &[m], 1, false);
        assert!(q.contains("deviation.surprise_bits>="));
        assert!(
            !q.contains("deviation.baseline_version="),
            "rule query must not hardcode brittle baseline_version equality: {q}"
        );
        assert!(!q.contains("rank"));
        assert!(!q.contains("priority_score"));

        // Tenant-wide `network.domain_subdomain_cardinality` must NOT adopt sample host as a merge anchor.
        let dom_row = serde_json::json!({
            "time": Utc::now().to_rfc3339(),
            "device": { "hostname": "ws-sales-060.corp.local" },
            "deviation": {
                "relation": "network.domain_subdomain_cardinality",
                "subject": "footprintdns.com",
                "object": "distinct_subdomains",
                "observed": 16.0,
                "expected": 2.0,
                "surprise_bits": 8.0,
                "active_days": 0,
                "coverage": "none",
                "shadow": true,
                "origin_source_type": "windows_sysmon"
            }
        });
        let dom_in = DeviationInput::from_search_row(&dom_row, "default").expect("domain row");
        assert!(
            dom_in.link_keys.is_empty(),
            "domain subdomain rollup must not attach bystander host/IP link keys: {:?}",
            dom_in.link_keys
        );
    }

    #[test]
    fn enterprise_v2_relation_parity_and_four_cross_family_kill_chains() {
        // 1. Relation classification & sensitive-relation parity for all 12 Enterprise Baseline v2 relations.
        let cases = [
            ("cloud.principal_src_ip", "kafka-uat-ec2-role", "185.220.101.44", "cloud_iam", "principal", true, true),
            ("auth.user_auth_path", "svc_snow", "servicenow|local_password", "identity", "user", true, true),
            ("auth.src_ip_saas_fanout", "185.220.101.55", "apps:servicenow,splunk|users:alice,bob", "identity", "src_ip", true, true),
            ("auth.nonstandard_device_name", "zzblah", "shape:single:<A>|host:zzblah", "identity", "host", false, false),
            ("auth.nonexistent_user_probe", "198.51.100.77", "unknown_users:zz_admin,zzadd,zztest", "identity", "src_ip", false, false),
            ("auth.user_spn_fanout", "jdoe", "kerberoast_rc4:5spns", "identity", "user", true, true),
            ("auth.privileged_group_change", "it_helpdesk", "domain admins", "identity", "user", true, true),
            ("network.host_internal_lateral", "kafka-uat-01", "imds:169.254.169.254:80", "network", "host", true, true),
            ("network.host_internal_lateral", "ws-01", "10.0.5.20:445", "network", "host", false, false),
            ("network.process_destination", "web-01", "curl->ajsd833.tk", "network", "host", false, false),
            ("network.host_external_port", "web-01", "port:4352", "network", "host", false, false),
            ("dns.host_nxdomain_novel", "zzblah", "nx_bare:zzadd", "network", "host", false, false),
            ("dns.host_rare_query_type", "ws-01", "null", "network", "host", true, true),
            ("file.host_sensitive_or_burst", "ws-fin-412", "sensitive:/etc/shadow", "file", "host", true, true),
            ("registry.host_persistence", "ws-fin-412", r"reg:\currentversion\run\backdoor", "registry", "host", true, true),
        ];
        for (rel, subj, obj, exp_fam, exp_kind, exp_priv, exp_sens) in cases {
            let (fam, kind, priv_flag) = classify_deviation_relation(rel, subj, obj);
            assert_eq!(fam, exp_fam, "family mismatch for {rel}");
            assert_eq!(kind, exp_kind, "subject_kind mismatch for {rel}");
            assert_eq!(priv_flag, exp_priv, "privileged mismatch for {rel} ({obj})");
            let scoped = format_behavior_scope_token(rel, obj);
            assert_eq!(
                is_privileged_or_sensitive_relation(&scoped),
                exp_sens,
                "sensitive check mismatch for {scoped}"
            );
        }

        let t0 = Utc::now();

        // 2. Kill chain 1: `process + network + cloud_iam` (Kafka RCE -> IMDS -> AWS -> K8s).
        let mut c1 = EpisodeCorrelator::default();
        let row_rce = serde_json::json!({
            "time": t0.to_rfc3339(),
            "device": { "hostname": "kafka-uat-01" },
            "src_endpoint": { "ip": "10.0.5.12" },
            "deviation": {
                "relation": "process.host_parent_child",
                "subject": "kafka-uat-01",
                "object": "java->bash",
                "surprise_bits": 11.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "linux_auditd"
            }
        });
        let row_imds = serde_json::json!({
            "time": (t0 + Duration::seconds(20)).to_rfc3339(),
            "device": { "hostname": "kafka-uat-01" },
            "src_endpoint": { "ip": "10.0.5.12" },
            "deviation": {
                "relation": "network.host_internal_lateral",
                "subject": "kafka-uat-01",
                "object": "imds:169.254.169.254:80",
                "surprise_bits": 14.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "zeek"
            }
        });
        let row_aws = serde_json::json!({
            "time": (t0 + Duration::seconds(45)).to_rfc3339(),
            "src_endpoint": { "ip": "10.0.5.12" },
            "deviation": {
                "relation": "cloud.privileged_op",
                "subject": "kafka-uat-ec2-role",
                "object": "sts:assumerole|123456789012|prod-eks-admin",
                "surprise_bits": 15.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "aws_cloudtrail"
            }
        });
        let ep1 = c1.ingest(DeviationInput::from_search_row(&row_rce, "t1").unwrap()).episode_id();
        assert_eq!(
            c1.ingest(DeviationInput::from_search_row(&row_imds, "t1").unwrap()),
            CorrelateOutcome::Merged(ep1)
        );
        assert_eq!(
            c1.ingest(DeviationInput::from_search_row(&row_aws, "t1").unwrap()),
            CorrelateOutcome::Merged(ep1)
        );
        let ep1_rec = c1.episode_by_id(ep1).unwrap();
        assert!(ep1_rec.families.contains("process"));
        assert!(ep1_rec.families.contains("network"));
        assert!(ep1_rec.families.contains("cloud_iam"));
        assert!(ep1_rec.privileged);

        // 3. Kill chain 2: `web_api + identity` (Web Auth Bypass -> SaaS fan-out -> SSO bypass).
        let mut c2 = EpisodeCorrelator::default();
        let row_web = serde_json::json!({
            "time": t0.to_rfc3339(),
            "src_endpoint": { "ip": "185.220.101.55" },
            "deviation": {
                "relation": "web.route_query_param",
                "subject": "blah.auth.company.com/api/login",
                "object": "param:bypass_token",
                "surprise_bits": 8.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "cloudflare_http"
            }
        });
        let row_fanout = serde_json::json!({
            "time": (t0 + Duration::seconds(60)).to_rfc3339(),
            "src_endpoint": { "ip": "185.220.101.55" },
            "deviation": {
                "relation": "auth.src_ip_saas_fanout",
                "subject": "185.220.101.55",
                "object": "apps:blah.auth.company.com,servicenow,splunk|users:svc_snow,alice",
                "surprise_bits": 13.0,
                "active_days": 0,
                "coverage": "none",
                "shadow": false,
                "origin_source_type": "okta"
            }
        });
        let row_sso = serde_json::json!({
            "time": (t0 + Duration::seconds(90)).to_rfc3339(),
            "src_endpoint": { "ip": "185.220.101.55" },
            "deviation": {
                "relation": "auth.user_auth_path",
                "subject": "svc_snow",
                "object": "servicenow|local_password",
                "surprise_bits": 12.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "servicenow"
            }
        });
        let ep2 = c2.ingest(DeviationInput::from_search_row(&row_web, "t1").unwrap()).episode_id();
        assert_eq!(
            c2.ingest(DeviationInput::from_search_row(&row_fanout, "t1").unwrap()),
            CorrelateOutcome::Merged(ep2)
        );
        assert_eq!(
            c2.ingest(DeviationInput::from_search_row(&row_sso, "t1").unwrap()),
            CorrelateOutcome::Merged(ep2)
        );
        let ep2_rec = c2.episode_by_id(ep2).unwrap();
        assert!(ep2_rec.families.contains("web_api"));
        assert!(ep2_rec.families.contains("identity"));
        assert!(ep2_rec.privileged);

        // 4. Kill chain 3: `network (dns) + identity (auth)` (AI red-team `ZZADD`/`zzblah` probes).
        let mut c3 = EpisodeCorrelator::default();
        let row_dns = serde_json::json!({
            "time": t0.to_rfc3339(),
            "device": { "hostname": "zzblah" },
            "src_endpoint": { "ip": "10.0.9.99" },
            "deviation": {
                "relation": "dns.host_nxdomain_novel",
                "subject": "zzblah",
                "object": "nx_bare:zzadd",
                "surprise_bits": 10.0,
                "active_days": 0,
                "coverage": "none",
                "shadow": false,
                "origin_source_type": "zeek_dns"
            }
        });
        let row_dev = serde_json::json!({
            "time": (t0 + Duration::seconds(15)).to_rfc3339(),
            "device": { "hostname": "zzblah" },
            "src_endpoint": { "ip": "10.0.9.99" },
            "deviation": {
                "relation": "auth.nonstandard_device_name",
                "subject": "zzblah",
                "object": "shape:single:<A>|host:zzblah",
                "surprise_bits": 13.0,
                "active_days": 14,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "windows_event"
            }
        });
        let row_probe = serde_json::json!({
            "time": (t0 + Duration::seconds(30)).to_rfc3339(),
            "device": { "hostname": "zzblah" },
            "src_endpoint": { "ip": "10.0.9.99" },
            "deviation": {
                "relation": "auth.nonexistent_user_probe",
                "subject": "10.0.9.99",
                "object": "unknown_users:zz_admin,zzadd,zztest",
                "surprise_bits": 9.5,
                "active_days": 0,
                "coverage": "none",
                "shadow": false,
                "origin_source_type": "windows_event"
            }
        });
        let ep3 = c3.ingest(DeviationInput::from_search_row(&row_dns, "t1").unwrap()).episode_id();
        assert_eq!(
            c3.ingest(DeviationInput::from_search_row(&row_dev, "t1").unwrap()),
            CorrelateOutcome::Merged(ep3)
        );
        assert_eq!(
            c3.ingest(DeviationInput::from_search_row(&row_probe, "t1").unwrap()),
            CorrelateOutcome::Merged(ep3)
        );
        let ep3_rec = c3.episode_by_id(ep3).unwrap();
        assert!(ep3_rec.families.contains("network"));
        assert!(ep3_rec.families.contains("identity"));

        // 5. Kill chain 4: `process + file + registry` (Endpoint Persistence + Ransomware).
        let mut c4 = EpisodeCorrelator::default();
        let ep4 = c4
            .ingest(mk_dev(
                "e1",
                "ws-fin-412",
                "process.host_parent_child",
                "outlook.exe->powershell.exe",
                t0,
                vec![("host", "ws-fin-412")],
            ))
            .episode_id();
        assert_eq!(
            c4.ingest(mk_dev(
                "e2",
                "ws-fin-412",
                "registry.host_persistence",
                r"reg:\currentversion\run\backdoor",
                t0 + Duration::seconds(20),
                vec![("host", "ws-fin-412")],
            )),
            CorrelateOutcome::Merged(ep4)
        );
        assert_eq!(
            c4.ingest(mk_dev(
                "e3",
                "ws-fin-412",
                "file.host_sensitive_or_burst",
                "file_mutation_burst",
                t0 + Duration::seconds(40),
                vec![("host", "ws-fin-412")],
            )),
            CorrelateOutcome::Merged(ep4)
        );
        let ep4_rec = c4.episode_by_id(ep4).unwrap();
        assert!(ep4_rec.families.contains("process"));
        assert!(ep4_rec.families.contains("file"));
        assert!(ep4_rec.families.contains("registry"));
        assert!(ep4_rec.privileged);

        // 6. `network.process_destination` with public IP stitches hub-safely to stolen cloud IP.
        let mut c5 = EpisodeCorrelator::default();
        let row_proc_net = serde_json::json!({
            "time": t0.to_rfc3339(),
            "device": { "hostname": "web-01" },
            "deviation": {
                "relation": "network.process_destination",
                "subject": "web-01",
                "object": "curl->198.51.100.77",
                "surprise_bits": 11.0,
                "active_days": 15,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "linux_sysmon"
            }
        });
        let row_cloud_ip = serde_json::json!({
            "time": (t0 + Duration::seconds(30)).to_rfc3339(),
            "src_endpoint": { "ip": "198.51.100.77" },
            "deviation": {
                "relation": "cloud.principal_src_ip",
                "subject": "web-ec2-role",
                "object": "198.51.100.77",
                "surprise_bits": 13.0,
                "active_days": 15,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "aws_cloudtrail"
            }
        });
        let d_pn = DeviationInput::from_search_row(&row_proc_net, "t1").unwrap();
        assert_eq!(d_pn.family, "network");
        assert!(d_pn
            .link_keys
            .iter()
            .any(|(k, v)| k == "src_ip" && v == "198.51.100.77"));
        let ep5 = c5.ingest(d_pn).episode_id();
        assert_eq!(
            c5.ingest(DeviationInput::from_search_row(&row_cloud_ip, "t1").unwrap()),
            CorrelateOutcome::Merged(ep5)
        );
    }

    #[test]
    fn hub_degree_tracker_requires_three_strictly_prior_days_against_single_day_spray() {
        let mut tracker = HubDegreeTracker::new(16);
        let day = 20_500i64;

        // 16+ distinct targets sprayed on the SAME day MUST NOT promote to a hub!
        for i in 0..24 {
            tracker.observe("src_ip:198.51.100.77", &format!("victim_{i}"), day);
        }
        assert!(
            !tracker.is_hub("src_ip:198.51.100.77", day),
            "single-day 24-subject IP spray must NOT become a hub and split its own intrusion"
        );

        // Even with 2 strictly prior days (< 3), still NOT a hub!
        for i in 0..20 {
            tracker.observe("src_ip:198.51.100.88", &format!("u_{i}"), day - 2);
            tracker.observe("src_ip:198.51.100.88", &format!("u_{i}"), day - 1);
        }
        assert!(!tracker.is_hub("src_ip:198.51.100.88", day));

        // With 3 strictly prior days (`day - 3`, `day - 2`, `day - 1`) and >= 16 prior subjects -> hub!
        tracker.observe("src_ip:198.51.100.88", "u_0", day - 3);
        assert!(tracker.is_hub("src_ip:198.51.100.88", day));

        // Verify inside EpisodeCorrelator: 18 victims sprayed from one IP on the same day
        // all correlate into ONE single episode!
        let t0 = Utc.timestamp_opt(day * 86_400 + 3600, 0).unwrap();
        let mut corr = EpisodeCorrelator::new(100, 16);
        let mut first_ep = None;
        for i in 0..18 {
            let outcome = corr.ingest(mk_dev(
                &format!("spray_{i}"),
                &format!("user_{i}"),
                "auth.user_login",
                "vpn_edge",
                t0 + Duration::seconds(i as i64 * 5),
                vec![("src_ip", "198.51.100.200")],
            ));
            let ep_id = outcome.episode_id();
            match first_ep {
                None => first_ep = Some(ep_id),
                Some(expected) => assert_eq!(ep_id, expected, "spray victim {i} must stay in one episode"),
            }
        }
        assert_eq!(corr.episodes().len(), 1);
    }

    #[test]
    fn substring_private_diamond_and_admin_host_not_falsely_privileged() {
        // "private" and "diamond" must NOT trigger `"priv"` / `"iam"` substring false positives!
        for (rel, subj, obj) in [
            ("network.private_endpoint", "web-01", "10.0.1.5"),
            ("process.diamond_worker", "ws-admin-01", "diamond.exe"),
            ("app.private_data_sync", "root-monitor", "sync_job"),
            ("auth.user_login", "system_health_check", "us-east"),
            ("file.host_write", "admin-laptop", "/tmp/report.csv"),
        ] {
            let (_fam, _kind, priv_flag) = classify_deviation_relation(rel, subj, obj);
            assert!(
                !priv_flag,
                "routine deviation ({rel}, {subj}, {obj}) must NOT be classified privileged"
            );
            assert!(
                !is_privileged_or_sensitive_relation(&format_behavior_scope_token(rel, obj)),
                "routine deviation ({rel}, {obj}) must NOT be marked sensitive"
            );
        }

        // `dns.host_rare_query_type` MUST be sensitive!
        assert!(is_privileged_or_sensitive_relation("dns.host_rare_query_type"));
        assert!(is_privileged_or_sensitive_relation("dns.host_rare_query_type::txt"));

        // Explicit `deviation.family`, `deviation.privileged`, and `deviation.tenant_id`
        // fields on search rows are honored over inferred defaults.
        let explicit_row = serde_json::json!({
            "time": Utc::now().to_rfc3339(),
            "deviation": {
                "relation": "custom.diamond_private_check",
                "subject": "root-box",
                "object": "normal_op",
                "family": "custom_family",
                "privileged": false,
                "tenant_id": "Tenant-Alpha",
                "surprise_bits": 7.5,
                "active_days": 15,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "custom_src"
            }
        });
        let parsed = DeviationInput::from_search_row(&explicit_row, "default").unwrap();
        assert_eq!(parsed.family, "custom_family");
        assert!(!parsed.privileged);
        assert_eq!(parsed.tenant_id, "tenant-alpha");

        let explicit_priv_row = serde_json::json!({
            "time": Utc::now().to_rfc3339(),
            "_tenant_id": "Tenant-Beta",
            "deviation": {
                "relation": "custom.novel_op",
                "subject": "alice",
                "object": "secret_action",
                "privileged": true,
                "surprise_bits": 12.0,
                "active_days": 20,
                "coverage": "established",
                "shadow": false,
                "origin_source_type": "custom_src"
            }
        });
        let parsed_priv = DeviationInput::from_search_row(&explicit_priv_row, "default").unwrap();
        assert!(parsed_priv.privileged);
        assert_eq!(parsed_priv.tenant_id, "tenant-beta");
    }

    #[test]
    fn correlator_retains_top_64_strongest_measurements_evicting_weakest_non_privileged() {
        let t0 = Utc::now();
        let mut corr = EpisodeCorrelator::new(100, 16);
        let mut ep_id = None;

        // Flood episode with 70 low-surprise non-privileged padding deviations (surprise 2.0..=8.9).
        for i in 0..70 {
            let mut dev = mk_dev(
                &format!("pad_{i}"),
                "alice",
                "process.host_process",
                &format!("helper_{i}"),
                t0 + Duration::seconds(i as i64),
                vec![],
            );
            dev.privileged = false;
            dev.surprise_bits = 2.0 + (i as f64) * 0.1;
            let id = corr.ingest(dev).episode_id();
            ep_id = Some(id);
        }

        // Now append a late high-surprise privileged deviation after the first 64!
        let mut critical = mk_dev(
            "crit_priv",
            "alice",
            "cloud.privileged_op",
            "iam:AttachRolePolicy",
            t0 + Duration::seconds(80),
            vec![],
        );
        critical.privileged = true;
        critical.surprise_bits = 18.5;
        assert_eq!(corr.ingest(critical), CorrelateOutcome::Merged(ep_id.unwrap()));

        let ep = corr.episode_by_id(ep_id.unwrap()).unwrap();
        assert_eq!(ep.measurements.len(), MAX_MEASUREMENTS_PER_EPISODE);
        assert_eq!(
            ep.measurements[0].deviation_uid, "crit_priv",
            "strongest privileged measurement must be retained at index 0"
        );
        assert!(ep.privileged);
        assert!(ep.privileged_measurement_uids.contains("crit_priv"));
        // The weakest padding rows (`pad_0`..`pad_6`) must have been evicted!
        assert!(
            !ep.measurements.iter().any(|m| m.deviation_uid == "pad_0"),
            "weakest padding measurement must be evicted when cap is exceeded"
        );

        // P1-13 Round-6 deterministic tie-breaker & sensitive-relation eviction regression:
        // 62 entries `u01..=u62` (surprise 12.0), tied `u63` & `u64` (surprise 5.0), incoming
        // `u65` (surprise 10.0) MUST evict `u64` (LAST in `(m_priv DESC, m_surprise DESC, uid ASC)`)
        // and preserve `u01..=u63`, matching PostgreSQL 100%!
        let mut tie_corr = EpisodeCorrelator::default();
        let mut tie_ep_id = None;
        for i in 1..=64u32 {
            let mut dev = mk_dev(
                &format!("u{i:02}"),
                "bob",
                "process.host_process",
                &format!("bin_{i:02}"),
                t0 + Duration::seconds(i as i64),
                vec![],
            );
            dev.privileged = false;
            dev.surprise_bits = if i <= 62 { 12.0 } else { 5.0 };
            tie_ep_id = Some(tie_corr.ingest(dev).episode_id());
        }
        let mut incoming_u65 = mk_dev(
            "u65",
            "bob",
            "process.host_process",
            "bin_65",
            t0 + Duration::seconds(70),
            vec![],
        );
        incoming_u65.privileged = false;
        incoming_u65.surprise_bits = 10.0;
        let _ = tie_corr.ingest(incoming_u65);
        let tie_ep = tie_corr.episode_by_id(tie_ep_id.unwrap()).unwrap();
        assert_eq!(tie_ep.measurements.len(), MAX_MEASUREMENTS_PER_EPISODE);
        assert!(
            tie_ep.measurements.iter().any(|m| m.deviation_uid == "u63"),
            "tied u63 (ord 63) MUST be preserved when u65 arrives"
        );
        assert!(
            !tie_ep.measurements.iter().any(|m| m.deviation_uid == "u64"),
            "tied u64 (ord 64, last in uid ASC) MUST be evicted when u65 arrives"
        );
        assert!(tie_ep.measurements.iter().any(|m| m.deviation_uid == "u65"));

        // P1-13 Round-7: Canonical privileged object (`cloud.operation` + `iam:policy_write`)
        // AND scoped `::object` relation (`auth.user_auth_path::local_password`) MUST classify
        // as rank-privileged even with `privileged = false` and `privileged_budget_30d = 0`!
        let mut legacy_obj_dev = mk_dev("leg_obj", "bob", "cloud.operation", "iam:policy_write", t0, vec![]);
        legacy_obj_dev.privileged = false;
        legacy_obj_dev.privileged_budget_30d = 0;
        legacy_obj_dev.surprise_bits = 1.0;
        assert!(is_measurement_rank_privileged(&legacy_obj_dev.to_measurement_record()));

        let mut scoped_rel_dev = mk_dev(
            "scoped_rel",
            "bob",
            "auth.user_auth_path::local_password",
            "",
            t0,
            vec![],
        );
        scoped_rel_dev.privileged = false;
        scoped_rel_dev.privileged_budget_30d = 0;
        scoped_rel_dev.surprise_bits = 1.0;
        assert!(is_measurement_rank_privileged(&scoped_rel_dev.to_measurement_record()));

        // P1-13 Round-8: Repeated `::` delimiter retains entire remainder (`iam:policy_write::extra`
        // -> NOT privileged), while ASCII tab/CR/LF whitespace is trimmed identically to PG!
        let mut extra_delim = mk_dev(
            "extra_delim",
            "bob",
            "cloud.operation::iam:policy_write::extra",
            "",
            t0,
            vec![],
        );
        extra_delim.privileged = false;
        extra_delim.privileged_budget_30d = 0;
        assert!(!is_measurement_rank_privileged(&extra_delim.to_measurement_record()));

        let mut ws_obj = mk_dev(
            "ws_obj",
            "bob",
            "cloud.operation",
            "\t\niam:policy_write\r\n",
            t0,
            vec![],
        );
        ws_obj.privileged = false;
        ws_obj.privileged_budget_30d = 0;
        assert!(is_measurement_rank_privileged(&ws_obj.to_measurement_record()));
    }

    #[test]
    fn prior_human_ruling_matches_exact_object_scoped_behaviors_only() {
        let now = Utc::now();
        let ruling_id = Uuid::new_v4();

        // Bare relation without `::object` NEVER matches!
        assert!(match_prior_ruling_behaviors(
            &["process.host_process".into()],
            &["process.host_process".into()],
            false
        )
        .is_empty());

        // Different object under the same relation MUST NOT match!
        assert!(match_prior_ruling_behaviors(
            &["process.host_process::mimikatz.exe".into()],
            &["process.host_process::curl".into()],
            false
        )
        .is_empty());

        // Exact `(relation::object)` subset matches cleanly.
        assert_eq!(
            match_prior_ruling_behaviors(
                &["process.host_process::curl".into()],
                &[
                    "process.host_process::curl".into(),
                    "process.host_process::jq".into(),
                ],
                false
            ),
            vec!["process.host_process::curl"]
        );

        // Even on an exact fingerprint match (`exact_fingerprint_match = true`),
        // a brand-new behavior added later MUST reject the entire ruling match
        // (NO fingerprint-only short-circuit!).
        let matched_with_priv = match_prior_ruling_behaviors(
            &[
                "process.host_process::curl".into(),
                "cloud.privileged_op::iam:attachrolepolicy".into(),
            ],
            &["process.host_process::curl".into()],
            true,
        );
        assert!(
            matched_with_priv.is_empty(),
            "ruling on {{curl}} must NOT confirm when privileged op is absorbed into same fp"
        );

        let matched_with_bash = match_prior_ruling_behaviors(
            &[
                "process.host_process::curl".into(),
                "process.host_process::bash".into(),
            ],
            &["process.host_process::curl".into()],
            true,
        );
        assert!(
            matched_with_bash.is_empty(),
            "benign ruling on {{process.host_process::curl}} for fp-1 must NOT confirm when {{process.host_process::bash}} is later absorbed into fp-1"
        );

        let inputs_expanded = BenignCheckInputs {
            episode_subject: "alice".into(),
            resource_scope: "tenant:default/subject:alice".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 20,
            relations: vec![
                "process.host_process::curl".into(),
                "process.host_process::bash".into(),
            ],
            prior_human_ruling: Some(("benign".into(), ruling_id, Some("approved curl".into()))),
            tenured_peer_rollout_count: None,
            tenured_peer_rollout_verified_behaviors: Vec::new(),
            active_analyst_window_ref: None,
            deploy_marker_ref: None,
            checked_at: now,
            is_tier0_asset: false,
            active_agent_suppression_ref: None,
        };
        // Passing `None` MUST fail closed (never blanket-cover `input.relations`!).
        let (ui_none, pkt_none) = evaluate_server_benign_checks(&inputs_expanded);
        assert_eq!(
            ui_none
                .iter()
                .find(|c| c.check_type == "prior_human_ruling")
                .unwrap()
                .outcome,
            "not_checkable"
        );
        assert!(
            !pkt_none
                .iter()
                .any(|c| c.check_id == format!("chk_human_ruling_{ruling_id}")),
            "evaluate_server_benign_checks(None) must fail closed for prior_human_ruling"
        );

        // Passing only partial ruling tokens `{curl}` against `{curl, bash}` MUST NOT confirm!
        let (ui_partial, pkt_partial) = evaluate_server_benign_checks_with_ruling_scope(
            &inputs_expanded,
            Some(&["process.host_process::curl".into()]),
        );
        assert_eq!(
            ui_partial
                .iter()
                .find(|c| c.check_type == "prior_human_ruling")
                .unwrap()
                .outcome,
            "not_checkable"
        );
        assert!(
            !pkt_partial
                .iter()
                .any(|c| c.check_id == format!("chk_human_ruling_{ruling_id}")),
            "partial prior ruling must NEVER confirm when unreviewed behavior bash is present"
        );

        // Exact full coverage (`{curl}` covered by `{curl}`) DOES confirm!
        let inputs_exact = BenignCheckInputs {
            relations: vec!["process.host_process::curl".into()],
            ..inputs_expanded
        };
        let exact_matched = match_prior_ruling_behaviors(
            &["process.host_process::curl".into()],
            &["process.host_process::curl".into()],
            true,
        );
        assert_eq!(exact_matched, vec!["process.host_process::curl"]);
        let (ui_checks, packet_checks) =
            evaluate_server_benign_checks_with_ruling_scope(&inputs_exact, Some(&exact_matched));
        let ruling_chk = packet_checks
            .iter()
            .find(|c| c.check_id == format!("chk_human_ruling_{ruling_id}"))
            .expect("human ruling check");
        assert_eq!(ruling_chk.covered_behaviors, vec!["process.host_process::curl"]);
        let ui_ruling = ui_checks
            .iter()
            .find(|c| c.check_type == "prior_human_ruling")
            .unwrap();
        assert_eq!(ui_ruling.outcome, "confirmed");
        assert_eq!(ui_ruling.verified_behaviors, vec!["process.host_process::curl"]);
    }

    #[test]
    fn custom_privileged_measurement_carries_flag_and_blocks_tenured_peer_rollout() {
        let now = Utc::now();
        let mut dev = mk_dev(
            "custom_priv_1",
            "alice",
            "custom.idp_breakglass_admin_login",
            "breakglass_console",
            now,
            vec![],
        );
        // Custom relation name does not match built-in prefixes, so ONLY `privileged = true` marks it privileged!
        dev.privileged = true;
        dev.privileged_budget_30d = 0;

        let rec = dev.to_measurement_record();
        assert!(rec.privileged, "BaselineMeasurementRecord must preserve DeviationInput.privileged");
        assert!(
            is_privileged_or_sensitive_measurement(&rec),
            "custom privileged measurement must be recognized as privileged"
        );

        // Serde round-trip keeps `privileged: true`, and legacy JSON without `privileged` defaults to `false`.
        let serialized = serde_json::to_value(&rec).unwrap();
        assert_eq!(serialized["privileged"], serde_json::json!(true));
        let mut legacy = serialized.clone();
        legacy.as_object_mut().unwrap().remove("privileged");
        let parsed_legacy: BaselineMeasurementRecord = serde_json::from_value(legacy).unwrap();
        assert!(!parsed_legacy.privileged);

        let token = format_behavior_scope_token(&rec.relation, &rec.object);
        let inputs = BenignCheckInputs {
            episode_subject: "alice".into(),
            resource_scope: "tenant:default/subject:alice".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 20,
            relations: vec![token.clone()],
            prior_human_ruling: Some(("benign".into(), Uuid::new_v4(), Some("old".into()))),
            tenured_peer_rollout_count: Some(6),
            tenured_peer_rollout_verified_behaviors: vec![token.clone()],
            active_analyst_window_ref: Some("win_1".into()),
            deploy_marker_ref: Some("dep_1".into()),
            checked_at: now,
            is_tier0_asset: false,
            active_agent_suppression_ref: None,
        };
        let (ui_checks, packet_checks) =
            evaluate_server_benign_checks_for_measurements(&inputs, &[rec], Some(&[token.clone()]));

        // `tenured_peer_rollout` MUST be refuted (NOT confirmed) for custom privileged definitions!
        let rollout_ui = ui_checks
            .iter()
            .find(|c| c.check_type == "tenured_peer_rollout")
            .unwrap();
        assert_eq!(rollout_ui.outcome, "refuted");
        assert!(rollout_ui.verified_behaviors.is_empty());
        assert!(
            !packet_checks
                .iter()
                .any(|c| c.check_id == "chk_tenured_peer_rollout"),
            "privileged custom measurement must NEVER emit confirmed tenured_peer_rollout check"
        );

        // `prior_human_ruling`, `analyst_window`, and `deploy_marker` MUST NOT cover the privileged token!
        assert!(
            !packet_checks
                .iter()
                .any(|c| c.covered_behaviors.contains(&token)),
            "no server benign check may cover a privileged custom measurement: {packet_checks:?}"
        );
    }

    #[test]
    fn recommended_rule_query_strips_wildcards_and_control_chars_and_exact_literal_fails_closed() {
        assert!(format_npl_exact_literal("alice").is_some());
        assert!(format_npl_exact_literal("*").is_none());
        assert!(format_npl_exact_literal("alice*").is_none());
        assert!(format_npl_exact_literal("al?ce").is_none());
        assert!(format_npl_exact_literal("alice\n| head 1").is_none());
        // `format_npl_quoted_literal` retains wildcard support for explicit `*vhost*` patterns.
        assert_eq!(
            format_npl_quoted_literal("*shop*").as_deref(),
            Some("\"*shop*\"")
        );

        let now = Utc::now();
        let mut m = mk_dev(
            "wild_1",
            "alice*",
            "process.*host?proc\n",
            "curl*",
            now,
            vec![],
        )
        .to_measurement_record();
        m.origin_source_type = "sysmon*?\r\n".into();

        let q_dev = build_recommended_rule_query("alice*?", &[m.clone()], 1, false);
        assert!(!q_dev.contains('*'), "deviations query leaked `*`: {q_dev}");
        assert!(!q_dev.contains('?'), "deviations query leaked `?`: {q_dev}");
        assert!(!q_dev.contains('\n'), "deviations query leaked newline: {q_dev}");
        assert!(
            nanosiem_core::query::parse_query(&q_dev).is_ok(),
            "recommended deviations query must parse as valid nPL: {q_dev}"
        );

        let q_logs = build_recommended_rule_query("alice*?\n\"'", &[m], 1, true);
        assert!(!q_logs.contains('*'), "logs query leaked `*`: {q_logs}");
        assert!(!q_logs.contains('?'), "logs query leaked `?`: {q_logs}");
        assert!(!q_logs.contains('\n'), "logs query leaked newline: {q_logs}");
        assert!(
            nanosiem_core::query::parse_query(&q_logs).is_ok(),
            "recommended logs query must parse as valid nPL: {q_logs}"
        );

        // Pure-wildcard subject `"*"` MUST fail closed (never emit `user.name="*"` or `""`)!
        let q_star = build_recommended_rule_query("*", &[], 1, true);
        assert!(!q_star.contains('*'), "pure wildcard subject leaked `*`: {q_star}");
        assert!(q_star.contains("__invalid_subject__"));
        assert!(nanosiem_core::query::parse_query(&q_star).is_ok());
    }

    #[test]
    fn hub_degree_tracker_evicts_lowest_degree_and_oldest_preserving_established_hubs() {
        let day = 20_500i64;
        // Small capacity = 3 so we can deterministically verify eviction order.
        let mut tracker = HubDegreeTracker::with_capacity(3, 3);

        // Key 1: lexicographically SMALLEST key (`src_ip:0.0.0.1`), established hub across 3 prior days!
        for offset in [3, 2, 1] {
            for u in ["u1", "u2", "u3"] {
                tracker.observe("src_ip:0.0.0.1", u, day - offset);
            }
        }
        assert!(tracker.is_hub("src_ip:0.0.0.1", day));

        // Key 2: medium degree (2 subjects), seen recently on `day`.
        tracker.observe("src_ip:5.5.5.5", "a", day);
        tracker.observe("src_ip:5.5.5.5", "b", day);

        // Key 3: lexicographically LARGEST key (`src_ip:9.9.9.9`), degree 1, older (`day - 2`).
        tracker.observe("src_ip:9.9.9.9", "only_one", day - 2);
        assert_eq!(tracker.len(), 3);

        // Insert 20 new low-degree junk keys (`src_ip:z_flood_*`) on `day`:
        // Established hub `src_ip:0.0.0.1` AND higher-degree `src_ip:5.5.5.5` MUST survive,
        // while lowest-degree / oldest key `src_ip:9.9.9.9` is evicted first!
        for i in 0..20 {
            tracker.observe(&format!("src_ip:z_flood_{i:02}"), "junk_user", day);
        }
        assert_eq!(tracker.len(), 3);
        assert!(
            tracker.is_hub("src_ip:0.0.0.1", day),
            "lexicographically smallest established hub MUST NOT be evicted by low-degree flood"
        );
        assert_eq!(
            tracker.distinct_degree("src_ip:5.5.5.5", day),
            2,
            "higher-degree key must outlive degree-1 flood keys"
        );
        assert_eq!(
            tracker.distinct_degree("src_ip:9.9.9.9", day),
            0,
            "lowest-degree / oldest-last-seen key must be evicted first"
        );

        // Tie-break on equal degree: oldest-last-seen key is evicted before fresher key!
        let mut tie = HubDegreeTracker::with_capacity(10, 2);
        tie.observe("src_ip:1.1.1.1", "u_fresh", day);
        tie.observe("src_ip:9.9.9.9", "u_stale", day - 4);
        tie.observe("src_ip:5.5.5.5", "u_new", day);
        assert_eq!(tie.distinct_degree("src_ip:1.1.1.1", day), 1);
        assert_eq!(tie.distinct_degree("src_ip:5.5.5.5", day), 1);
        assert_eq!(
            tie.distinct_degree("src_ip:9.9.9.9", day),
            0,
            "among equal-degree keys, oldest-last-seen must be evicted instead of lexicographically smallest"
        );
    }

    #[test]
    fn rollback_and_forget_deviations_allow_clean_retry_after_failed_db_write() {
        let t0 = Utc::now();
        let mut corr = EpisodeCorrelator::new(100, 16);
        let mut undo = HashMap::new();

        let d1 = mk_dev("u_fail_1", "alice", "process.host_process", "curl", t0, vec![]);
        let ep_id = corr.ingest_tracking_undo(d1.clone(), &mut undo).episode_id();
        assert_eq!(corr.episodes().len(), 1);

        // Simulate failed DB write -> roll back newly opened episode!
        let prev = undo.remove(&ep_id).flatten();
        corr.rollback_episode(ep_id, prev);
        assert!(corr.episodes().is_empty());

        // Retry MUST re-open (NOT return Duplicate)!
        let retry_outcome = corr.ingest(d1);
        assert!(matches!(retry_outcome, CorrelateOutcome::Opened(_)));
        let persisted_id = retry_outcome.episode_id();

        // Now simulate a 2nd deviation merging into persisted_id and failing to persist.
        let mut undo2 = HashMap::new();
        let d2 = mk_dev(
            "u_fail_2",
            "alice",
            "process.host_process",
            "wget",
            t0 + Duration::seconds(30),
            vec![],
        );
        assert_eq!(
            corr.ingest_tracking_undo(d2.clone(), &mut undo2),
            CorrelateOutcome::Merged(persisted_id)
        );
        assert_eq!(corr.episode_by_id(persisted_id).unwrap().deviation_count, 2);

        let prev2 = undo2.remove(&persisted_id).flatten();
        corr.rollback_episode(persisted_id, prev2);
        assert_eq!(corr.episode_by_id(persisted_id).unwrap().deviation_count, 1);

        // Retry of d2 MUST merge again (NOT Duplicate)!
        assert_eq!(corr.ingest(d2), CorrelateOutcome::Merged(persisted_id));
        assert_eq!(corr.episode_by_id(persisted_id).unwrap().deviation_count, 2);
    }

    #[test]
    fn late_arriving_historical_deviation_not_pruned_across_30_overlap_ticks() {
        let t0 = Utc::now();
        let event_ts = t0 - Duration::hours(6);
        let mut corr = EpisodeCorrelator::default();

        // Late CloudTrail/pull-connector deviation: event_time is 6 hours ago, ingested NOW!
        let mut late_dev = mk_dev(
            "late-ct-uid-1",
            "arn:aws:iam::123:user/alice",
            "cloud.privileged_op",
            "iam:CreateAccessKey",
            event_ts,
            vec![("src_ip", "198.51.100.77")],
        );
        late_dev.ingest_time = t0;

        let opened_id = match corr.ingest_at(late_dev.clone(), t0) {
            CorrelateOutcome::Opened(id) => id,
            other => panic!("expected Opened, got {other:?}"),
        };

        // Episode preserves exact historical event timestamps while tracking recent activity.
        let ep = corr.episode_by_id(opened_id).expect("opened episode").clone();
        assert_eq!(ep.first_seen, event_ts);
        assert_eq!(ep.last_seen, event_ts);
        assert_eq!(ep.last_touched_ms, t0.timestamp_millis());

        // Simulate 30 subsequent 1-minute overlap ticks: episode MUST NOT be pruned and
        // re-processing the same deviation MUST return Duplicate on every single tick!
        for tick in 1..=30 {
            let tick_now = t0 + Duration::minutes(tick);
            let pruned = corr.prune_expired(tick_now);
            assert_eq!(
                pruned, 0,
                "late-arriving episode must NOT be pruned at tick +{tick}m"
            );
            assert!(corr.episode_by_id(opened_id).is_some());

            match corr.ingest_at(late_dev.clone(), tick_now) {
                CorrelateOutcome::Duplicate(id) => assert_eq!(id, opened_id),
                other => {
                    panic!("expected Duplicate on overlap tick +{tick}m, got {other:?}");
                }
            }
        }

        // Backlog catch-up case: BOTH event_time (6h old) AND ingest_time (4h old) are >2.5h old,
        // correlated at wall-clock `t0` via `ingest_at` -> MUST STILL survive overlap ticks!
        let mut backlog_dev = mk_dev(
            "backlog-old-uid-2",
            "bob",
            "process.host_process",
            "curl",
            t0 - Duration::hours(6),
            vec![],
        );
        backlog_dev.ingest_time = t0 - Duration::hours(4);
        let backlog_id = corr.ingest_at(backlog_dev.clone(), t0).episode_id();
        assert_eq!(corr.prune_expired(t0 + Duration::minutes(30)), 0);
        assert_eq!(
            corr.ingest_at(backlog_dev, t0 + Duration::minutes(30)),
            CorrelateOutcome::Duplicate(backlog_id)
        );

        // Once wall-clock advances past 2.5h of inactivity, BOTH idle episodes prune cleanly!
        let after_expiry = t0
            + Duration::seconds(EPISODE_MAX_WINDOW_SECS + LATE_ARRIVAL_OVERLAP_SECS + 60);
        assert_eq!(corr.prune_expired(after_expiry), 2);
        assert!(corr.episodes().is_empty());

        // Rehydrating a persisted episode onto a cold correlator suppresses overlap re-opens.
        let mut cold_corr = EpisodeCorrelator::default();
        let mut rehydrated = ep.clone();
        rehydrated.last_touched_ms = (t0 + Duration::minutes(10)).timestamp_millis();
        assert!(cold_corr.rehydrate_episode(rehydrated.clone()));
        assert!(!cold_corr.rehydrate_episode(rehydrated)); // duplicate fingerprint ignored
        assert_eq!(
            cold_corr.ingest_at(late_dev, t0 + Duration::minutes(15)),
            CorrelateOutcome::Duplicate(opened_id)
        );
    }

    #[test]
    fn rc5_new_relations_classify_properly_and_off_hours_is_privileged() {
        let (fam1, kind1, priv1) = classify_deviation_relation(
            "temporal.off_hours_privileged",
            "alice",
            "weekend_03utc:admin_login",
        );
        assert_eq!(fam1, "identity");
        assert_eq!(kind1, "user");
        assert!(priv1, "temporal.off_hours_privileged must be privileged");
        assert!(is_privileged_or_sensitive_relation(
            "temporal.off_hours_privileged"
        ));
        assert!(is_privileged_or_sensitive_relation(
            "temporal.off_hours_privileged::weekend_03utc"
        ));

        let (fam2, kind2, priv2) = classify_deviation_relation(
            "process.cadence_automation_burst",
            "ws-eng-01",
            "python3:30s_periodic",
        );
        assert_eq!(fam2, "process");
        assert_eq!(kind2, "host");
        assert!(!priv2);

        let (fam3, kind3, priv3) = classify_deviation_relation(
            "sequence.transition_rare",
            "app-prod-02",
            "curl->sh->crontab",
        );
        assert_eq!(fam3, "process");
        assert_eq!(kind3, "host");
        assert!(!priv3);
    }

    #[test]
    fn rc5_tier0_blocks_peer_rollout_deploy_and_agent_suppression_while_allowing_human_checks() {
        use super::super::packet::{verify_benign_closure, AiClosureProposal};

        let now = Utc::now();
        let ruling_id = Uuid::new_v4();
        let token = format_behavior_scope_token("process.host_process", "curl");
        let m = mk_dev("m1", "dc01", "process.host_process", "curl", now, vec![])
            .to_measurement_record();

        let tier0_inputs = BenignCheckInputs {
            episode_subject: "dc01".into(),
            resource_scope: "tenant:default/subject:dc01".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 30,
            relations: vec![token.clone()],
            prior_human_ruling: Some(("benign".into(), ruling_id, Some("approved".into()))),
            tenured_peer_rollout_count: Some(12),
            tenured_peer_rollout_verified_behaviors: vec![token.clone()],
            active_analyst_window_ref: Some("change_window:cw1".into()),
            deploy_marker_ref: Some("deploy_window:dw1".into()),
            checked_at: now,
            is_tier0_asset: true,
            active_agent_suppression_ref: Some("supp-123".into()),
        };

        let (ui_checks, packet_checks) = evaluate_server_benign_checks_for_measurements(
            &tier0_inputs,
            &[m],
            Some(&[token.clone()]),
        );

        // Tier-0 MUST block `tenured_peer_rollout`, `deploy_marker`, and `agent_suppression`!
        for blocked in ["tenured_peer_rollout", "deploy_marker", "agent_suppression"] {
            let ui = ui_checks
                .iter()
                .find(|c| c.check_type == blocked)
                .unwrap_or_else(|| panic!("missing UI check {blocked}"));
            assert_eq!(
                ui.outcome, "refuted",
                "Tier-0 must refute {blocked}, got {}",
                ui.outcome
            );
            assert!(ui.verified_behaviors.is_empty());
        }
        assert!(
            !packet_checks.iter().any(|c| matches!(
                c.kind,
                BenignCheckKind::KnownMaintenanceTask
                    | BenignCheckKind::VerifiedDeployment
                    | BenignCheckKind::AgentSuppression
            )),
            "Tier-0 must NEVER emit Confirmed rollout/deploy/agent_suppression checks: {packet_checks:?}"
        );

        // Tier-0 MUST STILL allow `prior_human_ruling` and explicit human `analyst_window`!
        let human_ruling = packet_checks
            .iter()
            .find(|c| c.kind == BenignCheckKind::HumanAnalystPrecedent)
            .expect("prior_human_ruling must remain confirmed on Tier-0");
        assert_eq!(human_ruling.outcome, BenignCheckOutcome::Confirmed);
        let human_window = packet_checks
            .iter()
            .find(|c| c.kind == BenignCheckKind::ApprovedChangeWindow)
            .expect("explicit human analyst_window must remain confirmed on Tier-0");
        assert_eq!(human_window.outcome, BenignCheckOutcome::Confirmed);

        let proposal = AiClosureProposal {
            cited_check_id: Some(human_ruling.check_id.clone()),
            subject: "dc01".into(),
            resource_scope: "tenant:default/subject:dc01".into(),
            interval_start: now - Duration::minutes(5),
            interval_end: now,
            consequential_behaviors: vec![token],
        };
        assert!(verify_benign_closure(&proposal, &packet_checks).is_ok());
    }

    #[test]
    fn rc5_agent_suppression_confirms_non_privileged_and_blocks_privileged_and_auth() {
        use super::super::packet::{verify_benign_closure, AiClosureProposal};

        let now = Utc::now();
        let token = format_behavior_scope_token("process.host_process", "jq");
        let routine_m = mk_dev("r1", "app-01", "process.host_process", "jq", now, vec![])
            .to_measurement_record();

        let ok_inputs = BenignCheckInputs {
            episode_subject: "app-01".into(),
            resource_scope: "tenant:default/subject:app-01".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 20,
            relations: vec![token.clone()],
            prior_human_ruling: None,
            tenured_peer_rollout_count: None,
            tenured_peer_rollout_verified_behaviors: Vec::new(),
            active_analyst_window_ref: None,
            deploy_marker_ref: None,
            checked_at: now,
            is_tier0_asset: false,
            active_agent_suppression_ref: Some("hsup_abc".into()),
        };
        let (ui_ok, pkt_ok) =
            evaluate_server_benign_checks_for_measurements(&ok_inputs, &[routine_m], None);
        let ui_supp = ui_ok
            .iter()
            .find(|c| c.check_type == "agent_suppression")
            .unwrap();
        assert_eq!(ui_supp.outcome, "confirmed");
        assert_eq!(ui_supp.verified_behaviors, vec![token.clone()]);

        let pkt_supp = pkt_ok
            .iter()
            .find(|c| c.kind == BenignCheckKind::AgentSuppression)
            .expect("expected Confirmed AgentSuppression check");
        assert_eq!(pkt_supp.check_id, "chk_agent_suppression_hsup_abc");
        assert_eq!(pkt_supp.outcome, BenignCheckOutcome::Confirmed);
        assert_eq!(pkt_supp.evidence_ref, "agent_suppression:hsup_abc");
        assert_eq!(
            serde_json::to_value(pkt_supp.kind).unwrap(),
            serde_json::json!("agent_suppression")
        );

        let proposal = AiClosureProposal {
            cited_check_id: Some(pkt_supp.check_id.clone()),
            subject: "app-01".into(),
            resource_scope: "tenant:default/subject:app-01".into(),
            interval_start: now - Duration::minutes(5),
            interval_end: now,
            consequential_behaviors: vec![token.clone()],
        };
        assert!(verify_benign_closure(&proposal, &pkt_ok).is_ok());

        // Auth-sensitive behavior (`auth.user_login`) MUST be blocked from agent_suppression!
        let auth_tok = format_behavior_scope_token("auth.user_login", "us-east");
        let auth_m = mk_dev("a1", "alice", "auth.user_login", "us-east", now, vec![])
            .to_measurement_record();
        let auth_inputs = BenignCheckInputs {
            episode_subject: "alice".into(),
            resource_scope: "tenant:default/subject:alice".into(),
            relations: vec![auth_tok],
            ..ok_inputs.clone()
        };
        let (ui_auth, pkt_auth) =
            evaluate_server_benign_checks_for_measurements(&auth_inputs, &[auth_m], None);
        assert_eq!(
            ui_auth
                .iter()
                .find(|c| c.check_type == "agent_suppression")
                .unwrap()
                .outcome,
            "refuted"
        );
        assert!(!pkt_auth
            .iter()
            .any(|c| c.kind == BenignCheckKind::AgentSuppression));

        // Custom `privileged = true` measurement MUST be blocked from agent_suppression!
        let mut priv_m = mk_dev("p1", "app-01", "process.host_process", "jq", now, vec![])
            .to_measurement_record();
        priv_m.privileged = true;
        let (ui_priv, pkt_priv) =
            evaluate_server_benign_checks_for_measurements(&ok_inputs, &[priv_m], None);
        assert_eq!(
            ui_priv
                .iter()
                .find(|c| c.check_type == "agent_suppression")
                .unwrap()
                .outcome,
            "refuted"
        );
        assert!(!pkt_priv
            .iter()
            .any(|c| c.kind == BenignCheckKind::AgentSuppression));
    }

    #[test]
    fn rc5_raw_hostnames_and_fused_signals_caps_and_noisy_damping() {
        let t0 = Utc::now();
        let mut corr = EpisodeCorrelator::default();
        let mut ep_id = None;

        // Fold 12 distinct raw pod hostnames onto the same canonical workload -> capped at 8!
        for i in 0..12 {
            let mut dev = mk_dev(
                &format!("pod_dev_{i}"),
                "checkout-api",
                "process.host_process",
                &format!("tool_{i}"),
                t0 + Duration::seconds(i as i64 * 5),
                vec![],
            );
            dev.raw_device_hostname = Some(format!("checkout-api-6d8f9b7c4-pod{i:02}"));
            dev.cohort_id = Some("k8s:checkout".into());
            ep_id = Some(corr.ingest(dev).episode_id());
        }
        let mut ep = corr.episode_by_id(ep_id.unwrap()).unwrap().clone();
        assert_eq!(ep.raw_hostnames.len(), MAX_RAW_HOSTNAMES_PER_EPISODE);
        assert_eq!(ep.entity_cohort.as_deref(), Some("k8s:checkout"));

        // Push 20 distinct fused signals -> capped at 16, duplicates ignored, camelCase serialized,
        // and `measurements` + `build_recommended_rule_query` remain completely unpolluted!
        let measurements_before = ep.measurements.len();
        for i in 0..20 {
            let inserted = ep.push_fused_signal(FusedRuleSignal {
                rule_id: format!("rule-{i:02}"),
                rule_name: format!("Low Sev Rule {i}"),
                severity: "low".into(),
                event_uid: Some(format!("evt-find-{i:02}")),
                source_type: Some("aws_guardduty".into()),
                contributing_sources: vec!["aws_guardduty".into()],
                matched_at: Some(t0),
            });
            assert_eq!(inserted, i < MAX_FUSED_SIGNALS_PER_EPISODE);
        }
        assert_eq!(ep.fused_signals.len(), MAX_FUSED_SIGNALS_PER_EPISODE);
        assert_eq!(ep.measurements.len(), measurements_before);
        let sig_json = serde_json::to_value(&ep.fused_signals[0]).unwrap();
        assert_eq!(sig_json["ruleId"], serde_json::json!("rule-00"));
        assert_eq!(sig_json["ruleName"], serde_json::json!("Low Sev Rule 0"));
        assert_eq!(sig_json["eventUid"], serde_json::json!("evt-find-00"));
        assert_eq!(sig_json["sourceType"], serde_json::json!("aws_guardduty"));

        // Duplicate rule_id is rejected even below cap.
        let mut ep_dedup = ep.clone();
        ep_dedup.fused_signals.truncate(2);
        assert!(!ep_dedup.push_fused_signal(FusedRuleSignal {
            rule_id: "rule-00".into(),
            rule_name: "Dup".into(),
            severity: "low".into(),
            event_uid: Some("evt-dup".into()),
            source_type: None,
            contributing_sources: Vec::new(),
            matched_at: None,
        }));
        assert_eq!(ep_dedup.fused_signals.len(), 2);

        // Noisy subject damping clamps to 0.5..=1.0 and scales `priority_score`.
        let undamped = ep.priority_score;
        ep.apply_noisy_subject_damping(0.1);
        assert_eq!(ep.noisy_subject_damping, 0.5);
        assert!(ep.priority_score < undamped);
        ep.apply_noisy_subject_damping(2.5);
        assert_eq!(ep.noisy_subject_damping, 1.0);
        assert_eq!(ep.priority_score, undamped);
    }

    #[test]
    fn rc5_p0_6_change_and_deploy_windows_respect_relation_scope_and_fail_closed_when_empty() {
        use super::super::packet::{verify_benign_closure, AiClosureProposal, BenignClosureRejection};

        let now = Utc::now();
        let proc_tok = format_behavior_scope_token("process.host_process", "curl");
        let net_tok = format_behavior_scope_token("network.host_external_port", "4444");
        let proc_m = mk_dev("p1", "app-01", "process.host_process", "curl", now, vec![])
            .to_measurement_record();
        let net_m = mk_dev("n1", "app-01", "network.host_external_port", "4444", now, vec![])
            .to_measurement_record();

        // 1. Relation-scoped change window covers ONLY `process.host_process::curl`, NEVER
        //    piggybacking `network.host_external_port::4444` in the same episode!
        let rel_scoped_inputs = BenignCheckInputs {
            episode_subject: "app-01".into(),
            resource_scope: "tenant:default/subject:app-01".into(),
            first_seen: now - Duration::minutes(5),
            last_seen: now,
            coverage: "established".into(),
            active_days: 20,
            relations: vec![proc_tok.clone(), net_tok.clone()],
            prior_human_ruling: None,
            tenured_peer_rollout_count: None,
            tenured_peer_rollout_verified_behaviors: Vec::new(),
            active_analyst_window_ref: Some("change_window:cw1|relation:process.host_process".into()),
            deploy_marker_ref: Some("deploy_window:dw1|relation:process.host_process".into()),
            checked_at: now,
            is_tier0_asset: false,
            active_agent_suppression_ref: None,
        };
        let (ui_checks, pkt_checks) = evaluate_server_benign_checks_for_measurements(
            &rel_scoped_inputs,
            &[proc_m.clone(), net_m.clone()],
            None,
        );

        let win_ui = ui_checks
            .iter()
            .find(|c| c.check_type == "analyst_window")
            .unwrap();
        assert_eq!(win_ui.outcome, "confirmed");
        assert_eq!(win_ui.verified_behaviors, vec![proc_tok.clone()]);

        let win_pkt = pkt_checks
            .iter()
            .find(|c| c.kind == BenignCheckKind::ApprovedChangeWindow)
            .expect("relation-scoped change window emits Confirmed check for matching relation");
        assert_eq!(win_pkt.check_id, "chk_analyst_window_change_window:cw1");
        assert_eq!(win_pkt.covered_behaviors, vec![proc_tok.clone()]);

        let dep_pkt = pkt_checks
            .iter()
            .find(|c| c.kind == BenignCheckKind::VerifiedDeployment)
            .expect("relation-scoped deploy window emits Confirmed check for matching relation");
        assert_eq!(dep_pkt.check_id, "chk_deploy_deploy_window:dw1");
        assert_eq!(dep_pkt.covered_behaviors, vec![proc_tok.clone()]);

        // Closure covering BOTH behaviors MUST be rejected because `network.host_external_port::4444`
        // is outside the window's relation scope!
        let piggyback = AiClosureProposal {
            cited_check_id: Some(win_pkt.check_id.clone()),
            subject: "app-01".into(),
            resource_scope: "tenant:default/subject:app-01".into(),
            interval_start: now - Duration::minutes(5),
            interval_end: now,
            consequential_behaviors: vec![proc_tok.clone(), net_tok.clone()],
        };
        assert_eq!(
            verify_benign_closure(&piggyback, &pkt_checks),
            Err(BenignClosureRejection::UncoveredBehavior(net_tok.clone()))
        );

        // Closure covering ONLY the scoped behavior succeeds cleanly.
        let narrow = AiClosureProposal {
            consequential_behaviors: vec![proc_tok.clone()],
            ..piggyback
        };
        assert!(verify_benign_closure(&narrow, &pkt_checks).is_ok());

        // 2. Relation-scoped window that matches ZERO episode relations MUST NOT emit a
        //    Confirmed benign check!
        let unrelated_inputs = BenignCheckInputs {
            relations: vec![net_tok.clone()],
            active_analyst_window_ref: Some("change_window:cw2|relation:process.host_process".into()),
            deploy_marker_ref: Some("deploy_window:dw2|relation:process.host_process".into()),
            ..rel_scoped_inputs.clone()
        };
        let (ui_unrel, pkt_unrel) =
            evaluate_server_benign_checks_for_measurements(&unrelated_inputs, &[net_m], None);
        assert_eq!(
            ui_unrel
                .iter()
                .find(|c| c.check_type == "analyst_window")
                .unwrap()
                .outcome,
            "not_checkable"
        );
        assert_eq!(
            ui_unrel
                .iter()
                .find(|c| c.check_type == "deploy_marker")
                .unwrap()
                .outcome,
            "not_checkable"
        );
        assert!(
            pkt_unrel.is_empty(),
            "unrelated relation-scoped window must emit zero Confirmed ServerBenignChecks: {pkt_unrel:?}"
        );

        // 3. Exact `relation::object` scope covers ONLY that object, not another binary!
        let nc_tok = format_behavior_scope_token("process.host_process", "nc");
        let exact_obj_inputs = BenignCheckInputs {
            relations: vec![proc_tok.clone(), nc_tok.clone()],
            active_analyst_window_ref: Some(
                format!("change_window:cw3|relation:{proc_tok}"),
            ),
            deploy_marker_ref: None,
            ..rel_scoped_inputs.clone()
        };
        let (_, pkt_exact) =
            evaluate_server_benign_checks_for_measurements(&exact_obj_inputs, &[proc_m.clone()], None);
        assert_eq!(pkt_exact.len(), 1);
        assert_eq!(pkt_exact[0].covered_behaviors, vec![proc_tok.clone()]);

        // 4. Malformed empty relation scope (`|relation:`) fails closed!
        let empty_scope_inputs = BenignCheckInputs {
            relations: vec![proc_tok],
            active_analyst_window_ref: Some("change_window:cw4|relation:".into()),
            deploy_marker_ref: Some("deploy_window:dw4|relation:".into()),
            ..rel_scoped_inputs
        };
        let (_, pkt_empty) =
            evaluate_server_benign_checks_for_measurements(&empty_scope_inputs, &[proc_m], None);
        assert!(pkt_empty.is_empty(), "malformed empty relation scope must fail closed");
    }

    #[test]
    fn episode_correlator_attaches_glass_box_cross_source_evidence_for_okta_m365_aws() {
        let mut corr = EpisodeCorrelator::default();
        let t0 = Utc.with_ymd_and_hms(2026, 2, 10, 14, 0, 0).unwrap();

        let mk_dev = |uid: &str, src: &str, fam: &str, rel: &str, obj: &str, dt_secs: i64, priv_flag: bool| {
            DeviationInput {
                deviation_uid: uid.into(),
                tenant_id: "t1".into(),
                relation: rel.into(),
                family: fam.into(),
                subject: "alice@corp.com".into(),
                subject_kind: "user".into(),
                object: obj.into(),
                observed: 1.0,
                expected: 0.001,
                peer_expected: 0.001,
                surprise_bits: 9.5,
                active_days: 21,
                coverage: "established".into(),
                baseline_version: 1,
                shadow: false,
                privileged: priv_flag,
                origin_source_type: src.into(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: t0 + Duration::seconds(dt_secs),
                ingest_time: t0 + Duration::seconds(dt_secs + 5),
                exemplar_event_uids: vec![format!("ev-{uid}")],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            }
        };

        // Single-source opening deviation -> cross_source_evidence is None.
        let r1 = corr.ingest(mk_dev("u1", "okta", "identity", "auth.user_asn", "as49981", 0, false));
        let ep_id = r1.episode_id();
        assert!(corr.episode_by_id(ep_id).unwrap().cross_source_evidence.is_none());

        // Second source (M365) and third source (AWS CloudTrail) correlate on the same actor.
        let r2 = corr.ingest(mk_dev("u2", "m365", "saas", "custom.m365_inbox_rule", "forward:ext", 300, true));
        assert_eq!(r2, CorrelateOutcome::Merged(ep_id));
        let r3 = corr.ingest(mk_dev("u3", "aws_cloudtrail", "cloud_iam", "cloud.privileged_op", "iam:policy_write", 720, true));
        assert_eq!(r3, CorrelateOutcome::Merged(ep_id));

        let ep = corr.episode_by_id(ep_id).unwrap();
        let ev = ep
            .cross_source_evidence
            .as_ref()
            .expect("multi-source episode must attach glass-box cross_source_evidence");
        assert_eq!(ev.distinct_sources, vec!["okta", "m365", "aws_cloudtrail"]);
        assert_eq!(ev.distinct_planes, vec!["idp", "saas_collab", "cloud_iam"]);
        assert_eq!(ev.span_secs, 720);
        assert_eq!(ev.steps.len(), 3);
        assert_eq!(ev.steps[0].event_time, t0);
        assert_eq!(ev.steps[1].delta_from_prev_secs, 300);
        assert_eq!(ev.steps[2].delta_from_prev_secs, 420);
        assert!(ev.progression.contains("okta (idp) -> m365 (saas_collab) -> aws_cloudtrail (cloud_iam)"));
    }

    #[test]
    fn fable_p1_13_episode_correlator_enforces_cross_source_warmup_routine_suppression_and_rehydration() {
        let mut corr = EpisodeCorrelator::default();
        let t0 = Utc.with_ymd_and_hms(2026, 2, 10, 14, 0, 0).unwrap();

        let mk_dev = |uid: &str,
                      subj: &str,
                      src: &str,
                      fam: &str,
                      rel: &str,
                      obj: &str,
                      ts: DateTime<Utc>,
                      active_days: u32,
                      surprise_bits: f64,
                      priv_flag: bool| {
            DeviationInput {
                deviation_uid: uid.into(),
                tenant_id: "t1".into(),
                relation: rel.into(),
                family: fam.into(),
                subject: subj.into(),
                subject_kind: "user".into(),
                object: obj.into(),
                observed: 1.0,
                expected: 0.01,
                peer_expected: 0.01,
                surprise_bits,
                active_days,
                coverage: if active_days >= 14 { "established" } else { "thin" }.into(),
                baseline_version: 1,
                shadow: false,
                privileged: priv_flag,
                origin_source_type: src.into(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: ts,
                ingest_time: ts + Duration::seconds(5),
                exemplar_event_uids: vec![format!("ev-{uid}")],
                link_keys: vec![],
                raw_device_hostname: None,
                cohort_id: None,
            }
        };

        // 1. Warm-up gate: brand-new subject (active_days = 1 < 3) must NOT emit cross_source_evidence
        //    even across Okta + M365!
        let r_cold1 = corr.ingest(mk_dev("cold-1", "newbie@corp.com", "okta", "identity", "auth.user_asn", "as1", t0, 1, 5.0, false));
        let cold_ep = r_cold1.episode_id();
        corr.ingest(mk_dev("cold-2", "newbie@corp.com", "m365", "saas", "saas.app_access", "sharepoint", t0 + Duration::seconds(120), 1, 5.0, false));
        assert!(
            corr.episode_by_id(cold_ep).unwrap().cross_source_evidence.is_none(),
            "immature entity (active_days < 3) must not attach cross_source_evidence"
        );

        // 2. Routine plane-pair suppression: train bob on Okta (idp) -> M365 (saas_collab) across
        //    3 prior distinct days (days 0, 1, 2). On day 3, low-signal (< 6 bits, non-privileged)
        //    Okta -> M365 transition is suppressed!
        for d in 0..3i64 {
            let day_t = t0 + Duration::days(d);
            corr.ingest(mk_dev(&format!("bob-d{d}-a"), "bob@corp.com", "okta", "identity", "auth.user_app", "o365", day_t, 20, 4.5, false));
            corr.ingest(mk_dev(&format!("bob-d{d}-b"), "bob@corp.com", "m365", "saas", "saas.file_read", "doc", day_t + Duration::seconds(60), 20, 4.5, false));
        }
        let day3_t = t0 + Duration::days(3);
        let r_routine = corr.ingest(mk_dev("bob-d3-a", "bob@corp.com", "okta", "identity", "auth.user_app", "o365", day3_t, 20, 4.5, false));
        let routine_ep = r_routine.episode_id();
        corr.ingest(mk_dev("bob-d3-b", "bob@corp.com", "m365", "saas", "saas.file_read", "doc", day3_t + Duration::seconds(60), 20, 4.5, false));
        assert!(
            corr.episode_by_id(routine_ep).unwrap().cross_source_evidence.is_none(),
            "routine learned idp -> saas_collab low-signal transition must be suppressed"
        );

        // 3. Rehydration preserves BOTH warm-up suppression AND routine plane-pair suppression
        //    on a fresh correlator (never resurrecting suppressed routine transitions on restart!).
        let cold_snapshot = corr.episode_by_id(cold_ep).unwrap().clone();
        let routine_snapshot = corr.episode_by_id(routine_ep).unwrap().clone();
        assert!(routine_snapshot.cross_source_evaluated);
        assert!(routine_snapshot.cross_source_evidence.is_none());
        let mut fresh_corr = EpisodeCorrelator::default();
        assert!(fresh_corr.rehydrate_episode(cold_snapshot));
        assert!(fresh_corr.rehydrate_episode(routine_snapshot));
        assert!(
            fresh_corr.episode_by_id(cold_ep).unwrap().cross_source_evidence.is_none(),
            "rehydrated immature episode must preserve warm-up suppression"
        );
        assert!(
            fresh_corr.episode_by_id(routine_ep).unwrap().cross_source_evidence.is_none(),
            "rehydrated routine-suppressed episode MUST NOT resurrect cross_source_evidence after restart"
        );
    }

    #[test]
    fn fable_r9_p1_measurement_eviction_prunes_orphaned_exemplars_before_first_insert() {
        let mut corr = EpisodeCorrelator::default();
        let t0 = Utc::now();

        // First deviation is the weakest (surprise 2.0) and seeds `evt_weak_00`.
        let mut weak = mk_dev(
            "dev_weak_00",
            "alice",
            "process.host_process",
            "weak_helper",
            t0,
            vec![],
        );
        weak.privileged = false;
        weak.surprise_bits = 2.0;
        weak.exemplar_event_uids = vec!["evt_weak_00".into()];
        let ep_id = corr.ingest(weak).episode_id();

        // Next 64 stronger deviations fill the top-64 cap and evict `dev_weak_00`.
        for i in 1..=MAX_MEASUREMENTS_PER_EPISODE {
            let mut dev = mk_dev(
                &format!("dev_strong_{i:02}"),
                "alice",
                "process.host_process",
                &format!("strong_helper_{i:02}"),
                t0 + Duration::seconds(i as i64),
                vec![],
            );
            dev.privileged = false;
            dev.surprise_bits = 5.0 + (i as f64) * 0.1;
            dev.exemplar_event_uids = vec![format!("evt_strong_{i:02}")];
            assert_eq!(corr.ingest(dev), CorrelateOutcome::Merged(ep_id));
        }

        // Also feed a 66th weaker deviation that is rejected outright; its UID must never enter
        // and `deviation_count` MUST NOT increment on rejected measurements (`Fable R10 P1`)!
        let count_before_rejected = corr.episode_by_id(ep_id).unwrap().deviation_count;
        let mut rejected = mk_dev(
            "dev_rejected_66",
            "alice",
            "process.host_process",
            "rejected_helper",
            t0 + Duration::seconds(90),
            vec![],
        );
        rejected.privileged = false;
        rejected.surprise_bits = 1.0;
        rejected.exemplar_event_uids = vec!["evt_rejected_66".into()];
        assert_eq!(corr.ingest(rejected), CorrelateOutcome::Merged(ep_id));

        let ep = corr.episode_by_id(ep_id).unwrap();
        assert_eq!(
            ep.deviation_count, count_before_rejected,
            "rejected measurement at 64-cap MUST NOT increment deviation_count"
        );
        assert_eq!(ep.measurements.len(), MAX_MEASUREMENTS_PER_EPISODE);
        assert!(
            !ep.measurements.iter().any(|m| m.deviation_uid == "dev_weak_00"),
            "weakest measurement must be evicted at 64-measurement cap"
        );
        assert!(
            !ep.exemplar_event_uids.iter().any(|u| u == "evt_weak_00"),
            "evicted measurement exemplar UID must be pruned immediately: {:?}",
            ep.exemplar_event_uids
        );
        assert!(
            !ep.exemplar_event_uids.iter().any(|u| u == "evt_rejected_66"),
            "rejected measurement exemplar UID must never be added"
        );
        let reconciled = ep.reconciled_exemplar_event_uids(&[]);
        assert_eq!(reconciled, ep.exemplar_event_uids);
        assert!(reconciled.len() <= MAX_EXEMPLARS_PER_EPISODE);
    }

    #[test]
    fn fable_r11_p2_forget_rejected_deviation_preserves_admitted_count() {
        let mut corr = EpisodeCorrelator::default();
        let t0 = Utc::now();
        let mut ep_id = None;
        for i in 0..MAX_MEASUREMENTS_PER_EPISODE {
            let mut dev = mk_dev(
                &format!("adm_{i:02}"),
                "alice",
                "cloud.privileged_op",
                &format!("iam:Role{i:02}"),
                t0 + Duration::seconds(i as i64),
                vec![],
            );
            dev.privileged = true;
            dev.surprise_bits = 10.0;
            ep_id = Some(corr.ingest(dev).episode_id());
        }
        let ep_id = ep_id.unwrap();
        assert_eq!(corr.episode_by_id(ep_id).unwrap().deviation_count, 64);
        assert_eq!(corr.episode_by_id(ep_id).unwrap().measurements.len(), 64);

        // Submit a weaker 65th measurement that is rejected at the 64-cap.
        let mut rejected = mk_dev(
            "rej_65",
            "alice",
            "cloud.privileged_op",
            "iam:WeakRole",
            t0 + Duration::seconds(65),
            vec![],
        );
        rejected.privileged = true;
        rejected.surprise_bits = 1.0;
        assert_eq!(corr.ingest(rejected), CorrelateOutcome::Merged(ep_id));
        assert_eq!(corr.episode_by_id(ep_id).unwrap().deviation_count, 64);

        // Forgetting the rejected UID must NOT decrement `deviation_count` below 64!
        corr.forget_deviations(ep_id, &["rej_65".to_string()]);
        let ep = corr.episode_by_id(ep_id).unwrap();
        assert_eq!(ep.deviation_count, 64);
        assert_eq!(ep.measurements.len(), 64);
        assert!(!ep.seen_deviation_uids.contains("rej_65"));
    }
}
