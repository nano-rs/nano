// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connect-first onboarding on the ClickHouse product (NAN-4912 phase 2,
//! ported from main's NAN-4847 without the hosted plumbing).
//!
//! A log source is connected before it is parsed: the Add data flow creates a
//! draft source, issues an ingest token bound to it (NAN-4907), and events sent
//! with that token are routed on the source's route key. Until the source's
//! parser is published no router lane claims that key, so the events take the
//! router's `generic` catch-all and land in `logs` unparsed, searchable as
//! `source_type=<route key>`. That makes "receiving, not parsed" a first-class
//! state, derived here from the per-source rollup.
//!
//! Three read models come out of one rollup scan ([`SourceActivityReader`]):
//! * [`LogSourceConnectStatus`]: per-source state for the list, detail and
//!   Connect step;
//! * [`UnassignedSource`]: route keys that arrive but no log source claims
//!   (typically senders multiplexing over the legacy install token, or the
//!   unauthenticated OTLP / Vector-native lanes);
//! * the unbound tokens (their source was deleted), listed by the caller.
//!
//! [`convert_unassigned`] turns an unassigned key into a draft source whose
//! route key is that key, so the sender keeps working unchanged (no token is
//! issued, rotated or rebound). When an unbound token is named, it is bound to
//! the new source: same token value, so again nothing changes for the sender.

use std::collections::{BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use clickhouse::Client as ClickHouseClient;
use sqlx::PgPool;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::cadence::effective_stale_threshold_minutes;
use super::health_series::{
    active_parser_published_at, collect_hourly_series, evaluate_source_volume_health,
    is_live_non_passthrough_parser, source_route_keys, HealthPolicy, HourlyCount,
    SmartHealthContext, SmartSourceHealthState, SourceHistoricalSummary, SourceHourlyBucket,
};
use super::types::LogSource;
use crate::auth::ScopeSet;
use crate::ingest_tokens::{is_push_capable, route_key, IngestToken};
use crate::search::service::{bind_source_scope, source_scope_bound_predicate};

fn default_true() -> bool {
    true
}

/// The window every connect read model covers.
pub const ACTIVITY_WINDOW_HOURS: i64 = 24;
/// Most distinct route keys one activity scan returns (busiest first).
const ACTIVITY_ROW_LIMIT: usize = 1000;
/// Longest route key a conversion accepts.
pub const MAX_ROUTE_KEY_LEN: usize = 100;

/// Route keys the platform itself assigns. They describe a failure or an
/// unlabelled event, not a sender, so they are never offered for conversion.
const SYSTEM_ROUTE_KEYS: &[&str] = &["unknown", "parse_failure", "", "*"];

/// One route key's ingest over [`ACTIVITY_WINDOW_HOURS`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SourceActivity {
    /// The `source_type` value the events carry (lowercased by the rollup).
    pub route_key: String,
    pub events_24h: u64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
}

/// Where a log source stands on the way from "created" to "parsed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConnectState {
    /// A published source switched off: its parser no longer runs.
    Disabled,
    /// Not published, and nothing has arrived for its route key yet.
    AwaitingData,
    /// Events arrive but no parser is published: they land unparsed in `logs`,
    /// searchable as `source_type=<route key>`.
    ReceivingUnparsed,
    /// Published and receiving.
    Receiving,
    /// Published, but nothing arrived in the window.
    NoRecentData,
}

/// Per-source connect state, as the list, detail and Connect step show it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LogSourceConnectStatus {
    #[serde(with = "crate::typeid::log_source")]
    #[schema(value_type = String)]
    pub source_id: Uuid,
    /// The `source_type` this source's events carry.
    pub route_key: String,
    pub state: ConnectState,
    pub deployed: bool,
    /// Whether this source is enabled (only applies once deployed; NAN-6187).
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub lifecycle_status: String,
    /// Whether a token can be bound to this source (push transports only).
    pub push_capable: bool,
    pub events_24h: u64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    /// Active ingest tokens bound to this source.
    pub active_tokens: u32,
    /// Most recent use of any of those tokens (sampled from Vector, approximate).
    pub token_last_used_at: Option<DateTime<Utc>>,
    /// Total requests handled across active bound ingest tokens.
    #[serde(default)]
    pub token_request_count: u64,
    /// Per-hour 24h buckets with 7-day learned normal bands (NAN-6187).
    #[serde(default)]
    pub hourly_24h: Vec<SourceHourlyBucket>,
    /// Distinct same-hour lookback days observed behind the baseline (0..=7).
    #[serde(default)]
    pub baseline_days_observed: u8,
    /// True once >= 3 days of same-hour history exist for the learned normal band.
    #[serde(default)]
    pub normal_range_ready: bool,
    /// Expected events/hour at the current/latest judged hour from the 7-day baseline.
    #[serde(default)]
    pub expected_events_per_hour: Option<f64>,
    /// Estimated current ingest rate in events/min (rolling 60-minute window).
    #[serde(default)]
    pub current_rate_per_min: Option<f64>,
    /// Expected normal ingest rate in events/min from the 7-day baseline.
    #[serde(default)]
    pub normal_rate_per_min: Option<f64>,
    /// Honest baseline-aware smart health state (NAN-6187).
    #[serde(default)]
    pub health_state: SmartSourceHealthState,
    /// Human-readable explanation when attention is needed or quiet is normal.
    #[serde(default)]
    pub health_reason: Option<String>,
    /// 24h cleanly parsed percentage (0..=100), when parse telemetry is available.
    /// When a live non-passthrough parser was published within the last 24h and post-publish
    /// events have arrived, reflects the post-publish window (`NAN-6222`).
    #[serde(default)]
    pub parsed_pct: Option<f64>,
    /// Timestamp when the active non-passthrough parser was last published/deployed (`NAN-6222`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser_updated_at: Option<DateTime<Utc>>,
    /// Post-publish cleanly parsed percentage (0..=100) over events arriving since
    /// `parser_updated_at`, when a live parser was published within the last 24h (`NAN-6222`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recent_parsed_pct: Option<f64>,
}

/// A route key that arrives but no log source claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct UnassignedSource {
    pub route_key: String,
    pub events_24h: u64,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    /// Whether the key can become a source's route key as is
    /// ([`validate_route_key`]). A key that cannot is still shown, so an
    /// operator sees the traffic, but must be fixed at the sender.
    pub convertible: bool,
}

/// Every route key a log source claims: its match values (the router routes
/// on each of them), else its safe name. Lowercased, like the rollup key.
pub fn claimed_route_keys(sources: &[LogSource]) -> BTreeSet<String> {
    claimed_route_keys_iter(sources.iter())
}

/// Zero-clone variant of [`claimed_route_keys`] for non-enrichment log sources
/// (avoids cloning full VRL bodies when filtering out enrichment sources; NAN-6187 P3).
pub fn claimed_route_keys_for_log_sources(sources: &[LogSource]) -> BTreeSet<String> {
    claimed_route_keys_iter(sources.iter().filter(|s| s.kind != "enrichment"))
}

fn claimed_route_keys_iter<'a>(sources: impl IntoIterator<Item = &'a LogSource>) -> BTreeSet<String> {
    let mut claimed = BTreeSet::new();
    for source in sources {
        match source.match_values.as_deref() {
            Some(values) if !values.is_empty() => {
                claimed.extend(values.iter().map(|v| v.trim().to_lowercase()));
            }
            _ => {
                claimed.insert(crate::vector_naming::safe_name(&source.name));
            }
        }
    }
    claimed
}

/// The route key a source's events carry: exactly the token binding's key
/// ([`route_key`]), so the state shown and the routing never disagree.
pub fn source_route_key(source: &LogSource) -> String {
    route_key(source.match_values.as_deref(), &source.name)
}

/// Whether `key` may become a log source's route key. The key is rendered
/// into generated Vector configuration (router conditions and the tokens
/// file), and an unassigned key comes straight from a sender's header, so
/// only a conservative identifier alphabet is accepted: lowercase ASCII
/// letters, digits, `_`, `-` and `.`, starting with a letter or digit.
pub fn validate_route_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > MAX_ROUTE_KEY_LEN {
        return Err(format!("A source key must be 1 to {MAX_ROUTE_KEY_LEN} characters"));
    }
    let mut chars = key.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok = chars.all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')
    });
    if !first_ok || !rest_ok {
        return Err(
            "A source key may contain only lowercase letters, digits, '_', '-' and '.', \
             and must start with a letter or digit"
                .into(),
        );
    }
    if is_system_route_key(key) {
        return Err(format!("{key:?} is assigned by the platform and cannot name a source"));
    }
    Ok(())
}

fn is_system_route_key(key: &str) -> bool {
    SYSTEM_ROUTE_KEYS.contains(&key)
        || key.starts_with("nano_enrich")
        || crate::auth::scope::is_reserved_source_type(key)
        // NAN-5032: `audit` / `findings` (and the rewrite marker) are written by
        // nano itself; they never name a sender's source.
        || crate::auth::reserved_source_types::classify(key)
            == crate::auth::reserved_source_types::Reservation::Enforced
        || key == crate::auth::reserved_source_types::SPOOF_MARKER
}

/// Derives a source's state from what it is and what arrived for it.
///
/// `enabled` only matters once a parser is published: a draft is created
/// disabled (deploy enables it), yet its tokens already route events, which
/// land unparsed. A published source switched off no longer parses.
pub fn connect_state(enabled: bool, deployed: bool, events_24h: u64) -> ConnectState {
    match (deployed, enabled, events_24h > 0) {
        (false, _, false) => ConnectState::AwaitingData,
        (false, _, true) => ConnectState::ReceivingUnparsed,
        (true, false, _) => ConnectState::Disabled,
        (true, true, true) => ConnectState::Receiving,
        (true, true, false) => ConnectState::NoRecentData,
    }
}

/// Whether `scope` denies any telemetry key belonging to `source`.
pub fn scope_denies_log_source(scope: &ScopeSet, source: &LogSource) -> bool {
    if !scope.is_restricted() {
        return false;
    }
    let deny = scope.deny_set();
    deny.contains(&source.source_type.trim().to_lowercase())
        || claimed_route_keys(std::slice::from_ref(source))
            .iter()
            .any(|k| deny.contains(k))
}

/// Per-source statuses from the sources, the activity scan and the tokens.
/// Enrichment sources (no log route) are skipped.
///
/// Delegates to [`connect_statuses_enriched`] so there is ONE single source of
/// truth for smart health classification (NAN-6187 P3).
pub fn connect_statuses(
    sources: &[LogSource],
    activity: &[SourceActivity],
    tokens: &[IngestToken],
) -> Vec<LogSourceConnectStatus> {
    let now = activity
        .iter()
        .filter_map(|a| a.last_seen)
        .max()
        .unwrap_or_else(Utc::now);
    let data_start = super::health_series::hour_floor(now) - chrono::Duration::hours(24);
    connect_statuses_enriched(
        sources,
        activity,
        tokens,
        &[],
        data_start,
        &HashMap::new(),
        &HashMap::new(),
        &ScopeSet::unrestricted(),
        now,
        &HealthPolicy::default(),
        false,
    )
}

/// Per-source connect statuses enriched with 24h sparklines, 7-day learned
/// normal volume bands, smart health states, and 24h parse percentages (NAN-6187).
///
/// Respects `scope` (NAN-2059): sources denied by `scope` read as zeroed/idle
/// without leaking historical timestamps, parse rates, or token traffic signals.
#[allow(clippy::too_many_arguments)]
pub fn connect_statuses_enriched(
    sources: &[LogSource],
    activity: &[SourceActivity],
    tokens: &[IngestToken],
    hourly_counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    parse_rates: &HashMap<Uuid, f64>,
    historical_by_key: &HashMap<String, SourceHistoricalSummary>,
    scope: &ScopeSet,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
    history_bounded_to_7d: bool,
) -> Vec<LogSourceConnectStatus> {
    connect_statuses_enriched_with_post_publish(
        sources,
        activity,
        tokens,
        hourly_counts,
        data_start,
        parse_rates,
        &HashMap::new(),
        historical_by_key,
        scope,
        now,
        policy,
        history_bounded_to_7d,
    )
}

/// Variant of [`connect_statuses_enriched`] accepting per-source post-publish parse rates
/// (`source_id -> (post_publish_parsed_pct, post_publish_events)`) so freshly published live
/// parsers evaluate cleanly over `max(now - 24h, parser_published_at)` (`NAN-6222`).
#[allow(clippy::too_many_arguments)]
pub fn connect_statuses_enriched_with_post_publish(
    sources: &[LogSource],
    activity: &[SourceActivity],
    tokens: &[IngestToken],
    hourly_counts: &[HourlyCount],
    data_start: DateTime<Utc>,
    parse_rates: &HashMap<Uuid, f64>,
    post_publish_parse_rates: &HashMap<Uuid, (f64, u64)>,
    historical_by_key: &HashMap<String, SourceHistoricalSummary>,
    scope: &ScopeSet,
    now: DateTime<Utc>,
    policy: &HealthPolicy,
    history_bounded_to_7d: bool,
) -> Vec<LogSourceConnectStatus> {
    let by_key: HashMap<&str, &SourceActivity> =
        activity.iter().map(|a| (a.route_key.as_str(), a)).collect();

    sources
        .iter()
        .filter(|source| source.kind != "enrichment")
        .map(|source| {
            let key = source_route_key(source);
            let keys = source_route_keys(source);
            let denied = scope_denies_log_source(scope, source);

            let seen: Vec<&SourceActivity> = if denied {
                Vec::new()
            } else {
                claimed_route_keys(std::slice::from_ref(source))
                    .iter()
                    .filter_map(|k| by_key.get(k.as_str()).copied())
                    .collect()
            };
            let bound: Vec<&IngestToken> = tokens
                .iter()
                .filter(|t| t.state == "active" && t.source_id == Some(source.id))
                .collect();
            let events_24h: u64 = seen.iter().map(|a| a.events_24h).sum();
            let first_seen = seen.iter().filter_map(|a| a.first_seen).min();
            let activity_last_seen = seen.iter().filter_map(|a| a.last_seen).max();
            let token_last_used_at = bound.iter().filter_map(|t| t.last_used_at).max();
            let token_request_count: u64 = bound
                .iter()
                .map(|t| t.request_count.max(0) as u64)
                .fold(0u64, u64::saturating_add);

            let (series, series_last_seen) = if denied {
                (super::health_series::HourlySeries::default(), None)
            } else {
                collect_hourly_series(&keys, hourly_counts, data_start, now)
            };

            let (hist_last, hist_total) = if denied {
                (None, None)
            } else {
                let last = keys
                    .iter()
                    .filter_map(|k| historical_by_key.get(k).and_then(|h| h.last_seen))
                    .max();
                let mut found = false;
                let mut sum = 0u64;
                for k in &keys {
                    if let Some(h) = historical_by_key.get(k) {
                        found = true;
                        sum = sum.saturating_add(h.total_events);
                    }
                }
                (last, found.then_some(sum))
            };

            let live_since = source.first_live_at();
            let has_live_parser = is_live_non_passthrough_parser(source);
            let parser_updated_at = active_parser_published_at(source);
            let recently_published_within_24h = has_live_parser
                && parser_updated_at.is_some_and(|t| {
                    let age = now.signed_duration_since(t);
                    age >= chrono::Duration::zero() && age <= chrono::Duration::hours(24)
                });
            let post_pub = (!denied)
                .then(|| post_publish_parse_rates.get(&source.id).copied())
                .flatten();
            let post_publish_events_observed = post_pub.is_some_and(|(_, n)| n > 0);
            let recent_parsed_pct = post_pub
                .filter(|(_, n)| *n > 0)
                .map(|(pct, _)| pct.clamp(0.0, 100.0));
            let effective_input_parsed_pct = if recently_published_within_24h {
                recent_parsed_pct
            } else {
                (!denied).then(|| parse_rates.get(&source.id).copied()).flatten()
            };
            let ctx = SmartHealthContext {
                deployed: source.deployed,
                enabled: source.enabled,
                stale_threshold_minutes: effective_stale_threshold_minutes(
                    source.stale_threshold_minutes,
                    &keys,
                ),
                historical_last_seen: hist_last.max(activity_last_seen),
                historical_total_events: hist_total,
                token_last_used_at: (!denied).then_some(token_last_used_at).flatten(),
                token_request_count: if denied { 0 } else { token_request_count },
                parsed_pct: effective_input_parsed_pct,
                history_bounded_to_7d,
                source_age_days: Some(now.signed_duration_since(live_since).num_days().max(0)),
                has_live_non_passthrough_parser: has_live_parser,
                recently_published_within_24h,
                post_publish_events_observed,
            };

            let volume = evaluate_source_volume_health(
                &series,
                events_24h,
                series_last_seen.max(activity_last_seen),
                now,
                policy,
                ctx,
            );

            let last_seen = activity_last_seen.max(volume.last_event_at);

            LogSourceConnectStatus {
                source_id: source.id,
                // An undeployed source is switched off, not waiting for data.
                state: connect_state(
                    source.enabled,
                    source.deployed || (!source.enabled && source.first_deployed_at.is_some()),
                    events_24h,
                ),
                deployed: source.deployed,
                enabled: source.enabled,
                lifecycle_status: source.lifecycle_status.clone(),
                push_capable: is_push_capable(&source.source_type),
                events_24h,
                first_seen,
                last_seen,
                active_tokens: bound.len() as u32,
                token_last_used_at: if denied { None } else { token_last_used_at },
                token_request_count: if denied { 0 } else { token_request_count },
                hourly_24h: volume.hourly_24h,
                baseline_days_observed: volume.baseline_days_observed,
                normal_range_ready: volume.normal_range_ready,
                expected_events_per_hour: volume.expected_events_per_hour,
                current_rate_per_min: volume.current_rate_per_min,
                normal_rate_per_min: volume.normal_rate_per_min,
                health_state: volume.health_state,
                health_reason: volume.health_reason,
                parsed_pct: volume.parsed_pct,
                parser_updated_at,
                recent_parsed_pct,
                route_key: key,
            }
        })
        .collect()
}

/// Route keys in the activity scan that no source claims, busiest first.
/// Platform-assigned keys (`unknown`, `parse_failure`, the enrichment lane)
/// are left out.
pub fn unassigned_sources(
    sources: &[LogSource],
    activity: &[SourceActivity],
) -> Vec<UnassignedSource> {
    let claimed = claimed_route_keys(sources);
    let mut out: Vec<UnassignedSource> = activity
        .iter()
        .filter(|a| a.events_24h > 0)
        .filter(|a| !claimed.contains(&a.route_key) && !is_system_route_key(&a.route_key))
        .map(|a| UnassignedSource {
            route_key: a.route_key.clone(),
            events_24h: a.events_24h,
            first_seen: a.first_seen,
            last_seen: a.last_seen,
            convertible: validate_route_key(&a.route_key).is_ok(),
        })
        .collect();
    out.sort_by(|a, b| b.events_24h.cmp(&a.events_24h).then(a.route_key.cmp(&b.route_key)));
    out
}

/// A route key a recently DELETED log source produced, set aside from the
/// unassigned list (NAN-5770): the key is the source's old stream winding
/// down, not a new sender to convert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct RemovedUnassignedSource {
    pub route_key: String,
    /// The deleted source's name.
    pub log_source_name: String,
    pub deleted_at: DateTime<Utc>,
    pub events_24h: u64,
    pub last_seen: Option<DateTime<Utc>>,
}

/// NAN-5770: the rollup activity as the evidence SIEM Health's removed-source
/// rule needs (oldest and newest event per key). A key with no first or last
/// event time has no evidence, so it can never be set aside.
pub fn activity_evidence(
    activity: &[SourceActivity],
) -> HashMap<String, crate::siem_health::removed_sources::KeyEvidence> {
    activity
        .iter()
        .filter_map(|a| {
            let (first, last) = (a.first_seen?, a.last_seen?);
            Some((
                a.route_key.clone(),
                crate::siem_health::removed_sources::KeyEvidence {
                    first_event: first.timestamp(),
                    last_event: last.timestamp(),
                },
            ))
        })
        .collect()
}

/// NAN-5770: the deleted sources' route keys to set aside from the unassigned
/// list: the NAN-5760 tombstone candidates (PostgreSQL) confirmed against the
/// same rollup activity the list was built from. A failed read degrades to
/// "nothing removed": it must never hide a stream, only leave the old list.
pub async fn removed_unassigned_keys(
    pool: &PgPool,
    activity: &[SourceActivity],
) -> crate::siem_health::removed_sources::RemovedSourceKeys {
    use crate::siem_health::removed_sources::RemovedSourceKeys;
    match RemovedSourceKeys::load_candidates(pool).await {
        Ok(mut keys) => {
            keys.retain_evidenced(&activity_evidence(activity));
            keys
        }
        Err(error) => {
            tracing::warn!(%error, "could not read deleted log sources for the unassigned list");
            RemovedSourceKeys::default()
        }
    }
}

/// NAN-5770: split the unassigned keys into the ones still offered and the
/// ones a recently deleted source produced. `removed` must already be
/// evidenced ([`crate::siem_health::removed_sources::RemovedSourceKeys::retain_evidenced`]),
/// so only deployed or token-bound sources' literal, non-reserved route keys
/// whose events stopped by the delete are set aside (the NAN-5760 rules). A
/// key that keeps arriving after the delete stays an ordinary unassigned key.
pub fn set_aside_removed(
    unassigned: Vec<UnassignedSource>,
    removed: &crate::siem_health::removed_sources::RemovedSourceKeys,
) -> (Vec<UnassignedSource>, Vec<RemovedUnassignedSource>) {
    if removed.is_empty() {
        return (unassigned, Vec::new());
    }
    let mut offered = Vec::with_capacity(unassigned.len());
    let mut set_aside = Vec::new();
    for source in unassigned {
        match removed.get(&source.route_key) {
            Some(gone) => set_aside.push(RemovedUnassignedSource {
                route_key: source.route_key,
                log_source_name: gone.log_source_name.clone(),
                deleted_at: gone.deleted_at,
                events_24h: source.events_24h,
                last_seen: source.last_seen,
            }),
            None => offered.push(source),
        }
    }
    (offered, set_aside)
}

/// Reads per-route-key ingest from the profile-aware `logs_per_source_5m_v2`
/// rollup (7-day TTL): one aggregate scan, no raw-table read.
#[derive(Clone)]
pub struct SourceActivityReader {
    ch: ClickHouseClient,
    table_names: crate::db::TableNames,
}

/// The rollup scan. The caller's deny set is applied on the raw scope key,
/// exactly as the ingestion-history reads do (NAN-2059), so a denied source
/// never appears, not even as an unassigned key.
///
/// `keys = None` is the unassigned inventory: every key, busiest first, capped
/// at [`ACTIVITY_ROW_LIMIT`]. `keys = Some(..)` reads exactly those (known)
/// route keys with no cap, so a quiet source among many noisy unassigned keys
/// still reads as receiving (codex P2-4).
pub fn activity_sql(
    rollup_table: &str,
    profile: &str,
    hours: i64,
    scope: &ScopeSet,
    keys: Option<&[String]>,
) -> String {
    let (key_sql, limit_sql) = match keys {
        Some(keys) => {
            let list = keys
                .iter()
                .map(|k| format!("'{}'", crate::sql_hygiene::escape_sql_string(k.trim().to_lowercase())))
                .collect::<Vec<_>>()
                .join(", ");
            (format!(" AND source_type IN ({list})"), String::new())
        }
        None => (String::new(), format!(" LIMIT {ACTIVITY_ROW_LIMIT}")),
    };
    let scope_sql = if scope.is_restricted() {
        // NAN-5793: bound; `read` binds `scope.deny_set()`.
        let predicate = source_scope_bound_predicate("scope_source_type", scope.deny_set())
            .expect("a restricted ScopeSet always renders a predicate");
        format!(" AND scope_source_type_complete = 1 AND {predicate}")
    } else {
        String::new()
    };
    format!(
        "SELECT source_type AS route_key, sum(events) AS events, \
                toUnixTimestamp64Milli(min(first_event_at)) AS first_ms, \
                toUnixTimestamp64Milli(max(last_event_at)) AS last_ms \
         FROM {rollup_table} \
         WHERE bucket_start >= now() - INTERVAL {hours} HOUR \
           AND schema_profile = '{profile}'{scope_sql}{key_sql} \
         GROUP BY route_key \
         ORDER BY events DESC{limit_sql}",
        profile = crate::sql_hygiene::escape_sql_string(profile),
    )
}

/// Parses the scan's `JSONEachRow` output (UInt64 arrives quoted).
pub fn parse_activity_rows(body: &str) -> Vec<SourceActivity> {
    fn num(json: &serde_json::Value, key: &str) -> Option<i64> {
        json.get(key).and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_u64().map(|u| u as i64))
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
    }
    fn at(ms: Option<i64>) -> Option<DateTime<Utc>> {
        ms.filter(|ms| *ms > 0).and_then(DateTime::from_timestamp_millis)
    }
    body.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|json| {
            Some(SourceActivity {
                route_key: json.get("route_key")?.as_str()?.to_string(),
                events_24h: num(&json, "events").unwrap_or(0).max(0) as u64,
                first_seen: at(num(&json, "first_ms")),
                last_seen: at(num(&json, "last_ms")),
            })
        })
        .collect()
}

impl SourceActivityReader {
    pub fn new(ch: ClickHouseClient, table_names: crate::db::TableNames) -> Self {
        Self { ch, table_names }
    }

    /// Ingest per route key over the last `hours` (capped at the rollup's
    /// 7-day retention), visible to `scope`.
    pub async fn activity(
        &self,
        hours: i64,
        scope: &ScopeSet,
    ) -> Result<Vec<SourceActivity>, String> {
        self.read(hours, scope, None).await
    }

    /// Ingest for exactly `keys` (known sources' route keys), uncapped. Empty
    /// `keys` reads nothing.
    pub async fn activity_for(
        &self,
        keys: &[String],
        hours: i64,
        scope: &ScopeSet,
    ) -> Result<Vec<SourceActivity>, String> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        self.read(hours, scope, Some(keys)).await
    }

    async fn read(
        &self,
        hours: i64,
        scope: &ScopeSet,
        keys: Option<&[String]>,
    ) -> Result<Vec<SourceActivity>, String> {
        let hours = hours.clamp(1, 7 * 24);
        let sql = activity_sql(
            &self.table_names.read("logs_per_source_5m_v2"),
            crate::schema::active_log_telemetry_profile(),
            hours,
            scope,
            keys,
        );
        let mut cursor = bind_source_scope(self.ch.query(&sql), scope.deny_set())
            .fetch_bytes("JSONEachRow")
            .map_err(|e| e.to_string())?;
        let mut body = Vec::new();
        while let Some(chunk) = cursor.next().await.map_err(|e| e.to_string())? {
            body.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(body).map_err(|e| e.to_string())?;
        Ok(parse_activity_rows(&body))
    }
}

/// `POST /api/log-sources/unassigned/convert`.
#[derive(Debug, Clone, Deserialize, Serialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConvertUnassignedRequest {
    /// The unassigned key; it becomes the new source's route key unchanged.
    pub route_key: String,
    /// Display name (defaults to the key).
    #[serde(default)]
    pub name: Option<String>,
    /// An unbound ingest token to bind to the new source. Same value: the
    /// sender keeps its configuration.
    #[serde(default)]
    pub credential_id: Option<Uuid>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
}

/// The converted source, and the token bound to it when one was named.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ConvertUnassignedResponse {
    pub log_source: LogSource,
    pub bound_token: Option<IngestToken>,
    /// The token is bound but Vector's tokens file update failed; the
    /// background reconcile retries it within 30 s.
    pub publication_pending: bool,
}
