// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wave 5 Track 3 (`NAN-6019`): Zero-ClickHouse Cutover Helpers on [`NanoOcsfBackend`].
//!
//! Isolated in its own module so merge with concurrent Wave 5 tracks is conflict-free.
//! Uses ONLY open-core `nanosiem_core` types so `nanosiem-search` compiles identically
//! in both open-core and `--features enterprise` builds without touching `Cargo.toml`.
//! Every helper enforces fail-closed [`ScopeSet`] RBAC, reads OCSF 1.x paths only,
//! uses ZERO `unsafe`, and performs ZERO ClickHouse network calls.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use chrono::{DateTime, Duration, SecondsFormat, Timelike, Utc};
use nano_spool::query::gear1::QueryCancelContext;
use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::query::{optimize_plan, NplPlan, PipeStage, SortKey};
use nano_spool::storage::catalog::CatalogSegmentRecord;
use nano_spool::storage::entity_directory::{
    configured_entity_dir_max_lease_age_ms, EntityDirectorySnapshot, EntityIpLookupResult,
    ExportedIdentityLease, IdentityCandidate, ResolvedIpLease, ResolvedUserProfile,
    ENTITY_DIR_NAT_AMBIGUITY_WINDOW_MS, ENTITY_DIR_PRIORITY_STATIC_ASSET,
};
use nano_spool::storage::{ColdSegmentRef, LiveStoreSnapshot, SegmentReader};
use nano_spool::types::{canonicalize_ip, CmpOp, FilterExpr, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::health::disk_monitor::{
    classify_usage_from, warn_fraction_for, DiskComponent, DiskHealthReport, DiskLevel,
    DiskVolumeHealth, EvictorBand,
};
use nanosiem_core::identity::{ListUsersParams, UserListResponse, UserRecord};
use nanosiem_core::log_sources::health_series::hour_floor;
use nanosiem_core::log_telemetry::SourceTypeStats;
use nanosiem_core::observability::SloSliKind;
use nanosiem_core::search::external_executor::owns_user_registry;
use nanosiem_core::siem_health::source_baseline::{
    compute_source_baseline, SourceVolumeBaseline, BASELINE_WINDOW_DAYS,
};
use nanosiem_core::siem_health::types::{
    EnrichmentCoverageMetric, ExtUsageMetric, FieldCoverageMetric,
};
use nanosiem_core::{SearchRequest, TimeRangeInput};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::adapter::{
    filter_2004_segments_for_scope, finding_origin_visible_row, is_detection_finding_source_name,
    is_unambiguous_detection_finding_source_name, resolve_time_range_ms,
    segment_meta_is_pure_signal_2004,
};
use super::agentlane::AgentLaneCancelToken;
use super::backend::{NanoOcsfBackend, PinnedMultiVmCatalogView};
use super::cutover::TelemetryOverview;
use super::prevalence_cutover::{format_storage_bytes, NanoStoreStorageStats};
use crate::error::SearchError;

/// Baseline row scan cap for lightweight health/coverage/enrichment/inventory scans
/// (scaled dynamically at runtime by `nano_budget::RuntimeResourceBudget::scale_tier_multiplier`).
const STRAGGLER_SCAN_CAP: usize = 25_000;
/// Baseline row scan cap for identity resolution / directory discovery
/// (scaled dynamically at runtime by `nano_budget::RuntimeResourceBudget::scale_tier_multiplier`).
const IDENTITY_SCAN_CAP: usize = 20_000;
/// Bounded row scan cap for direct single-user identity lookups (`lookup_identity_user`,
/// `get_identity_user`). Keeps Gear-1 Pure Rust pushdown fast while still merging multiple
/// recent events for the matched user into one complete [`UserRecord`] (`NANO-SERVER-17`).
const IDENTITY_DIRECT_LOOKUP_CAP: usize = 512;
/// Bounded row scan cap for selective inline `| resolve_identity` fallback scans
/// (`fallback_needles.len() <= 32`). Matches `LAZY_RAMP_MAX_LIMIT` (`500`) so Gear-1 lazy waves
/// ramp `4 -> 8 -> 16` and stop as soon as recent identity bindings are found.
const IDENTITY_PIPE_SELECTIVE_FALLBACK_CAP: usize = 500;

#[inline]
fn scaled_scan_cap(base: usize) -> usize {
    base.saturating_mul(nano_budget::RuntimeResourceBudget::detect().scale_tier_multiplier())
}

#[inline]
fn straggler_scan_cap() -> usize {
    scaled_scan_cap(STRAGGLER_SCAN_CAP)
}

#[inline]
fn identity_scan_cap() -> usize {
    scaled_scan_cap(IDENTITY_SCAN_CAP)
}

#[inline]
fn slo_scan_cap() -> usize {
    scaled_scan_cap(SLO_SCAN_CAP)
}
/// Bounded lookback window (days) for observed identity directory & IP resolution scans
/// so we never open & pin 100% of all-time hot/cold segments simultaneously (Carbon #481 #7).
pub(crate) const IDENTITY_LOOKBACK_DAYS: i64 = 30;
/// Bounded per-check latency reservoir size for synthetics p50 computation (`4,096` × 8 B = 32 KiB
/// instead of `200,000` × 8 B = 1.6 MiB per check — Carbon #481 #7).
pub(crate) const SYNTHETICS_MAX_LATENCY_SAMPLES_PER_CHECK: usize = 4_096;

/// Deterministic SplitMix64 Algorithm R reservoir insertion bounded at
/// [`SYNTHETICS_MAX_LATENCY_SAMPLES_PER_CHECK`] (4,096 samples).
fn push_reservoir_latency(latencies: &mut Vec<f64>, total: u64, latency_ms: f64) {
    if latencies.len() < SYNTHETICS_MAX_LATENCY_SAMPLES_PER_CHECK {
        latencies.push(latency_ms);
    } else if total > 0 {
        let mut z = total.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let r = (z ^ (z >> 31)) % total;
        if (r as usize) < SYNTHETICS_MAX_LATENCY_SAMPLES_PER_CHECK {
            latencies[r as usize] = latency_ms;
        }
    }
}
/// Bounded row scan cap for SLO evaluation over a window.
const SLO_SCAN_CAP: usize = 50_000;
/// OCSF class UID for Detection Findings (emitted by `nano-ocsf` detection runner).
const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
/// Maximum allowed gap (in seconds) before an SLO window is considered partial (6h, NAN-3894).
const SLO_MAX_COVERAGE_GAP_SECS: i64 = 6 * 3600;
/// Census window length (7 days, matching `nanosiem_core::hunts::recon::CENSUS_WINDOW_HOURS`).
const RECON_CENSUS_WINDOW_HOURS: i64 = 7 * 24;
/// 24h sparkline length (matching `nanosiem_core::hunts::recon::SPARKLINE_HOURS`).
const RECON_SPARKLINE_HOURS: i64 = 24;
/// Recent slice for hunting field population (matching `POPULATION_SLICE_MINUTES`).
const HUNT_POPULATION_SLICE_MINUTES: i64 = 60;
const HUNT_MAX_INVENTORY_SOURCES: usize = 100;
const HUNT_MAX_CLASS_UIDS: usize = 20;
const RECON_FINGERPRINT_TOP_N: usize = 10;

/// Hunting concepts measured by recon census and hunt source inventory.
const HUNTING_CONCEPTS: &[(&str, &str)] = &[
    ("user", "actor.user.name"),
    ("src_ip", "src_endpoint.ip"),
    ("dest_ip", "dst_endpoint.ip"),
    ("src_host", "device.hostname"),
    ("process_name", "process.name"),
    ("command_line", "process.cmd_line"),
    ("file_path", "file.path"),
    ("url", "url.url_string"),
    ("query", "query.hostname"),
    ("auth_result", "status"),
];

// ============================================================================
// Public DTOs (Open-Core Safe)
// ============================================================================

/// Combined nanostore telemetry, storage, field-coverage, enrichment-fill, and NVMe disk
/// health snapshot consumed by `handlers::siem_health` when `state.nano_ocsf.is_some()`.
#[derive(Debug, Clone)]
pub struct NanoSiemHealthSnapshot {
    pub overview: TelemetryOverview,
    pub storage: NanoStoreStorageStats,
    pub ingest_eps_1h: f64,
    pub ingest_eps_24h: f64,
    pub field_coverage: Vec<FieldCoverageMetric>,
    pub high_ext_sources: Vec<ExtUsageMetric>,
    pub geoip_fill_pct: f64,
    pub asn_fill_pct: f64,
    pub ioc_hit_pct: f64,
    pub identity_fill_pct: f64,
    pub per_source_enrichment: Vec<EnrichmentCoverageMetric>,
    pub disk: DiskHealthReport,
    /// Trailing 14-day per-source volume baselines computed from segment metadata.
    pub source_baselines: BTreeMap<String, SourceVolumeBaseline>,
    /// Per-source `(min_event_time_ms, max_event_time_ms)` across hot + cold segments
    /// for NAN-5760 deleted-source tombstone evidence.
    pub source_event_bounds: BTreeMap<String, (i64, i64)>,
}

/// Live SLO computation from nanostore OTel spans (with OCSF log fallback).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NanoSloComputation {
    pub current: f64,
    pub total: u64,
    pub good: u64,
    pub no_data: bool,
    pub complete: bool,
}

/// Observed IP -> hostname/user identity mapping from OCSF events (`GET /api/identity/resolve`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoIdentityObservation {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub department: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub source: Option<String>,
    /// Classified identity provenance (`dhcp`, `fdr_aidmaster`, `edr_observed`, `auth_observed`,
    /// `network_observed`, `static_asset`).
    #[serde(default)]
    pub identity_source: Option<String>,
    /// Confidence computed by `EntityDirectorySnapshot` including the `[-20m, +20m]`
    /// non-DHCP reassignment guard (`high`, `medium`, `low`, `ambiguous`).
    #[serde(default)]
    pub identity_confidence: Option<String>,
    /// `true` when >=2 distinct non-DHCP hosts were observed on this IP inside `[-20m, +20m]`.
    #[serde(default)]
    pub reassignment_suspected: bool,
    /// Gap in seconds between the query timestamp and the winning identity interval.
    #[serde(default)]
    pub identity_gap_secs: Option<i64>,
    /// Deduplicated candidate hosts observed on this IP inside `[-20m, +20m]`.
    #[serde(default)]
    pub identity_candidates: Vec<IdentityCandidate>,
    pub observed_at: DateTime<Utc>,
}

/// Aggregate observed user counts from nanostore (`GET /api/identity/stats`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NanoIdentityCounts {
    pub total_users: i64,
    pub active_users: i64,
    pub disabled_users: i64,
}

/// Live enrichment hit statistics from nanostore OCSF events
/// (`GET /api/enrichment/stats` & `GET /api/enrichment/platform-feeds`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoEnrichmentHitStats {
    pub unique_enriched_ips: u64,
    pub total_enriched_events: u64,
    pub geoip_hits: u64,
    pub asn_hits: u64,
    pub ioc_hits: u64,
    pub identity_hits: u64,
    pub per_provider_hits: BTreeMap<String, u64>,
}

/// 6-artifact coverage denominators & numerators (`GET /api/marketplace/coverage`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NanoMarketplaceCoverageCounts {
    pub ip_total: u64,
    pub ip_enriched: u64,
    pub domain_total: u64,
    pub domain_enriched: u64,
    pub hash_total: u64,
    pub hash_enriched: u64,
    pub user_total: u64,
    pub user_enriched: u64,
    pub asset_total: u64,
    pub asset_enriched: u64,
    pub asn_total: u64,
    pub asn_enriched: u64,
}

/// Per-source row for `GET /api/hunts/source-inventory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoHuntInventorySource {
    pub source_type: String,
    pub events: u64,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub class_uids: Vec<u32>,
    pub top_fields: Vec<String>,
}

/// Open-core-safe hunt source inventory snapshot mapped to `SourceInventory` in `hunts/authoring.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoHuntSourceInventory {
    pub window_start: String,
    pub window_end: String,
    pub lookback_minutes: i64,
    pub event_sources: Vec<NanoHuntInventorySource>,
    pub event_truncated: bool,
    pub signal_sources: Vec<NanoHuntInventorySource>,
    pub signal_truncated: bool,
    pub generated_at: String,
}

/// Open-core-safe deep field-population & reporter cardinality facts per source type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NanoReconDeepFacts {
    pub recent_events: u64,
    pub populated: BTreeMap<String, u64>,
    pub hosts_24h: u64,
    pub hosts_window: u64,
    pub accounts_24h: u64,
    pub accounts_window: u64,
}

/// Open-core-safe recon census telemetry snapshot mapped to `CensusInputs` in `hunts/recon.rs`.
#[derive(Debug, Clone, Default)]
pub struct NanoReconCensusSnapshot {
    pub stats_7d: HashMap<String, SourceTypeStats>,
    pub events_24h: HashMap<String, u64>,
    pub sparklines: HashMap<String, Vec<u64>>,
    pub deep: Option<HashMap<String, NanoReconDeepFacts>>,
    /// Distinct OCSF `class_uid` values observed per source in the 7d window
    /// (from segment headers and sampled rows, excluding `0` and `2004`). Kept
    /// separate from `deep` so scan-capped sources never get fabricated `0.0%`
    /// field population.
    pub observed_class_uids: HashMap<String, Vec<u32>>,
    pub history: HashMap<String, DateTime<Utc>>,
    /// True whenever catalog mirroring, Multi-VM segment opens, multi-source cold
    /// counts, or the deep scan degraded (so callers stamp `source_types_complete = false`
    /// and never treat partial data as a complete provenance manifest).
    pub degraded: bool,
    pub degraded_detail: Option<String>,
}

/// Open-core-safe 24h fingerprint aggregates mapped to `FingerprintAggregates` in `hunts/recon.rs`.
#[derive(Debug, Clone, Default)]
pub struct NanoReconFingerprintSnapshot {
    pub total_events_24h: u64,
    pub distinct_users: u64,
    pub distinct_hosts: u64,
    pub distinct_cloud_accounts: u64,
    pub mfa_event_share_pct: f64,
    pub hour_of_day_events: Vec<u64>,
    /// `(column, plane, top_values)`
    pub dimensions: Vec<(String, String, Vec<(String, u64)>)>,
    pub top_source_types: Vec<(String, u64)>,
    pub degraded: bool,
    pub degraded_detail: Option<String>,
}

// ============================================================================
// NanoOcsfBackend Wave 5 Track 3 Methods
// ============================================================================

/// Result of checking whether any hot/cold data overlaps a time window, preserving
/// segment-open or cold-store unavailability diagnostics instead of swallowing them (P1-23).
struct WindowOverlapOutcome {
    has_data: bool,
    degraded_reasons: Vec<String>,
}

impl NanoOcsfBackend {
    pub(crate) fn straggler_snapshot(&self) -> Arc<LiveStoreSnapshot> {
        self.refresh_metadata_snapshot()
    }

    fn straggler_pinned_snapshot_checked(
        &self,
    ) -> Result<
        (
            Arc<LiveStoreSnapshot>,
            Option<PinnedMultiVmCatalogView>,
            Option<String>,
        ),
        SearchError,
    > {
        self.refresh_metadata_snapshot_checked_pinned()
    }

    // ------------------------------------------------------------------------
    // 1. SIEM Health (Ingestion, Parsing, Enrichment, NVMe Disk)
    // ------------------------------------------------------------------------

    /// Compute live SIEM Health metrics directly from `LiveOcsfStore` with fail-closed
    /// `ScopeSet` RBAC and zero ClickHouse queries.
    pub async fn siem_health_nano_snapshot(
        self: &Arc<Self>,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoSiemHealthSnapshot, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.siem_health_nano_snapshot_sync(&scope, now))
            .await
            .map_err(|e| SearchError::InternalError(format!("siem_health worker failed: {e}")))?
    }

    pub fn siem_health_nano_snapshot_sync(
        &self,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoSiemHealthSnapshot, SearchError> {
        // Pin one atomic `(snap, pinned_mvm)` view for overview, field/enrichment scan,
        // and 14-day baselines so hot->cold tiering publications cannot skew across passes.
        let (snap, pinned_mvm) = match self.straggler_pinned_snapshot_checked() {
            Ok((s, p, _)) => (s, p),
            Err(_) => (self.straggler_snapshot(), None),
        };
        let (overview, _) = self.telemetry_overview_on_snapshot(&snap, scope, now);
        let storage = self.storage_stats();
        let ingest_eps_1h = overview.events_last_hour as f64 / 3_600.0;
        let ingest_eps_24h = overview.events_last_24h as f64 / 86_400.0;

        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let cutoff_24h_ms = (now - Duration::hours(24)).timestamp_millis();
        let now_ms = now.timestamp_millis();

        let mut field_coverage = Vec::new();
        let mut high_ext_sources = Vec::new();
        let mut per_source_enrichment = Vec::new();
        let mut total_scanned: u64 = 0;
        let mut total_public_ip_events: u64 = 0;
        let mut total_geo_filled: u64 = 0;
        let mut total_asn_filled: u64 = 0;
        let mut total_ioc_hits: u64 = 0;
        let mut total_identity_filled: u64 = 0;

        let cols = vec![
            "event_time_ms",
            "source_type",
            "class_uid",
            "metadata.event_code",
            "message",
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "src_endpoint.hostname",
            "dst_endpoint.hostname",
            "device.hostname",
            "src_endpoint.location.country",
            "dst_endpoint.location.country",
            "src_endpoint.autonomous_system.number",
            "dst_endpoint.autonomous_system.number",
            "actor.user.name",
            "user.name",
            "actor.user.email_addr",
            "user.email_addr",
            "process.name",
            "http_request.http_method",
            "http_request.url.url_string",
            "api.operation",
            "query.hostname",
            "file.path",
            "file.name",
            "unmapped",
            "unmapped._fingerprint",
            "unmapped._vrl_error",
            FLAT_DIRECT_OCSF_COL,
            "enrichments",
            "enrichments.name",
            "enrichments.provider",
            "enrichments.ioc_threat_type",
        ];
        let rows = self.scan_projected_rows_window(
            &snap,
            &rbac,
            scope,
            Some(cutoff_24h_ms),
            Some(now_ms),
            false,
            None,
            &cols,
            straggler_scan_cap(),
        )?;
        if !rows.is_empty() {

            #[derive(Default)]
            struct PerSourceAcc {
                total: u64,
                src_ip: u64,
                user: u64,
                classified: u64,
                message: u64,
                any_entity: u64,
                unparsed_passthrough: u64,
                public_ip: u64,
                geoip: u64,
                ioc: u64,
                identity: u64,
            }

            let mut by_source: BTreeMap<String, PerSourceAcc> = BTreeMap::new();
            for row in &rows {
                let Some(st) = row_source_type(row) else {
                    continue;
                };
                if scope_denies_source(scope, &st) {
                    continue;
                }
                let acc = by_source.entry(st).or_default();
                acc.total += 1;
                total_scanned += 1;

                let src_ip = row_str(row, "src_endpoint.ip");
                let dst_ip = row_str(row, "dst_endpoint.ip");
                if src_ip.is_some() {
                    acc.src_ip += 1;
                }
                let has_user = row_str(row, "actor.user.name").is_some()
                    || row_str(row, "user.name").is_some()
                    || row_str(row, "actor.user.email_addr").is_some()
                    || row_str(row, "user.email_addr").is_some();
                if has_user {
                    acc.user += 1;
                    acc.identity += 1;
                    total_identity_filled += 1;
                }
                let class_uid = row_u64(row, "class_uid").unwrap_or(0);
                let event_code = row_str(row, "metadata.event_code");
                let has_message = row_str(row, "message").is_some();
                if has_message {
                    acc.message += 1;
                }

                let has_any_entity = src_ip.is_some()
                    || dst_ip.is_some()
                    || has_user
                    || row_str(row, "device.hostname").is_some()
                    || row_str(row, "src_endpoint.hostname").is_some()
                    || row_str(row, "dst_endpoint.hostname").is_some()
                    || row_str(row, "process.name").is_some()
                    || row_str(row, "http_request.http_method").is_some()
                    || row_str(row, "http_request.url.url_string").is_some()
                    || row_str(row, "api.operation").is_some()
                    || row_str(row, "query.hostname").is_some()
                    || row_str(row, "file.path").is_some()
                    || row_str(row, "file.name").is_some();
                if has_any_entity {
                    acc.any_entity += 1;
                }

                let is_unparsed_code = event_code
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case("unparsed"));
                let is_direct_ocsf = row_is_direct_ocsf(row);
                let has_parse_error = if is_direct_ocsf {
                    row_has_vrl_error_marker(row)
                } else {
                    row_has_parse_error_marker(row)
                };
                let has_unmapped = has_parse_error || row_has_unmapped_payload(row);

                // Count structured OCSF classes (class_uid > 0), trusted Direct OCSF Base Events
                // (`unmapped._nano_direct_ocsf == true` without pipeline VRL errors), and
                // intentional parser Base Event 0 logs as classified.
                let is_classified = class_uid > 0
                    || (!is_unparsed_code
                        && !has_parse_error
                        && (is_direct_ocsf
                            || event_code.is_some()
                            || (has_message && !has_unmapped)));
                if is_classified {
                    acc.classified += 1;
                }

                let is_unparsed_passthrough = is_unparsed_code
                    || has_parse_error
                    || (!is_direct_ocsf
                        && class_uid == 0
                        && has_unmapped
                        && !has_any_entity
                        && event_code.is_none());
                if is_unparsed_passthrough {
                    acc.unparsed_passthrough += 1;
                }

                let has_public_ip = src_ip.as_deref().is_some_and(is_public_ip)
                    || dst_ip.as_deref().is_some_and(is_public_ip);
                if has_public_ip {
                    acc.public_ip += 1;
                    total_public_ip_events += 1;
                }

                let has_geo = row_str(row, "src_endpoint.location.country").is_some()
                    || row_str(row, "dst_endpoint.location.country").is_some();
                if has_geo {
                    acc.geoip += 1;
                    total_geo_filled += 1;
                }
                let has_asn = row_u64(row, "src_endpoint.autonomous_system.number").unwrap_or(0) > 0
                    || row_u64(row, "dst_endpoint.autonomous_system.number").unwrap_or(0) > 0;
                if has_asn {
                    total_asn_filled += 1;
                }
                if row_has_ioc_enrichment(row) {
                    acc.ioc += 1;
                    total_ioc_hits += 1;
                }
            }

            // Match ClickHouse's `HAVING total_events >= 100` floor for parsing coverage so
            // low-volume canary/probe sources don't distort production parsing scores, while
            // falling back gracefully when no source has reached 100 events yet.
            const MIN_PARSING_EVENTS_PER_SOURCE: u64 = 100;
            let apply_floor = by_source
                .values()
                .any(|acc| acc.total >= MIN_PARSING_EVENTS_PER_SOURCE);

            for (source_type, acc) in by_source {
                if acc.total == 0 {
                    continue;
                }
                let denom = acc.total as f64;
                if !apply_floor || acc.total >= MIN_PARSING_EVENTS_PER_SOURCE {
                    let classified_pct = pct(acc.classified, acc.total);
                    let entity_pct = pct(acc.any_entity, acc.total);
                    let unparsed_pct = pct(acc.unparsed_passthrough, acc.total);
                    field_coverage.push(FieldCoverageMetric {
                        source_type: source_type.clone(),
                        total_events: acc.total,
                        src_ip_filled_pct: pct(acc.src_ip, acc.total),
                        user_filled_pct: pct(acc.user, acc.total),
                        event_type_filled_pct: classified_pct,
                        message_filled_pct: pct(acc.message, acc.total),
                    });
                    if unparsed_pct > 50.0 && classified_pct < 50.0 && entity_pct < 50.0 {
                        high_ext_sources.push(ExtUsageMetric {
                            source_type: source_type.clone(),
                            total_events: acc.total,
                            ext_usage_pct: unparsed_pct,
                        });
                    }
                }
                let geo_denom = if acc.public_ip > 0 {
                    acc.public_ip
                } else {
                    acc.total
                };
                per_source_enrichment.push(EnrichmentCoverageMetric {
                    source_type,
                    total_events: acc.total,
                    geoip_pct: pct(acc.geoip, geo_denom),
                    ioc_pct: (acc.ioc as f64 / denom) * 100.0,
                    identity_pct: (acc.identity as f64 / denom) * 100.0,
                });
            }
            field_coverage.sort_by(|a, b| b.total_events.cmp(&a.total_events));
            high_ext_sources.sort_by(|a, b| b.ext_usage_pct.total_cmp(&a.ext_usage_pct));
            per_source_enrichment.sort_by(|a, b| b.total_events.cmp(&a.total_events));
        }

        let geo_denom = if total_public_ip_events > 0 {
            total_public_ip_events
        } else {
            total_scanned
        };
        let geoip_fill_pct = pct(total_geo_filled, geo_denom);
        let asn_fill_pct = pct(total_asn_filled, geo_denom);
        let ioc_hit_pct = pct(total_ioc_hits, total_scanned);
        let identity_fill_pct = pct(total_identity_filled, total_scanned);

        let disk = build_nano_disk_health_report(&storage, self.store().data_dir());
        let (source_baselines, source_event_bounds) = self.collect_nano_source_baselines(
            &snap,
            pinned_mvm.as_ref(),
            &rbac,
            scope,
            &overview,
            now,
        );

        Ok(NanoSiemHealthSnapshot {
            overview,
            storage,
            ingest_eps_1h,
            ingest_eps_24h,
            field_coverage,
            high_ext_sources,
            geoip_fill_pct,
            asn_fill_pct,
            ioc_hit_pct,
            identity_fill_pct,
            per_source_enrichment,
            disk,
            source_baselines,
            source_event_bounds,
        })
    }

    /// Header-only per-source `(min_event_time_ms, max_event_time_ms)` across hot + cold
    /// segments and the multi-VM catalog (zero segment/S3 opens) for NAN-5760 deleted-source
    /// tombstone evidence across the 15-day SIEM Health baseline window.
    pub fn source_event_bounds(&self, scope: &ScopeSet) -> BTreeMap<String, (i64, i64)> {
        let (snap, pinned_mvm) = match self.straggler_pinned_snapshot_checked() {
            Ok((s, p, _)) => (s, p),
            Err(_) => (self.straggler_snapshot(), None),
        };
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let mut seg_rbac = rbac.clone();
        if let Some(tid) = self.tenant_filter() {
            seg_rbac.tenant_id = Some(tid.to_string());
        }
        let mut bounds: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        let mut record_bound = |src: &str, min_ms: i64, max_ms: i64| {
            bounds
                .entry(src.to_string())
                .and_modify(|(lo, hi)| {
                    *lo = (*lo).min(min_ms);
                    *hi = (*hi).max(max_ms);
                })
                .or_insert((min_ms, max_ms));
        };

        for live in &snap.segments {
            let meta = live.meta();
            if !seg_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                || !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
            {
                continue;
            }
            if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                && (scope.is_restricted()
                    || (scope.signals_denied()
                        && may_contain_signal_2004(
                            meta.class_uid,
                            &meta.source_type_ids,
                            &meta.source_type_names,
                        )))
            {
                continue;
            }
            for (src, _) in authorized_segment_sources(meta, &rbac, scope) {
                record_bound(&src, meta.min_event_time_ms, meta.max_event_time_ms);
            }
        }
        for cref in &snap.cold_segments {
            if !cold_ref_allows_tenant(cref, seg_rbac.tenant_id.as_deref())
                || !cold_ref_allows_tenant(cref, rbac.tenant_id.as_deref())
            {
                continue;
            }
            for (src, _) in authorized_cold_segment_sources(cref, &rbac, scope) {
                record_bound(&src, cref.min_event_time_ms, cref.max_event_time_ms);
            }
        }
        if self.has_multi_vm_catalog() {
            let fallback_catalog;
            let catalog_slice: &[CatalogSegmentRecord] = match pinned_mvm.as_ref() {
                Some(pinned) => pinned.hot_catalog.as_slice(),
                None => {
                    fallback_catalog = self.multi_vm_hot_catalog();
                    &fallback_catalog[..]
                }
            };
            for rec in catalog_slice {
                if !catalog_record_has_authorized_source(rec, &seg_rbac, &rbac, scope) {
                    continue;
                }
                for (&stid, name) in &rec.source_type_names {
                    let trimmed = name.trim();
                    if trimmed.is_empty()
                        || !rbac.allows(stid)
                        || super::adapter::scope_denies_source_name_for_class(
                            scope,
                            trimmed,
                            rec.class_uid,
                        )
                    {
                        continue;
                    }
                    record_bound(trimmed, rec.min_event_time_ms, rec.max_event_time_ms);
                }
            }
        }
        bounds
    }

    /// Compute 14-day per-source rolling baselines purely from authorized segment metadata
    /// (zero stripe decompression on non-2004 segments, fail-closed `ScopeSet` RBAC,
    /// bounded 15-day multi-VM opens, hot + cold segments) plus per-source event bounds
    /// across hot and cold tiers for NAN-5760 deleted-source evidence.
    fn collect_nano_source_baselines(
        &self,
        snap: &LiveStoreSnapshot,
        pinned_mvm: Option<&PinnedMultiVmCatalogView>,
        rbac: &RbacScope,
        scope: &ScopeSet,
        overview: &TelemetryOverview,
        now: DateTime<Utc>,
    ) -> (
        BTreeMap<String, SourceVolumeBaseline>,
        BTreeMap<String, (i64, i64)>,
    ) {
        let day_ms: i64 = 86_400_000;
        let now_ms = now.timestamp_millis();
        let cutoff_24h_ms = now_ms - day_ms;
        let cutoff_15d_ms = now_ms - ((BASELINE_WINDOW_DAYS as i64 + 1) * day_ms);

        struct BaselineAccumulator {
            now_ms: i64,
            cutoff_24h_ms: i64,
            cutoff_15d_ms: i64,
            day_ms: i64,
            prior_daily: BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]>,
            source_bounds: BTreeMap<String, (i64, i64)>,
            oldest_seen_ms: Option<i64>,
        }

        impl BaselineAccumulator {
            fn record_bound(&mut self, src: &str, seg_min: i64, seg_max: i64) {
                self.source_bounds
                    .entry(src.to_string())
                    .and_modify(|(lo, hi)| {
                        *lo = (*lo).min(seg_min);
                        *hi = (*hi).max(seg_max);
                    })
                    .or_insert((seg_min, seg_max));
            }

            fn record_oldest(&mut self, seg_min: i64) {
                self.oldest_seen_ms = Some(self.oldest_seen_ms.map_or(seg_min, |m| m.min(seg_min)));
            }

            fn record_entries(&mut self, seg_min: i64, seg_max: i64, entries: &[(String, u64)]) {
                if entries.is_empty() || seg_min > self.now_ms {
                    return;
                }
                for (src, _) in entries {
                    self.record_bound(src, seg_min, seg_max);
                }
                // Only advance `oldest_seen_ms` AFTER proving at least one authorized non-zero
                // source exists in this segment (P0 #1: never leak denied >15d segment timestamps).
                self.record_oldest(seg_min);
                if seg_max < self.cutoff_15d_ms || seg_min >= self.cutoff_24h_ms {
                    return;
                }
                distribute_segment_counts_across_baseline_days(
                    seg_min,
                    seg_max,
                    self.now_ms,
                    self.day_ms,
                    entries,
                    &mut self.prior_daily,
                );
            }

            fn record_meta(
                &mut self,
                meta: &nano_spool::types::SegmentMeta,
                rbac: &RbacScope,
                scope: &ScopeSet,
            ) {
                if meta.min_event_time_ms > self.now_ms {
                    return;
                }
                let entries = authorized_segment_sources(meta, rbac, scope);
                self.record_entries(meta.min_event_time_ms, meta.max_event_time_ms, &entries);
            }
        }

        let mut acc = BaselineAccumulator {
            now_ms,
            cutoff_24h_ms,
            cutoff_15d_ms,
            day_ms,
            prior_daily: BTreeMap::new(),
            source_bounds: BTreeMap::new(),
            oldest_seen_ms: None,
        };
        let mut seen_segment_ids: HashSet<String> = HashSet::new();

        for src in &overview.sources {
            if let (Some(lo), Some(hi)) = (src.min_event_time_ms, src.max_event_time_ms) {
                acc.record_bound(&src.source_type, lo, hi);
            }
        }

        let mut seg_rbac = rbac.clone();
        if let Some(tid) = self.tenant_filter() {
            seg_rbac.tenant_id = Some(tid.to_string());
        }

        let mut deferred_old_2004 = Vec::new();
        if !self.has_multi_vm_catalog() {
            for live in &snap.segments {
                let meta = live.meta();
                if !seg_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                    || !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                {
                    continue;
                }
                if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && scope.signals_denied()
                    && segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                seen_segment_ids.insert(meta.segment_id.clone());
                if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && (scope.is_restricted() || scope.signals_denied())
                {
                    // Defer opening >15d restricted 2004 segments until after non-2004 hot
                    // and cold metadata run, so we skip opening them completely if full
                    // 14-day deployment history is already proven (P2 #5).
                    if meta.max_event_time_ms < cutoff_15d_ms {
                        deferred_old_2004.push(live);
                        continue;
                    }
                    let reader = match live.open() {
                        Ok(r) => r,
                        Err(err) => {
                            tracing::warn!(
                                segment_id = %meta.segment_id,
                                error = %err,
                                "siem_health baselines could not open restricted class_uid=2004 segment; skipped"
                            );
                            continue;
                        }
                    };
                    for scoped_seg in filter_2004_segments_for_scope(&[reader], rbac, scope, true) {
                        acc.record_meta(scoped_seg.meta(), rbac, scope);
                    }
                    continue;
                }
                acc.record_meta(meta, rbac, scope);
            }
        } else {
            // Multi-VM (P1 #8 + P2 #4): bound remote `.seg` opens strictly to `[cutoff_15d_ms, now_ms]`
            // and pin against `pinned_mvm` when available so hot->cold moves cannot skew across passes.
            let active_segs = match pinned_mvm {
                Some(pinned) => self
                    .resolve_segments_for_query_from_pinned_view(
                        Some(pinned),
                        snap,
                        rbac,
                        None,
                        None,
                        Some(cutoff_15d_ms),
                        Some(now_ms),
                        &[],
                        None,
                    )
                    .map(|o| o.segments)
                    .unwrap_or_default(),
                None => self.resolve_segments_for_query(
                    snap,
                    rbac,
                    None,
                    Some(cutoff_15d_ms),
                    Some(now_ms),
                ),
            };
            for seg in &active_segs {
                let meta = seg.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && scope.signals_denied()
                    && segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                seen_segment_ids.insert(meta.segment_id.clone());
                if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && (scope.is_restricted() || scope.signals_denied())
                {
                    for scoped_seg in
                        filter_2004_segments_for_scope(std::slice::from_ref(seg), rbac, scope, true)
                    {
                        acc.record_meta(scoped_seg.meta(), rbac, scope);
                    }
                    continue;
                }
                acc.record_meta(meta, rbac, scope);
            }

            // Inspect in-memory multi-VM catalog metadata for segments older than `cutoff_15d_ms`
            // (zero remote opens!) to prove full 14-day deployment history and extend bounds.
            let fallback_catalog;
            let catalog_slice: &[CatalogSegmentRecord] = match pinned_mvm {
                Some(pinned) => pinned.hot_catalog.as_slice(),
                None => {
                    fallback_catalog = self.multi_vm_hot_catalog();
                    &fallback_catalog[..]
                }
            };
            for rec in catalog_slice {
                if rec.min_event_time_ms > now_ms {
                    continue;
                }
                if !catalog_record_has_authorized_source(rec, &seg_rbac, rbac, scope) {
                    continue;
                }
                if rec.max_event_time_ms < cutoff_15d_ms {
                    acc.record_oldest(rec.min_event_time_ms);
                }
                for (&stid, name) in &rec.source_type_names {
                    let trimmed = name.trim();
                    if trimmed.is_empty()
                        || !rbac.allows(stid)
                        || super::adapter::scope_denies_source_name_for_class(
                            scope,
                            trimmed,
                            rec.class_uid,
                        )
                    {
                        continue;
                    }
                    acc.record_bound(trimmed, rec.min_event_time_ms, rec.max_event_time_ms);
                }
            }
        }

        // Align hot day-1 (`[now - 48h, now - 24h)`) counts with the authoritative opened-segment
        // hot `overview.sources` BEFORE adding tiered cold segments, so cold-segment events from
        // yesterday (`prior_24h`) `saturating_add` onto hot counts instead of being clobbered (P1 #1).
        let mut overview_by_src: HashMap<&str, (u64, u64)> = HashMap::new();
        for src in &overview.sources {
            overview_by_src.insert(
                src.source_type.as_str(),
                (src.events_last_24h, src.events_prior_24h),
            );
            // Only seed sources active in the 15-day baseline window (P2 #13: never invent
            // bogus `Learning` baselines for ancient >15d `(0, 0)` historical sources).
            if src.events_last_24h > 0
                || src.events_prior_24h > 0
                || acc.prior_daily.contains_key(&src.source_type)
            {
                let buckets = acc
                    .prior_daily
                    .entry(src.source_type.clone())
                    .or_insert([0u64; BASELINE_WINDOW_DAYS]);
                buckets[BASELINE_WINDOW_DAYS - 1] = src.events_prior_24h;
            }
        }

        // Accumulate tiered cold segments (`ColdSegmentRef` in RAM, zero S3/GCS I/O!) for
        // BOTH single-VM and multi-VM so 14-day baselines survive aggressive hot-tier eviction.
        for cref in &snap.cold_segments {
            if seen_segment_ids.contains(&cref.segment_id) || cref.min_event_time_ms > now_ms {
                continue;
            }
            if !cold_ref_allows_tenant(cref, seg_rbac.tenant_id.as_deref())
                || !cold_ref_allows_tenant(cref, rbac.tenant_id.as_deref())
            {
                continue;
            }
            let entries = authorized_cold_segment_sources(cref, rbac, scope);
            acc.record_entries(cref.min_event_time_ms, cref.max_event_time_ms, &entries);
        }

        // Only open deferred >15d restricted 2004 segments if 14-day deployment history has
        // not yet been established by non-2004 hot or cold metadata (P2 #5).
        for live in deferred_old_2004 {
            if acc.oldest_seen_ms.is_some_and(|o| o <= cutoff_15d_ms) {
                break;
            }
            let meta = live.meta();
            let reader = match live.open() {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!(
                        segment_id = %meta.segment_id,
                        error = %err,
                        "siem_health baselines could not open >15d restricted class_uid=2004 segment; skipped"
                    );
                    continue;
                }
            };
            for scoped_seg in filter_2004_segments_for_scope(&[reader], rbac, scope, true) {
                acc.record_meta(scoped_seg.meta(), rbac, scope);
            }
        }

        let BaselineAccumulator {
            prior_daily,
            source_bounds,
            oldest_seen_ms,
            ..
        } = acc;

        // How many completed prior 24h days of telemetry exist across this deployment (0..=14).
        // Uses saturating subtraction + ceiling division (P0 #1 + P2 #11: `oldest == now - 48h`
        // spans exactly 1 completed prior 24h day, not 2).
        let observed_history_days: u8 = match oldest_seen_ms {
            Some(oldest) if oldest < cutoff_24h_ms => {
                let elapsed_before_24h = cutoff_24h_ms.saturating_sub(oldest);
                let full_days_before_24h = ((elapsed_before_24h.saturating_sub(1)) / day_ms) + 1;
                full_days_before_24h.clamp(1, BASELINE_WINDOW_DAYS as i64) as u8
            }
            _ => u8::from(overview.events_prior_24h > 0),
        };

        let mut baselines = BTreeMap::new();
        for (src, prior) in &prior_daily {
            let count_24h = overview_by_src.get(src.as_str()).map_or(0, |&(c24, _)| c24);
            let effective_prior_24h = prior[BASELINE_WINDOW_DAYS - 1];
            let hist_days = observed_history_days.max(u8::from(effective_prior_24h > 0));
            baselines.insert(
                src.clone(),
                compute_source_baseline(count_24h, prior, hist_days),
            );
        }
        (baselines, source_bounds)
    }

    // ------------------------------------------------------------------------
    // 2. Observability SLOs Live Evaluation
    // ------------------------------------------------------------------------

    /// Compute live SLO attainment for `service` over `[now - window_days, now]` directly
    /// from nanostore OCSF events with fail-closed `ScopeSet` RBAC.
    pub async fn evaluate_slo_nano(
        self: &Arc<Self>,
        service: &str,
        sli_kind: SloSliKind,
        latency_threshold_ms: Option<f64>,
        window_days: i32,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoSloComputation, SearchError> {
        let this = Arc::clone(self);
        let service = service.trim().to_string();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            this.evaluate_slo_nano_sync(
                &service,
                sli_kind,
                latency_threshold_ms,
                window_days,
                &scope,
                now,
            )
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("slo eval worker failed: {e}")))?
    }

    /// Tenant-scoped live SLO evaluation against `OtelStore` spans (falling back to OCSF
    /// segments only when no OTel telemetry exists for `service`).
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_slo_nano_for_tenant(
        self: &Arc<Self>,
        tenant_id: Option<&str>,
        service: &str,
        sli_kind: SloSliKind,
        latency_threshold_ms: Option<f64>,
        window_days: i32,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoSloComputation, SearchError> {
        let scoped = match tenant_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => self.for_tenant(Some(tid.to_string())),
            None => Arc::clone(self),
        };
        scoped
            .evaluate_slo_nano(
                service,
                sli_kind,
                latency_threshold_ms,
                window_days,
                scope,
                now,
            )
            .await
    }

    pub fn evaluate_slo_nano_sync(
        &self,
        service: &str,
        sli_kind: SloSliKind,
        latency_threshold_ms: Option<f64>,
        window_days: i32,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoSloComputation, SearchError> {
        self.evaluate_slo_nano_sync_with_scan_cap(
            service,
            sli_kind,
            latency_threshold_ms,
            window_days,
            scope,
            now,
            slo_scan_cap(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_slo_nano_sync_with_scan_cap(
        &self,
        service: &str,
        sli_kind: SloSliKind,
        latency_threshold_ms: Option<f64>,
        window_days: i32,
        scope: &ScopeSet,
        now: DateTime<Utc>,
        scan_cap: usize,
    ) -> Result<NanoSloComputation, SearchError> {
        let window_days = window_days.clamp(1, 30);
        let begin = now - Duration::days(i64::from(window_days));
        let start_ms = begin.timestamp_millis();
        let end_ms = now.timestamp_millis();
        let service_trimmed = service.trim();
        let target_lc = service_trimmed.to_ascii_lowercase();

        if target_lc.is_empty() {
            return Ok(NanoSloComputation {
                current: 1.0,
                total: 0,
                good: 0,
                no_data: true,
                complete: true,
            });
        }

        // Primary path (rc16 P0): evaluate SLOs directly against `OtelStore` spans
        // (and OTel metrics for activity coverage), with ZERO 50k log row cap and
        // exact parity with ClickHouse `slo_compute_sql` + `slo_coverage_complete`.
        self.maybe_sync_remote_otel();
        if let Some(otel_store) = self.otel_store_opt() {
            let effective_tenant = self
                .tenant_filter()
                .or_else(|| scope.watch_tenant())
                .map(nano_spool::storage::otel_store::normalize_otel_tenant);
            let start_ns = begin
                .timestamp_nanos_opt()
                .unwrap_or_else(|| start_ms.saturating_mul(1_000_000));
            let end_ns = now
                .timestamp_nanos_opt()
                .unwrap_or_else(|| end_ms.saturating_mul(1_000_000));
            let is_latency = matches!(sli_kind, SloSliKind::Latency);
            let threshold_ns = latency_threshold_ms
                .filter(|v| v.is_finite() && *v >= 0.0)
                .map(|ms| (ms * 1e6).round() as u64);
            let otel_eval = otel_store
                .evaluate_slo_for_tenant(
                    effective_tenant.as_deref(),
                    service_trimmed,
                    is_latency,
                    threshold_ns,
                    start_ns,
                    end_ns,
                    nanosiem_core::query::SLO_COVERAGE_MAX_GAP_SECS,
                )
                .map_err(|e| SearchError::QueryError(format!("otel SLO compute failed: {e}")))?;

            if otel_eval.has_otel_telemetry {
                let reaches_ttl = (now - begin).num_seconds()
                    + nanosiem_core::query::SLO_COVERAGE_MAX_GAP_SECS
                    >= nanosiem_core::query::OTEL_SPAN_TTL_SECS;
                let complete = nanosiem_core::query::slo_coverage_complete(
                    otel_eval.activity_samples,
                    otel_eval.first_seen_unix,
                    otel_eval.max_gap_secs,
                    begin,
                    reaches_ttl,
                );
                if otel_eval.total == 0 {
                    return Ok(NanoSloComputation {
                        current: 1.0,
                        total: 0,
                        good: 0,
                        no_data: true,
                        complete,
                    });
                }
                return Ok(NanoSloComputation {
                    current: (otel_eval.good as f64 / otel_eval.total as f64).clamp(0.0, 1.0),
                    total: otel_eval.total,
                    good: otel_eval.good,
                    no_data: false,
                    complete,
                });
            }
        }

        // Fallback: evaluate against OCSF log segments ONLY when no OTel spans/metrics
        // exist for this service. Use the checked metadata snapshot and segment-open diagnostics
        // (P1-23) so an unavailable/stale catalog or unreadable segment NEVER reports
        // `complete = true` with empty results!
        let (snap, pinned_hot, snapshot_warning) = match self.straggler_pinned_snapshot_checked() {
            Ok(tuple) => tuple,
            Err(err) => {
                tracing::warn!(
                    service = %target_lc,
                    error = %err,
                    "NanoOcsfBackend SLO log fallback catalog unavailable; marking coverage incomplete"
                );
                return Ok(NanoSloComputation {
                    current: 1.0,
                    total: 0,
                    good: 0,
                    no_data: true,
                    complete: false,
                });
            }
        };
        let mut data_degraded = snapshot_warning.is_some();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        match self.check_overlapping_data_for_window_pinned(
            &snap,
            pinned_hot.as_ref(),
            &rbac,
            Some(start_ms),
            Some(end_ms),
            false,
        )
        {
            Ok(overlap) => {
                if !overlap.degraded_reasons.is_empty() {
                    data_degraded = true;
                }
                if !overlap.has_data {
                    return Ok(NanoSloComputation {
                        current: 1.0,
                        total: 0,
                        good: 0,
                        no_data: true,
                        complete: !data_degraded,
                    });
                }
            }
            Err(err) => {
                tracing::warn!(
                    service = %target_lc,
                    error = %err,
                    "NanoOcsfBackend SLO overlap check failed; marking coverage incomplete"
                );
                return Ok(NanoSloComputation {
                    current: 1.0,
                    total: 0,
                    good: 0,
                    no_data: true,
                    complete: false,
                });
            }
        }

        let cols = vec![
            "event_time_ms",
            "source_type",
            "class_uid",
            "status_id",
            "severity_id",
            "duration",
            "app_name",
            "service.name",
            "metadata.product.name",
            "metadata.product.vendor_name",
            "device.hostname",
            "http_request.url.hostname",
            "http_response.code",
            "unmapped.service_name",
            "unmapped.service",
            "unmapped.duration_ms",
            "unmapped.status_code",
            "unmapped_tail",
        ];
        // Push service identity predicate down BEFORE `Head(SLO_SCAN_CAP + 1)` so 30-day SLO
        // evaluations never starve on unrelated high-volume fleet events!
        let service_filter = FilterExpr::Or(
            [
                "service.name",
                "app_name",
                "metadata.product.name",
                "metadata.product.vendor_name",
                "source_type",
                "device.hostname",
                "http_request.url.hostname",
                "unmapped.service_name",
                "unmapped.service",
                "unmapped_tail",
            ]
            .into_iter()
            .map(|col| FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::ContainsIgnoreCase,
                value: target_lc.clone(),
            })
            .collect(),
        );
        let scan_cap = scan_cap.max(1);
        let (mut rows, scan_degraded) = match self.scan_projected_rows_window_checked_pinned(
            &snap,
            pinned_hot.as_ref(),
            &rbac,
            scope,
            Some(start_ms),
            Some(end_ms),
            false,
            Some(service_filter),
            &cols,
            scan_cap + 1,
        ) {
            Ok(v) => v,
            Err(ref err) if super::cold_tier::is_segment_storage_unavailable_error(err) => {
                tracing::warn!(
                    service = %target_lc,
                    error = %err,
                    "NanoOcsfBackend SLO log fallback scan encountered unavailable segment; marking coverage incomplete"
                );
                return Ok(NanoSloComputation {
                    current: 1.0,
                    total: 0,
                    good: 0,
                    no_data: true,
                    complete: false,
                });
            }
            Err(err) => return Err(err),
        };
        if scan_degraded {
            data_degraded = true;
        }
        let scan_truncated = rows.len() > scan_cap;
        if scan_truncated {
            rows.truncate(scan_cap);
            tracing::warn!(
                service = %target_lc,
                cap = scan_cap,
                "NanoOcsfBackend SLO scan hit row cap; marking window coverage incomplete"
            );
        }

        let mut total: u64 = 0;
        let mut good: u64 = 0;
        let mut observed_times: Vec<i64> = Vec::new();

        for row in &rows {
            let st = row_source_type(row);
            if scope_denies_source(scope, st.as_deref().unwrap_or("")) {
                continue;
            }
            if !row_matches_service(row, &target_lc) {
                continue;
            }
            let Some(ts_ms) = row_i64(row, "event_time_ms") else {
                continue;
            };

            match sli_kind {
                SloSliKind::Availability => {
                    total += 1;
                    observed_times.push(ts_ms);
                    if !row_is_error_event(row) {
                        good += 1;
                    }
                }
                SloSliKind::Latency => {
                    let Some(dur_ms) = row_duration_ms(row) else {
                        continue;
                    };
                    total += 1;
                    observed_times.push(ts_ms);
                    let threshold = latency_threshold_ms.unwrap_or(f64::INFINITY);
                    if dur_ms <= threshold {
                        good += 1;
                    }
                }
            }
        }

        if total == 0 {
            return Ok(NanoSloComputation {
                current: 1.0,
                total: 0,
                good: 0,
                no_data: true,
                // P1-23: Preserve scan-cap truncation on the zero-denominator path (for example
                // latency SLO where every scanned row up to `SLO_SCAN_CAP` lacked a duration).
                complete: !scan_truncated && !data_degraded,
            });
        }

        observed_times.sort_unstable();
        let max_gap_ms = SLO_MAX_COVERAGE_GAP_SECS * 1_000;
        let first_ts = observed_times[0];
        let last_ts = *observed_times.last().unwrap_or(&first_ts);
        let mut complete = !scan_truncated
            && !data_degraded
            && (first_ts - start_ms) <= max_gap_ms
            && (end_ms - last_ts) <= max_gap_ms;
        if complete {
            for pair in observed_times.windows(2) {
                if pair[1] - pair[0] > max_gap_ms {
                    complete = false;
                    break;
                }
            }
        }

        Ok(NanoSloComputation {
            current: (good as f64 / total as f64).clamp(0.0, 1.0),
            total,
            good,
            no_data: false,
            complete,
        })
    }

    // ------------------------------------------------------------------------
    // 2b. Synthetics Summary & Chronological History (Streaming, Uncapped)
    // ------------------------------------------------------------------------

    /// Compute per-check uptime%, p50 latency, and newest `history_limit` chronological runs
    /// directly across hot and cold `nanostore` segments matching canonical OCSF
    /// `metadata.log_source = "synthetics"` (with `source_type = "synthetics"` fallback).
    ///
    /// Streams segment-by-segment with NO 10,000-row fleet cap so 7-day uptime percentages
    /// and recent history remain exact even for large fleets of frequent checks.
    pub async fn query_synthetics_summary_and_history(
        self: &Arc<Self>,
        time_range: &nanosiem_core::query::TimeRange,
        history_limit: u32,
        scope: &ScopeSet,
    ) -> Result<(HashMap<String, Value>, HashMap<String, Vec<Value>>), SearchError> {
        let this = Arc::clone(self);
        let start_ms = time_range.start.timestamp_millis();
        let end_ms = time_range.end.timestamp_millis();
        let history_limit = history_limit as usize;
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            this.query_synthetics_summary_and_history_sync(start_ms, end_ms, history_limit, &scope)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("nano synthetics summary worker failed: {e}"))
        })?
    }

    pub fn query_synthetics_summary_and_history_sync(
        &self,
        start_ms: i64,
        end_ms: i64,
        history_limit: usize,
        scope: &ScopeSet,
    ) -> Result<(HashMap<String, Value>, HashMap<String, Vec<Value>>), SearchError> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        #[derive(Debug, Clone)]
        struct SyntheticRecentRun {
            ts_ms: i64,
            seq: u64,
            success: bool,
            latency_ms: f64,
        }
        impl PartialEq for SyntheticRecentRun {
            fn eq(&self, other: &Self) -> bool {
                self.ts_ms == other.ts_ms && self.seq == other.seq
            }
        }
        impl Eq for SyntheticRecentRun {}
        impl PartialOrd for SyntheticRecentRun {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }
        impl Ord for SyntheticRecentRun {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                self.ts_ms
                    .cmp(&other.ts_ms)
                    .then_with(|| self.seq.cmp(&other.seq))
            }
        }
        #[derive(Default)]
        struct CheckAcc {
            total: u64,
            good: u64,
            latencies: Vec<f64>,
            recent: BinaryHeap<Reverse<SyntheticRecentRun>>,
        }

        if scope_denies_source(scope, "synthetics") {
            return Ok((HashMap::new(), HashMap::new()));
        }

        let snap = self.straggler_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let synth_source_id = nano_spool::ingest::deterministic_source_type_id("synthetics");
        let synth_hint = [String::from("synthetics")];
        let active_segs: Vec<Arc<SegmentReader>> = self
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                None,
                Some(&synth_hint),
                Some(start_ms),
                Some(end_ms),
                None,
            )?
            .segments
            .into_iter()
            .filter(|seg| {
                let ids = &seg.meta().source_type_ids;
                ids.is_empty() || ids.contains(&synth_source_id)
            })
            .collect();
        let synth_cold = super::risk_audit::filter_cold_segments_by_source_hint(
            &snap.cold_segments,
            "synthetics",
            Some(start_ms),
            Some(end_ms),
            &rbac,
        );
        if active_segs.is_empty() && synth_cold.is_empty() {
            return Ok((HashMap::new(), HashMap::new()));
        }

        let plan = optimize_plan(NplPlan {
            search: FilterExpr::And(vec![
                FilterExpr::Compare {
                    field: "event_time_ms".to_string(),
                    op: CmpOp::Gte,
                    value: start_ms.to_string(),
                },
                FilterExpr::Compare {
                    field: "event_time_ms".to_string(),
                    op: CmpOp::Lte,
                    value: end_ms.to_string(),
                },
                FilterExpr::Or(vec![
                    FilterExpr::Compare {
                        field: "metadata.log_source".to_string(),
                        op: CmpOp::Eq,
                        value: "synthetics".to_string(),
                    },
                    FilterExpr::Compare {
                        field: "source_type".to_string(),
                        op: CmpOp::Eq,
                        value: "synthetics".to_string(),
                    },
                ]),
            ]),
            stages: vec![PipeStage::Table(vec![
                "event_time_ms".to_string(),
                "time".to_string(),
                "status_id".to_string(),
                "duration".to_string(),
                "source_type".to_string(),
                "metadata.log_source".to_string(),
                "unmapped.synthetic_check_id".to_string(),
                "unmapped.success".to_string(),
                "unmapped.latency_ms".to_string(),
                "unmapped_tail".to_string(),
            ])],
        });

        let mut accs: HashMap<String, CheckAcc> = HashMap::new();
        let mut seq: u64 = 0;

        let mut ingest_rows = |rows: Vec<BTreeMap<String, Value>>| {
            for row in rows {
                let st = row_str(&row, "metadata.log_source")
                    .or_else(|| row_str(&row, "source_type"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if scope_denies_source(scope, &st) {
                    continue;
                }
                let tail = parse_unmapped_tail_json(&row);
                let tail_unmapped = tail.as_ref().and_then(|v| v.get("unmapped").or(Some(v)));

                let check_id = row_str(&row, "unmapped.synthetic_check_id")
                    .or_else(|| {
                        tail_unmapped
                            .and_then(|u| u.get("synthetic_check_id").or_else(|| u.get("check_id")))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
                let Some(check_id) = check_id else {
                    continue;
                };

                let parse_boolish = |v: &Value| -> Option<bool> {
                    v.as_bool()
                        .or_else(|| v.as_i64().map(|n| n != 0))
                        .or_else(|| {
                            v.as_str()
                                .map(|s| s.eq_ignore_ascii_case("true") || s == "1")
                        })
                };
                let success = row
                    .get("unmapped.success")
                    .and_then(parse_boolish)
                    .or_else(|| {
                        tail_unmapped
                            .and_then(|u| u.get("success"))
                            .and_then(parse_boolish)
                    })
                    .unwrap_or_else(|| row_i64(&row, "status_id").is_some_and(|s| s == 1));

                let latency_ms = row_f64(&row, "unmapped.latency_ms")
                    .or_else(|| {
                        tail_unmapped.and_then(|u| {
                            u.get("latency_ms").and_then(|v| {
                                v.as_f64()
                                    .or_else(|| v.as_i64().map(|n| n as f64))
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
                            })
                        })
                    })
                    .or_else(|| row_f64(&row, "duration"))
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .unwrap_or(0.0);

                let ts_ms = row_i64(&row, "event_time_ms")
                    .or_else(|| row_i64(&row, "time"))
                    .unwrap_or_else(|| Utc::now().timestamp_millis());

                let acc = accs.entry(check_id).or_default();
                acc.total += 1;
                if success {
                    acc.good += 1;
                }
                push_reservoir_latency(&mut acc.latencies, acc.total, latency_ms);
                if history_limit > 0 {
                    seq = seq.wrapping_add(1);
                    let entry = SyntheticRecentRun {
                        ts_ms,
                        seq,
                        success,
                        latency_ms,
                    };
                    if acc.recent.len() < history_limit {
                        acc.recent.push(Reverse(entry));
                    } else if let Some(oldest) = acc.recent.peek() {
                        if entry > oldest.0 {
                            acc.recent.pop();
                            acc.recent.push(Reverse(entry));
                        }
                    }
                }
            }
        };

        // Stream hot segments one by one so memory stays bounded regardless of fleet size.
        for seg in active_segs {
            let qres = self.execute_plan_hot_and_cold_refs(&plan, &[seg], &[], &rbac)?;
            ingest_rows(qres.rows);
        }
        // Stream ONLY pruned `synthetics` cold Parquet files one by one so we never pin every
        // cold file across all log sources simultaneously (Carbon #481 #7).
        for cref in synth_cold {
            let qres = self.execute_plan_hot_and_cold_refs(&plan, &[], &[cref], &rbac)?;
            ingest_rows(qres.rows);
        }

        let mut summaries = HashMap::with_capacity(accs.len());
        let mut histories = HashMap::with_capacity(accs.len());
        for (check_id, mut acc) in accs {
            if acc.total == 0 {
                continue;
            }
            let uptime_pct = (acc.good as f64 / acc.total as f64) * 100.0;
            acc.latencies.sort_by(|a, b| a.total_cmp(b));
            let p50_latency_ms = if acc.latencies.is_empty() {
                None
            } else {
                let mid = acc.latencies.len() / 2;
                Some(if acc.latencies.len() % 2 == 1 {
                    acc.latencies[mid]
                } else {
                    (acc.latencies[mid - 1] + acc.latencies[mid]) / 2.0
                })
            };
            summaries.insert(
                check_id.clone(),
                serde_json::json!({
                    "uptime_pct": uptime_pct,
                    "p50_latency_ms": p50_latency_ms,
                }),
            );
            let mut recent_runs: Vec<SyntheticRecentRun> =
                acc.recent.into_iter().map(|r| r.0).collect();
            recent_runs.sort();
            let history = recent_runs
                .into_iter()
                .map(|r| {
                    let ts = DateTime::<Utc>::from_timestamp_millis(r.ts_ms)
                        .unwrap_or_else(Utc::now)
                        .to_rfc3339();
                    serde_json::json!({
                        "success": r.success,
                        "latency_ms": r.latency_ms,
                        "ts": ts,
                    })
                })
                .collect();
            histories.insert(check_id, history);
        }

        Ok((summaries, histories))
    }

    // ------------------------------------------------------------------------
    // 3. Identity Resolution & Observed User Directory
    // ------------------------------------------------------------------------

    /// Resolve an IP address to its latest observed hostname/user up to `reference_time`,
    /// enforcing fail-closed `ScopeSet` RBAC against `LiveOcsfStore`.
    pub async fn resolve_identity_ip(
        self: &Arc<Self>,
        ip: &str,
        reference_time: DateTime<Utc>,
        scope: &ScopeSet,
    ) -> Result<Option<NanoIdentityObservation>, SearchError> {
        self.resolve_identity_ip_for_tenant(ip, reference_time, scope, None)
            .await
    }

    /// Tenant-scoped IP -> hostname/user identity resolution up to `reference_time`.
    pub async fn resolve_identity_ip_for_tenant(
        self: &Arc<Self>,
        ip: &str,
        reference_time: DateTime<Utc>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Option<NanoIdentityObservation>, SearchError> {
        let this = Arc::clone(self);
        let ip = ip.trim().to_string();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        tokio::task::spawn_blocking(move || {
            this.resolve_identity_ip_for_tenant_sync(
                &ip,
                reference_time,
                &scope,
                tenant_owned.as_deref(),
            )
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("identity resolve worker failed: {e}")))?
    }

    pub fn resolve_identity_ip_sync(
        &self,
        ip: &str,
        reference_time: DateTime<Utc>,
        scope: &ScopeSet,
    ) -> Result<Option<NanoIdentityObservation>, SearchError> {
        self.resolve_identity_ip_for_tenant_sync(ip, reference_time, scope, None)
    }

    #[inline]
    pub(crate) fn effective_entity_dir_tenant<'a>(&'a self, tenant_id: Option<&'a str>) -> &'a str {
        tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.tenant_filter())
            .unwrap_or("default")
    }

    pub fn resolve_identity_ip_for_tenant_sync(
        &self,
        ip: &str,
        reference_time: DateTime<Utc>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<Option<NanoIdentityObservation>, SearchError> {
        let ip = ip.trim();
        if ip.is_empty() {
            return Ok(None);
        }
        let ref_ms = reference_time.timestamp_millis();
        let lookback_ms = (reference_time - Duration::days(IDENTITY_LOOKBACK_DAYS)).timestamp_millis();
        let snap = self.ensure_single_vm_entity_directory_if_cold(self.straggler_snapshot());
        let rbac = self.rbac_for_scope_and_tenant(scope, &snap, tenant_id);
        let eff_tenant = self.effective_entity_dir_tenant(tenant_id);

        // Zero-PG & Zero-Segment-Rescan fast path via in-memory `EntityDirectorySnapshot`.
        let mut need_segment_fallback = true;
        if let Some(ed) = snap.entity_directory.as_deref() {
            let max_age_ms = configured_entity_dir_max_lease_age_ms();
            match ed.lookup_ip_at(eff_tenant, ip, ref_ms, max_age_ms, Some(&rbac)) {
                EntityIpLookupResult::Hit(lease) => {
                    if !scope_denies_source(scope, lease.source.as_deref().unwrap_or("")) {
                        let obs_ts_ms = lease.valid_to_ms.min(ref_ms).max(lease.valid_from_ms);
                        let observed_at = DateTime::<Utc>::from_timestamp_millis(obs_ts_ms)
                            .unwrap_or(reference_time);
                        let (user, display_name, department, email, title) =
                            enrich_user_from_entity_directory(ed, eff_tenant, lease.user, None);
                        return Ok(Some(NanoIdentityObservation {
                            hostname: lease.hostname,
                            user,
                            email,
                            display_name,
                            department,
                            title,
                            source: lease.source,
                            identity_source: Some(lease.identity_source),
                            identity_confidence: Some(lease.identity_confidence),
                            reassignment_suspected: lease.reassignment_suspected,
                            identity_gap_secs: lease.identity_gap_secs,
                            identity_candidates: lease.identity_candidates,
                            observed_at,
                        }));
                    }
                    // Defense-in-depth: source name denied despite ID filter -> fall back to RBAC segment scan.
                    need_segment_fallback = true;
                }
                EntityIpLookupResult::Miss { fallback_required } => {
                    need_segment_fallback = fallback_required;
                }
                EntityIpLookupResult::Ambiguous { .. } => {
                    // Shared NAT gateway / proxy (>4 distinct active hostnames within 5m):
                    // refuse attribution cleanly and do NOT fall back to bind a random host.
                    return Ok(None);
                }
            }
        }
        if !need_segment_fallback {
            return Ok(None);
        }

        if !self.has_overlapping_data_for_window(
            &snap,
            &rbac,
            Some(lookback_ms),
            Some(ref_ms),
            false,
        ) {
            return Ok(None);
        }

        let ip_filter = FilterExpr::Or(vec![
            FilterExpr::Compare {
                field: "src_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: ip.to_string(),
            },
            FilterExpr::Compare {
                field: "dst_endpoint.ip".to_string(),
                op: CmpOp::Eq,
                value: ip.to_string(),
            },
            FilterExpr::Compare {
                field: "device.ip".to_string(),
                op: CmpOp::Eq,
                value: ip.to_string(),
            },
        ]);

        let cols = vec![
            "event_time_ms",
            "source_type",
            "src_endpoint.ip",
            "src_endpoint.hostname",
            "dst_endpoint.ip",
            "dst_endpoint.hostname",
            "device.ip",
            "device.hostname",
            "actor.user.name",
            "actor.user.email_addr",
            "actor.user.uid",
            "user.name",
            "user.email_addr",
            "user.uid",
        ];

        let rows = self.scan_projected_rows_window(
            &snap,
            &rbac,
            scope,
            Some(lookback_ms),
            Some(ref_ms),
            false,
            Some(ip_filter),
            &cols,
            identity_scan_cap(),
        )?;

        let mut best: Option<(u8, i64, NanoIdentityObservation)> = None;

        for row in &rows {
            let Some(ts_ms) = row_i64(row, "event_time_ms") else {
                continue;
            };
            if ts_ms > ref_ms {
                continue;
            }
            let source = row_source_type(row);
            if scope_denies_source(scope, source.as_deref().unwrap_or("")) {
                continue;
            }

            let matches_src = row_str(row, "src_endpoint.ip")
                .is_some_and(|v| v.eq_ignore_ascii_case(ip));
            let matches_dev =
                row_str(row, "device.ip").is_some_and(|v| v.eq_ignore_ascii_case(ip));
            let matches_dst = row_str(row, "dst_endpoint.ip")
                .is_some_and(|v| v.eq_ignore_ascii_case(ip));
            if !matches_src && !matches_dev && !matches_dst {
                continue;
            }

            let hostname = if matches_src {
                row_str(row, "src_endpoint.hostname").or_else(|| row_str(row, "device.hostname"))
            } else if matches_dev {
                row_str(row, "device.hostname").or_else(|| row_str(row, "src_endpoint.hostname"))
            } else {
                row_str(row, "dst_endpoint.hostname")
            };

            let user = first_non_empty(
                row,
                &[
                    "actor.user.name",
                    "user.name",
                    "actor.user.email_addr",
                    "user.email_addr",
                    "actor.user.uid",
                    "user.uid",
                ],
            );
            let email = first_non_empty(row, &["actor.user.email_addr", "user.email_addr"]);

            if hostname.is_none() && user.is_none() {
                continue;
            }

            let quality: u8 = match (hostname.is_some(), user.is_some()) {
                (true, true) => 2,
                _ => 1,
            };
            let observed_at =
                DateTime::<Utc>::from_timestamp_millis(ts_ms).unwrap_or(reference_time);
            let obs = NanoIdentityObservation {
                hostname,
                user,
                email,
                display_name: None,
                department: None,
                title: None,
                source,
                identity_source: None,
                identity_confidence: None,
                reassignment_suspected: false,
                identity_gap_secs: None,
                identity_candidates: Vec::new(),
                observed_at,
            };

            let replace = match &best {
                None => true,
                Some((best_q, best_ts, _)) => (quality, ts_ms) > (*best_q, *best_ts),
            };
            if replace {
                best = Some((quality, ts_ms, obs));
            }
        }

        let Some((_, _, mut obs)) = best else {
            return Ok(None);
        };
        if let Some(ed) = snap.entity_directory.as_deref() {
            let (user, display_name, department, email, title) =
                enrich_user_from_entity_directory(ed, eff_tenant, obs.user, obs.email);
            obs.user = user;
            obs.display_name = display_name;
            obs.department = department;
            obs.email = email;
            obs.title = title;
        }
        Ok(Some(obs))
    }

    /// Best-effort user-registry lookup: resolves from the in-memory `EntityDirectorySnapshot`
    /// FIRST (zero Postgres queries!), and falls back to PostgreSQL `user_registry` ONLY when the
    /// snapshot is absent or not yet PG-synced AND `NANO_ENTITY_DIR_PG_FALLBACK` is enabled.
    /// Returns `(display_name, department, email, title)`.
    #[allow(dead_code)]
    pub(crate) async fn enrich_user_registry_metadata(
        &self,
        user: &str,
    ) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
        self.enrich_user_registry_metadata_for_tenant(user, None)
            .await
    }

    /// Tenant-scoped user-registry metadata lookup (Fable R1 P2-12): resolves strictly from the
    /// caller's tenant slice in `EntityDirectorySnapshot` instead of `"default"`.
    pub(crate) async fn enrich_user_registry_metadata_for_tenant(
        &self,
        user: &str,
        tenant_id: Option<&str>,
    ) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
        let user = user.trim();
        if user.is_empty() {
            return (None, None, None, None);
        }
        let this = self.clone();
        let snap = tokio::task::spawn_blocking(move || {
            this.ensure_single_vm_entity_directory_if_cold(this.straggler_snapshot())
        })
        .await
        .unwrap_or_else(|_| self.store().snapshot());
        let ed = snap.entity_directory.as_deref();
        let eff_tenant = self.effective_entity_dir_tenant(tenant_id);
        if let Some(ed) = ed {
            let (_, dn, dept, email, title) =
                enrich_user_from_entity_directory(ed, eff_tenant, Some(user.to_string()), None);
            if dn.is_some() || dept.is_some() || email.is_some() || title.is_some() {
                return (dn, dept, email, title);
            }
        }
        // Only fall back to the single-tenant PG `user_registry` table for the `"default"` tenant
        // so multi-tenant callers never read another tenant's directory profile.
        if !pg_user_registry_fallback_allowed_for_tenant(eff_tenant, ed) {
            return (None, None, None, None);
        }
        let Some(pool) = self.pg_pool() else {
            return (None, None, None, None);
        };
        let lower = user.to_ascii_lowercase();
        let row_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>, Option<String>)>(
                r#"SELECT display_name, department, email, title
                   FROM user_registry
                   WHERE lower(username) = $1 OR lower(email) = $1 OR lower(upn) = $1
                   LIMIT 1"#,
            )
            .bind(&lower)
            .fetch_optional(&pool),
        )
        .await;
        match row_res {
            Ok(Ok(Some((dn, dept, email, title)))) => (
                dn.filter(|s| !s.trim().is_empty()),
                dept.filter(|s| !s.trim().is_empty()),
                email.filter(|s| !s.trim().is_empty()),
                title.filter(|s| !s.trim().is_empty()),
            ),
            _ => (None, None, None, None),
        }
    }

    fn enrich_resolved_identity_from_pg_sync(
        &self,
        resolved: &mut super::pipes::ResolvedIdentity,
        ed: Option<&EntityDirectorySnapshot>,
        eff_tenant: &str,
    ) {
        if !pg_user_registry_fallback_allowed_for_tenant(eff_tenant, ed) {
            return;
        }
        if resolved.display_name.is_some()
            && resolved.department.is_some()
            && resolved.title.is_some()
        {
            return;
        }
        let (Some(user_key), Some(pool)) = (resolved.user.clone(), self.pg_pool()) else {
            return;
        };
        let handle = self
            .runtime_handle()
            .or_else(|| tokio::runtime::Handle::try_current().ok());
        let Some(h) = handle else {
            return;
        };
        let is_multi_rt = tokio::runtime::Handle::try_current()
            .map(|cur| cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
            .unwrap_or(false);
        let in_rt = tokio::runtime::Handle::try_current().is_ok();
        let meta_opt = if !in_rt {
            Some(h.block_on(async move {
                let lower = user_key.to_ascii_lowercase();
                tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    sqlx::query_as::<
                        _,
                        (
                            Option<String>,
                            Option<String>,
                            Option<String>,
                            Option<String>,
                        ),
                    >(
                        "SELECT display_name, department, email, title FROM user_registry WHERE lower(username) = $1 OR lower(email) = $1 OR lower(upn) = $1 LIMIT 1",
                    )
                    .bind(&lower)
                    .fetch_optional(&pool),
                )
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
            }))
        } else if is_multi_rt {
            Some(tokio::task::block_in_place(|| {
                h.block_on(async move {
                    let lower = user_key.to_ascii_lowercase();
                    tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        sqlx::query_as::<
                            _,
                            (
                                Option<String>,
                                Option<String>,
                                Option<String>,
                                Option<String>,
                            ),
                        >(
                            "SELECT display_name, department, email, title FROM user_registry WHERE lower(username) = $1 OR lower(email) = $1 OR lower(upn) = $1 LIMIT 1",
                        )
                        .bind(&lower)
                        .fetch_optional(&pool),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .flatten()
                })
            }))
        } else {
            None
        };
        if let Some(Some((dn, dept, email, title))) = meta_opt {
            if resolved.display_name.is_none() {
                resolved.display_name = dn.filter(|s| !s.trim().is_empty());
            }
            if resolved.department.is_none() {
                resolved.department = dept.filter(|s| !s.trim().is_empty());
            }
            if resolved.email.is_none() {
                resolved.email = email.filter(|s| !s.trim().is_empty());
            }
            if resolved.title.is_none() {
                resolved.title = title.filter(|s| !s.trim().is_empty());
            }
        }
    }

    /// Synchronous bidirectional identity lookup (`"ip"` | `"user"` | `"host"`) backing
    /// `| resolve_identity` / `| resolve-identity` in `pipes.rs` with full tenant + RBAC enforcement.
    pub(crate) fn resolve_identity_value_for_pipe_sync(
        &self,
        kind: &str,
        value: &str,
        event_time_ms: i64,
        max_age: std::time::Duration,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Option<super::pipes::ResolvedIdentity> {
        let needle = value.trim();
        if needle.is_empty() {
            return None;
        }
        let cancel_flag = super::pipes::current_post_pipe_cancel();
        if cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return None;
        }
        let cancel_ctx = cancel_flag
            .as_ref()
            .map(|f| QueryCancelContext::with_cancel_flag(Arc::clone(f)));
        let max_age_ms = i64::try_from(max_age.as_millis()).unwrap_or(86_400_000);
        let ed_max_age_ms = if max_age_ms > 0 {
            max_age_ms
        } else {
            i64::MAX
        };
        let min_ts_ms = if max_age_ms > 0 {
            Some(event_time_ms.saturating_sub(max_age_ms))
        } else {
            None
        };
        let ref_ms = event_time_ms;
        let snap = self.ensure_single_vm_entity_directory_if_cold(self.straggler_snapshot());
        let rbac = self.rbac_for_scope_and_tenant(scope, &snap, tenant_id);
        let eff_tenant = self.effective_entity_dir_tenant(tenant_id);

        // Zero-PG & Zero-Segment-Rescan fast path via in-memory `EntityDirectorySnapshot`.
        let mut need_segment_fallback = true;
        let mut user_dir_fallback: Option<super::pipes::ResolvedIdentity> = None;
        if let Some(ed) = snap.entity_directory.as_deref() {
            match kind {
                "host" => {
                    let (hit, fallback_required) = resolve_host_from_entity_directory(
                        ed, eff_tenant, needle, ref_ms, ed_max_age_ms, &rbac, scope,
                    );
                    if let Some(mut resolved) = hit {
                        self.enrich_resolved_identity_from_pg_sync(&mut resolved, Some(ed), eff_tenant);
                        return Some(resolved);
                    }
                    need_segment_fallback = fallback_required;
                }
                "user" => {
                    let (hit, dir_only, fallback_required) = resolve_user_from_entity_directory(
                        ed, eff_tenant, needle, ref_ms, ed_max_age_ms, &rbac, scope,
                    );
                    if let Some(mut resolved) = hit {
                        self.enrich_resolved_identity_from_pg_sync(&mut resolved, Some(ed), eff_tenant);
                        return Some(resolved);
                    }
                    user_dir_fallback = dir_only;
                    need_segment_fallback = fallback_required;
                }
                _ => match ed.lookup_ip_at(eff_tenant, needle, ref_ms, ed_max_age_ms, Some(&rbac)) {
                    EntityIpLookupResult::Hit(lease) => {
                        if !scope_denies_source(scope, lease.source.as_deref().unwrap_or("")) {
                            let mut resolved =
                                resolved_identity_from_lease(ed, eff_tenant, lease, ref_ms);
                            self.enrich_resolved_identity_from_pg_sync(&mut resolved, Some(ed), eff_tenant);
                            return Some(resolved);
                        }
                        need_segment_fallback = true;
                    }
                    EntityIpLookupResult::Miss { fallback_required } => {
                        need_segment_fallback = fallback_required;
                    }
                    EntityIpLookupResult::Ambiguous { .. } => {
                        // Shared NAT gateway / proxy: refuse attribution cleanly.
                        return None;
                    }
                },
            }
        }
        if !need_segment_fallback {
            return user_dir_fallback;
        }
        if cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return None;
        }

        if !self.has_overlapping_data_for_window_with_cancel(
            &snap,
            &rbac,
            min_ts_ms,
            Some(ref_ms),
            false,
            None,
            cancel_ctx.as_ref(),
        ) {
            return user_dir_fallback;
        }

        let filter = match kind {
            "user" => FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "actor.user.name".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "user.name".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "actor.user.email_addr".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "user.email_addr".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
            ]),
            "host" => FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "device.hostname".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "src_endpoint.hostname".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.hostname".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
            ]),
            _ => FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "src_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "device.ip".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
                FilterExpr::Compare {
                    field: "dst_endpoint.ip".to_string(),
                    op: CmpOp::Eq,
                    value: needle.to_string(),
                },
            ]),
        };

        let cols = vec![
            "event_time_ms",
            "source_type",
            "src_endpoint.ip",
            "src_endpoint.hostname",
            "dst_endpoint.ip",
            "dst_endpoint.hostname",
            "device.ip",
            "device.hostname",
            "actor.user.name",
            "actor.user.email_addr",
            "actor.user.uid",
            "user.name",
            "user.email_addr",
            "user.uid",
        ];

        let scan_cap = identity_scan_cap().min(IDENTITY_PIPE_SELECTIVE_FALLBACK_CAP);
        let rows = match self.scan_projected_rows_window_with_cancel(
            &snap,
            &rbac,
            scope,
            min_ts_ms,
            Some(ref_ms),
            false,
            Some(filter),
            &cols,
            scan_cap,
            None,
            cancel_ctx.as_ref(),
        ) {
            Ok(r) => r,
            Err(_) => return user_dir_fallback,
        };

        let mut best: Option<(u8, i64, super::pipes::ResolvedIdentity)> = None;
        for row in &rows {
            let Some(ts_ms) = row_i64(row, "event_time_ms") else {
                continue;
            };
            if ts_ms > ref_ms || min_ts_ms.is_some_and(|lo| ts_ms < lo) {
                continue;
            }
            let source = row_source_type(row);
            if scope_denies_source(scope, source.as_deref().unwrap_or("")) {
                continue;
            }

            let ip = first_non_empty(row, &["src_endpoint.ip", "device.ip", "dst_endpoint.ip"]);
            let hostname = first_non_empty(
                row,
                &["src_endpoint.hostname", "device.hostname", "dst_endpoint.hostname"],
            );
            let user = first_non_empty(
                row,
                &[
                    "actor.user.name",
                    "user.name",
                    "actor.user.email_addr",
                    "user.email_addr",
                    "actor.user.uid",
                    "user.uid",
                ],
            );
            let email = first_non_empty(row, &["actor.user.email_addr", "user.email_addr"]);

            let matches = match kind {
                "user" => user.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(needle))
                    || email.as_deref().is_some_and(|e| e.eq_ignore_ascii_case(needle)),
                "host" => [
                    row_str(row, "device.hostname"),
                    row_str(row, "src_endpoint.hostname"),
                    row_str(row, "dst_endpoint.hostname"),
                ]
                .into_iter()
                .flatten()
                .any(|h| h.eq_ignore_ascii_case(needle)),
                _ => [
                    row_str(row, "src_endpoint.ip"),
                    row_str(row, "device.ip"),
                    row_str(row, "dst_endpoint.ip"),
                ]
                .into_iter()
                .flatten()
                .any(|i| i.eq_ignore_ascii_case(needle)),
            };
            if !matches {
                continue;
            }

            let quality: u8 = (ip.is_some() as u8) + (hostname.is_some() as u8) + (user.is_some() as u8);
            if quality < 2 {
                continue;
            }

            let fqdn = hostname.as_ref().filter(|h| h.contains('.')).cloned();
            let observed_at = DateTime::<Utc>::from_timestamp_millis(ts_ms)
                .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));

            let cand = super::pipes::ResolvedIdentity {
                ip,
                hostname,
                user,
                fqdn,
                source,
                observed_at,
                confidence: confidence_for_age_ms(ref_ms, ts_ms),
                display_name: None,
                department: None,
                email,
                title: None,
                ..super::pipes::ResolvedIdentity::default()
            };
            let replace = match &best {
                None => true,
                Some((bq, bts, _)) => (quality, ts_ms) > (*bq, *bts),
            };
            if replace {
                best = Some((quality, ts_ms, cand));
            }
        }

        let Some(mut resolved) = best.map(|(_, _, id)| id).or(user_dir_fallback) else {
            return None;
        };
        if let Some(ed) = snap.entity_directory.as_deref() {
            let (user, dn, dept, email, title) =
                enrich_user_from_entity_directory(ed, eff_tenant, resolved.user.take(), resolved.email.take());
            resolved.user = user;
            if resolved.display_name.is_none() {
                resolved.display_name = dn;
            }
            if resolved.department.is_none() {
                resolved.department = dept;
            }
            resolved.email = email;
            if resolved.title.is_none() {
                resolved.title = title;
            }
        }
        self.enrich_resolved_identity_from_pg_sync(
            &mut resolved,
            snap.entity_directory.as_deref(),
            eff_tenant,
        );
        Some(resolved)
    }

    /// Single-pass batched temporal identity resolver for `| resolve_identity`:
    /// resolves every key from the in-memory `EntityDirectorySnapshot` FIRST in O(N log K) RAM
    /// (skipping raw segment scans and Postgres `user_registry` queries completely on the 99.9%
    /// fast path), and falls back to one projected segment scan ONLY for the subset of keys whose
    /// snapshot lookup requires fallback (`entity_directory` absent or `fallback_required == true`).
    pub(crate) fn resolve_identities_batch_for_pipe_sync(
        &self,
        kind: &str,
        values: &[String],
        min_event_ts_ms: i64,
        max_event_ts_ms: i64,
        max_age: std::time::Duration,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> std::collections::HashMap<String, Vec<(i64, u8, super::pipes::ResolvedIdentity)>> {
        use std::collections::{HashMap, HashSet};
        let mut timelines: HashMap<String, Vec<(i64, u8, super::pipes::ResolvedIdentity)>> =
            HashMap::new();
        if values.is_empty() {
            return timelines;
        }
        let cancel_flag = super::pipes::current_post_pipe_cancel();
        if cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
        {
            return timelines;
        }
        let cancel_ctx = cancel_flag
            .as_ref()
            .map(|f| QueryCancelContext::with_cancel_flag(Arc::clone(f)));
        let mut distinct_vals: Vec<(String, String)> = Vec::with_capacity(values.len());
        let mut seen_needles: HashSet<String> = HashSet::with_capacity(values.len());
        for raw in values {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lc = trimmed.to_ascii_lowercase();
            if seen_needles.insert(lc.clone()) {
                distinct_vals.push((trimmed.to_string(), lc));
            }
        }
        if distinct_vals.is_empty() {
            return timelines;
        }

        let max_age_ms = i64::try_from(max_age.as_millis()).unwrap_or(86_400_000);
        let ed_max_age_ms = if max_age_ms > 0 {
            max_age_ms
        } else {
            i64::MAX
        };
        let min_ts_ms = if max_age_ms > 0 {
            Some(min_event_ts_ms.saturating_sub(max_age_ms))
        } else {
            None
        };
        let snap = self.ensure_single_vm_entity_directory_if_cold(self.straggler_snapshot());
        let rbac = self.rbac_for_scope_and_tenant(scope, &snap, tenant_id);
        let eff_tenant = self.effective_entity_dir_tenant(tenant_id);
        let ed_opt = snap.entity_directory.as_deref();
        let pg_fallback_allowed = pg_user_registry_fallback_allowed_for_tenant(eff_tenant, ed_opt);

        let mut distinct_users: HashSet<String> = HashSet::new();
        let mut fallback_values: Vec<String> = Vec::new();
        let mut fallback_needles: HashSet<String> = HashSet::new();
        let mut user_dir_fallbacks: HashMap<String, super::pipes::ResolvedIdentity> =
            HashMap::new();

        let record_pg_user_if_needed =
            |id: &super::pipes::ResolvedIdentity, distinct_users: &mut HashSet<String>| {
                if pg_fallback_allowed
                    && id.display_name.is_none()
                    && id.department.is_none()
                    && id.title.is_none()
                {
                    if let Some(ref u) = id.user {
                        distinct_users.insert(u.to_ascii_lowercase());
                    }
                }
            };

        if let Some(ed) = ed_opt {
            if !rbac.allows_tenant(eff_tenant) {
                return timelines;
            }
            let pre_coverage_window = ed
                .coverage_start_ms()
                .is_none_or(|start| min_event_ts_ms < start);
            match kind {
                "host" => {
                    if min_event_ts_ms < max_event_ts_ms
                        && ed.total_entries() <= ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES
                    {
                        // Time-range batch: emit true time-bounded historical lease eras rather
                        // than stamping a single latest lease across the entire window!
                        let exported = ed.export_priority_resolved_leases(
                            eff_tenant,
                            min_event_ts_ms,
                            max_event_ts_ms,
                            ed_max_age_ms,
                            Some(&rbac),
                        );
                        let mut matched_needles: HashSet<String> = HashSet::new();
                        let mut host_lookup: HashMap<String, Vec<(String, String)>> = HashMap::new();
                        for (raw, lc) in &distinct_vals {
                            host_lookup
                                .entry(lc.clone())
                                .or_default()
                                .push((raw.clone(), lc.clone()));
                            if let Some(sensor) = ed.lookup_sensor(eff_tenant, raw) {
                                let sh = sensor.hostname.to_ascii_lowercase();
                                host_lookup
                                    .entry(sh)
                                    .or_default()
                                    .push((raw.clone(), lc.clone()));
                            }
                        }
                        for era in &exported {
                            if era.hostname.is_empty()
                                || scope_denies_source(scope, &era.source)
                            {
                                continue;
                            }
                            let h_lc = era.hostname.to_ascii_lowercase();
                            let Some(needles) = host_lookup.get(&h_lc) else {
                                continue;
                            };
                            let id = exported_era_to_resolved_identity(
                                ed,
                                eff_tenant,
                                era,
                                max_event_ts_ms,
                                ed_max_age_ms,
                                Some(&rbac),
                            );
                            let is_static = era.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET;
                            record_pg_user_if_needed(&id, &mut distinct_users);
                            for (_, lc) in needles {
                                matched_needles.insert(lc.clone());
                                push_era_timeline_anchors(
                                    timelines.entry(lc.clone()).or_default(),
                                    era.lease_start_ms,
                                    era.valid_to_ms,
                                    is_static,
                                    min_event_ts_ms,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    id.clone(),
                                );
                            }
                        }
                        for (raw, lc) in &distinct_vals {
                            if pre_coverage_window && fallback_needles.insert(lc.clone()) {
                                fallback_values.push(raw.clone());
                                continue;
                            }
                            if !matched_needles.contains(lc) {
                                let (hit, fallback_required) = resolve_host_from_entity_directory(
                                    ed,
                                    eff_tenant,
                                    raw,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    &rbac,
                                    scope,
                                );
                                if let Some(id) = hit {
                                    record_pg_user_if_needed(&id, &mut distinct_users);
                                    push_timeless_timeline_anchors(
                                        timelines.entry(lc.clone()).or_default(),
                                        min_event_ts_ms,
                                        max_event_ts_ms,
                                        ed_max_age_ms,
                                        id,
                                    );
                                } else if fallback_required && fallback_needles.insert(lc.clone()) {
                                    fallback_values.push(raw.clone());
                                }
                            }
                        }
                    } else {
                        for (raw, lc) in &distinct_vals {
                            let (hit, fallback_required) = resolve_host_from_entity_directory(
                                ed,
                                eff_tenant,
                                raw,
                                max_event_ts_ms,
                                ed_max_age_ms,
                                &rbac,
                                scope,
                            );
                            if let Some(id) = hit {
                                record_pg_user_if_needed(&id, &mut distinct_users);
                                let bound_start = ed
                                    .lookup_host_latest(eff_tenant, raw, Some(&rbac))
                                    .map(|l| l.valid_from_ms)
                                    .unwrap_or(min_event_ts_ms);
                                let bound_end = ed
                                    .lookup_host_latest(eff_tenant, raw, Some(&rbac))
                                    .map(|l| {
                                        if l.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET {
                                            max_event_ts_ms
                                        } else {
                                            l.valid_to_ms
                                                .saturating_add(ed_max_age_ms)
                                                .min(max_event_ts_ms)
                                        }
                                    })
                                    .unwrap_or(max_event_ts_ms);
                                push_era_timeline_anchors(
                                    timelines.entry(lc.clone()).or_default(),
                                    bound_start,
                                    bound_end,
                                    false,
                                    min_event_ts_ms,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    id,
                                );
                            }
                            if (fallback_required
                                || pre_coverage_window
                                || (min_event_ts_ms < max_event_ts_ms
                                    && ed.total_entries() > ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES))
                                && fallback_needles.insert(lc.clone())
                            {
                                fallback_values.push(raw.clone());
                            }
                        }
                    }
                }
                "user" => {
                    let allow_unverified_dir_profile =
                        !scope.is_restricted() && !scope.signals_denied();
                    if min_event_ts_ms < max_event_ts_ms
                        && ed.total_entries() <= ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES
                    {
                        let exported = ed.export_priority_resolved_leases(
                            eff_tenant,
                            min_event_ts_ms,
                            max_event_ts_ms,
                            ed_max_age_ms,
                            Some(&rbac),
                        );
                        let mut matched_needles: HashSet<String> = HashSet::new();
                        let mut user_lookup: HashMap<String, Vec<(String, String)>> = HashMap::new();
                        for (raw, lc) in &distinct_vals {
                            user_lookup
                                .entry(lc.clone())
                                .or_default()
                                .push((raw.clone(), lc.clone()));
                            if is_windows_sid_str(raw) {
                                if let Some(s) = ed.lookup_sid(eff_tenant, raw) {
                                    user_lookup
                                        .entry(s.username.to_ascii_lowercase())
                                        .or_default()
                                        .push((raw.clone(), lc.clone()));
                                }
                            }
                            if let Some((_, suffix)) = raw.rsplit_once('\\') {
                                let s = suffix.trim().to_ascii_lowercase();
                                if !s.is_empty() {
                                    user_lookup
                                        .entry(s)
                                        .or_default()
                                        .push((raw.clone(), lc.clone()));
                                }
                            }
                        }
                        for era in &exported {
                            if era.user.is_empty() || scope_denies_source(scope, &era.source) {
                                continue;
                            }
                            let u_lc = era.user.to_ascii_lowercase();
                            let mut era_keys: Vec<String> = vec![u_lc];
                            if is_windows_sid_str(&era.user) {
                                if let Some(s) = ed.lookup_sid(eff_tenant, &era.user) {
                                    era_keys.push(s.username.to_ascii_lowercase());
                                }
                            }
                            let mut target_needles: Vec<(String, String)> = Vec::new();
                            for ek in &era_keys {
                                if let Some(list) = user_lookup.get(ek) {
                                    target_needles.extend(list.iter().cloned());
                                }
                            }
                            if target_needles.is_empty() {
                                continue;
                            }
                            let id = exported_era_to_resolved_identity(
                                ed,
                                eff_tenant,
                                era,
                                max_event_ts_ms,
                                ed_max_age_ms,
                                Some(&rbac),
                            );
                            let is_static = era.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET;
                            record_pg_user_if_needed(&id, &mut distinct_users);
                            for (_, lc) in target_needles {
                                matched_needles.insert(lc.clone());
                                push_era_timeline_anchors(
                                    timelines.entry(lc).or_default(),
                                    era.lease_start_ms,
                                    era.valid_to_ms,
                                    is_static,
                                    min_event_ts_ms,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    id.clone(),
                                );
                            }
                        }
                        for (raw, lc) in &distinct_vals {
                            if pre_coverage_window && fallback_needles.insert(lc.clone()) {
                                fallback_values.push(raw.clone());
                                continue;
                            }
                            if !matched_needles.contains(lc) {
                                let (hit, dir_only, fallback_required) =
                                    resolve_user_from_entity_directory(
                                        ed,
                                        eff_tenant,
                                        raw,
                                        max_event_ts_ms,
                                        ed_max_age_ms,
                                        &rbac,
                                        scope,
                                    );
                                if let Some(id) = hit {
                                    if allow_unverified_dir_profile
                                        || id.source.as_deref() != Some("user_registry")
                                    {
                                        record_pg_user_if_needed(&id, &mut distinct_users);
                                        push_timeless_timeline_anchors(
                                            timelines.entry(lc.clone()).or_default(),
                                            min_event_ts_ms,
                                            max_event_ts_ms,
                                            ed_max_age_ms,
                                            id,
                                        );
                                    }
                                } else {
                                    if let Some(dir_id) = dir_only {
                                        user_dir_fallbacks.insert(lc.clone(), dir_id);
                                    }
                                    if fallback_required && fallback_needles.insert(lc.clone()) {
                                        fallback_values.push(raw.clone());
                                    }
                                }
                            }
                        }
                    } else {
                        for (raw, lc) in &distinct_vals {
                            let (hit, dir_only, fallback_required) =
                                resolve_user_from_entity_directory(
                                    ed,
                                    eff_tenant,
                                    raw,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    &rbac,
                                    scope,
                                );
                            if let Some(id) = hit {
                                record_pg_user_if_needed(&id, &mut distinct_users);
                                if let Some(lease) =
                                    ed.lookup_user_latest(eff_tenant, raw, Some(&rbac))
                                {
                                    let is_static =
                                        lease.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET;
                                    let bound_end = if is_static {
                                        max_event_ts_ms
                                    } else {
                                        lease
                                            .valid_to_ms
                                            .saturating_add(ed_max_age_ms)
                                            .min(max_event_ts_ms)
                                    };
                                    push_era_timeline_anchors(
                                        timelines.entry(lc.clone()).or_default(),
                                        lease.valid_from_ms,
                                        bound_end,
                                        is_static,
                                        min_event_ts_ms,
                                        max_event_ts_ms,
                                        ed_max_age_ms,
                                        id,
                                    );
                                } else {
                                    push_timeless_timeline_anchors(
                                        timelines.entry(lc.clone()).or_default(),
                                        min_event_ts_ms,
                                        max_event_ts_ms,
                                        ed_max_age_ms,
                                        id,
                                    );
                                }
                            } else if let Some(dir_id) = dir_only {
                                user_dir_fallbacks.insert(lc.clone(), dir_id);
                            }
                            if (fallback_required
                                || pre_coverage_window
                                || (min_event_ts_ms < max_event_ts_ms
                                    && ed.total_entries() > ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES))
                                && fallback_needles.insert(lc.clone())
                            {
                                fallback_values.push(raw.clone());
                            }
                        }
                    }
                }
                _ => {
                    if min_event_ts_ms >= max_event_ts_ms {
                        // Point-in-time batch: pure O(N log K) direct `lookup_ip_at`.
                        for (raw, lc) in &distinct_vals {
                            match ed.lookup_ip_at(
                                eff_tenant,
                                raw,
                                max_event_ts_ms,
                                ed_max_age_ms,
                                Some(&rbac),
                            ) {
                                EntityIpLookupResult::Hit(lease) => {
                                    if !scope_denies_source(
                                        scope,
                                        lease.source.as_deref().unwrap_or(""),
                                    ) {
                                        let id = resolved_identity_from_lease(
                                            ed,
                                            eff_tenant,
                                            lease,
                                            max_event_ts_ms,
                                        );
                                        record_pg_user_if_needed(&id, &mut distinct_users);
                                        timelines.entry(lc.clone()).or_default().push((
                                            max_event_ts_ms,
                                            3,
                                            id,
                                        ));
                                    } else if fallback_needles.insert(lc.clone()) {
                                        fallback_values.push(raw.clone());
                                    }
                                }
                                EntityIpLookupResult::Miss { fallback_required } => {
                                    if fallback_required && fallback_needles.insert(lc.clone()) {
                                        fallback_values.push(raw.clone());
                                    }
                                }
                                EntityIpLookupResult::Ambiguous { .. } => {
                                    // Shared NAT gateway / proxy: refuse attribution cleanly.
                                }
                            }
                        }
                    } else {
                        // Time-range batch: probe endpoints in O(N log K) for `fallback_required`
                        // and empty-IP pruning, then populate exact non-overlapping eras in RAM.
                        let window_span = max_event_ts_ms.saturating_sub(min_event_ts_ms);
                        let mut candidate_ips: HashMap<IpAddr, Vec<(String, String)>> =
                            HashMap::new();
                        for (raw, lc) in &distinct_vals {
                            let Ok(parsed_ip) = raw.parse::<IpAddr>() else {
                                if ed.is_empty() && fallback_needles.insert(lc.clone()) {
                                    fallback_values.push(raw.clone());
                                }
                                continue;
                            };
                            let canon_ip = canonicalize_ip(parsed_ip);
                            let res_max = ed.lookup_ip_at(
                                eff_tenant,
                                raw,
                                max_event_ts_ms,
                                ed_max_age_ms,
                                Some(&rbac),
                            );
                            let res_min = ed.lookup_ip_at(
                                eff_tenant,
                                raw,
                                min_event_ts_ms,
                                ed_max_age_ms,
                                Some(&rbac),
                            );
                            let mut needs_fb = false;
                            for res in [&res_max, &res_min] {
                                match res {
                                    EntityIpLookupResult::Hit(lease) => {
                                        if scope_denies_source(
                                            scope,
                                            lease.source.as_deref().unwrap_or(""),
                                        ) {
                                            needs_fb = true;
                                        }
                                    }
                                    EntityIpLookupResult::Miss { fallback_required } => {
                                        if *fallback_required {
                                            needs_fb = true;
                                        }
                                    }
                                    EntityIpLookupResult::Ambiguous { .. } => {
                                        // Refuse attribution at ambiguous endpoints without
                                        // triggering segment-scan fallback to bind a random host.
                                    }
                                }
                            }
                            if needs_fb && fallback_needles.insert(lc.clone()) {
                                fallback_values.push(raw.clone());
                            }
                            let definitely_empty = matches!(
                                (&res_max, &res_min),
                                (
                                    EntityIpLookupResult::Miss {
                                        fallback_required: false
                                    },
                                    EntityIpLookupResult::Miss {
                                        fallback_required: false
                                    }
                                )
                            ) && window_span <= ed_max_age_ms;
                            if !definitely_empty {
                                candidate_ips
                                    .entry(canon_ip)
                                    .or_default()
                                    .push((raw.clone(), lc.clone()));
                            }
                        }

                        if !candidate_ips.is_empty() {
                            if ed.total_entries() <= 100_000 {
                                let exported = ed.export_priority_resolved_leases(
                                    eff_tenant,
                                    min_event_ts_ms,
                                    max_event_ts_ms,
                                    ed_max_age_ms,
                                    Some(&rbac),
                                );
                                for (idx, era) in exported.iter().enumerate() {
                                    let Ok(parsed_ip) = era.ip.parse::<IpAddr>() else {
                                        continue;
                                    };
                                    let canon_ip = canonicalize_ip(parsed_ip);
                                    let Some(needles_for_ip) = candidate_ips.get(&canon_ip) else {
                                        continue;
                                    };
                                    let source = (!era.source.is_empty()).then(|| era.source.clone());
                                    if scope_denies_source(scope, source.as_deref().unwrap_or("")) {
                                        for (raw, lc) in needles_for_ip {
                                            if fallback_needles.insert(lc.clone()) {
                                                fallback_values.push(raw.clone());
                                            }
                                        }
                                        continue;
                                    }
                                    let clipped_by_next = exported.get(idx + 1).is_some_and(|nxt| {
                                        nxt.ip == era.ip
                                            && nxt.lease_start_ms
                                                == era.valid_to_ms.saturating_add(1)
                                    });
                                    let is_static =
                                        era.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET;
                                    let obs_ts_ms = if is_static || clipped_by_next {
                                        era.valid_to_ms.min(max_event_ts_ms)
                                    } else if ed_max_age_ms > 0 && ed_max_age_ms < i64::MAX {
                                        era.valid_to_ms
                                            .saturating_sub(ed_max_age_ms)
                                            .max(era.lease_start_ms)
                                            .min(max_event_ts_ms)
                                    } else {
                                        era.lease_start_ms.min(max_event_ts_ms)
                                    };
                                    let hostname =
                                        (!era.hostname.is_empty()).then(|| era.hostname.clone());
                                    let raw_user = (!era.user.is_empty()).then(|| era.user.clone());
                                    let (user, display_name, department, email, title) =
                                        enrich_user_from_entity_directory(
                                            ed, eff_tenant, raw_user, None,
                                        );
                                    let fqdn = hostname
                                        .as_ref()
                                        .filter(|h| h.contains('.'))
                                        .cloned()
                                        .or_else(|| {
                                            hostname.as_deref().and_then(|h| {
                                                ed.lookup_host_latest(eff_tenant, h, Some(&rbac))
                                                    .and_then(|l| l.fqdn)
                                            })
                                        });
                                    let observed_at =
                                        DateTime::<Utc>::from_timestamp_millis(obs_ts_ms)
                                            .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
                                    let identity_candidates = if era.reassignment_suspected {
                                        match ed.lookup_ip_at(
                                            eff_tenant,
                                            &era.ip,
                                            obs_ts_ms,
                                            ed_max_age_ms,
                                            Some(&rbac),
                                        ) {
                                            EntityIpLookupResult::Hit(l) => l.identity_candidates,
                                            EntityIpLookupResult::Ambiguous { candidates, .. } => {
                                                candidates
                                            }
                                            EntityIpLookupResult::Miss { .. } => Vec::new(),
                                        }
                                    } else {
                                        Vec::new()
                                    };
                                    let id = super::pipes::ResolvedIdentity {
                                        ip: Some(era.ip.clone()),
                                        hostname,
                                        user,
                                        fqdn,
                                        source,
                                        identity_source: (!era.identity_source.is_empty())
                                            .then(|| era.identity_source.clone()),
                                        observed_at,
                                        confidence: if !era.identity_confidence.is_empty() {
                                            era.identity_confidence.clone()
                                        } else {
                                            "high".to_string()
                                        },
                                        reassignment_suspected: era.reassignment_suspected,
                                        identity_gap_secs: era.identity_gap_secs,
                                        identity_candidates,
                                        display_name,
                                        department,
                                        email,
                                        title,
                                    };
                                    record_pg_user_if_needed(&id, &mut distinct_users);
                                    for (_, lc) in needles_for_ip {
                                        push_era_timeline_anchors(
                                            timelines.entry(lc.clone()).or_default(),
                                            era.lease_start_ms,
                                            era.valid_to_ms,
                                            is_static || clipped_by_next,
                                            min_event_ts_ms,
                                            max_event_ts_ms,
                                            ed_max_age_ms,
                                            id.clone(),
                                        );
                                    }
                                }
                            } else {
                                // Huge directory (>100k entities): bounded O(E log K) backward
                                // walk per requested IP without scanning unrelated tenant IPs.
                                for (canon_ip, needles_for_ip) in &candidate_ips {
                                    let ip_str = canon_ip.to_string();
                                    let mut cursor = max_event_ts_ms;
                                    let mut prev_era_start: Option<i64> = None;
                                    for _ in 0..128 {
                                        match ed.lookup_ip_at(
                                            eff_tenant,
                                            &ip_str,
                                            cursor,
                                            ed_max_age_ms,
                                            Some(&rbac),
                                        ) {
                                            EntityIpLookupResult::Hit(lease) => {
                                                if scope_denies_source(
                                                    scope,
                                                    lease.source.as_deref().unwrap_or(""),
                                                ) {
                                                    for (raw, lc) in needles_for_ip {
                                                        if fallback_needles.insert(lc.clone()) {
                                                            fallback_values.push(raw.clone());
                                                        }
                                                    }
                                                    break;
                                                }
                                                let is_static = lease.priority
                                                    == ENTITY_DIR_PRIORITY_STATIC_ASSET;
                                                let era_start = lease.valid_from_ms;
                                                let era_end = if is_static {
                                                    cursor
                                                } else {
                                                    lease
                                                        .valid_to_ms
                                                        .saturating_add(ed_max_age_ms)
                                                        .min(cursor)
                                                };
                                                let clipped = prev_era_start
                                                    .is_some_and(|nxt| nxt == era_end.saturating_add(1));
                                                let id = resolved_identity_from_lease(
                                                    ed, eff_tenant, lease, cursor,
                                                );
                                                record_pg_user_if_needed(&id, &mut distinct_users);
                                                for (_, lc) in needles_for_ip {
                                                    push_era_timeline_anchors(
                                                        timelines.entry(lc.clone()).or_default(),
                                                        era_start,
                                                        era_end,
                                                        is_static || clipped,
                                                        min_event_ts_ms,
                                                        max_event_ts_ms,
                                                        ed_max_age_ms,
                                                        id.clone(),
                                                    );
                                                }
                                                prev_era_start = Some(era_start);
                                                if era_start <= min_event_ts_ms {
                                                    break;
                                                }
                                                cursor = era_start.saturating_sub(1);
                                            }
                                            EntityIpLookupResult::Miss { fallback_required } => {
                                                if fallback_required {
                                                    for (raw, lc) in needles_for_ip {
                                                        if fallback_needles.insert(lc.clone()) {
                                                            fallback_values.push(raw.clone());
                                                        }
                                                    }
                                                    break;
                                                }
                                                if ed_max_age_ms > 0
                                                    && ed_max_age_ms < i64::MAX
                                                    && cursor > min_event_ts_ms
                                                {
                                                    let next_cursor = cursor
                                                        .saturating_sub(ed_max_age_ms)
                                                        .max(min_event_ts_ms);
                                                    if next_cursor == cursor {
                                                        break;
                                                    }
                                                    cursor = next_cursor;
                                                } else {
                                                    break;
                                                }
                                            }
                                            EntityIpLookupResult::Ambiguous { .. } => {
                                                // Shared NAT gateway / proxy: skip ambiguous instant
                                                // without binding a random host.
                                                if cursor <= min_event_ts_ms {
                                                    break;
                                                }
                                                let step = ENTITY_DIR_NAT_AMBIGUITY_WINDOW_MS
                                                    .min(ed_max_age_ms.max(1));
                                                let next_cursor = cursor
                                                    .saturating_sub(step)
                                                    .max(min_event_ts_ms);
                                                if next_cursor == cursor {
                                                    break;
                                                }
                                                cursor = next_cursor;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            for (raw, lc) in &distinct_vals {
                if fallback_needles.insert(lc.clone()) {
                    fallback_values.push(raw.clone());
                }
            }
        }

        // Raw segment scan fallback ONLY for keys that could not be resolved from `entity_directory`.
        if !fallback_values.is_empty()
            && !cancel_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Acquire))
            && self.has_overlapping_data_for_window_with_cancel(
                &snap,
                &rbac,
                min_ts_ms,
                Some(max_event_ts_ms),
                false,
                None,
                cancel_ctx.as_ref(),
            )
        {
            // For small entity sets (<= 32), push a compact bloom-prunable `InSet` predicate
            // sharing one `Arc<Vec<String>>` across entity columns; for wide queries (> 32),
            // do ONE sequential projected scan and O(1) HashSet match in memory.
            let build_fallback_filter = |vals: &[String]| -> Option<FilterExpr> {
                let fields: &[&str] = match kind {
                    "user" => &[
                        "actor.user.name",
                        "user.name",
                        "actor.user.email_addr",
                        "user.email_addr",
                    ],
                    "host" => &[
                        "device.hostname",
                        "src_endpoint.hostname",
                        "dst_endpoint.hostname",
                    ],
                    _ => &["src_endpoint.ip", "device.ip", "dst_endpoint.ip"],
                };
                let trimmed: Vec<String> = vals
                    .iter()
                    .map(|v| v.trim())
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .collect();
                if trimmed.is_empty() {
                    return None;
                }
                let shared = Arc::new(trimmed);
                let preds: Vec<FilterExpr> = fields
                    .iter()
                    .map(|f| FilterExpr::InSet {
                        field: (*f).to_string(),
                        values: Arc::clone(&shared),
                    })
                    .collect();
                Some(FilterExpr::Or(preds))
            };
            let filter = if fallback_needles.len() <= 32 {
                build_fallback_filter(&fallback_values)
            } else {
                None
            };

            let cols = vec![
                "event_time_ms",
                "source_type",
                "src_endpoint.ip",
                "src_endpoint.hostname",
                "dst_endpoint.ip",
                "dst_endpoint.hostname",
                "device.ip",
                "device.hostname",
                "actor.user.name",
                "actor.user.email_addr",
                "actor.user.uid",
                "user.name",
                "user.email_addr",
                "user.uid",
            ];

            // Fable P2-1: Scale the fallback cap per needle when resolving multiple needles so one
            // chatty IP cannot consume a shared 500-row cap and starve up to 31 other needles.
            let selective_cap = identity_scan_cap().min(IDENTITY_PIPE_SELECTIVE_FALLBACK_CAP);
            let scan_cap = if fallback_needles.len() <= 1 {
                selective_cap
            } else if fallback_needles.len() <= 32 {
                fallback_needles
                    .len()
                    .saturating_mul(IDENTITY_PIPE_SELECTIVE_FALLBACK_CAP)
                    .min(identity_scan_cap().min(4_000))
            } else {
                identity_scan_cap()
            };

            let mut seen_in_scans: HashSet<String> = HashSet::new();
            let ingest_rows = |rows: &[BTreeMap<String, Value>],
                                   active_needles: &HashSet<String>,
                                   seen_in_scans: &mut HashSet<String>,
                                   timelines: &mut HashMap<
                                       String,
                                       Vec<(i64, u8, super::pipes::ResolvedIdentity)>,
                                   >,
                                   distinct_users: &mut HashSet<String>| {
                for row in rows {
                    let Some(ts_ms) = row_i64(row, "event_time_ms") else {
                        continue;
                    };
                    if ts_ms > max_event_ts_ms || min_ts_ms.is_some_and(|lo| ts_ms < lo) {
                        continue;
                    }
                    let source = row_source_type(row);
                    if scope_denies_source(scope, source.as_deref().unwrap_or("")) {
                        continue;
                    }

                    let ip =
                        first_non_empty(row, &["src_endpoint.ip", "device.ip", "dst_endpoint.ip"]);
                    let hostname = first_non_empty(
                        row,
                        &[
                            "src_endpoint.hostname",
                            "device.hostname",
                            "dst_endpoint.hostname",
                        ],
                    );
                    let raw_user = first_non_empty(
                        row,
                        &[
                            "actor.user.name",
                            "user.name",
                            "actor.user.email_addr",
                            "user.email_addr",
                            "actor.user.uid",
                            "user.uid",
                        ],
                    );
                    let raw_email =
                        first_non_empty(row, &["actor.user.email_addr", "user.email_addr"]);

                    // Collect every candidate entity key present on this row that is in
                    // `active_needles`, BEFORE `quality < 2` filtering so a chatty quality-1
                    // entity is still recorded as seen and cannot starve quiet needles on retry.
                    let mut matched_keys: Vec<String> = Vec::with_capacity(2);
                    let mut push_if_needed = |val: Option<&str>| {
                        if let Some(s) = val {
                            let lc = s.trim().to_ascii_lowercase();
                            if active_needles.contains(&lc) {
                                seen_in_scans.insert(lc.clone());
                                if !matched_keys.contains(&lc) {
                                    matched_keys.push(lc);
                                }
                            }
                        }
                    };
                    match kind {
                        "user" => {
                            push_if_needed(raw_user.as_deref());
                            push_if_needed(raw_email.as_deref());
                        }
                        "host" => {
                            push_if_needed(row_str(row, "device.hostname").as_deref());
                            push_if_needed(row_str(row, "src_endpoint.hostname").as_deref());
                            push_if_needed(row_str(row, "dst_endpoint.hostname").as_deref());
                        }
                        _ => {
                            push_if_needed(row_str(row, "src_endpoint.ip").as_deref());
                            push_if_needed(row_str(row, "device.ip").as_deref());
                            push_if_needed(row_str(row, "dst_endpoint.ip").as_deref());
                        }
                    }
                    if matched_keys.is_empty() {
                        continue;
                    }

                    let quality: u8 =
                        (ip.is_some() as u8) + (hostname.is_some() as u8) + (raw_user.is_some() as u8);
                    if quality < 2 {
                        continue;
                    }

                    let (user, display_name, department, email, title) = if let Some(ed) = ed_opt {
                        enrich_user_from_entity_directory(ed, eff_tenant, raw_user, raw_email)
                    } else {
                        (raw_user, None, None, raw_email, None)
                    };
                    let fqdn = hostname.as_ref().filter(|h| h.contains('.')).cloned();
                    let observed_at = DateTime::<Utc>::from_timestamp_millis(ts_ms)
                        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
                    let cand = super::pipes::ResolvedIdentity {
                        ip,
                        hostname,
                        user,
                        fqdn,
                        source,
                        observed_at,
                        confidence: "high".to_string(),
                        display_name,
                        department,
                        email,
                        title,
                        ..super::pipes::ResolvedIdentity::default()
                    };
                    record_pg_user_if_needed(&cand, distinct_users);

                    for key in matched_keys {
                        timelines
                            .entry(key)
                            .or_default()
                            .push((ts_ms, quality, cand.clone()));
                    }
                }
            };

            if let Ok(rows) = self.scan_projected_rows_window_with_cancel(
                &snap,
                &rbac,
                scope,
                min_ts_ms,
                Some(max_event_ts_ms),
                false,
                filter,
                &cols,
                scan_cap,
                None,
                cancel_ctx.as_ref(),
            ) {
                let hit_cap = rows.len() >= scan_cap;
                ingest_rows(
                    &rows,
                    &fallback_needles,
                    &mut seen_in_scans,
                    &mut timelines,
                    &mut distinct_users,
                );

                // Fable P2-1: If the combined multi-needle scan saturated `scan_cap` and left some
                // needles with 0 rows (e.g., 1 chatty IP consumed all rows), run up to 4 bounded
                // follow-up scans (500 rows each) strictly for the missing needles!
                if hit_cap && fallback_needles.len() > 1 {
                    const MAX_FOLLOWUP_BATCHES: usize = 4;
                    let mut remaining_missing: Vec<(String, String)> = fallback_values
                        .iter()
                        .filter_map(|raw| {
                            let lc = raw.trim().to_ascii_lowercase();
                            (!lc.is_empty() && !seen_in_scans.contains(&lc))
                                .then(|| (raw.clone(), lc))
                        })
                        .collect();
                    for _ in 0..MAX_FOLLOWUP_BATCHES {
                        remaining_missing.retain(|(_, lc)| !seen_in_scans.contains(lc));
                        if remaining_missing.is_empty()
                            || cancel_flag
                                .as_ref()
                                .is_some_and(|f| f.load(Ordering::Acquire))
                        {
                            break;
                        }
                        let batch_len = remaining_missing.len().min(32);
                        let batch_vals: Vec<String> = remaining_missing[..batch_len]
                            .iter()
                            .map(|(raw, _)| raw.clone())
                            .collect();
                        let batch_needles: HashSet<String> = remaining_missing[..batch_len]
                            .iter()
                            .map(|(_, lc)| lc.clone())
                            .collect();
                        let Some(batch_filter) = build_fallback_filter(&batch_vals) else {
                            break;
                        };
                        let Ok(batch_rows) = self.scan_projected_rows_window_with_cancel(
                            &snap,
                            &rbac,
                            scope,
                            min_ts_ms,
                            Some(max_event_ts_ms),
                            false,
                            Some(batch_filter),
                            &cols,
                            selective_cap,
                            None,
                            cancel_ctx.as_ref(),
                        ) else {
                            break;
                        };
                        let prev_seen = seen_in_scans.len();
                        ingest_rows(
                            &batch_rows,
                            &batch_needles,
                            &mut seen_in_scans,
                            &mut timelines,
                            &mut distinct_users,
                        );
                        if batch_rows.len() < selective_cap || seen_in_scans.len() == prev_seen {
                            remaining_missing.drain(..batch_len);
                        }
                    }
                }
            }
        }

        // Backfill non-lease user directory/SID profiles for users whose lease fallback found no
        // allowed telemetry rows.
        for (lc, dir_id) in user_dir_fallbacks {
            if !timelines.contains_key(&lc) {
                push_timeless_timeline_anchors(
                    timelines.entry(lc).or_default(),
                    min_event_ts_ms,
                    max_event_ts_ms,
                    ed_max_age_ms,
                    dir_id,
                );
            }
        }

        // Single batched PostgreSQL `user_registry` enrichment ONLY when `entity_directory` has
        // not yet synced PG `user_registry` AND `NANO_ENTITY_DIR_PG_FALLBACK` is enabled.
        if !distinct_users.is_empty() && pg_fallback_allowed {
            if let Some(pool) = self.pg_pool() {
                let handle = self
                    .runtime_handle()
                    .or_else(|| tokio::runtime::Handle::try_current().ok());
                if let Some(h) = handle {
                    let user_keys: Vec<String> = distinct_users.into_iter().collect();
                    let in_rt = tokio::runtime::Handle::try_current().is_ok();
                    let is_multi_rt = tokio::runtime::Handle::try_current()
                        .map(|cur| {
                            cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
                        })
                        .unwrap_or(false);
                    let fetch_fut = async move {
                        tokio::time::timeout(
                            std::time::Duration::from_millis(750),
                            sqlx::query_as::<
                                _,
                                (
                                    Option<String>,
                                    Option<String>,
                                    Option<String>,
                                    Option<String>,
                                    Option<String>,
                                    Option<String>,
                                    Option<String>,
                                ),
                            >(
                                "SELECT username, email, upn, display_name, department, email, title \
                                 FROM user_registry \
                                 WHERE lower(username) = ANY($1) OR lower(email) = ANY($1) OR lower(upn) = ANY($1)",
                            )
                            .bind(&user_keys)
                            .fetch_all(&pool),
                        )
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .unwrap_or_default()
                    };
                    let pg_rows = if !in_rt {
                        h.block_on(fetch_fut)
                    } else if is_multi_rt {
                        tokio::task::block_in_place(|| h.block_on(fetch_fut))
                    } else {
                        Vec::new()
                    };
                    if !pg_rows.is_empty() {
                        let mut dir_map: HashMap<
                            String,
                            (Option<String>, Option<String>, Option<String>, Option<String>),
                        > = HashMap::new();
                        for (u, em, upn, dn, dept, em2, title) in pg_rows {
                            let meta = (
                                dn.filter(|s| !s.trim().is_empty()),
                                dept.filter(|s| !s.trim().is_empty()),
                                em2.filter(|s| !s.trim().is_empty()),
                                title.filter(|s| !s.trim().is_empty()),
                            );
                            for alias in [u, em, upn].into_iter().flatten() {
                                let k = alias.trim().to_ascii_lowercase();
                                if !k.is_empty() {
                                    dir_map.entry(k).or_insert_with(|| meta.clone());
                                }
                            }
                        }
                        for entries in timelines.values_mut() {
                            for (_, _, id) in entries.iter_mut() {
                                if let Some(ref u) = id.user {
                                    if let Some((dn, dept, em, title)) =
                                        dir_map.get(&u.to_ascii_lowercase())
                                    {
                                        if id.display_name.is_none() {
                                            id.display_name = dn.clone();
                                        }
                                        if id.department.is_none() {
                                            id.department = dept.clone();
                                        }
                                        if id.email.is_none() {
                                            id.email = em.clone();
                                        }
                                        if id.title.is_none() {
                                            id.title = title.clone();
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // Sort each entity's timeline ascending by `(ts_ms, quality)` for O(log K) ASOF binary search.
        for entries in timelines.values_mut() {
            entries.sort_by_key(|(ts, q, _)| (*ts, *q));
        }

        timelines
    }

    /// List observed users from OCSF events in `LiveOcsfStore` (`GET /api/identity/users`)
    /// with fail-closed `ScopeSet` RBAC.
    pub async fn list_identity_users(
        self: &Arc<Self>,
        params: &ListUsersParams,
        scope: &ScopeSet,
    ) -> Result<UserListResponse, SearchError> {
        let this = Arc::clone(self);
        let params = params.clone();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.list_identity_users_sync(&params, &scope))
            .await
            .map_err(|e| SearchError::InternalError(format!("identity list worker failed: {e}")))?
    }

    pub fn list_identity_users_sync(
        &self,
        params: &ListUsersParams,
        scope: &ScopeSet,
    ) -> Result<UserListResponse, SearchError> {
        let mut users = self.collect_observed_users_sync(scope)?;

        if let Some(ref provider) = params.provider_id {
            let p = provider.trim().to_ascii_lowercase();
            if !p.is_empty() {
                users.retain(|u| u.provider_id.eq_ignore_ascii_case(&p));
            }
        }
        if let Some(ref status) = params.account_status {
            let s = status.trim().to_ascii_lowercase();
            if !s.is_empty() {
                users.retain(|u| {
                    u.account_status
                        .as_deref()
                        .is_some_and(|st| st.eq_ignore_ascii_case(&s))
                });
            }
        }
        if let Some(ref search) = params.search {
            let needle = search.trim().to_ascii_lowercase();
            if !needle.is_empty() {
                users.retain(|u| {
                    [
                        u.username.as_deref(),
                        u.upn.as_deref(),
                        u.email.as_deref(),
                        u.display_name.as_deref(),
                        u.department.as_deref(),
                    ]
                    .into_iter()
                    .flatten()
                    .any(|f| f.to_ascii_lowercase().contains(&needle))
                });
            }
        }

        let total = users.len() as i64;
        let page = params.page.max(1);
        let page_size = params.page_size.clamp(1, 200);
        let offset = usize::try_from((page - 1).saturating_mul(page_size)).unwrap_or(usize::MAX);
        let paged = users
            .into_iter()
            .skip(offset)
            .take(page_size as usize)
            .collect();

        Ok(UserListResponse {
            users: paged,
            total,
            page,
            page_size,
        })
    }

    /// Look up one observed user by username, UPN, email, or UID (`GET /api/identity/users/lookup`).
    pub async fn lookup_identity_user(
        self: &Arc<Self>,
        identifier: &str,
        scope: &ScopeSet,
    ) -> Result<Option<UserRecord>, SearchError> {
        let this = Arc::clone(self);
        let identifier = identifier.trim().to_string();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.lookup_identity_user_sync(&identifier, &scope))
            .await
            .map_err(|e| {
                SearchError::InternalError(format!("identity lookup worker failed: {e}"))
            })?
    }

    pub fn lookup_identity_user_sync(
        &self,
        identifier: &str,
        scope: &ScopeSet,
    ) -> Result<Option<UserRecord>, SearchError> {
        let needle = identifier.trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Ok(None);
        }
        // Push exact case-insensitive equality (`CmpOp::Eq` is case-insensitive in `nano-spool`
        // and activates BinaryFuse8 exact-value bloom pruning while preventing superstring users
        // like `administrator` from crowding `admin` out of `IDENTITY_DIRECT_LOOKUP_CAP`).
        let mut preds: Vec<FilterExpr> = [
            "actor.user.name",
            "actor.user.uid",
            "actor.user.email_addr",
            "user.name",
            "user.uid",
            "user.email_addr",
        ]
        .into_iter()
        .map(|col| FilterExpr::Compare {
            field: col.to_string(),
            op: CmpOp::Eq,
            value: needle.clone(),
        })
        .collect();
        // Synthesized UPNs (`{name}@{domain}`) have no email_addr column containing the full
        // `name@domain` string, so also push down exact local part before `@` against `*.user.name`.
        if let Some((local_part, _)) = needle.split_once('@') {
            let local_part = local_part.trim();
            if !local_part.is_empty() {
                for col in ["actor.user.name", "user.name"] {
                    preds.push(FilterExpr::Compare {
                        field: col.to_string(),
                        op: CmpOp::Eq,
                        value: local_part.to_string(),
                    });
                }
            }
        }
        let rows = self.scan_observed_users_rows(
            scope,
            FilterExpr::Or(preds),
            IDENTITY_DIRECT_LOOKUP_CAP,
        )?;
        let users = build_observed_users_from_rows(&rows, scope);
        Ok(users.into_iter().find(|u| {
            [
                Some(u.external_id.as_str()),
                u.username.as_deref(),
                u.upn.as_deref(),
                u.email.as_deref(),
            ]
            .into_iter()
            .flatten()
            .any(|v| v.eq_ignore_ascii_case(&needle))
        }))
    }

    /// Fetch a single observed user by composite ID `"{provider_id}|{external_id}"`
    /// (`GET /api/identity/users/{id}`).
    pub async fn get_identity_user(
        self: &Arc<Self>,
        composite_id: &str,
        scope: &ScopeSet,
    ) -> Result<Option<UserRecord>, SearchError> {
        let this = Arc::clone(self);
        let composite_id = composite_id.trim().to_string();
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.get_identity_user_sync(&composite_id, &scope))
            .await
            .map_err(|e| SearchError::InternalError(format!("identity get worker failed: {e}")))?
    }

    pub fn get_identity_user_sync(
        &self,
        composite_id: &str,
        scope: &ScopeSet,
    ) -> Result<Option<UserRecord>, SearchError> {
        let composite_id = composite_id.trim();
        let Some((raw_provider, raw_external)) = composite_id.split_once('|') else {
            return Ok(None);
        };
        let provider_id = raw_provider.trim();
        let external_id = raw_external.trim();
        if provider_id.is_empty() || external_id.is_empty() {
            return Ok(None);
        }

        let external_filter = FilterExpr::Or(
            [
                "actor.user.name",
                "actor.user.uid",
                "actor.user.email_addr",
                "user.name",
                "user.uid",
                "user.email_addr",
            ]
            .into_iter()
            .map(|col| FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::Eq,
                value: external_id.to_string(),
            })
            .collect(),
        );
        // Events without a `source_type` normalize to `"nanostore"` in `build_observed_users_from_rows`,
        // so match `source_type = "" OR source_type = "nanostore"` for `"nanostore"` to keep
        // concrete-provider events for the same `external_id` from crowding it out.
        let filter = if !provider_id.eq_ignore_ascii_case("nanostore") {
            FilterExpr::And(vec![
                FilterExpr::Compare {
                    field: "source_type".to_string(),
                    op: CmpOp::Eq,
                    value: provider_id.to_string(),
                },
                external_filter,
            ])
        } else {
            FilterExpr::And(vec![
                FilterExpr::Or(vec![
                    FilterExpr::Compare {
                        field: "source_type".to_string(),
                        op: CmpOp::Eq,
                        value: String::new(),
                    },
                    FilterExpr::Compare {
                        field: "source_type".to_string(),
                        op: CmpOp::Eq,
                        value: "nanostore".to_string(),
                    },
                ]),
                external_filter,
            ])
        };
        let rows = self.scan_observed_users_rows(scope, filter, IDENTITY_DIRECT_LOOKUP_CAP)?;
        let users = build_observed_users_from_rows(&rows, scope);
        Ok(users
            .into_iter()
            .find(|u| u.id.eq_ignore_ascii_case(composite_id)))
    }

    /// Compute observed user counts from nanostore (`GET /api/identity/stats`).
    pub async fn identity_user_counts(
        self: &Arc<Self>,
        scope: &ScopeSet,
    ) -> Result<NanoIdentityCounts, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            let users = this.collect_observed_users_sync(&scope)?;
            let total = users.len() as i64;
            let active = users
                .iter()
                .filter(|u| u.account_enabled.unwrap_or(true))
                .count() as i64;
            let disabled = total - active;
            Ok(NanoIdentityCounts {
                total_users: total,
                active_users: active,
                disabled_users: disabled,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("identity stats worker failed: {e}")))?
    }

    fn scan_observed_users_rows(
        &self,
        scope: &ScopeSet,
        filter: FilterExpr,
        cap: usize,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        let snap = self.straggler_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        // Carbon #481 #7: bound observed-user directory discovery to a finite 30-day lookback
        // instead of `start_ms = None` (which opened & pinned 100% of all-time hot/cold segments).
        let lookback_ms = (Utc::now() - Duration::days(IDENTITY_LOOKBACK_DAYS)).timestamp_millis();
        if !self.has_overlapping_data_for_window(&snap, &rbac, Some(lookback_ms), None, false) {
            return Ok(Vec::new());
        }

        let cols = [
            "event_time_ms",
            "source_type",
            "actor.user.name",
            "actor.user.uid",
            "actor.user.email_addr",
            "actor.user.full_name",
            "actor.user.domain",
            "user.name",
            "user.uid",
            "user.email_addr",
            "user.full_name",
            "user.domain",
        ];
        self.scan_projected_rows_window(
            &snap,
            &rbac,
            scope,
            Some(lookback_ms),
            None,
            false,
            Some(filter),
            &cols,
            cap,
        )
    }

    fn collect_observed_users_sync(&self, scope: &ScopeSet) -> Result<Vec<UserRecord>, SearchError> {
        // Push non-empty user filter down BEFORE `Head(IDENTITY_SCAN_CAP + 1)` so non-user
        // telemetry (network flows, DNS, etc.) never starves the observed identity directory.
        let user_present_filter = FilterExpr::Or(
            [
                "actor.user.name",
                "user.name",
                "actor.user.email_addr",
                "user.email_addr",
                "actor.user.uid",
                "user.uid",
            ]
            .into_iter()
            .map(|col| FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::Neq,
                value: String::new(),
            })
            .collect(),
        );
        let id_cap = identity_scan_cap();
        let mut rows = self.scan_observed_users_rows(
            scope,
            user_present_filter,
            id_cap + 1,
        )?;
        if rows.len() > id_cap {
            rows.truncate(id_cap);
            tracing::warn!(
                cap = id_cap,
                "NanoOcsfBackend observed-users identity scan hit row cap; directory may be partial"
            );
        }

        Ok(build_observed_users_from_rows(&rows, scope))
    }

    // ------------------------------------------------------------------------
    // 4. Enrichment Hit Statistics
    // ------------------------------------------------------------------------

    /// Compute live enrichment hit statistics from authorized nanostore OCSF events.
    pub async fn enrichment_hit_stats(
        self: &Arc<Self>,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoEnrichmentHitStats, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.enrichment_hit_stats_sync(&scope, now))
            .await
            .map_err(|e| {
                SearchError::InternalError(format!("enrichment stats worker failed: {e}"))
            })?
    }

    pub fn enrichment_hit_stats_sync(
        &self,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoEnrichmentHitStats, SearchError> {
        let snap = self.straggler_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let start_ms = (now - Duration::hours(24)).timestamp_millis();
        let end_ms = now.timestamp_millis();
        if !self.has_overlapping_data_for_window(&snap, &rbac, Some(start_ms), Some(end_ms), false)
        {
            return Ok(NanoEnrichmentHitStats::default());
        }

        let cols = vec![
            "event_time_ms",
            "source_type",
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "src_endpoint.location.country",
            "dst_endpoint.location.country",
            "src_endpoint.autonomous_system.number",
            "dst_endpoint.autonomous_system.number",
            "actor.user.name",
            "user.name",
            "enrichments",
            "enrichments.name",
            "enrichments.provider",
            "enrichments.ioc_threat_type",
        ];
        let rows = self.scan_projected_rows_window(
            &snap,
            &rbac,
            scope,
            Some(start_ms),
            Some(end_ms),
            false,
            None,
            &cols,
            straggler_scan_cap(),
        )?;

        let mut stats = NanoEnrichmentHitStats::default();
        let mut enriched_ips: HashSet<String> = HashSet::new();

        for row in &rows {
            let st = row_source_type(row);
            if scope_denies_source(scope, st.as_deref().unwrap_or("")) {
                continue;
            }
            let src_geo = row_str(row, "src_endpoint.location.country").is_some();
            let dst_geo = row_str(row, "dst_endpoint.location.country").is_some();
            let src_asn = row_u64(row, "src_endpoint.autonomous_system.number").unwrap_or(0) > 0;
            let dst_asn = row_u64(row, "dst_endpoint.autonomous_system.number").unwrap_or(0) > 0;
            let has_ioc = row_has_ioc_enrichment(row);
            let has_identity =
                row_str(row, "actor.user.name").is_some() || row_str(row, "user.name").is_some();

            if src_geo || dst_geo {
                stats.geoip_hits += 1;
                *stats
                    .per_provider_hits
                    .entry("ipinfo_lite".to_string())
                    .or_insert(0) += 1;
            }
            if src_asn || dst_asn {
                stats.asn_hits += 1;
                if !(src_geo || dst_geo) {
                    *stats
                        .per_provider_hits
                        .entry("ipinfo_lite".to_string())
                        .or_insert(0) += 1;
                }
            }
            if has_ioc {
                stats.ioc_hits += 1;
            }
            if has_identity {
                stats.identity_hits += 1;
            }

            for prov in extract_enrichment_providers(row) {
                *stats.per_provider_hits.entry(prov).or_insert(0) += 1;
            }

            let src_enriched = src_geo || src_asn || has_ioc;
            let dst_enriched = dst_geo || dst_asn || has_ioc;
            if src_enriched {
                if let Some(ip) = row_str(row, "src_endpoint.ip") {
                    enriched_ips.insert(ip.to_ascii_lowercase());
                }
            }
            if dst_enriched {
                if let Some(ip) = row_str(row, "dst_endpoint.ip") {
                    enriched_ips.insert(ip.to_ascii_lowercase());
                }
            }
            if src_enriched || dst_enriched {
                stats.total_enriched_events += 1;
            }
        }

        stats.unique_enriched_ips = enriched_ips.len() as u64;
        Ok(stats)
    }

    // ------------------------------------------------------------------------
    // 5. Marketplace Coverage Counts
    // ------------------------------------------------------------------------

    /// Compute 24-hour 6-artifact enrichment coverage counts directly from nanostore
    /// with fail-closed `ScopeSet` RBAC (`GET /api/marketplace/coverage`).
    pub async fn marketplace_coverage_counts(
        self: &Arc<Self>,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoMarketplaceCoverageCounts, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || this.marketplace_coverage_counts_sync(&scope, now))
            .await
            .map_err(|e| {
                SearchError::InternalError(format!("marketplace coverage worker failed: {e}"))
            })?
    }

    pub fn marketplace_coverage_counts_sync(
        &self,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Result<NanoMarketplaceCoverageCounts, SearchError> {
        let snap = self.straggler_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let start_ms = (now - Duration::hours(24)).timestamp_millis();
        let end_ms = now.timestamp_millis();
        if !self.has_overlapping_data_for_window(&snap, &rbac, Some(start_ms), Some(end_ms), false)
        {
            return Ok(NanoMarketplaceCoverageCounts::default());
        }

        let cols = vec![
            "event_time_ms",
            "source_type",
            "src_endpoint.ip",
            "dst_endpoint.ip",
            "src_endpoint.hostname",
            "dst_endpoint.hostname",
            "device.hostname",
            "src_endpoint.location.country",
            "dst_endpoint.location.country",
            "src_endpoint.autonomous_system.number",
            "dst_endpoint.autonomous_system.number",
            "http_request.url.url_string",
            "http_request.url.hostname",
            "query.hostname",
            "file.hashes.sha256",
            "process.file.hashes.sha256",
            "actor.user.name",
            "actor.user.full_name",
            "actor.user.email_addr",
            "user.name",
            "user.full_name",
            "user.email_addr",
            "enrichments",
            "enrichments.name",
            "enrichments.provider",
            "enrichments.ioc_threat_type",
        ];
        let rows = self.scan_projected_rows_window(
            &snap,
            &rbac,
            scope,
            Some(start_ms),
            Some(end_ms),
            false,
            None,
            &cols,
            straggler_scan_cap(),
        )?;

        let mut c = NanoMarketplaceCoverageCounts::default();

        for row in &rows {
            let st = row_source_type(row);
            if scope_denies_source(scope, st.as_deref().unwrap_or("")) {
                continue;
            }
            let src_ip = row_str(row, "src_endpoint.ip");
            let dst_ip = row_str(row, "dst_endpoint.ip");
            let src_geo = row_str(row, "src_endpoint.location.country").is_some();
            let dst_geo = row_str(row, "dst_endpoint.location.country").is_some();
            let src_asn = row_u64(row, "src_endpoint.autonomous_system.number").unwrap_or(0) > 0;
            let dst_asn = row_u64(row, "dst_endpoint.autonomous_system.number").unwrap_or(0) > 0;
            let has_ioc = row_has_ioc_enrichment(row);

            if src_ip.is_some() || dst_ip.is_some() {
                c.ip_total += 1;
                c.asn_total += 1;
                if (src_ip.is_some() && (src_geo || src_asn || has_ioc))
                    || (dst_ip.is_some() && (dst_geo || dst_asn || has_ioc))
                {
                    c.ip_enriched += 1;
                }
                if (src_ip.is_some() && src_asn) || (dst_ip.is_some() && dst_asn) {
                    c.asn_enriched += 1;
                }
            }

            let url = row_str(row, "http_request.url.url_string");
            let url_host = row_str(row, "http_request.url.hostname");
            let dns_host = row_str(row, "query.hostname");
            let dst_host = row_str(row, "dst_endpoint.hostname");
            let non_ip_dst_host = dst_host.as_deref().is_some_and(|h| h.parse::<IpAddr>().is_err());
            if url.is_some() || url_host.is_some() || dns_host.is_some() || non_ip_dst_host {
                c.domain_total += 1;
                if has_ioc {
                    c.domain_enriched += 1;
                }
            }

            let file_hash = row_str(row, "file.hashes.sha256");
            let proc_hash = row_str(row, "process.file.hashes.sha256");
            if file_hash.is_some() || proc_hash.is_some() {
                c.hash_total += 1;
                if has_ioc {
                    c.hash_enriched += 1;
                }
            }

            let has_user = row_str(row, "actor.user.name").is_some()
                || row_str(row, "user.name").is_some()
                || row_str(row, "actor.user.email_addr").is_some()
                || row_str(row, "user.email_addr").is_some();
            if has_user {
                c.user_total += 1;
                if row_str(row, "actor.user.full_name").is_some()
                    || row_str(row, "user.full_name").is_some()
                    || row_str(row, "actor.user.email_addr").is_some()
                    || row_str(row, "user.email_addr").is_some()
                {
                    c.user_enriched += 1;
                }
            }

            let src_host = row_str(row, "src_endpoint.hostname");
            let dev_host = row_str(row, "device.hostname");
            if src_host.is_some() || dst_host.is_some() || dev_host.is_some() {
                c.asset_total += 1;
                if src_geo || dst_geo || has_ioc {
                    c.asset_enriched += 1;
                }
            }
        }

        Ok(c)
    }

    // ------------------------------------------------------------------------
    // 6. Hunts: Source Inventory (`hunts/authoring.rs`)
    // ------------------------------------------------------------------------

    /// Build a [`NanoHuntSourceInventory`] for `GET /api/hunts/source-inventory` directly
    /// from nanostore OCSF segments (events + OCSF 2004 findings) with fail-closed RBAC.
    pub async fn hunt_source_inventory_snapshot(
        self: &Arc<Self>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        lookback_minutes: i64,
        scope: &ScopeSet,
    ) -> Result<NanoHuntSourceInventory, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            this.hunt_source_inventory_snapshot_sync(start, end, lookback_minutes, &scope)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("hunt source inventory worker failed: {e}"))
        })?
    }

    pub fn hunt_source_inventory_snapshot_sync(
        &self,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        lookback_minutes: i64,
        scope: &ScopeSet,
    ) -> Result<NanoHuntSourceInventory, SearchError> {
        let start_ms = start.timestamp_millis();
        let end_ms = end.timestamp_millis();
        let recent_ms = (end - Duration::minutes(HUNT_POPULATION_SLICE_MINUTES))
            .max(start)
            .timestamp_millis();

        let snap = self.straggler_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            None,
            Some(start_ms),
            Some(end_ms),
            &rbac,
        );
        let has_cold_recent = self.has_overlapping_cold_for_window(
            &snap,
            None,
            Some(recent_ms),
            Some(end_ms),
            &rbac,
        );

        #[derive(Default)]
        struct SrcAccum {
            events: u64,
            first_ms: Option<i64>,
            last_ms: Option<i64>,
            class_uids: BTreeSet<u32>,
            pop_counts: BTreeMap<&'static str, u64>,
        }

        let mut events_map: BTreeMap<String, SrcAccum> = BTreeMap::new();
        let mut signals_map: BTreeMap<String, SrcAccum> = BTreeMap::new();
        let mut recent_live: Vec<Arc<nano_spool::storage::LiveSegment>> = Vec::new();
        let mut boundary_live: Vec<Arc<nano_spool::storage::LiveSegment>> = Vec::new();
        let mut recent_segs: Vec<Arc<SegmentReader>> = Vec::new();
        let mut boundary_segs: Vec<Arc<SegmentReader>> = Vec::new();

        if !self.has_multi_vm_catalog() {
            let window_live = self.filter_live_segments_for_query(
                &snap,
                &rbac,
                None,
                None,
                Some(start_ms),
                Some(end_ms),
                &[],
            );
            for live in window_live {
                let meta = live.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.max_event_time_ms < start_ms || meta.min_event_time_ms > end_ms {
                    continue;
                }
                let is_2004 = meta.class_uid == OCSF_CLASS_DETECTION_FINDING;
                if is_2004 && scope.signals_denied() {
                    continue;
                }

                if meta.max_event_time_ms >= recent_ms && !is_2004 {
                    recent_live.push(Arc::clone(&live));
                }

                let fully_contained =
                    meta.min_event_time_ms >= start_ms && meta.max_event_time_ms <= end_ms;
                let header_fast_path_allowed = fully_contained
                    && !meta.source_type_counts.is_empty()
                    && !(is_2004 && scope.is_restricted());
                if header_fast_path_allowed {
                    for (name, cnt) in authorized_segment_sources(meta, &rbac, scope) {
                        let key = name.to_ascii_lowercase();
                        let target = if is_2004 {
                            &mut signals_map
                        } else {
                            &mut events_map
                        };
                        let entry = target.entry(key).or_default();
                        entry.events = entry.events.saturating_add(cnt);
                        entry.first_ms = min_opt(entry.first_ms, meta.min_event_time_ms);
                        entry.last_ms = max_opt(entry.last_ms, meta.max_event_time_ms);
                        if meta.class_uid > 0 {
                            entry.class_uids.insert(meta.class_uid);
                        }
                    }
                } else {
                    boundary_live.push(live);
                }
            }
        } else {
            let window_hot =
                self.resolve_segments_for_query(&snap, &rbac, None, Some(start_ms), Some(end_ms));
            for seg in &window_hot {
                let meta = seg.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.max_event_time_ms < start_ms || meta.min_event_time_ms > end_ms {
                    continue;
                }
                let is_2004 = meta.class_uid == OCSF_CLASS_DETECTION_FINDING;
                // P0-9 / P2-8: Callers without `detections:view` never see 2004 finding inventory.
                if is_2004 && scope.signals_denied() {
                    continue;
                }

                if meta.max_event_time_ms >= recent_ms && !is_2004 {
                    recent_segs.push(Arc::clone(seg));
                }

                let fully_contained =
                    meta.min_event_time_ms >= start_ms && meta.max_event_time_ms <= end_ms;
                // P2-8: For source-restricted callers, NEVER count 2004 findings from header-only
                // `source_type_counts` because 2004 rows carry outer `source_type = "detection_finding"`
                // and require per-row `finding_origin_visible_row` provenance filtering!
                let header_fast_path_allowed = fully_contained
                    && !meta.source_type_counts.is_empty()
                    && !(is_2004 && scope.is_restricted());
                if header_fast_path_allowed {
                    for (name, cnt) in authorized_segment_sources(meta, &rbac, scope) {
                        let key = name.to_ascii_lowercase();
                        let target = if is_2004 {
                            &mut signals_map
                        } else {
                            &mut events_map
                        };
                        let entry = target.entry(key).or_default();
                        entry.events = entry.events.saturating_add(cnt);
                        entry.first_ms = min_opt(entry.first_ms, meta.min_event_time_ms);
                        entry.last_ms = max_opt(entry.last_ms, meta.max_event_time_ms);
                        if meta.class_uid > 0 {
                            entry.class_uids.insert(meta.class_uid);
                        }
                    }
                } else {
                    boundary_segs.push(Arc::clone(seg));
                }
            }
        }

        if !boundary_live.is_empty() || !boundary_segs.is_empty() || has_cold {
            let boundary_cols = &[
                "event_time_ms",
                "source_type",
                "class_uid",
                "finding_info.data_sources",
                "finding_info",
                "unmapped.origin_source_types",
                "unmapped.origin_source_types_csv",
                "unmapped_tail",
                "evidences",
            ];
            let rows = if !self.has_multi_vm_catalog() {
                self.scan_projected_rows_live(
                    &boundary_live,
                    &snap,
                    &rbac,
                    scope,
                    Some(start_ms),
                    Some(end_ms),
                    false,
                    None,
                    boundary_cols,
                    straggler_scan_cap(),
                )?
            } else {
                self.scan_projected_rows(
                    &boundary_segs,
                    &snap,
                    &rbac,
                    scope,
                    Some(start_ms),
                    Some(end_ms),
                    false,
                    None,
                    boundary_cols,
                    straggler_scan_cap(),
                )?
            };
            for row in &rows {
                let Some(st) = row_source_type(row) else {
                    continue;
                };
                if scope_denies_source(scope, &st) {
                    continue;
                }
                let ts_ms = row_i64(row, "event_time_ms").unwrap_or(end_ms);
                let cuid = row_u64(row, "class_uid")
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                if cuid == OCSF_CLASS_DETECTION_FINDING {
                    if scope.signals_denied() || !finding_origin_visible_row(row, scope) {
                        continue;
                    }
                }
                let target = if cuid == OCSF_CLASS_DETECTION_FINDING {
                    &mut signals_map
                } else {
                    &mut events_map
                };
                let entry = target.entry(st).or_default();
                entry.events += 1;
                entry.first_ms = min_opt(entry.first_ms, ts_ms);
                entry.last_ms = max_opt(entry.last_ms, ts_ms);
                if cuid > 0 {
                    entry.class_uids.insert(cuid);
                }
            }
        }

        if !recent_live.is_empty() || !recent_segs.is_empty() || has_cold_recent {
            let hunting_cols = hunting_field_projection_columns();
            let rows = if !self.has_multi_vm_catalog() {
                self.scan_projected_rows_live(
                    &recent_live,
                    &snap,
                    &rbac,
                    scope,
                    Some(recent_ms),
                    Some(end_ms),
                    false,
                    None,
                    &hunting_cols,
                    straggler_scan_cap(),
                )?
            } else {
                self.scan_projected_rows(
                    &recent_segs,
                    &snap,
                    &rbac,
                    scope,
                    Some(recent_ms),
                    Some(end_ms),
                    false,
                    None,
                    &hunting_cols,
                    straggler_scan_cap(),
                )?
            };
            for row in &rows {
                let Some(st) = row_source_type(row) else {
                    continue;
                };
                if scope_denies_source(scope, &st) {
                    continue;
                }
                let cuid = row_u64(row, "class_uid")
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(0);
                if cuid == OCSF_CLASS_DETECTION_FINDING {
                    continue;
                }
                if let Some(entry) = events_map.get_mut(&st) {
                    for &(concept, _) in HUNTING_CONCEPTS {
                        if row_has_hunting_concept(row, concept) {
                            *entry.pop_counts.entry(concept).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        let build_sources = |map: BTreeMap<String, SrcAccum>,
                             with_fields: bool|
         -> (Vec<NanoHuntInventorySource>, bool) {
            let mut items: Vec<NanoHuntInventorySource> = map
                .into_iter()
                .map(|(source_type, acc)| {
                    let class_uids: Vec<u32> = acc
                        .class_uids
                        .into_iter()
                        .take(HUNT_MAX_CLASS_UIDS)
                        .collect();
                    let top_fields = if with_fields {
                        let mut populated: Vec<(u64, &str)> = acc
                            .pop_counts
                            .into_iter()
                            .filter(|(_, n)| *n > 0)
                            .map(|(f, n)| (n, f))
                            .collect();
                        populated.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
                        let mut names = Vec::new();
                        for (_, concept) in populated {
                            let disp = HUNTING_CONCEPTS
                                .iter()
                                .find(|(c, _)| *c == concept)
                                .map(|(_, ocsf)| (*ocsf).to_string())
                                .unwrap_or_else(|| concept.to_string());
                            if !names.contains(&disp) {
                                names.push(disp);
                            }
                        }
                        names
                    } else {
                        Vec::new()
                    };
                    NanoHuntInventorySource {
                        source_type,
                        events: acc.events,
                        first_seen: acc.first_ms.and_then(format_ms_iso),
                        last_seen: acc.last_ms.and_then(format_ms_iso),
                        class_uids,
                        top_fields,
                    }
                })
                .collect();
            items.sort_by(|a, b| {
                b.events
                    .cmp(&a.events)
                    .then_with(|| a.source_type.cmp(&b.source_type))
            });
            let truncated = items.len() > HUNT_MAX_INVENTORY_SOURCES;
            items.truncate(HUNT_MAX_INVENTORY_SOURCES);
            (items, truncated)
        };

        let (event_sources, event_truncated) = build_sources(events_map, true);
        let (signal_sources, signal_truncated) = build_sources(signals_map, false);

        Ok(NanoHuntSourceInventory {
            window_start: start.to_rfc3339_opts(SecondsFormat::Secs, true),
            window_end: end.to_rfc3339_opts(SecondsFormat::Secs, true),
            lookback_minutes,
            event_sources,
            event_truncated,
            signal_sources,
            signal_truncated,
            generated_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
        })
    }

    // ------------------------------------------------------------------------
    // 7. Hunts: Recon Census & Fingerprint Snapshots (`hunts/recon.rs`)
    // ------------------------------------------------------------------------

    /// Build [`NanoReconCensusSnapshot`] directly from `LiveOcsfStore` with fail-closed RBAC.
    pub async fn recon_census_snapshot(
        self: &Arc<Self>,
        observed_at: DateTime<Utc>,
        include_deep: bool,
        scope: &ScopeSet,
    ) -> Result<NanoReconCensusSnapshot, SearchError> {
        let sparklines = if include_deep {
            let (hourly, _) = self
                .hourly_source_counts(None, RECON_SPARKLINE_HOURS, observed_at, scope)
                .await?;
            let mut sl = build_sparklines_from_hourly(&hourly, observed_at);
            // P2-8: Exclude internal OCSF 2004 detection findings from recon log sparklines
            // (unambiguous names only so customer non-2004 `"signal"`/`"findings"` feeds survive).
            sl.retain(|st, _| !is_unambiguous_detection_finding_source_name(&st.to_ascii_lowercase()));
            sl
        } else {
            HashMap::new()
        };

        let this = Arc::clone(self);
        let scope = scope.clone();
        tokio::task::spawn_blocking(move || {
            this.recon_census_snapshot_sync(observed_at, include_deep, sparklines, &scope)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("recon census worker failed: {e}")))?
    }

    fn recon_census_snapshot_sync(
        &self,
        observed_at: DateTime<Utc>,
        include_deep: bool,
        sparklines: HashMap<String, Vec<u64>>,
        scope: &ScopeSet,
    ) -> Result<NanoReconCensusSnapshot, SearchError> {
        let (snap, pinned_mvm, diag) = self.straggler_pinned_snapshot_checked()?;
        let mut degraded_reasons: Vec<String> = Vec::new();
        if let Some(d) = diag {
            degraded_reasons.push(d);
        }
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let mut seg_rbac = rbac.clone();
        if let Some(tid) = self.tenant_filter() {
            seg_rbac.tenant_id = Some(tid.to_string());
        }
        let effective_tenant = seg_rbac.tenant_id.as_deref().or(rbac.tenant_id.as_deref());
        let now_ms = observed_at.timestamp_millis();
        let cutoff_7d_ms =
            (observed_at - Duration::hours(RECON_CENSUS_WINDOW_HOURS)).timestamp_millis();
        let cutoff_24h_ms =
            (observed_at - Duration::hours(RECON_SPARKLINE_HOURS)).timestamp_millis();

        let mut stats_7d: HashMap<String, SourceTypeStats> = HashMap::new();
        let mut events_24h: HashMap<String, u64> = HashMap::new();
        let mut history: HashMap<String, DateTime<Utc>> = HashMap::new();
        let mut seg_class_uids: HashMap<String, BTreeSet<u32>> = HashMap::new();
        let mut seen_segment_ids: HashSet<String> = HashSet::new();
        let mut multi_source_cold_segments = 0usize;
        let mut mixed_tenant_skipped = 0usize;
        let mut multi_source_cold_meta: Vec<(i64, i64, u32, Vec<String>)> = Vec::new();

        let mut record_segment_entries =
            |min_event_time_ms: i64,
             max_event_time_ms: i64,
             class_uid: u32,
             row_count: u64,
             raw_wire_bytes: u64,
             entries: Vec<(String, u64)>| {
                if entries.is_empty() || min_event_time_ms > now_ms {
                    return;
                }
                let seg_total_rows = row_count.max(1);
                let frac_7d = overlap_ratio(
                    min_event_time_ms,
                    max_event_time_ms,
                    cutoff_7d_ms,
                    now_ms,
                );
                let frac_24h = overlap_ratio(
                    min_event_time_ms,
                    max_event_time_ms,
                    cutoff_24h_ms,
                    now_ms,
                );
                let seg_min_dt = DateTime::<Utc>::from_timestamp_millis(min_event_time_ms);
                let seg_max_dt = DateTime::<Utc>::from_timestamp_millis(max_event_time_ms);

                for (name, cnt) in entries {
                    let key = name.to_ascii_lowercase();
                    if let Some(min_dt) = seg_min_dt {
                        history
                            .entry(key.clone())
                            .and_modify(|prev| {
                                if min_dt < *prev {
                                    *prev = min_dt;
                                }
                            })
                            .or_insert(min_dt);
                    }

                    let c_7d = scale_u64(cnt, frac_7d);
                    if c_7d > 0 {
                        if class_uid > 0 && class_uid != OCSF_CLASS_DETECTION_FINDING {
                            seg_class_uids
                                .entry(key.clone())
                                .or_default()
                                .insert(class_uid);
                        }
                        let bytes_share = ((raw_wire_bytes as u128 * c_7d as u128)
                            / seg_total_rows as u128)
                            as u64;
                        let entry = stats_7d.entry(key.clone()).or_insert_with(|| SourceTypeStats {
                            source_type: key.clone(),
                            events: 0,
                            bytes: 0,
                            last_event_at: None,
                            first_event_at: None,
                        });
                        entry.events = entry.events.saturating_add(c_7d);
                        entry.bytes = entry.bytes.saturating_add(bytes_share);
                        if let Some(dt) = seg_min_dt {
                            entry.first_event_at = Some(match entry.first_event_at {
                                Some(prev) => prev.min(dt),
                                None => dt,
                            });
                        }
                        if let Some(dt) = seg_max_dt {
                            let clamped = dt.min(observed_at);
                            entry.last_event_at = Some(match entry.last_event_at {
                                Some(prev) => prev.max(clamped),
                                None => clamped,
                            });
                        }
                    }

                    let c_24h = scale_u64(cnt, frac_24h);
                    if c_24h > 0 {
                        let e = events_24h.entry(key).or_insert(0);
                        *e = e.saturating_add(c_24h);
                    }
                }
            };

        if let Some(pinned) = pinned_mvm.as_ref() {
            // Multi-VM NanoStore: `nano-api` has zero local hot segments (`snap.segments` is empty);
            // read single-source hot segments directly from `pinned.hot_catalog` RAM (0 remote opens),
            // and only open remote `.seg` files when multi-source non-2004 hot segments overlap 7d.
            let mut has_multi_source_7d_hot = false;
            for rec in pinned.hot_catalog.iter() {
                if !rec.is_active()
                    || rec.row_count == 0
                    || rec.class_uid == OCSF_CLASS_DETECTION_FINDING
                    || rec.min_event_time_ms > now_ms
                {
                    continue;
                }
                if !catalog_record_has_authorized_source(rec, &seg_rbac, &rbac, scope) {
                    continue;
                }
                if effective_tenant.is_some() && rec.tenant_ids.len() > 1 {
                    mixed_tenant_skipped += 1;
                    seen_segment_ids.insert(rec.segment_id.clone());
                    continue;
                }
                let single_source_entry = if rec.source_type_ids.len() == 1
                    && rec.source_type_names.len() == 1
                {
                    rec.source_type_names
                        .iter()
                        .next()
                        .filter(|(&stid, _)| rec.source_type_ids[0] == stid)
                        .map(|(&stid, name)| (stid, name.trim()))
                } else {
                    None
                };
                if let Some((stid, trimmed)) = single_source_entry {
                    let key = trimmed.to_ascii_lowercase();
                    if !trimmed.is_empty()
                        && rbac.allows(stid)
                        && !super::adapter::scope_denies_source_name_for_class(
                            scope,
                            trimmed,
                            rec.class_uid,
                        )
                        && !is_unambiguous_detection_finding_source_name(&key)
                    {
                        seen_segment_ids.insert(rec.segment_id.clone());
                        let wire_bytes = if rec.raw_wire_bytes > 0 {
                            rec.raw_wire_bytes
                        } else {
                            rec.bytes
                        };
                        record_segment_entries(
                            rec.min_event_time_ms,
                            rec.max_event_time_ms,
                            rec.class_uid,
                            rec.row_count,
                            wire_bytes,
                            vec![(trimmed.to_string(), rec.row_count)],
                        );
                    }
                } else if rec.max_event_time_ms >= cutoff_7d_ms {
                    has_multi_source_7d_hot = true;
                }
            }

            if has_multi_source_7d_hot {
                let open_outcome = self.resolve_segments_for_query_from_pinned_view(
                    Some(pinned),
                    &snap,
                    &seg_rbac,
                    None,
                    None,
                    Some(cutoff_7d_ms),
                    Some(now_ms),
                    &[],
                    None,
                )?;
                if open_outcome.skipped_corrupt_segments > 0 {
                    degraded_reasons.push(format!(
                        "{} multi-VM hot segment(s) could not be opened during recon census",
                        open_outcome.skipped_corrupt_segments
                    ));
                    for failed_id in open_outcome.failed_segment_ids {
                        seen_segment_ids.insert(failed_id);
                    }
                }
                for seg in &open_outcome.segments {
                    let meta = seg.meta();
                    if seen_segment_ids.contains(&meta.segment_id)
                        || meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                        || meta.min_event_time_ms > now_ms
                    {
                        continue;
                    }
                    if !seg_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                        || !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                    {
                        continue;
                    }
                    seen_segment_ids.insert(meta.segment_id.clone());
                    let entries: Vec<(String, u64)> = authorized_segment_sources(meta, &rbac, scope)
                        .into_iter()
                        .filter(|(name, _)| {
                            !is_unambiguous_detection_finding_source_name(&name.to_ascii_lowercase())
                        })
                        .collect();
                    record_segment_entries(
                        meta.min_event_time_ms,
                        meta.max_event_time_ms,
                        meta.class_uid,
                        meta.row_count,
                        meta.raw_wire_bytes,
                        entries,
                    );
                }
            }
        }

        // Local hot segments (single-VM, hybrid Multi-VM un-uploaded local segments, or degraded
        // Multi-VM fallback when catalog snapshot is unavailable). Deduplicated via `seen_segment_ids`.
        for seg in &snap.segments {
            let meta = seg.meta();
            // P2-8: Exclude OCSF 2004 Detection Findings from recon census log totals!
            if seen_segment_ids.contains(&meta.segment_id)
                || meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                || meta.min_event_time_ms > now_ms
            {
                continue;
            }
            if !seg_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                || !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
            {
                continue;
            }
            seen_segment_ids.insert(meta.segment_id.clone());
            let entries: Vec<(String, u64)> = authorized_segment_sources(meta, &rbac, scope)
                .into_iter()
                .filter(|(name, _)| {
                    !is_unambiguous_detection_finding_source_name(&name.to_ascii_lowercase())
                })
                .collect();
            record_segment_entries(
                meta.min_event_time_ms,
                meta.max_event_time_ms,
                meta.class_uid,
                meta.row_count,
                meta.raw_wire_bytes,
                entries,
            );
        }

        // Accumulate tiered cold object-store segments (zero remote I/O — metadata lives in RAM)
        // for BOTH single-VM cold tiering and multi-VM deployments, deduplicated against hot.
        for cref in &snap.cold_segments {
            if seen_segment_ids.contains(&cref.segment_id)
                || cref.row_count == 0
                || cref.class_uid == OCSF_CLASS_DETECTION_FINDING
                || cref.min_event_time_ms > now_ms
            {
                continue;
            }
            if !cold_ref_allows_tenant(cref, seg_rbac.tenant_id.as_deref())
                || !cold_ref_allows_tenant(cref, rbac.tenant_id.as_deref())
            {
                continue;
            }
            if effective_tenant.is_some() && cref.tenant_ids.len() > 1 {
                mixed_tenant_skipped += 1;
                seen_segment_ids.insert(cref.segment_id.clone());
                continue;
            }
            seen_segment_ids.insert(cref.segment_id.clone());
            let entries: Vec<(String, u64)> = authorized_cold_segment_sources(cref, &rbac, scope)
                .into_iter()
                .filter(|(name, _)| {
                    !is_unambiguous_detection_finding_source_name(&name.to_ascii_lowercase())
                })
                .collect();
            if !entries.is_empty() {
                let wire_bytes = if cref.raw_wire_bytes > 0 {
                    cref.raw_wire_bytes
                } else {
                    cref.bytes
                };
                record_segment_entries(
                    cref.min_event_time_ms,
                    cref.max_event_time_ms,
                    cref.class_uid,
                    cref.row_count,
                    wire_bytes,
                    entries,
                );
            } else if cref.row_count > 0
                && cref.source_type_counts.is_empty()
                && (cref.source_type_ids.len() > 1 || cref.source_type_names.len() > 1)
            {
                // Multi-source Multi-VM cold Parquet segments lack per-source counts in catalog
                // metadata: always preserve `history` and 7d `observed_class_uids` for authorized
                // sources, and flag degradation ONLY when overlapping `[cutoff_7d_ms, now_ms]`
                // (older >7d cold segments contribute only `history`, which is already exact).
                let mut auth_names = Vec::new();
                for (&stid, name) in &cref.source_type_names {
                    let trimmed = name.trim();
                    let key = trimmed.to_ascii_lowercase();
                    if trimmed.is_empty()
                        || !rbac.allows(stid)
                        || super::adapter::scope_denies_source_name_for_class(
                            scope,
                            trimmed,
                            cref.class_uid,
                        )
                        || is_unambiguous_detection_finding_source_name(&key)
                    {
                        continue;
                    }
                    auth_names.push(key);
                }
                if !auth_names.is_empty() {
                    if cref.max_event_time_ms >= cutoff_7d_ms {
                        multi_source_cold_segments += 1;
                    }
                    multi_source_cold_meta.push((
                        cref.min_event_time_ms,
                        cref.max_event_time_ms,
                        cref.class_uid,
                        auth_names,
                    ));
                }
            }
        }
        drop(record_segment_entries);

        for (min_ms, max_ms, class_uid, auth_names) in multi_source_cold_meta {
            let min_dt = DateTime::<Utc>::from_timestamp_millis(min_ms);
            let overlaps_7d = max_ms >= cutoff_7d_ms && min_ms <= now_ms;
            for key in auth_names {
                if let Some(dt) = min_dt {
                    history
                        .entry(key.clone())
                        .and_modify(|prev| {
                            if dt < *prev {
                                *prev = dt;
                            }
                        })
                        .or_insert(dt);
                }
                if overlaps_7d && class_uid > 0 && class_uid != OCSF_CLASS_DETECTION_FINDING {
                    seg_class_uids.entry(key).or_default().insert(class_uid);
                }
            }
        }
        if multi_source_cold_segments > 0 {
            degraded_reasons.push(format!(
                "{multi_source_cold_segments} multi-source cold segment(s) lacked per-source row counts"
            ));
        }
        if mixed_tenant_skipped > 0 {
            tracing::warn!(
                skipped = mixed_tenant_skipped,
                "recon_census_snapshot skipped mixed-tenant catalog/cold segment(s) fail-closed"
            );
            degraded_reasons.push(format!(
                "{mixed_tenant_skipped} mixed-tenant segment(s) skipped fail-closed during metadata census"
            ));
        }

        // Inspect in-memory multi-VM catalog metadata for remaining >7d multi-source hot segments
        // (zero remote opens) so `history_depth_days` reflects full estate retention.
        if let Some(pinned) = pinned_mvm.as_ref() {
            for rec in pinned.hot_catalog.iter() {
                if seen_segment_ids.contains(&rec.segment_id)
                    || rec.class_uid == OCSF_CLASS_DETECTION_FINDING
                    || rec.min_event_time_ms > now_ms
                {
                    continue;
                }
                if effective_tenant.is_some() && rec.tenant_ids.len() > 1 {
                    continue;
                }
                if !catalog_record_has_authorized_source(rec, &seg_rbac, &rbac, scope) {
                    continue;
                }
                let Some(min_dt) = DateTime::<Utc>::from_timestamp_millis(rec.min_event_time_ms) else {
                    continue;
                };
                for (&stid, name) in &rec.source_type_names {
                    let trimmed = name.trim();
                    let key = trimmed.to_ascii_lowercase();
                    if trimmed.is_empty()
                        || !rbac.allows(stid)
                        || super::adapter::scope_denies_source_name_for_class(
                            scope,
                            trimmed,
                            rec.class_uid,
                        )
                        || is_unambiguous_detection_finding_source_name(&key)
                    {
                        continue;
                    }
                    history
                        .entry(key)
                        .and_modify(|prev| {
                            if min_dt < *prev {
                                *prev = min_dt;
                            }
                        })
                        .or_insert(min_dt);
                }
            }
        }

        let mut observed_class_sets: HashMap<String, BTreeSet<u32>> = seg_class_uids;
        let deep = if include_deep {
            let mut deep_map: HashMap<String, NanoReconDeepFacts> = HashMap::new();
            let mut hosts_24h: HashMap<String, HashSet<String>> = HashMap::new();
            let mut hosts_7d: HashMap<String, HashSet<String>> = HashMap::new();
            let mut accts_24h: HashMap<String, HashSet<String>> = HashMap::new();
            let mut accts_7d: HashMap<String, HashSet<String>> = HashMap::new();

            let (rows, deep_degraded) = self.scan_projected_rows_window_checked_pinned(
                &snap,
                pinned_mvm.as_ref(),
                &rbac,
                scope,
                Some(cutoff_7d_ms),
                Some(now_ms),
                true,
                None,
                &hunting_field_projection_columns(),
                straggler_scan_cap(),
            )?;
            if deep_degraded {
                degraded_reasons.push(
                    "deep field-population scan degraded (partial storage availability); preserving existing inferred capability bindings".to_string(),
                );
                None
            } else {
                if !rows.is_empty() {
                    for row in &rows {
                        let Some(st) = row_source_type(row) else {
                            continue;
                        };
                        let cuid = row_u64(row, "class_uid")
                            .and_then(|v| u32::try_from(v).ok())
                            .unwrap_or(0);
                        if cuid == OCSF_CLASS_DETECTION_FINDING
                            || is_unambiguous_detection_finding_source_name(&st)
                            || super::adapter::scope_denies_source_name_for_class(scope, &st, cuid)
                        {
                            continue;
                        }
                        if cuid > 0 {
                            observed_class_sets.entry(st.clone()).or_default().insert(cuid);
                        }
                        let ts_ms = row_i64(row, "event_time_ms").unwrap_or(now_ms);
                        let in_24h = ts_ms >= cutoff_24h_ms;
                        let entry = deep_map.entry(st.clone()).or_default();
                        if in_24h {
                            entry.recent_events += 1;
                            for &(concept, _) in HUNTING_CONCEPTS {
                                if row_has_hunting_concept(row, concept) {
                                    *entry.populated.entry(concept.to_string()).or_insert(0) += 1;
                                }
                            }
                        }
                        if let Some(host) =
                            first_non_empty(row, &["device.hostname", "src_endpoint.hostname"])
                        {
                            let h = host.to_ascii_lowercase();
                            hosts_7d.entry(st.clone()).or_default().insert(h.clone());
                            if in_24h {
                                hosts_24h.entry(st.clone()).or_default().insert(h);
                            }
                        }
                        if let Some(acct) = first_non_empty(
                            row,
                            &["actor.user.name", "user.name", "cloud.account.uid"],
                        ) {
                            let a = acct.to_ascii_lowercase();
                            accts_7d.entry(st.clone()).or_default().insert(a.clone());
                            if in_24h {
                                accts_24h.entry(st.clone()).or_default().insert(a);
                            }
                        }
                    }
                    for (st, entry) in &mut deep_map {
                        entry.hosts_24h = hosts_24h.get(st).map_or(0, HashSet::len) as u64;
                        entry.hosts_window = hosts_7d.get(st).map_or(0, HashSet::len) as u64;
                        entry.accounts_24h = accts_24h.get(st).map_or(0, HashSet::len) as u64;
                        entry.accounts_window = accts_7d.get(st).map_or(0, HashSet::len) as u64;
                    }
                }
                Some(deep_map)
            }
        } else {
            None
        };

        let observed_class_uids: HashMap<String, Vec<u32>> = observed_class_sets
            .into_iter()
            .map(|(st, cuids)| (st, cuids.into_iter().take(HUNT_MAX_CLASS_UIDS).collect()))
            .collect();
        let degraded = !degraded_reasons.is_empty();
        let degraded_detail = degraded.then(|| degraded_reasons.join("; "));

        Ok(NanoReconCensusSnapshot {
            stats_7d,
            events_24h,
            sparklines,
            deep,
            observed_class_uids,
            history,
            degraded,
            degraded_detail,
        })
    }

    /// Compute 24h [`NanoReconFingerprintSnapshot`] directly from nanostore with fail-closed RBAC.
    pub async fn recon_fingerprint_snapshot(
        self: &Arc<Self>,
        top_sources: Vec<(String, u64)>,
        observed_at: DateTime<Utc>,
        scope: &ScopeSet,
    ) -> Result<NanoReconFingerprintSnapshot, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let (snap, pinned_mvm, diag) = this.straggler_pinned_snapshot_checked()?;
            let mut degraded_reasons: Vec<String> = Vec::new();
            if let Some(d) = diag {
                degraded_reasons.push(d);
            }
            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
            let now_ms = observed_at.timestamp_millis();
            let cutoff_24h_ms =
                (observed_at - Duration::hours(RECON_SPARKLINE_HOURS)).timestamp_millis();
            let mut total_events_24h = 0u64;
            let mut users: HashSet<String> = HashSet::new();
            let mut hosts: HashSet<String> = HashSet::new();
            let mut cloud_accts: HashSet<String> = HashSet::new();
            let mut mfa_events = 0u64;
            let mut hour_of_day_events = vec![0u64; 24];
            let mut by_product: HashMap<String, u64> = HashMap::new();
            let mut by_vendor: HashMap<String, u64> = HashMap::new();

            let cols = vec![
                "event_time_ms",
                "source_type",
                "class_uid",
                "actor.user.name",
                "user.name",
                "device.hostname",
                "src_endpoint.hostname",
                "cloud.account.uid",
                "metadata.product.name",
                "metadata.product.vendor_name",
                "is_mfa",
            ];
            let (rows, fp_degraded) = this.scan_projected_rows_window_checked_pinned(
                &snap,
                pinned_mvm.as_ref(),
                &rbac,
                &scope,
                Some(cutoff_24h_ms),
                Some(now_ms),
                false,
                None,
                &cols,
                straggler_scan_cap(),
            )?;
            if fp_degraded {
                degraded_reasons.push(
                    "24h fingerprint scan degraded (partial storage availability)".to_string(),
                );
            }
            if !rows.is_empty() {
                for row in &rows {
                    let st = row_source_type(row);
                    let cuid = row_u64(row, "class_uid")
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(0);
                    if super::adapter::scope_denies_source_name_for_class(
                        &scope,
                        st.as_deref().unwrap_or(""),
                        cuid,
                    ) {
                        continue;
                    }
                    total_events_24h += 1;
                    if let Some(ts_ms) = row_i64(row, "event_time_ms") {
                        if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ts_ms) {
                            hour_of_day_events[dt.hour() as usize] += 1;
                        }
                    }
                    if let Some(u) = first_non_empty(row, &["actor.user.name", "user.name"]) {
                        users.insert(u.to_ascii_lowercase());
                    }
                    if let Some(h) =
                        first_non_empty(row, &["device.hostname", "src_endpoint.hostname"])
                    {
                        hosts.insert(h.to_ascii_lowercase());
                    }
                    if let Some(ca) = row_str(row, "cloud.account.uid") {
                        cloud_accts.insert(ca.to_ascii_lowercase());
                    }
                    if row
                        .get("is_mfa")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        mfa_events += 1;
                    }
                    if let Some(p) = row_str(row, "metadata.product.name") {
                        *by_product.entry(p).or_insert(0) += 1;
                    }
                    if let Some(v) = row_str(row, "metadata.product.vendor_name") {
                        *by_vendor.entry(v).or_insert(0) += 1;
                    }
                }
            }

            let mut dimensions = Vec::new();
            let push_dim = |dims: &mut Vec<(String, String, Vec<(String, u64)>)>,
                            column: &str,
                            plane: &str,
                            map: HashMap<String, u64>| {
                if map.is_empty() {
                    return;
                }
                let mut values: Vec<(String, u64)> = map.into_iter().collect();
                values.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                values.truncate(RECON_FINGERPRINT_TOP_N);
                dims.push((column.to_string(), plane.to_string(), values));
            };
            push_dim(
                &mut dimensions,
                "metadata.product.name",
                "telemetry",
                by_product,
            );
            push_dim(
                &mut dimensions,
                "metadata.product.vendor_name",
                "telemetry",
                by_vendor,
            );

            let degraded = !degraded_reasons.is_empty();
            let degraded_detail = degraded.then(|| degraded_reasons.join("; "));
            Ok(NanoReconFingerprintSnapshot {
                total_events_24h,
                distinct_users: users.len() as u64,
                distinct_hosts: hosts.len() as u64,
                distinct_cloud_accounts: cloud_accts.len() as u64,
                mfa_event_share_pct: pct(mfa_events, total_events_24h),
                hour_of_day_events,
                dimensions,
                top_source_types: top_sources,
                degraded,
                degraded_detail,
            })
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("recon fingerprint worker failed: {e}"))
        })?
    }

    // ------------------------------------------------------------------------
    // 8. Hunts: Agent Detection Gate Backtest Window (`hunts/agent_detections.rs`)
    // ------------------------------------------------------------------------

    /// Evaluate a single agent-detection backtest window against `LiveOcsfStore` with
    /// fail-closed `ScopeSet` RBAC and `O(segments)` empty-window short-circuiting.
    pub async fn evaluate_backtest_window(
        self: &Arc<Self>,
        npl: &str,
        window: &TimeRangeInput,
        max_rows: usize,
        scope: &ScopeSet,
    ) -> Result<Vec<Value>, SearchError> {
        window.validate().map_err(SearchError::from)?;
        let this = Arc::clone(self);
        let npl = npl.to_string();
        let window = window.clone();
        let scope = nanosiem_core::search::tenant_findings::rule_test_scope(scope, None, &npl)?;

        tokio::task::spawn_blocking(move || {
            let now_ms = Utc::now().timestamp_millis();
            let (w_start, w_end) =
                resolve_time_range_ms(Some(&window), now_ms).map_err(SearchError::ParseError)?;
            // P1-23: Capture BOTH hot and cold catalog views from ONE atomic `PublishedCatalogView`
            // snapshot so a hot->cold segment tiering transition can NEVER vanish between reads
            // and short-circuit an agent detection backtest to a false empty `Ok(Vec::new())`!
            // Pass that ALREADY-PINNED `(snap, pinned_hot)` directly into search execution AND
            // retry once if `view_version` advances during backtest execution (e.g. a hot->cold
            // segment migration raced segment open).
            let mut proven_view: Option<(
                Arc<LiveStoreSnapshot>,
                Option<super::backend::PinnedMultiVmCatalogView>,
            )> = None;
            let mut has_overlap = false;
            for attempt in 0..2 {
                let (snap, pinned_hot, snapshot_warning) =
                    this.straggler_pinned_snapshot_checked()?;
                if let Some(warn) = snapshot_warning {
                    return Err(SearchError::InternalError(format!(
                        "backtest window degraded: {warn}"
                    )));
                }
                let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
                let overlap = this.check_overlapping_data_for_window_pinned(
                    &snap,
                    pinned_hot.as_ref(),
                    &rbac,
                    w_start,
                    w_end,
                    false,
                )?;
                if !overlap.degraded_reasons.is_empty() {
                    let view_moved = pinned_hot.as_ref().is_some_and(|p| {
                        this.current_multi_vm_view_version() != Some(p.view_version)
                    });
                    if attempt == 0 && view_moved {
                        continue;
                    }
                    return Err(SearchError::InternalError(format!(
                        "backtest window incomplete: {}",
                        overlap.degraded_reasons.join("; ")
                    )));
                }
                has_overlap = overlap.has_data;
                if has_overlap {
                    proven_view = Some((snap, pinned_hot));
                }
                break;
            }
            if !has_overlap {
                return Ok(Vec::new());
            }

            let req = SearchRequest {
                query: npl,
                time_range: window,
                limit: Some(max_rows),
                offset: Some(0),
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            };
            let mut next_pinned = proven_view;
            let mut last_resp = None;
            for exec_attempt in 0..2 {
                let pre_view_version = next_pinned
                    .as_ref()
                    .and_then(|(_, p)| p.as_ref().map(|v| v.view_version))
                    .or_else(|| this.current_multi_vm_view_version());
                let exec_res = this.execute_search_sync_with_depth_and_pinned(
                    &req,
                    &scope,
                    0,
                    next_pinned.take(),
                    None,
                );
                let view_moved = pre_view_version
                    .is_some_and(|v| this.current_multi_vm_view_version() != Some(v));
                match exec_res {
                    Ok(resp) => {
                        let has_degraded = resp.warnings.as_deref().is_some_and(|ws| {
                            ws.iter()
                                .any(|w| super::agentlane::is_degraded_warning_code(&w.code))
                        });
                        if exec_attempt == 0 && view_moved && (has_degraded || resp.results.is_empty())
                        {
                            // Hot->cold tiering moved `view_version` during backtest execution;
                            // retry once on a fresh atomic pinned view!
                            let (fresh_snap, fresh_pinned, warn) =
                                this.straggler_pinned_snapshot_checked()?;
                            if let Some(w) = warn {
                                return Err(SearchError::InternalError(format!(
                                    "backtest window degraded on retry: {w}"
                                )));
                            }
                            next_pinned = Some((fresh_snap, fresh_pinned));
                            continue;
                        }
                        last_resp = Some(resp);
                        break;
                    }
                    Err(err) if exec_attempt == 0 && view_moved => {
                        tracing::info!(
                            error = %err,
                            "P1-23: Backtest search encountered error while catalog view_version advanced; retrying once on fresh atomic pinned view"
                        );
                        let (fresh_snap, fresh_pinned, warn) =
                            this.straggler_pinned_snapshot_checked()?;
                        if let Some(w) = warn {
                            return Err(SearchError::InternalError(format!(
                                "backtest window degraded on retry: {w}"
                            )));
                        }
                        next_pinned = Some((fresh_snap, fresh_pinned));
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
            let resp = last_resp.ok_or_else(|| {
                SearchError::InternalError("backtest window did not produce a response".to_string())
            })?;
            if let Some(warnings) = resp.warnings.as_deref() {
                if let Some(degraded) = warnings.iter().find(|w| {
                    super::agentlane::is_degraded_warning_code(&w.code)
                        || w.code == "RANKING_INCOMPLETE_BYTE_CAP"
                }) {
                    return Err(SearchError::InternalError(format!(
                        "backtest window returned degraded results ({}): {}",
                        degraded.code, degraded.message
                    )));
                }
                if resp.results.len() < max_rows {
                    if let Some(trunc) = warnings
                        .iter()
                        .find(|w| super::agentlane::is_truncation_warning_code(&w.code))
                    {
                        return Err(SearchError::InternalError(format!(
                            "backtest window returned incomplete results ({}): {}",
                            trunc.code, trunc.message
                        )));
                    }
                }
            }
            Ok(resp.results)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("backtest window worker failed: {e}")))?
    }

    // ------------------------------------------------------------------------
    // Internal Shared Projection Scan
    // ------------------------------------------------------------------------

    fn check_overlapping_data_for_window_pinned(
        &self,
        snap: &LiveStoreSnapshot,
        pinned_hot: Option<&PinnedMultiVmCatalogView>,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
    ) -> Result<WindowOverlapOutcome, SearchError> {
        self.check_overlapping_data_for_window_pinned_with_cancel(
            snap,
            pinned_hot,
            rbac,
            start_ms,
            end_ms,
            exclude_2004,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_overlapping_data_for_window_pinned_with_cancel(
        &self,
        snap: &LiveStoreSnapshot,
        pinned_hot: Option<&PinnedMultiVmCatalogView>,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> Result<WindowOverlapOutcome, SearchError> {
        let mut has_data = false;
        let mut degraded_reasons = Vec::new();

        if !snap.cold_segments.is_empty() {
            let (surviving_cold, _) = nano_spool::query::gear2_duckdb::prune_cold_segments(
                &snap.cold_segments,
                None,
                (start_ms, end_ms),
                rbac,
            );
            let matching_cold = if exclude_2004 {
                surviving_cold
                    .into_iter()
                    .filter(|c| c.class_uid != OCSF_CLASS_DETECTION_FINDING)
                    .count()
            } else {
                surviving_cold.len()
            };
            if matching_cold > 0 {
                if self.effective_cold_store().is_none() {
                    degraded_reasons.push(format!(
                        "{matching_cold} overlapping cold segment(s) unavailable because no cold object store is configured"
                    ));
                } else {
                    has_data = true;
                }
            }
        }

        // Unified zero-open Single-VM + Multi-VM overlap check: inspects in-memory catalog /
        // manifest metadata only (`0` remote `.seg` opens on Multi-VM!).
        let matching_live = if exclude_2004 {
            let live = self
                .resolve_live_segments_for_query_with_class_set_and_filters_and_cancel(
                    pinned_hot, snap, rbac, None, None, start_ms, end_ms, &[], cancel, cancel_ctx,
                )?;
            live.iter()
                .any(|s| s.meta().class_uid != OCSF_CLASS_DETECTION_FINDING)
        } else {
            self.has_overlapping_live_segments_zero_open(
                pinned_hot, snap, rbac, None, None, start_ms, end_ms, &[], cancel, cancel_ctx,
            )?
        };
        if matching_live {
            has_data = true;
        }

        Ok(WindowOverlapOutcome {
            has_data,
            degraded_reasons,
        })
    }

    fn has_overlapping_data_for_window(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
    ) -> bool {
        self.has_overlapping_data_for_window_with_cancel(
            snap,
            rbac,
            start_ms,
            end_ms,
            exclude_2004,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn has_overlapping_data_for_window_with_cancel(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> bool {
        match self.check_overlapping_data_for_window_pinned_with_cancel(
            snap,
            None,
            rbac,
            start_ms,
            end_ms,
            exclude_2004,
            cancel,
            cancel_ctx,
        ) {
            Ok(outcome) => outcome.has_data || !outcome.degraded_reasons.is_empty(),
            Err(SearchError::Cancelled | SearchError::QueryTimeout(_)) => false,
            Err(_) => true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_projected_rows_plan(
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> nano_spool::query::OptimizedNplPlan {
        let mut preds = Vec::new();
        if let Some(s) = start_ms {
            preds.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: s.to_string(),
            });
        }
        if let Some(e) = end_ms {
            preds.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Lte,
                value: e.to_string(),
            });
        }
        if exclude_2004 {
            preds.push(FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Neq,
                value: OCSF_CLASS_DETECTION_FINDING.to_string(),
            });
        }
        if let Some(f) = extra_filter {
            preds.push(f);
        }
        let search = match preds.len() {
            0 => FilterExpr::True,
            1 => preds.pop().unwrap(),
            _ => FilterExpr::And(preds),
        };
        optimize_plan(NplPlan {
            search,
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(cap),
                PipeStage::Table(columns.iter().map(|s| (*s).to_string()).collect()),
            ],
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_window_checked(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> Result<(Vec<BTreeMap<String, Value>>, bool), SearchError> {
        self.scan_projected_rows_window_checked_pinned(
            snap,
            None,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_window_checked_pinned(
        &self,
        snap: &LiveStoreSnapshot,
        pinned_hot: Option<&PinnedMultiVmCatalogView>,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> Result<(Vec<BTreeMap<String, Value>>, bool), SearchError> {
        self.scan_projected_rows_window_checked_pinned_with_cancel(
            snap,
            pinned_hot,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_window_checked_pinned_with_cancel(
        &self,
        snap: &LiveStoreSnapshot,
        pinned_hot: Option<&PinnedMultiVmCatalogView>,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> Result<(Vec<BTreeMap<String, Value>>, bool), SearchError> {
        let mut degraded = false;
        let has_cold = if !snap.cold_segments.is_empty() {
            let (surviving_cold, _) = nano_spool::query::gear2_duckdb::prune_cold_segments(
                &snap.cold_segments,
                None,
                (start_ms, end_ms),
                rbac,
            );
            let matching_cold = if exclude_2004 {
                surviving_cold
                    .into_iter()
                    .filter(|c| c.class_uid != OCSF_CLASS_DETECTION_FINDING)
                    .count()
            } else {
                surviving_cold.len()
            };
            if matching_cold > 0 && self.effective_cold_store().is_none() {
                degraded = true;
                false
            } else {
                matching_cold > 0
            }
        } else {
            false
        };
        let pre_open_filters: Vec<CiCompiledFilter> = extra_filter
            .as_ref()
            .filter(|f| !matches!(f, FilterExpr::True))
            .and_then(|f| CiCompiledFilter::compile(f).ok())
            .into_iter()
            .collect();
        let mut live = self
            .resolve_live_segments_for_query_with_class_set_and_filters_and_cancel(
                pinned_hot,
                snap,
                rbac,
                None,
                None,
                start_ms,
                end_ms,
                &pre_open_filters,
                cancel,
                cancel_ctx,
            )?;
        if exclude_2004 {
            live.retain(|s| s.meta().class_uid != OCSF_CLASS_DETECTION_FINDING);
        }
        if live.is_empty() && !has_cold {
            return Ok((Vec::new(), degraded));
        }
        match self.scan_projected_rows_live_with_cancel(
            &live,
            snap,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter.clone(),
            columns,
            cap,
            cancel,
            cancel_ctx,
        ) {
            Ok(rows) => Ok((rows, degraded)),
            Err(err) if super::cold_tier::is_segment_storage_unavailable_error(&err) => {
                // P1-23 + CRE P1-8 + Fable P2-4: Preserve degraded-mode contract for
                // health/coverage/inventory/enrichment/SLO straggler scans when hot or cold
                // segments are unreachable: recover partial rows from healthy segments if
                // available and return `(rows, degraded = true)` instead of hard-failing, while
                // still propagating `Cancelled`, `QueryTimeout`, `BadRequest`, and non-storage
                // `InternalError`.
                degraded = true;
                tracing::warn!(
                    error = %err,
                    live_segments = live.len(),
                    has_cold,
                    "straggler projected scan encountered unavailable segment; returning degraded result"
                );
                let is_hot_outage = matches!(
                    &err,
                    SearchError::InternalError(m)
                        if m.starts_with("Hot segment storage unavailable:")
                            || m.starts_with("Segment storage unavailable:")
                );
                if is_hot_outage && (live.len() > 1 || has_cold) {
                    if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                        return Err(SearchError::Cancelled);
                    }
                    if let Some(ctx) = cancel_ctx {
                        ctx.check()
                            .map_err(|e| super::backend::map_nano_execution_error(e, cancel))?;
                    }
                    let scan_resistant = live.len()
                        > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD
                        || nano_spool::storage::live_store::live_segments_scan_resistant(&live);
                    let opened =
                        nano_spool::storage::live_store::open_live_segment_batch_with_cancel(
                            &live,
                            scan_resistant,
                            cancel_ctx,
                            cancel.map(AgentLaneCancelToken::cancel_flag),
                        );
                    if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                        return Err(SearchError::Cancelled);
                    }
                    if let Some(ctx) = cancel_ctx {
                        ctx.check()
                            .map_err(|e| super::backend::map_nano_execution_error(e, cancel))?;
                    }
                    let healthy_live: Vec<Arc<nano_spool::storage::LiveSegment>> = opened
                        .readers
                        .into_iter()
                        .map(nano_spool::storage::LiveSegment::resident)
                        .collect();
                    if !healthy_live.is_empty() || has_cold {
                        return match self.scan_projected_rows_live_with_cancel(
                            &healthy_live,
                            snap,
                            rbac,
                            scope,
                            start_ms,
                            end_ms,
                            exclude_2004,
                            extra_filter,
                            columns,
                            cap,
                            cancel,
                            cancel_ctx,
                        ) {
                            Ok(rows) => Ok((rows, true)),
                            Err(err2)
                                if super::cold_tier::is_segment_storage_unavailable_error(&err2) =>
                            {
                                Ok((Vec::new(), true))
                            }
                            Err(err2) => Err(err2),
                        };
                    }
                }
                Ok((Vec::new(), degraded))
            }
            Err(err) => Err(err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_window(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        let (rows, _degraded) = self.scan_projected_rows_window_checked(
            snap,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
        )?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_window_with_cancel(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        let (rows, _degraded) = self.scan_projected_rows_window_checked_pinned_with_cancel(
            snap,
            None,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
            cancel,
            cancel_ctx,
        )?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_live(
        &self,
        live_segments: &[Arc<nano_spool::storage::LiveSegment>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        self.scan_projected_rows_live_with_cancel(
            live_segments,
            snap,
            rbac,
            scope,
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows_live_with_cancel(
        &self,
        live_segments: &[Arc<nano_spool::storage::LiveSegment>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        let plan = Self::build_projected_rows_plan(
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
        );
        let qres = self.execute_plan_live_hot_and_cold_with_cancel(
            &plan,
            live_segments,
            snap,
            rbac,
            scope,
            cancel,
            cancel_ctx,
        )?;
        Ok(qres.rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_projected_rows(
        &self,
        segments: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        exclude_2004: bool,
        extra_filter: Option<FilterExpr>,
        columns: &[&str],
        cap: usize,
    ) -> Result<Vec<BTreeMap<String, Value>>, SearchError> {
        let plan = Self::build_projected_rows_plan(
            start_ms,
            end_ms,
            exclude_2004,
            extra_filter,
            columns,
            cap,
        );
        let qres = self.execute_plan_hot_and_cold_for_scope(&plan, segments, snap, rbac, scope)?;
        Ok(qres.rows)
    }
}

// ============================================================================
// Pure Helpers
// ============================================================================

fn build_observed_users_from_rows(
    rows: &[BTreeMap<String, Value>],
    scope: &ScopeSet,
) -> Vec<UserRecord> {
    let mut by_key: BTreeMap<String, UserRecord> = BTreeMap::new();
    for row in rows {
        let raw_source = row_source_type(row);
        if scope_denies_source(scope, raw_source.as_deref().unwrap_or("")) {
            continue;
        }
        let source = raw_source.unwrap_or_else(|| "nanostore".to_string());
        let ts = row_i64(row, "event_time_ms").and_then(DateTime::<Utc>::from_timestamp_millis);

        let candidates = [
            (
                row_str(row, "actor.user.name"),
                row_str(row, "actor.user.uid"),
                row_str(row, "actor.user.email_addr"),
                row_str(row, "actor.user.full_name"),
                row_str(row, "actor.user.domain"),
            ),
            (
                row_str(row, "user.name"),
                row_str(row, "user.uid"),
                row_str(row, "user.email_addr"),
                row_str(row, "user.full_name"),
                row_str(row, "user.domain"),
            ),
        ];

        for (name, uid, email, full_name, domain) in candidates {
            let Some(primary) = name.clone().or_else(|| email.clone()).or_else(|| uid.clone())
            else {
                continue;
            };
            let external_id = uid
                .clone()
                .unwrap_or_else(|| primary.to_ascii_lowercase());
            let composite = UserRecord::composite_id(&source, &external_id);
            let dedup_key = composite.to_ascii_lowercase();

            let upn = email.clone().or_else(|| {
                match (name.as_deref(), domain.as_deref()) {
                    (Some(u), Some(d)) if !u.contains('@') => Some(format!("{u}@{d}")),
                    _ => None,
                }
            });

            let entry = by_key.entry(dedup_key).or_insert_with(|| UserRecord {
                id: composite,
                provider_id: source.clone(),
                external_id,
                username: name.clone(),
                upn: upn.clone(),
                email: email.clone(),
                display_name: full_name.clone().or_else(|| name.clone()),
                first_name: None,
                last_name: None,
                department: None,
                title: None,
                manager_upn: None,
                manager_display_name: None,
                company: domain.clone(),
                office_location: None,
                city: None,
                country: None,
                groups: Some(Vec::new()),
                account_enabled: Some(true),
                account_status: Some("active".to_string()),
                mfa_enabled: None,
                last_sign_in_at: ts,
                created_in_directory_at: None,
                phone: None,
                employee_id: None,
                employee_type: None,
                last_synced_at: ts,
                sync_hash: None,
                updated_at: ts,
            });

            if entry.username.is_none() {
                entry.username = name;
            }
            if entry.email.is_none() {
                entry.email = email;
            }
            if entry.upn.is_none() {
                entry.upn = upn;
            }
            if entry.display_name.is_none() {
                entry.display_name = full_name;
            }
            if entry.company.is_none() {
                entry.company = domain;
            }
            if let Some(t) = ts {
                if entry.last_sign_in_at.is_none_or(|prev| t > prev) {
                    entry.last_sign_in_at = Some(t);
                    entry.last_synced_at = Some(t);
                    entry.updated_at = Some(t);
                }
            }
        }
    }

    let mut out: Vec<UserRecord> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.last_sign_in_at
            .cmp(&a.last_sign_in_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

fn build_nano_disk_health_report(
    storage: &NanoStoreStorageStats,
    data_dir: &std::path::Path,
) -> DiskHealthReport {
    let mut volumes = Vec::new();
    let mut notes = Vec::new();

    let band = EvictorBand::from_env();
    let warn_threshold = warn_fraction_for(DiskComponent::Nanostore, &band);

    // Expand-cut safety (P1 #9 / NAN-6099): keep emitting `DiskComponent::Clickhouse` so
    // persisted `siem_health_reports.metrics` remain deserializable by N-1 binaries (`2.0.38`
    // per `deploy/release/upgrade-policy.json`, which do not know `DiskComponent::Nanostore`).
    // `DiskPanel` in the UI already maps `clickhouse` -> `"nano/spool"`, and the free-text
    // `name` and `detail` strings below present `"nano/spool"` cleanly with zero N-1 hazard.
    if let Some(fs) = &storage.fs_stats {
        let level = classify_usage_from(fs.usage_fraction, warn_threshold);
        volumes.push(DiskVolumeHealth {
            component: DiskComponent::Clickhouse,
            host: None,
            name: "nano/spool".to_string(),
            path: Some(data_dir.display().to_string()),
            total_bytes: Some(fs.total_bytes),
            used_bytes: Some(fs.used_bytes),
            free_bytes: Some(fs.available_bytes),
            usage_fraction: Some(fs.usage_fraction),
            level,
            detail: format!(
                "nano/spool NVMe ({} segments, {} rows, {} on disk)",
                storage.segment_count,
                storage.row_count,
                format_storage_bytes(storage.total_size_bytes)
            ),
            forecast: None,
            shared_with: None,
        });
    } else {
        volumes.push(DiskVolumeHealth {
            component: DiskComponent::Clickhouse,
            host: None,
            name: "nano/spool".to_string(),
            path: Some(data_dir.display().to_string()),
            total_bytes: None,
            used_bytes: Some(storage.total_size_bytes),
            free_bytes: None,
            usage_fraction: None,
            level: DiskLevel::Unknown,
            detail: format!(
                "nano/spool ({} segments, {} rows, {})",
                storage.segment_count,
                storage.row_count,
                format_storage_bytes(storage.total_size_bytes)
            ),
            forecast: None,
            shared_with: None,
        });
        notes.push("NVMe filesystem stats unavailable; reporting nano/spool segment bytes".into());
    }

    DiskHealthReport::new(volumes, notes)
}

pub(crate) fn scope_denies_source(scope: &ScopeSet, source_type: &str) -> bool {
    super::adapter::scope_denies_source_name(scope, source_type)
}

/// Env var controlling whether live Postgres `user_registry` fallback is permitted when the
/// in-memory `EntityDirectorySnapshot` is absent or has not yet completed a PG sync.
/// Default `true`; when set to `false`/`0`, NEVER query Postgres `user_registry` even on cold boot.
const ENTITY_DIR_PG_FALLBACK_ENV: &str = "NANO_ENTITY_DIR_PG_FALLBACK";

fn parse_entity_dir_pg_fallback_value(raw: Option<&str>) -> bool {
    raw.and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    })
    .unwrap_or(true)
}

fn entity_dir_pg_fallback_enabled() -> bool {
    let raw = std::env::var(ENTITY_DIR_PG_FALLBACK_ENV).ok();
    parse_entity_dir_pg_fallback_value(raw.as_deref())
}

#[inline]
fn allow_pg_user_registry_fallback(ed: Option<&EntityDirectorySnapshot>) -> bool {
    let synced = ed.is_some_and(|d| d.pg_user_registry_synced_at_ms().is_some());
    !synced && entity_dir_pg_fallback_enabled()
}

/// PostgreSQL `user_registry` has no tenant column: it belongs to the `"default"` tenant. Every
/// reader must use this check, so another tenant's caller never gets a default-tenant profile
/// (display name, department, title, email) for a user who happens to have the same name.
#[inline]
fn pg_user_registry_fallback_allowed_for_tenant(
    eff_tenant: &str,
    ed: Option<&EntityDirectorySnapshot>,
) -> bool {
    owns_user_registry(eff_tenant) && allow_pg_user_registry_fallback(ed)
}

#[inline]
fn is_windows_sid_str(raw: &str) -> bool {
    let t = raw.trim();
    t.len() >= 4 && t.as_bytes()[..4].eq_ignore_ascii_case(b"S-1-")
}

fn lookup_user_profile_flexible(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    key: &str,
) -> Option<ResolvedUserProfile> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(prof) = ed.lookup_user_profile(eff_tenant, trimmed) {
        return Some(prof);
    }
    if let Some((_, suffix)) = trimmed.rsplit_once('\\') {
        let suffix = suffix.trim();
        if !suffix.is_empty() {
            return ed.lookup_user_profile(eff_tenant, suffix);
        }
    }
    None
}

/// Enrich `(user, existing_email)` strictly from an in-memory `EntityDirectorySnapshot` (zero PG).
/// Resolves Windows SIDs (`S-1-...`) to usernames via `lookup_sid` and fills
/// `(display_name, department, email, title)` via `lookup_user_profile`.
fn enrich_user_from_entity_directory(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    user: Option<String>,
    existing_email: Option<String>,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    if let Some(u) = user {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            if is_windows_sid_str(trimmed) {
                if let Some(sid_u) = ed.lookup_sid(eff_tenant, trimmed) {
                    return (
                        Some(sid_u.username),
                        sid_u.display_name,
                        sid_u.department,
                        existing_email.or(sid_u.email),
                        sid_u.title,
                    );
                }
            }
            if let Some(prof) = lookup_user_profile_flexible(ed, eff_tenant, trimmed).or_else(|| {
                existing_email
                    .as_deref()
                    .and_then(|em| lookup_user_profile_flexible(ed, eff_tenant, em))
            }) {
                return (
                    Some(u),
                    prof.display_name,
                    prof.department,
                    existing_email.or(prof.email),
                    prof.title,
                );
            }
            return (Some(u), None, None, existing_email, None);
        }
    }
    if let Some(ref em) = existing_email {
        if let Some(prof) = lookup_user_profile_flexible(ed, eff_tenant, em) {
            return (
                Some(prof.username),
                prof.display_name,
                prof.department,
                existing_email.or(prof.email),
                prof.title,
            );
        }
    }
    (None, None, None, existing_email, None)
}

fn confidence_for_age_ms(ref_ms: i64, observed_ms: i64) -> String {
    let age_secs = (ref_ms - observed_ms).max(0) / 1_000;
    match age_secs {
        s if s < 3_600 => "high",
        s if s < 14_400 => "medium",
        s if s < 86_400 => "low",
        _ => "stale",
    }
    .to_string()
}

fn resolved_identity_from_lease(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    lease: ResolvedIpLease,
    ref_ms: i64,
) -> super::pipes::ResolvedIdentity {
    let obs_ts_ms = lease.valid_to_ms.min(ref_ms).max(lease.valid_from_ms);
    let (user, display_name, department, email, title) =
        enrich_user_from_entity_directory(ed, eff_tenant, lease.user, None);
    let fqdn = lease
        .fqdn
        .or_else(|| lease.hostname.as_ref().filter(|h| h.contains('.')).cloned());
    let observed_at = DateTime::<Utc>::from_timestamp_millis(obs_ts_ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    let confidence = if lease.identity_confidence.is_empty() {
        confidence_for_age_ms(ref_ms, obs_ts_ms)
    } else {
        lease.identity_confidence
    };
    super::pipes::ResolvedIdentity {
        ip: Some(lease.ip),
        hostname: lease.hostname,
        user,
        fqdn,
        source: lease.source,
        identity_source: (!lease.identity_source.is_empty()).then_some(lease.identity_source),
        observed_at,
        confidence,
        reassignment_suspected: lease.reassignment_suspected,
        identity_gap_secs: lease.identity_gap_secs,
        identity_candidates: lease.identity_candidates,
        display_name,
        department,
        email,
        title,
    }
}

#[inline]
fn lease_covers_event_time(lease: &ResolvedIpLease, ref_ms: i64, ed_max_age_ms: i64) -> bool {
    if lease.valid_from_ms > ref_ms {
        return false;
    }
    if lease.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET {
        return true;
    }
    if ref_ms <= lease.valid_to_ms {
        return true;
    }
    ref_ms.saturating_sub(lease.valid_to_ms) <= ed_max_age_ms.max(0)
}

fn exported_era_to_resolved_identity(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    era: &ExportedIdentityLease,
    ref_ms: i64,
    ed_max_age_ms: i64,
    rbac: Option<&RbacScope>,
) -> super::pipes::ResolvedIdentity {
    let is_static = era.priority == ENTITY_DIR_PRIORITY_STATIC_ASSET;
    let obs_ts_ms = if is_static {
        era.lease_start_ms.min(ref_ms)
    } else if ed_max_age_ms > 0 && ed_max_age_ms < i64::MAX {
        era.valid_to_ms
            .saturating_sub(ed_max_age_ms)
            .max(era.lease_start_ms)
            .min(ref_ms)
    } else {
        era.valid_to_ms.min(ref_ms).max(era.lease_start_ms)
    };
    let hostname = (!era.hostname.is_empty()).then(|| era.hostname.clone());
    let raw_user = (!era.user.is_empty()).then(|| era.user.clone());
    let (user, display_name, department, email, title) =
        enrich_user_from_entity_directory(ed, eff_tenant, raw_user, None);
    let fqdn = hostname
        .as_ref()
        .filter(|h| h.contains('.'))
        .cloned()
        .or_else(|| {
            hostname.as_deref().and_then(|h| {
                ed.lookup_host_latest(eff_tenant, h, rbac)
                    .and_then(|l| l.fqdn)
            })
        });
    let source = (!era.source.is_empty()).then(|| era.source.clone());
    let observed_at = DateTime::<Utc>::from_timestamp_millis(obs_ts_ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    let confidence = if era.identity_confidence.is_empty() {
        confidence_for_age_ms(ref_ms, obs_ts_ms)
    } else {
        era.identity_confidence.clone()
    };
    super::pipes::ResolvedIdentity {
        ip: Some(era.ip.clone()),
        hostname,
        user,
        fqdn,
        source,
        identity_source: (!era.identity_source.is_empty()).then(|| era.identity_source.clone()),
        observed_at,
        confidence,
        reassignment_suspected: era.reassignment_suspected,
        identity_gap_secs: era.identity_gap_secs,
        identity_candidates: Vec::new(),
        display_name,
        department,
        email,
        title,
    }
}

/// Maximum `EntityDirectorySnapshot::total_entries()` allowed for full in-RAM historical
/// reverse-lookup (`export_priority_resolved_leases`) before deferring to segment-scan fallback.
const ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES: usize = 100_000;

enum HistoricalLeaseLookup {
    Hit(super::pipes::ResolvedIdentity),
    NotFound,
    FallbackRequired,
}

fn find_historical_host_lease_at(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    hostname_needle: &str,
    ref_ms: i64,
    ed_max_age_ms: i64,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> HistoricalLeaseLookup {
    if ed.total_entries() > ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES {
        return HistoricalLeaseLookup::FallbackRequired;
    }
    let exported = ed.export_priority_resolved_leases(
        eff_tenant,
        ref_ms,
        ref_ms,
        ed_max_age_ms,
        Some(rbac),
    );
    let Some(best) = exported
        .iter()
        .filter(|era| {
            era.lease_start_ms <= ref_ms
                && ref_ms <= era.valid_to_ms
                && era.hostname.eq_ignore_ascii_case(hostname_needle)
                && !scope_denies_source(scope, &era.source)
        })
        .max_by_key(|era| (era.priority, era.valid_to_ms, era.lease_start_ms))
    else {
        return HistoricalLeaseLookup::NotFound;
    };
    HistoricalLeaseLookup::Hit(exported_era_to_resolved_identity(
        ed,
        eff_tenant,
        best,
        ref_ms,
        ed_max_age_ms,
        Some(rbac),
    ))
}

fn find_historical_user_lease_at(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    candidate_keys: &[&str],
    ref_ms: i64,
    ed_max_age_ms: i64,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> HistoricalLeaseLookup {
    if ed.total_entries() > ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES {
        return HistoricalLeaseLookup::FallbackRequired;
    }
    let exported = ed.export_priority_resolved_leases(
        eff_tenant,
        ref_ms,
        ref_ms,
        ed_max_age_ms,
        Some(rbac),
    );
    let Some(best) = exported
        .iter()
        .filter(|era| {
            if era.lease_start_ms > ref_ms
                || ref_ms > era.valid_to_ms
                || era.user.is_empty()
                || scope_denies_source(scope, &era.source)
            {
                return false;
            }
            if candidate_keys
                .iter()
                .any(|k| era.user.eq_ignore_ascii_case(k))
            {
                return true;
            }
            if is_windows_sid_str(&era.user) {
                if let Some(s) = ed.lookup_sid(eff_tenant, &era.user) {
                    return candidate_keys
                        .iter()
                        .any(|k| s.username.eq_ignore_ascii_case(k));
                }
            }
            false
        })
        .max_by_key(|era| (era.priority, era.valid_to_ms, era.lease_start_ms))
    else {
        return HistoricalLeaseLookup::NotFound;
    };
    HistoricalLeaseLookup::Hit(exported_era_to_resolved_identity(
        ed,
        eff_tenant,
        best,
        ref_ms,
        ed_max_age_ms,
        Some(rbac),
    ))
}

fn resolve_host_from_entity_directory(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    needle: &str,
    ref_ms: i64,
    ed_max_age_ms: i64,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> (Option<super::pipes::ResolvedIdentity>, bool) {
    if !rbac.allows_tenant(eff_tenant) {
        return (None, false);
    }
    let pre_coverage = ed.coverage_start_ms().is_none_or(|start| ref_ms < start);
    if let Some(lease) = ed.lookup_host_latest(eff_tenant, needle, Some(rbac)) {
        if lease_covers_event_time(&lease, ref_ms, ed_max_age_ms) {
            if !scope_denies_source(scope, lease.source.as_deref().unwrap_or("")) {
                return (
                    Some(resolved_identity_from_lease(ed, eff_tenant, lease, ref_ms)),
                    false,
                );
            }
            return (None, true);
        }
        // Latest lease is outside `[valid_from_ms, valid_to_ms + max_age]` for `ref_ms`:
        // search historical priority-resolved eras covering `ref_ms`, or fall back if snapshot
        // exceeds the historical scan cap or `ref_ms` is pre-coverage.
        return match find_historical_host_lease_at(
            ed,
            eff_tenant,
            needle,
            ref_ms,
            ed_max_age_ms,
            rbac,
            scope,
        ) {
            HistoricalLeaseLookup::Hit(hist) => (Some(hist), false),
            HistoricalLeaseLookup::FallbackRequired => (None, true),
            HistoricalLeaseLookup::NotFound => (None, pre_coverage),
        };
    }
    if let Some(sensor) = ed.lookup_sensor(eff_tenant, needle) {
        if let Some(lease) = ed.lookup_host_latest(eff_tenant, &sensor.hostname, Some(rbac)) {
            if lease_covers_event_time(&lease, ref_ms, ed_max_age_ms) {
                if !scope_denies_source(scope, lease.source.as_deref().unwrap_or("")) {
                    let mut id = resolved_identity_from_lease(ed, eff_tenant, lease, ref_ms);
                    if id.fqdn.is_none() {
                        id.fqdn = sensor.fqdn;
                    }
                    return (Some(id), false);
                }
                return (None, true);
            }
            return match find_historical_host_lease_at(
                ed,
                eff_tenant,
                &sensor.hostname,
                ref_ms,
                ed_max_age_ms,
                rbac,
                scope,
            ) {
                HistoricalLeaseLookup::Hit(mut hist) => {
                    if hist.fqdn.is_none() {
                        hist.fqdn = sensor.fqdn;
                    }
                    (Some(hist), false)
                }
                HistoricalLeaseLookup::FallbackRequired => (None, true),
                HistoricalLeaseLookup::NotFound => (None, pre_coverage),
            };
        }
        if ed
            .lookup_host_latest(eff_tenant, &sensor.hostname, None)
            .is_some()
        {
            return (None, true);
        }
        if !scope.is_restricted() && !scope.signals_denied() {
            return (
                Some(super::pipes::ResolvedIdentity {
                    ip: None,
                    hostname: Some(sensor.hostname),
                    user: None,
                    fqdn: sensor.fqdn,
                    source: Some("entity_directory".to_string()),
                    observed_at: None,
                    confidence: "high".to_string(),
                    display_name: None,
                    department: None,
                    email: None,
                    title: None,
                    ..super::pipes::ResolvedIdentity::default()
                }),
                false,
            );
        }
        return (None, true);
    }
    let saw_denied = ed.lookup_host_latest(eff_tenant, needle, None).is_some();
    (None, saw_denied || pre_coverage || ed.is_empty())
}

fn resolve_user_from_entity_directory(
    ed: &EntityDirectorySnapshot,
    eff_tenant: &str,
    needle: &str,
    ref_ms: i64,
    ed_max_age_ms: i64,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> (
    Option<super::pipes::ResolvedIdentity>,
    Option<super::pipes::ResolvedIdentity>,
    bool,
) {
    if !rbac.allows_tenant(eff_tenant) {
        return (None, None, false);
    }
    let pre_coverage = ed.coverage_start_ms().is_none_or(|start| ref_ms < start);
    let allow_unverified_dir_profile = !scope.is_restricted() && !scope.signals_denied();
    let sid_res = if is_windows_sid_str(needle) {
        ed.lookup_sid(eff_tenant, needle)
    } else {
        None
    };
    let lookup_key = sid_res
        .as_ref()
        .map(|s| s.username.as_str())
        .unwrap_or(needle);
    let profile = lookup_user_profile_flexible(ed, eff_tenant, lookup_key);

    let mut candidate_keys: Vec<&str> = Vec::with_capacity(4);
    for raw_k in [
        Some(needle),
        sid_res.as_ref().map(|s| s.username.as_str()),
        profile.as_ref().map(|p| p.username.as_str()),
        needle.rsplit_once('\\').map(|(_, suffix)| suffix),
    ]
    .into_iter()
    .flatten()
    {
        let trimmed = raw_k.trim();
        if !trimmed.is_empty()
            && !candidate_keys
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            candidate_keys.push(trimmed);
        }
    }

    let attach_profile = |id: &mut super::pipes::ResolvedIdentity| {
        if let Some(ref s) = sid_res {
            if id.user.is_none() || id.user.as_deref().is_some_and(is_windows_sid_str) {
                id.user = Some(s.username.clone());
            }
            if id.display_name.is_none() {
                id.display_name = s.display_name.clone();
            }
            if id.department.is_none() {
                id.department = s.department.clone();
            }
            if id.email.is_none() {
                id.email = s.email.clone();
            }
            if id.title.is_none() {
                id.title = s.title.clone();
            }
        }
        if let Some(ref p) = profile {
            if id.user.is_none() {
                id.user = Some(p.username.clone());
            }
            if id.display_name.is_none() {
                id.display_name = p.display_name.clone();
            }
            if id.department.is_none() {
                id.department = p.department.clone();
            }
            if id.email.is_none() {
                id.email = p.email.clone();
            }
            if id.title.is_none() {
                id.title = p.title.clone();
            }
        }
    };

    let mut saw_denied = false;
    let mut saw_out_of_window_lease = false;
    for key in &candidate_keys {
        if let Some(lease) = ed.lookup_user_latest(eff_tenant, key, Some(rbac)) {
            if lease_covers_event_time(&lease, ref_ms, ed_max_age_ms) {
                if !scope_denies_source(scope, lease.source.as_deref().unwrap_or("")) {
                    let mut id = resolved_identity_from_lease(ed, eff_tenant, lease, ref_ms);
                    attach_profile(&mut id);
                    return (Some(id), None, false);
                }
                saw_denied = true;
            } else {
                saw_out_of_window_lease = true;
            }
        }
    }

    let mut historical_fallback_required = false;
    if saw_out_of_window_lease {
        match find_historical_user_lease_at(
            ed,
            eff_tenant,
            &candidate_keys,
            ref_ms,
            ed_max_age_ms,
            rbac,
            scope,
        ) {
            HistoricalLeaseLookup::Hit(mut hist) => {
                attach_profile(&mut hist);
                return (Some(hist), None, false);
            }
            HistoricalLeaseLookup::FallbackRequired => {
                historical_fallback_required = true;
            }
            HistoricalLeaseLookup::NotFound => {}
        }
    }

    if !saw_denied {
        saw_denied = candidate_keys
            .iter()
            .any(|key| ed.lookup_user_latest(eff_tenant, key, None).is_some());
    }

    // Gate org-wide directory profiles (`email`, `department`, `title`, `display_name`, SID->user)
    // so restricted source-scoped callers CANNOT enumerate or attach directory records without
    // having observed the user in an allowed source!
    let dir_only = if !allow_unverified_dir_profile {
        None
    } else if let Some(ref s) = sid_res {
        Some(super::pipes::ResolvedIdentity {
            ip: None,
            hostname: None,
            user: Some(s.username.clone()),
            fqdn: None,
            source: Some("entity_directory".to_string()),
            observed_at: None,
            confidence: "high".to_string(),
            display_name: s
                .display_name
                .clone()
                .or_else(|| profile.as_ref().and_then(|p| p.display_name.clone())),
            department: s
                .department
                .clone()
                .or_else(|| profile.as_ref().and_then(|p| p.department.clone())),
            email: s
                .email
                .clone()
                .or_else(|| profile.as_ref().and_then(|p| p.email.clone())),
            title: s
                .title
                .clone()
                .or_else(|| profile.as_ref().and_then(|p| p.title.clone())),
            ..super::pipes::ResolvedIdentity::default()
        })
    } else {
        profile.map(|p| super::pipes::ResolvedIdentity {
            ip: None,
            hostname: None,
            user: Some(p.username),
            fqdn: None,
            source: Some("user_registry".to_string()),
            observed_at: None,
            confidence: "high".to_string(),
            display_name: p.display_name,
            department: p.department,
            email: p.email,
            title: p.title,
            ..super::pipes::ResolvedIdentity::default()
        })
    };

    if saw_denied || pre_coverage || historical_fallback_required {
        (None, dir_only, true)
    } else if saw_out_of_window_lease {
        // User has a lease in the directory, but NOT active within `[valid_from, valid_to + max_age]`
        // for `ref_ms` (and `ref_ms` is inside snapshot coverage): do not attach a stale/future lease!
        (None, None, false)
    } else if dir_only.is_some() {
        (dir_only, None, false)
    } else {
        (None, None, ed.is_empty())
    }
}

/// Emit bounded ASOF timeline anchors `(ts_ms, quality = 3, ResolvedIdentity)` for one
/// non-overlapping priority-resolved era `[era_start, era_end]`.
fn push_era_timeline_anchors(
    entries: &mut Vec<(i64, u8, super::pipes::ResolvedIdentity)>,
    era_start: i64,
    era_end: i64,
    bounded_active: bool,
    min_event_ts_ms: i64,
    max_event_ts_ms: i64,
    ed_max_age_ms: i64,
    id: super::pipes::ResolvedIdentity,
) {
    const MAX_ANCHORS_PER_ERA: usize = 64;

    if era_end < min_event_ts_ms || era_start > max_event_ts_ms {
        return;
    }

    let anchor_end = if bounded_active {
        era_end.min(max_event_ts_ms)
    } else if ed_max_age_ms > 0 && ed_max_age_ms < i64::MAX {
        era_end.saturating_sub(ed_max_age_ms).min(max_event_ts_ms)
    } else {
        era_start.min(max_event_ts_ms)
    };

    let anchor_start = if bounded_active {
        era_start.max(min_event_ts_ms)
    } else {
        era_start.max(min_event_ts_ms.min(anchor_end))
    };

    entries.push((anchor_start, 3, id.clone()));

    if anchor_end > anchor_start {
        if ed_max_age_ms > 0 && ed_max_age_ms < i64::MAX {
            let span = anchor_end.saturating_sub(anchor_start);
            let min_step = (span / (MAX_ANCHORS_PER_ERA as i64 - 1)).max(1);
            let step = ed_max_age_ms.max(min_step);
            let mut ts = anchor_start.saturating_add(step);
            while ts < anchor_end {
                entries.push((ts, 3, id.clone()));
                ts = ts.saturating_add(step);
            }
        }
        entries.push((anchor_end, 3, id));
    }
}

fn push_timeless_timeline_anchors(
    entries: &mut Vec<(i64, u8, super::pipes::ResolvedIdentity)>,
    min_event_ts_ms: i64,
    max_event_ts_ms: i64,
    ed_max_age_ms: i64,
    id: super::pipes::ResolvedIdentity,
) {
    push_era_timeline_anchors(
        entries,
        min_event_ts_ms,
        max_event_ts_ms,
        true,
        min_event_ts_ms,
        max_event_ts_ms,
        ed_max_age_ms,
        id,
    );
}

fn authorized_segment_sources(
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if !meta.source_type_counts.is_empty() {
        for (&stid, &count) in &meta.source_type_counts {
            if !rbac.allows(stid) || count == 0 {
                continue;
            }
            let Some(name) = meta.source_type_names.get(&stid) else {
                continue;
            };
            let trimmed = name.trim();
            if trimmed.is_empty()
                || super::adapter::scope_denies_source_name_for_class(scope, trimmed, meta.class_uid)
            {
                continue;
            }
            out.push((trimmed.to_string(), count));
        }
    } else if meta.row_count > 0
        && meta.source_type_ids.len() == 1
        && meta.source_type_names.len() == 1
    {
        // Legacy single-source segment headers written before `source_type_counts` existed.
        if let Some((&stid, name)) = meta.source_type_names.iter().next() {
            let trimmed = name.trim();
            if meta.source_type_ids[0] == stid
                && !trimmed.is_empty()
                && rbac.allows(stid)
                && !super::adapter::scope_denies_source_name_for_class(
                    scope,
                    trimmed,
                    meta.class_uid,
                )
            {
                out.push((trimmed.to_string(), meta.row_count));
            }
        }
    }
    out
}

fn cold_ref_allows_tenant(cref: &ColdSegmentRef, tenant: Option<&str>) -> bool {
    match tenant {
        None => true,
        Some(req) => {
            (cref.tenant_ids.is_empty() && req.eq_ignore_ascii_case("default"))
                || cref.tenant_ids.iter().any(|t| t.eq_ignore_ascii_case(req))
        }
    }
}

/// Fail-closed check used by metadata-only paths (hot `source_event_bounds`, `ColdSegmentRef`,
/// and `CatalogSegmentRecord`) that cannot open segments for row-level `class_uid == 2004`
/// filtering: returns `true` whenever a `2004` segment could plausibly carry internal signals
/// or unattributed source IDs.
fn may_contain_signal_2004(
    class_uid: u32,
    source_type_ids: &[u16],
    source_type_names: &BTreeMap<u16, String>,
) -> bool {
    if class_uid != OCSF_CLASS_DETECTION_FINDING {
        return false;
    }
    source_type_ids.is_empty()
        || source_type_ids.contains(&0)
        || source_type_names.is_empty()
        || source_type_ids.iter().any(|id| !source_type_names.contains_key(id))
        || source_type_names.values().any(|n| {
            let lc = n.trim().to_ascii_lowercase();
            lc.is_empty() || is_detection_finding_source_name(&lc)
        })
}

fn authorized_cold_segment_sources(
    cref: &ColdSegmentRef,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> Vec<(String, u64)> {
    // Metadata-only cold refs cannot perform row-level finding-origin filtering for restricted
    // callers, so fail closed on class_uid == 2004 when source-restricted or when signals are
    // denied and the cold ref could carry internal detection findings.
    if cref.class_uid == OCSF_CLASS_DETECTION_FINDING
        && (scope.is_restricted()
            || (scope.signals_denied()
                && may_contain_signal_2004(
                    cref.class_uid,
                    &cref.source_type_ids,
                    &cref.source_type_names,
                )))
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    if !cref.source_type_counts.is_empty() {
        for (&stid, &count) in &cref.source_type_counts {
            if !rbac.allows(stid) || count == 0 {
                continue;
            }
            let Some(name) = cref.source_type_names.get(&stid) else {
                continue;
            };
            let trimmed = name.trim();
            if trimmed.is_empty()
                || super::adapter::scope_denies_source_name_for_class(scope, trimmed, cref.class_uid)
            {
                continue;
            }
            out.push((trimmed.to_string(), count));
        }
    } else if cref.row_count > 0
        && cref.source_type_ids.len() == 1
        && cref.source_type_names.len() == 1
    {
        // Legacy single-source cold manifests written before `source_type_counts` was added.
        // Require `source_type_ids.len() == 1 && source_type_ids[0] == stid` so a multi-source
        // manifest with partial names can never attribute denied rows to an allowed source.
        if let Some((&stid, name)) = cref.source_type_names.iter().next() {
            let trimmed = name.trim();
            if cref.source_type_ids[0] == stid
                && !trimmed.is_empty()
                && rbac.allows(stid)
                && !super::adapter::scope_denies_source_name_for_class(
                    scope,
                    trimmed,
                    cref.class_uid,
                )
            {
                out.push((trimmed.to_string(), cref.row_count));
            }
        }
    }
    out
}

fn catalog_record_has_authorized_source(
    rec: &CatalogSegmentRecord,
    seg_rbac: &RbacScope,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> bool {
    if !rec.is_active() || rec.row_count == 0 {
        return false;
    }
    if !rec.allows_rbac(seg_rbac) || !rec.allows_rbac(rbac) {
        return false;
    }
    if rec.class_uid == OCSF_CLASS_DETECTION_FINDING
        && (scope.is_restricted()
            || (scope.signals_denied()
                && may_contain_signal_2004(
                    rec.class_uid,
                    &rec.source_type_ids,
                    &rec.source_type_names,
                )))
    {
        return false;
    }
    rec.source_type_names.iter().any(|(&stid, name)| {
        let trimmed = name.trim();
        !trimmed.is_empty()
            && rbac.allows(stid)
            && !super::adapter::scope_denies_source_name_for_class(scope, trimmed, rec.class_uid)
    })
}

/// Distribute one segment's per-source event counts across the 14 prior half-open 24h
/// buckets `[now - (offset+1)*day, now - offset*day)` (`offset = 1..=14`) using exact
/// half-open boundary semantics (zero boundary double-counting) and largest-remainder
/// (Hamilton) integer apportionment (so small counts like `count = 1` straddling multiple
/// days neither vanish to 0 nor double to 2).
fn distribute_segment_counts_across_baseline_days(
    seg_min: i64,
    seg_max: i64,
    now_ms: i64,
    day_ms: i64,
    entries: &[(String, u64)],
    prior_daily: &mut BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]>,
) {
    if entries.is_empty() || day_ms <= 0 {
        return;
    }

    // Point segment (`seg_min == seg_max`): belongs to at most one half-open bucket `[win_start, win_end)`.
    if seg_max <= seg_min {
        for offset in 1..=BASELINE_WINDOW_DAYS {
            let win_end = (now_ms as i128) - (offset as i128) * (day_ms as i128);
            let win_start = win_end - (day_ms as i128);
            let pt = seg_min as i128;
            if pt >= win_start && pt < win_end {
                let idx = BASELINE_WINDOW_DAYS - offset;
                for (src, count) in entries {
                    if *count > 0 {
                        let buckets = prior_daily
                            .entry(src.clone())
                            .or_insert([0u64; BASELINE_WINDOW_DAYS]);
                        buckets[idx] = buckets[idx].saturating_add(*count);
                    }
                }
                break;
            }
        }
        return;
    }

    let seg_min_128 = seg_min as i128;
    let seg_max_128 = seg_max as i128;
    let seg_span = (seg_max_128 - seg_min_128) as f64;
    let mut weights = [0.0f64; BASELINE_WINDOW_DAYS];
    let mut total_w = 0.0f64;
    for offset in 1..=BASELINE_WINDOW_DAYS {
        let win_end = (now_ms as i128) - (offset as i128) * (day_ms as i128);
        let win_start = win_end - (day_ms as i128);
        let ov = (seg_max_128.min(win_end) - seg_min_128.max(win_start)).max(0) as f64;
        if ov > 0.0 {
            let w = (ov / seg_span).clamp(0.0, 1.0);
            let idx = BASELINE_WINDOW_DAYS - offset;
            weights[idx] = w;
            total_w += w;
        }
    }
    if total_w <= 0.0 {
        return;
    }

    for (src, count) in entries {
        if *count == 0 {
            continue;
        }
        let window_total = ((*count as f64) * total_w)
            .round()
            .clamp(0.0, *count as f64) as u64;
        if window_total == 0 {
            continue;
        }
        let mut floors = [0u64; BASELINE_WINDOW_DAYS];
        let mut rems: Vec<(usize, f64)> = Vec::new();
        let mut floor_sum: u64 = 0;
        for (idx, &w) in weights.iter().enumerate() {
            if w <= 0.0 {
                continue;
            }
            let exact = (window_total as f64) * (w / total_w);
            let fl = exact.floor() as u64;
            floors[idx] = fl;
            floor_sum = floor_sum.saturating_add(fl);
            rems.push((idx, exact - (fl as f64)));
        }
        let leftover = window_total.saturating_sub(floor_sum) as usize;
        if leftover > 0 {
            // Largest remainder first; deterministic tie-break toward newest bucket (`idx` desc).
            rems.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
            for &(idx, _) in rems.iter().take(leftover) {
                floors[idx] = floors[idx].saturating_add(1);
            }
        }
        let buckets = prior_daily
            .entry(src.clone())
            .or_insert([0u64; BASELINE_WINDOW_DAYS]);
        for (idx, add) in floors.into_iter().enumerate() {
            if add > 0 {
                buckets[idx] = buckets[idx].saturating_add(add);
            }
        }
    }
}

fn overlap_ratio(seg_min: i64, seg_max: i64, win_start: i64, win_end: i64) -> f64 {
    if seg_max < win_start || seg_min > win_end {
        return 0.0;
    }
    if seg_min >= win_start && seg_max <= win_end {
        return 1.0;
    }
    let span = (seg_max - seg_min).max(1) as f64;
    let ov = (seg_max.min(win_end) - seg_min.max(win_start)).max(0) as f64;
    (ov / span).clamp(0.0, 1.0)
}

fn scale_u64(count: u64, ratio: f64) -> u64 {
    if ratio <= 0.0 || count == 0 {
        return 0;
    }
    if ratio >= 1.0 {
        return count;
    }
    ((count as f64) * ratio).round().clamp(0.0, count as f64) as u64
}

fn min_opt(cur: Option<i64>, v: i64) -> Option<i64> {
    Some(match cur {
        Some(prev) => prev.min(v),
        None => v,
    })
}

fn max_opt(cur: Option<i64>, v: i64) -> Option<i64> {
    Some(match cur {
        Some(prev) => prev.max(v),
        None => v,
    })
}

fn pct(num: u64, denom: u64) -> f64 {
    if denom == 0 {
        0.0
    } else {
        ((num as f64 / denom as f64) * 100.0).clamp(0.0, 100.0)
    }
}

fn format_ms_iso(ms: i64) -> Option<String> {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Secs, true))
}

fn row_str(row: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    match row.get(key) {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Some(Value::Array(arr)) => arr.iter().find_map(|v| match v {
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        }),
        _ => None,
    }
}

fn row_source_type(row: &BTreeMap<String, Value>) -> Option<String> {
    row_str(row, "source_type").map(|s| s.to_ascii_lowercase())
}

fn first_non_empty(row: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| row_str(row, k))
}

fn row_i64(row: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    match row.get(key) {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn row_u64(row: &BTreeMap<String, Value>, key: &str) -> Option<u64> {
    match row.get(key) {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok())),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn row_f64(row: &BTreeMap<String, Value>, key: &str) -> Option<f64> {
    match row.get(key) {
        Some(Value::Number(n)) => n.as_f64().filter(|v| v.is_finite()),
        Some(Value::String(s)) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

fn parse_unmapped_tail_json(row: &BTreeMap<String, Value>) -> Option<Value> {
    match row.get("unmapped_tail") {
        Some(Value::String(s)) if !s.trim().is_empty() => serde_json::from_str(s).ok(),
        Some(v @ Value::Object(_)) => Some(v.clone()),
        _ => None,
    }
}

fn is_public_ip(raw: &str) -> bool {
    let Ok(ip) = raw.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast(),
    }
}

const FLAT_DIRECT_OCSF_COL: &str = "unmapped._nano_direct_ocsf";

fn row_is_direct_ocsf(row: &BTreeMap<String, Value>) -> bool {
    debug_assert_eq!(
        FLAT_DIRECT_OCSF_COL,
        format!(
            "unmapped.{}",
            nano_spool::types::INTERNAL_DIRECT_OCSF_UNMAPPED_KEY
        )
    );
    if row.get(FLAT_DIRECT_OCSF_COL).is_some_and(|v| {
        v.as_bool() == Some(true)
            || v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("true"))
    }) {
        return true;
    }
    row.get("unmapped")
        .and_then(Value::as_object)
        .and_then(|obj| obj.get(nano_spool::types::INTERNAL_DIRECT_OCSF_UNMAPPED_KEY))
        .and_then(Value::as_bool)
        == Some(true)
}

fn row_has_vrl_error_marker(row: &BTreeMap<String, Value>) -> bool {
    if row_str(row, "unmapped._vrl_error").is_some() {
        return true;
    }
    row.get("unmapped")
        .and_then(Value::as_object)
        .is_some_and(|obj| obj.contains_key("_vrl_error"))
}

fn row_has_parse_error_marker(row: &BTreeMap<String, Value>) -> bool {
    if row_str(row, "unmapped._fingerprint").is_some() || row_has_vrl_error_marker(row) {
        return true;
    }
    row.get("unmapped")
        .and_then(Value::as_object)
        .is_some_and(|obj| obj.contains_key("_fingerprint"))
}

fn row_has_unmapped_payload(row: &BTreeMap<String, Value>) -> bool {
    match row.get("unmapped") {
        Some(Value::Object(obj)) => obj.keys().any(|k| !k.starts_with("_nano_")),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed == "{}" {
                return false;
            }
            serde_json::from_str::<Value>(trimmed)
                .ok()
                .and_then(|v| {
                    v.as_object()
                        .map(|obj| obj.keys().any(|k| !k.starts_with("_nano_")))
                })
                .unwrap_or(true)
        }
        _ => false,
    }
}

fn row_has_ioc_enrichment(row: &BTreeMap<String, Value>) -> bool {
    if row_str(row, "enrichments.ioc_threat_type").is_some() {
        return true;
    }
    if let Some(name) = row_str(row, "enrichments.name") {
        let lc = name.to_ascii_lowercase();
        if lc.contains("ioc") || lc.contains("threat") || lc.contains("tor") {
            return true;
        }
    }
    if let Some(Value::Array(arr)) = row.get("enrichments") {
        for item in arr {
            if let Some(obj) = item.as_object() {
                let name = obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let provider = obj
                    .get("provider")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if name.contains("ioc")
                    || name.contains("threat")
                    || provider.contains("threatfox")
                    || provider.contains("tor")
                    || obj.get("ioc_threat_type").and_then(Value::as_str).is_some()
                {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_enrichment_providers(row: &BTreeMap<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(p) = row_str(row, "enrichments.provider") {
        out.push(p.to_ascii_lowercase());
    }
    if let Some(Value::Array(arr)) = row.get("enrichments") {
        for item in arr {
            if let Some(p) = item.get("provider").and_then(Value::as_str) {
                let lc = p.trim().to_ascii_lowercase();
                if !lc.is_empty() && !out.contains(&lc) {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn row_matches_service(row: &BTreeMap<String, Value>, target_lc: &str) -> bool {
    for key in [
        "service.name",
        "app_name",
        "metadata.product.name",
        "metadata.product.vendor_name",
        "source_type",
        "device.hostname",
        "http_request.url.hostname",
        "unmapped.service_name",
        "unmapped.service",
    ] {
        if let Some(val) = row_str(row, key) {
            if val.eq_ignore_ascii_case(target_lc) {
                return true;
            }
        }
    }
    if let Some(tail) = parse_unmapped_tail_json(row) {
        for key in ["service_name", "service"] {
            if tail
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(target_lc))
            {
                return true;
            }
        }
    }
    false
}

fn row_is_error_event(row: &BTreeMap<String, Value>) -> bool {
    if row_u64(row, "status_id") == Some(2) {
        return true;
    }
    if row_u64(row, "http_response.code").is_some_and(|code| code >= 500) {
        return true;
    }
    if row_u64(row, "severity_id").is_some_and(|sev| sev >= 4) {
        return true;
    }
    if row_str(row, "unmapped.status_code")
        .is_some_and(|s| s.eq_ignore_ascii_case("error"))
    {
        return true;
    }
    false
}

fn row_duration_ms(row: &BTreeMap<String, Value>) -> Option<f64> {
    row_f64(row, "duration")
        .or_else(|| row_f64(row, "unmapped.duration_ms"))
        .or_else(|| {
            parse_unmapped_tail_json(row).and_then(|tail| {
                tail.get("duration_ms")
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite())
            })
        })
}

fn hunting_field_projection_columns() -> Vec<&'static str> {
    vec![
        "event_time_ms",
        "source_type",
        "class_uid",
        "actor.user.name",
        "user.name",
        "src_endpoint.ip",
        "dst_endpoint.ip",
        "device.hostname",
        "src_endpoint.hostname",
        "process.name",
        "process.cmd_line",
        "file.path",
        "http_request.url.url_string",
        "url.url_string",
        "query.hostname",
        "status",
        "status_id",
        "cloud.account.uid",
    ]
}

fn row_has_hunting_concept(row: &BTreeMap<String, Value>, concept: &str) -> bool {
    match concept {
        "user" => row_str(row, "actor.user.name").is_some() || row_str(row, "user.name").is_some(),
        "src_ip" => row_str(row, "src_endpoint.ip").is_some(),
        "dest_ip" => row_str(row, "dst_endpoint.ip").is_some(),
        "src_host" => {
            row_str(row, "device.hostname").is_some()
                || row_str(row, "src_endpoint.hostname").is_some()
        }
        "process_name" => row_str(row, "process.name").is_some(),
        "command_line" => row_str(row, "process.cmd_line").is_some(),
        "file_path" => row_str(row, "file.path").is_some(),
        "url" => {
            row_str(row, "http_request.url.url_string").is_some()
                || row_str(row, "url.url_string").is_some()
        }
        "query" => row_str(row, "query.hostname").is_some(),
        "auth_result" => {
            row_str(row, "status").is_some() || row_u64(row, "status_id").unwrap_or(0) > 0
        }
        _ => false,
    }
}

fn build_sparklines_from_hourly(
    hourly: &[nanosiem_core::log_sources::health_series::HourlyCount],
    observed_at: DateTime<Utc>,
) -> HashMap<String, Vec<u64>> {
    let current_hour = hour_floor(observed_at);
    let first_hour = current_hour - Duration::hours(RECON_SPARKLINE_HOURS - 1);
    let mut out: HashMap<String, Vec<u64>> = HashMap::new();
    for h in hourly {
        let offset = (h.hour - first_hour).num_hours();
        if (0..RECON_SPARKLINE_HOURS).contains(&offset) {
            let series = out
                .entry(h.route_key.to_ascii_lowercase())
                .or_insert_with(|| vec![0u64; RECON_SPARKLINE_HOURS as usize]);
            series[offset as usize] = series[offset as usize]
                .saturating_add(u64::try_from(h.events.max(0)).unwrap_or(0));
        }
    }
    out
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// f237: PostgreSQL `user_registry` belongs to the default tenant only.
    #[test]
    fn f237_user_registry_fallback_is_for_the_default_tenant_only() {
        assert!(!pg_user_registry_fallback_allowed_for_tenant("tenant_b", None));
        assert_eq!(
            pg_user_registry_fallback_allowed_for_tenant("default", None),
            allow_pg_user_registry_fallback(None)
        );
    }

    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use serde_json::json;
    use uuid::Uuid;

    struct TempNanoStore {
        dir: std::path::PathBuf,
        nano: Arc<NanoOcsfBackend>,
    }

    impl Drop for TempNanoStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn make_record(
        ts_ms: i64,
        class_uid: u32,
        source_type: &str,
        payload: Value,
        rand: u64,
    ) -> OcsfRecord {
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(ts_ms, class_uid, 1, rand),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 5,
            class_uid,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(source_type),
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn seed_store(tag: &str, segs: Vec<(&str, Vec<OcsfRecord>)>) -> TempNanoStore {
        let dir = std::env::temp_dir().join(format!("nano_stragglers_{tag}_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (seg_id, recs) in segs {
            let mut by_class: BTreeMap<u32, Vec<OcsfRecord>> = BTreeMap::new();
            for rec in recs {
                by_class.entry(rec.class_uid).or_default().push(rec);
            }
            let multi = by_class.len() > 1;
            for (class_uid, class_recs) in by_class {
                let eff_id = if multi {
                    format!("{seg_id}_{class_uid}")
                } else {
                    seg_id.to_string()
                };
                let file_name = format!("{eff_id}.seg");
                let (meta, _) = write_segment_atomic_with_sidecar(
                    &dir.join(&file_name),
                    class_recs,
                    WriterConfig {
                        segment_id: eff_id,
                        ..Default::default()
                    },
                )
                .unwrap();
                coord
                    .commit_segment(
                        ManifestSegmentEntry::from_meta(&meta, file_name, "l0"),
                        None,
                    )
                    .unwrap();
            }
        }
        let nano = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        TempNanoStore { dir, nano }
    }

    #[tokio::test]
    async fn siem_health_and_enrichment_stats_compute_real_metrics_with_rbac() {
        let now = Utc::now();
        let t1 = (now - Duration::minutes(10)).timestamp_millis();
        let t2 = (now - Duration::minutes(5)).timestamp_millis();

        let store = seed_store(
            "health",
            vec![(
                "s1",
                vec![
                    make_record(
                        t1,
                        4002,
                        "nginx",
                        json!({
                            "class_uid": 4002,
                            "message": "GET /api/login 200",
                            "src_endpoint": {
                                "ip": "8.8.8.8",
                                "hostname": "edge-01",
                                "location": { "country": "US" },
                                "autonomous_system": { "number": 15169 }
                            },
                            "actor": { "user": { "name": "alice", "email_addr": "alice@corp.local" } },
                            "enrichments": [{ "name": "ioc_match", "provider": "threatfox", "ioc_threat_type": "c2" }]
                        }),
                        1,
                    ),
                    make_record(
                        t2,
                        3002,
                        "hr_secret",
                        json!({
                            "class_uid": 3002,
                            "message": "secret login",
                            "src_endpoint": { "ip": "1.1.1.1" },
                            "user": { "name": "ceo" }
                        }),
                        2,
                    ),
                ],
            )],
        );

        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());
        let snap = store
            .nano
            .siem_health_nano_snapshot(&restricted, now)
            .await
            .unwrap();

        assert_eq!(snap.overview.events_last_24h, 1);
        assert_eq!(snap.field_coverage.len(), 1);
        assert_eq!(snap.field_coverage[0].source_type, "nginx");
        assert!((snap.field_coverage[0].src_ip_filled_pct - 100.0).abs() < 0.01);
        assert!((snap.geoip_fill_pct - 100.0).abs() < 0.01);
        assert!((snap.asn_fill_pct - 100.0).abs() < 0.01);
        assert!((snap.ioc_hit_pct - 100.0).abs() < 0.01);
        assert!(!snap.disk.volumes.is_empty());

        let enrich = store
            .nano
            .enrichment_hit_stats(&restricted, now)
            .await
            .unwrap();
        assert_eq!(enrich.unique_enriched_ips, 1);
        assert_eq!(enrich.geoip_hits, 1);
        assert_eq!(enrich.asn_hits, 1);
        assert_eq!(enrich.ioc_hits, 1);
        assert_eq!(enrich.per_provider_hits.get("ipinfo_lite"), Some(&1));
        assert_eq!(enrich.per_provider_hits.get("threatfox"), Some(&1));

        let mkt = store
            .nano
            .marketplace_coverage_counts(&restricted, now)
            .await
            .unwrap();
        assert_eq!(mkt.ip_total, 1);
        assert_eq!(mkt.ip_enriched, 1);
        assert_eq!(mkt.asn_total, 1);
        assert_eq!(mkt.asn_enriched, 1);
        assert_eq!(mkt.user_total, 1);
        assert_eq!(mkt.user_enriched, 1);
    }

    #[tokio::test]
    async fn slo_evaluation_computes_availability_latency_partial_and_no_data() {
        let now = Utc::now();
        let mut recs = Vec::new();
        for step in 0..=6 {
            let ts = (now - Duration::hours(24 - step * 4)).timestamp_millis();
            let is_err = step == 6;
            recs.push(make_record(
                ts,
                4002,
                "checkout-api",
                json!({
                    "class_uid": 4002,
                    "service": { "name": "checkout-api" },
                    "status_id": if is_err { 2 } else { 1 },
                    "http_response": { "code": if is_err { 503 } else { 200 } },
                    "duration": if is_err { 850.0 } else { 120.0 }
                }),
                (step + 1) as u64,
            ));
        }

        let store = seed_store("slo", vec![("slo_seg", recs)]);
        let scope = ScopeSet::unrestricted();

        let avail = store
            .nano
            .evaluate_slo_nano("checkout-api", SloSliKind::Availability, None, 1, &scope, now)
            .await
            .unwrap();
        assert!(!avail.no_data);
        assert!(avail.complete);
        assert_eq!(avail.total, 7);
        assert_eq!(avail.good, 6);
        assert!((avail.current - (6.0 / 7.0)).abs() < 1e-6);

        let lat = store
            .nano
            .evaluate_slo_nano("checkout-api", SloSliKind::Latency, Some(250.0), 1, &scope, now)
            .await
            .unwrap();
        assert!(!lat.no_data);
        assert!(lat.complete);
        assert_eq!(lat.good, 6);

        let partial = store
            .nano
            .evaluate_slo_nano("checkout-api", SloSliKind::Availability, None, 7, &scope, now)
            .await
            .unwrap();
        assert!(!partial.no_data);
        assert!(!partial.complete);

        let missing = store
            .nano
            .evaluate_slo_nano("ghost-svc", SloSliKind::Availability, None, 1, &scope, now)
            .await
            .unwrap();
        assert!(missing.no_data);
        assert!(missing.complete);
    }

    #[tokio::test]
    async fn identity_resolve_and_directory_enforce_temporal_and_rbac_bounds() {
        let now = Utc::now();
        let t_old = (now - Duration::hours(2)).timestamp_millis();
        let t_new = (now - Duration::minutes(15)).timestamp_millis();
        let t_secret = (now - Duration::minutes(5)).timestamp_millis();

        let store = seed_store(
            "identity",
            vec![(
                "id_seg",
                vec![
                    make_record(
                        t_old,
                        3002,
                        "okta",
                        json!({
                            "class_uid": 3002,
                            "src_endpoint": { "ip": "10.0.0.42", "hostname": "ws-old" },
                            "user": { "name": "jdoe", "email_addr": "jdoe@acme.io", "full_name": "Jane Doe" }
                        }),
                        1,
                    ),
                    make_record(
                        t_new,
                        1007,
                        "windows_sysmon",
                        json!({
                            "class_uid": 1007,
                            "src_endpoint": { "ip": "10.0.0.42", "hostname": "ws-new" },
                            "actor": { "user": { "name": "asmith", "email_addr": "asmith@acme.io" } }
                        }),
                        2,
                    ),
                    make_record(
                        t_secret,
                        3002,
                        "hr_secret",
                        json!({
                            "class_uid": 3002,
                            "src_endpoint": { "ip": "10.0.0.42", "hostname": "ws-secret" },
                            "user": { "name": "secret_exec", "email_addr": "exec@acme.io" }
                        }),
                        3,
                    ),
                ],
            )],
        );

        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());

        let resolved = store
            .nano
            .resolve_identity_ip("10.0.0.42", now, &restricted)
            .await
            .unwrap()
            .expect("should resolve allowed observation");
        assert_eq!(resolved.hostname.as_deref(), Some("ws-new"));
        assert_eq!(resolved.user.as_deref(), Some("asmith"));
        assert_eq!(resolved.source.as_deref(), Some("windows_sysmon"));

        let earlier = store
            .nano
            .resolve_identity_ip("10.0.0.42", now - Duration::hours(1), &restricted)
            .await
            .unwrap()
            .expect("should resolve earlier observation");
        assert_eq!(earlier.hostname.as_deref(), Some("ws-old"));
        assert_eq!(earlier.user.as_deref(), Some("jdoe"));

        let list = store
            .nano
            .list_identity_users(
                &ListUsersParams {
                    provider_id: None,
                    search: None,
                    account_status: None,
                    page: 1,
                    page_size: 50,
                },
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(list.total, 2);
        assert!(list.users.iter().all(|u| u.provider_id != "hr_secret"));

        let found = store
            .nano
            .lookup_identity_user("jdoe@acme.io", &restricted)
            .await
            .unwrap()
            .expect("lookup by email");
        assert_eq!(found.username.as_deref(), Some("jdoe"));
        assert!(store
            .nano
            .lookup_identity_user("secret_exec", &restricted)
            .await
            .unwrap()
            .is_none());

        let by_id = store
            .nano
            .get_identity_user(&found.id, &restricted)
            .await
            .unwrap();
        assert!(by_id.is_some());

        let counts = store.nano.identity_user_counts(&restricted).await.unwrap();
        assert_eq!(counts.total_users, 2);
        assert_eq!(counts.active_users, 2);
    }

    #[tokio::test]
    async fn hunt_inventory_recon_and_backtest_work_without_clickhouse() {
        let now = Utc::now();
        let t1 = (now - Duration::minutes(20)).timestamp_millis();
        let t2 = (now - Duration::minutes(10)).timestamp_millis();

        let store = seed_store(
            "hunts",
            vec![
                (
                    "ev_seg",
                    vec![
                        make_record(
                            t1,
                            1007,
                            "windows_sysmon",
                            json!({
                                "class_uid": 1007,
                                "device": { "hostname": "wkstn-01" },
                                "actor": { "user": { "name": "bob" } },
                                "process": { "name": "powershell.exe", "cmd_line": "powershell -enc AAA" },
                                "src_endpoint": { "ip": "10.1.2.3" }
                            }),
                            10,
                        ),
                        make_record(
                            t2,
                            1007,
                            "hr_secret",
                            json!({
                                "class_uid": 1007,
                                "device": { "hostname": "payroll-01" },
                                "actor": { "user": { "name": "hr_admin" } },
                                "process": { "name": "payroll.exe" }
                            }),
                            11,
                        ),
                    ],
                ),
                (
                    "find_seg",
                    vec![
                        make_record(
                            t2,
                            2004,
                            "detection_finding",
                            json!({
                                "class_uid": 2004,
                                "finding_info": { "title": "Encoded PowerShell" },
                                "unmapped": {
                                    "origin_source_types": ["windows_sysmon"],
                                    "origin_source_types_csv": "windows_sysmon"
                                }
                            }),
                            12,
                        ),
                        make_record(
                            t2,
                            2004,
                            "detection_finding",
                            json!({
                                "class_uid": 2004,
                                "finding_info": { "title": "Secret HR Alert" },
                                "unmapped": {
                                    "origin_source_types": ["hr_secret"],
                                    "origin_source_types_csv": "hr_secret"
                                }
                            }),
                            13,
                        ),
                        make_record(
                            t2,
                            2004,
                            "detection_finding",
                            json!({
                                "class_uid": 2004,
                                "finding_info": { "title": "Unattributed Finding" }
                            }),
                            14,
                        ),
                    ],
                ),
            ],
        );

        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());

        let inv = store
            .nano
            .hunt_source_inventory_snapshot(now - Duration::hours(24), now, 60, &restricted)
            .await
            .unwrap();
        assert!(!inv.event_sources.is_empty());
        // P2-8: Restricted caller sees ONLY the 1 allowed-origin 2004 finding (NOT hr_secret or unattributed!)
        assert_eq!(inv.signal_sources.len(), 1);
        assert_eq!(inv.signal_sources[0].events, 1);
        assert!(inv.event_sources.iter().any(|s| s.source_type == "windows_sysmon"));
        assert!(inv.event_sources.iter().all(|s| s.source_type != "hr_secret"));

        // P0-9 / P2-8: Caller without `detections:view` sees ZERO signal_sources!
        let no_signals = restricted.clone().with_signals_denied(true);
        let inv_no_sig = store
            .nano
            .hunt_source_inventory_snapshot(now - Duration::hours(24), now, 60, &no_signals)
            .await
            .unwrap();
        assert!(inv_no_sig.signal_sources.is_empty());

        let census_snap = store
            .nano
            .recon_census_snapshot(now, true, &restricted)
            .await
            .unwrap();
        assert_eq!(census_snap.events_24h.get("windows_sysmon"), Some(&1));
        assert!(!census_snap.events_24h.contains_key("hr_secret"));
        // P2-8: recon_census MUST exclude OCSF 2004 findings from log totals & deep facts!
        assert!(!census_snap.events_24h.contains_key("detection_finding"));
        assert!(!census_snap.stats_7d.contains_key("detection_finding"));
        let deep = census_snap.deep.as_ref().unwrap();
        assert!(!deep.contains_key("detection_finding"));
        let sysmon_deep = deep.get("windows_sysmon").unwrap();
        assert_eq!(sysmon_deep.hosts_24h, 1);
        assert_eq!(sysmon_deep.accounts_24h, 1);

        let fp = store
            .nano
            .recon_fingerprint_snapshot(
                vec![("windows_sysmon".to_string(), 1)],
                now,
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(fp.distinct_users, 1);
        assert_eq!(fp.distinct_hosts, 1);

        let win = TimeRangeInput {
            start: now - Duration::hours(1),
            end: now,
        };
        let rows = store
            .nano
            .evaluate_backtest_window(r#"process.name="powershell.exe""#, &win, 100, &restricted)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[tokio::test]
    async fn nan_6042_slo_service_filter_pushdown_isolates_target_service() {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let mut recs = Vec::new();
        for i in 0..40i64 {
            recs.push(make_record(
                now_ms - i * 60_000,
                4002,
                "noisy_edge",
                json!({
                    "class_uid": 4002,
                    "service": { "name": "noisy-gateway" },
                    "http_response": { "code": 503 },
                    "status_id": 2
                }),
                100 + i as u64,
            ));
        }
        for i in 0..10i64 {
            // Space 10 events across the 24h window (~2.6h apart, <= 6h max gap) so coverage is complete!
            let ts = (now - Duration::hours(24) + Duration::minutes(i * 155)).timestamp_millis();
            recs.push(make_record(
                ts,
                4002,
                "payments_api",
                json!({
                    "class_uid": 4002,
                    "service": { "name": "checkout-svc" },
                    "http_response": { "code": if i == 0 { 500 } else { 200 } },
                    "status_id": if i == 0 { 2 } else { 1 }
                }),
                200 + i as u64,
            ));
        }
        let store = seed_store("slo_pushdown", vec![("seg_slo_pushdown", recs)]);
        let scope = ScopeSet::unrestricted();
        let slo = store
            .nano
            .evaluate_slo_nano(
                "checkout-svc",
                SloSliKind::Availability,
                None,
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(!slo.no_data);
        assert_eq!(slo.total, 10);
        assert_eq!(slo.good, 9);
        assert!(slo.complete);
        assert!((slo.current - 0.9).abs() < 1e-6);
    }

    #[tokio::test]
    async fn rc16_slo_evaluates_otel_store_spans_for_availability_latency_and_burn_rate() {
        use nano_spool::storage::otel_store::OtelSpanRecord;
        use nanosiem_core::observability::eval;
        use serde_json::Map;

        let now = Utc::now();
        // Seed an OCSF log with an error for the same service — OTel spans MUST win over OCSF logs.
        let store = seed_store(
            "slo_otel_spans",
            vec![(
                "seg_ocsf_noise",
                vec![make_record(
                    now.timestamp_millis() - 60_000,
                    4002,
                    "payments_log",
                    json!({
                        "class_uid": 4002,
                        "service": { "name": "billing-api" },
                        "http_response": { "code": 500 },
                        "status_id": 2
                    }),
                    1,
                )],
            )],
        );

        let otel = store.nano.otel_store();
        let mut spans = Vec::new();
        // Pre-window span (25h ago) proves the service was already onboarded before the 24h window.
        let pre_ms = (now - Duration::hours(25)).timestamp_millis();
        spans.push(OtelSpanRecord {
            tenant_id: "default".to_string(),
            trace_id: format!("{:032x}", 999),
            span_id: format!("{:016x}", 999),
            parent_span_id: String::new(),
            service_name: "billing-api".to_string(),
            span_name: "POST /charge".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: pre_ms * 1_000_000,
            end_time_ns: (pre_ms + 20) * 1_000_000,
            duration_ns: 20_000_000,
            status_code: "OK".to_string(),
            status_message: String::new(),
            http_method: Some("POST".to_string()),
            http_status_code: Some(200),
            http_route: Some("/charge".to_string()),
            host_name: Some("billing-pod-1".to_string()),
            peer_ip: None,
            attributes: Map::new(),
            resource_attributes: Map::new(),
            events: Vec::new(),
        });
        // Spread 20 spans across the 24h window (~75m apart) so coverage is complete.
        // 18 OK spans, 2 ERROR spans => 90% availability.
        // 15 fast spans (<= 200ms), 5 slow spans (> 200ms) => 75% latency attainment.
        for i in 0..20i64 {
            let ts_ms = (now - Duration::hours(24) + Duration::minutes(i * 75 + 10))
                .timestamp_millis();
            let is_err = i == 3 || i == 14;
            let dur_ms = if i < 5 { 350i64 } else { 45i64 };
            spans.push(OtelSpanRecord {
                tenant_id: "default".to_string(),
                trace_id: format!("{:032x}", i + 1),
                span_id: format!("{:016x}", i + 1),
                parent_span_id: String::new(),
                service_name: "billing-api".to_string(),
                span_name: "POST /charge".to_string(),
                span_kind: "SERVER".to_string(),
                start_time_ns: ts_ms * 1_000_000,
                end_time_ns: (ts_ms + dur_ms) * 1_000_000,
                duration_ns: (dur_ms as u64) * 1_000_000,
                status_code: if is_err { "ERROR" } else { "OK" }.to_string(),
                status_message: String::new(),
                http_method: Some("POST".to_string()),
                http_status_code: Some(if is_err { 500 } else { 200 }),
                http_route: Some("/charge".to_string()),
                host_name: Some("billing-pod-1".to_string()),
                peer_ip: None,
                attributes: Map::new(),
                resource_attributes: Map::new(),
                events: Vec::new(),
            });
        }
        // Add an error span in another tenant to verify fail-closed tenant isolation.
        spans.push(OtelSpanRecord {
            tenant_id: "tenant-other".to_string(),
            trace_id: "ffffffffffffffffffffffffffffffff".to_string(),
            span_id: "ffffffffffffffff".to_string(),
            parent_span_id: String::new(),
            service_name: "billing-api".to_string(),
            span_name: "POST /charge".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: (now - Duration::minutes(5)).timestamp_millis() * 1_000_000,
            end_time_ns: (now - Duration::minutes(5)).timestamp_millis() * 1_000_000 + 999_000_000,
            duration_ns: 999_000_000,
            status_code: "ERROR".to_string(),
            status_message: String::new(),
            http_method: Some("POST".to_string()),
            http_status_code: Some(500),
            http_route: Some("/charge".to_string()),
            host_name: None,
            peer_ip: None,
            attributes: Map::new(),
            resource_attributes: Map::new(),
            events: Vec::new(),
        });
        otel.append_spans(spans).unwrap();

        let scope = ScopeSet::unrestricted();
        let avail = store
            .nano
            .evaluate_slo_nano_for_tenant(
                Some("default"),
                "billing-api",
                SloSliKind::Availability,
                None,
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(!avail.no_data);
        assert!(avail.complete);
        assert_eq!(avail.total, 20);
        assert_eq!(avail.good, 18);
        assert!((avail.current - 0.90).abs() < 1e-6);

        // Verify error budget remaining and burn rate with a 0.95 target (5% error budget):
        // 10% actual error rate vs 5% budget => burn_rate = 2.0, budget_remaining_pct = -100.0.
        let eval_res = eval::slo_evaluation(0.95, avail.current, avail.no_data, !avail.complete);
        assert!((eval_res.burn_rate - 2.0).abs() < 1e-6);
        assert!((eval_res.budget_remaining_pct - (-100.0)).abs() < 1e-6);
        assert_eq!(eval_res.status, "breaching");

        let latency = store
            .nano
            .evaluate_slo_nano_for_tenant(
                Some("default"),
                "billing-api",
                SloSliKind::Latency,
                Some(200.0),
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(!latency.no_data);
        assert!(latency.complete);
        assert_eq!(latency.total, 20);
        assert_eq!(latency.good, 15);
        assert!((latency.current - 0.75).abs() < 1e-6);
    }

    #[tokio::test]
    async fn ws2_siem_health_nano_snapshot_computes_high_ext_sources_and_applies_100_event_floor() {
        let now = Utc::now();
        let ts = (now - Duration::minutes(15)).timestamp_millis();
        let mut recs = Vec::new();
        let mut seq = 1u64;

        // 120 clean intentional Base Event 0 operational logs (nano-platform-api).
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "nano-platform-api",
                json!({
                    "class_uid": 0,
                    "message": format!("worker heartbeat #{i}"),
                    "metadata": { "event_code": "application_log" }
                }),
                seq,
            ));
            seq += 1;
        }
        // 120 genuinely unparsed passthrough events (broken_vendor).
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "broken_vendor",
                json!({
                    "class_uid": 0,
                    "message": format!("unparsed raw blob #{i}"),
                    "metadata": { "event_code": "unparsed" },
                    "unmapped": { "_fingerprint": "fp-broken-1" }
                }),
                seq,
            ));
            seq += 1;
        }
        // 5 canary events (< 100 floor -> excluded once any source has >= 100 events).
        for i in 0..5 {
            recs.push(make_record(
                ts + i,
                0,
                "tiny_canary",
                json!({
                    "class_uid": 0,
                    "message": "canary",
                    "metadata": { "event_code": "unparsed" }
                }),
                seq,
            ));
            seq += 1;
        }

        let store = seed_store("ws2_health", vec![("seg_ws2_health", recs)]);
        let snap = store
            .nano
            .siem_health_nano_snapshot(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();

        // Only the two >= 100 event sources appear in field_coverage (tiny_canary filtered out).
        let cov_names: Vec<&str> = snap
            .field_coverage
            .iter()
            .map(|c| c.source_type.as_str())
            .collect();
        assert_eq!(cov_names.len(), 2, "expected 2 sources >= 100 events, got {cov_names:?}");
        assert!(cov_names.contains(&"nano-platform-api"));
        assert!(cov_names.contains(&"broken_vendor"));
        assert!(!cov_names.contains(&"tiny_canary"));

        let api_cov = snap
            .field_coverage
            .iter()
            .find(|c| c.source_type == "nano-platform-api")
            .unwrap();
        assert!((api_cov.event_type_filled_pct - 100.0).abs() < 0.01);

        let broken_cov = snap
            .field_coverage
            .iter()
            .find(|c| c.source_type == "broken_vendor")
            .unwrap();
        assert!((broken_cov.event_type_filled_pct - 0.0).abs() < 0.01);

        // high_ext_sources flags ONLY broken_vendor (not nano-platform-api, not tiny_canary).
        assert_eq!(snap.high_ext_sources.len(), 1, "{:?}", snap.high_ext_sources);
        assert_eq!(snap.high_ext_sources[0].source_type, "broken_vendor");
        assert_eq!(snap.high_ext_sources[0].total_events, 120);
        assert!((snap.high_ext_sources[0].ext_usage_pct - 100.0).abs() < 0.01);
    }

    #[test]
    fn carbon_481_synthetics_check_acc_reservoir_capped_at_4096_and_cold_source_hint_pruned() {
        use nano_spool::storage::object_store::ColdTierProvider;
        use nano_spool::storage::ColdSegmentRef;
        use nano_spool::types::OcsfVersion;
        use std::collections::BTreeMap;

        assert_eq!(SYNTHETICS_MAX_LATENCY_SAMPLES_PER_CHECK, 4_096);
        let mut latencies = Vec::new();
        for i in 1..=20_000u64 {
            push_reservoir_latency(&mut latencies, i, (i % 100) as f64);
        }
        assert_eq!(
            latencies.len(),
            4_096,
            "CheckAcc latency reservoir must never exceed 4,096 samples"
        );
        latencies.sort_by(|a, b| a.total_cmp(b));
        let p50 = latencies[latencies.len() / 2];
        assert!(
            (40.0..=60.0).contains(&p50),
            "reservoir p50 should stay unbiased near 50.0, got {p50}"
        );

        // Verify `filter_cold_segments_by_source_hint` prunes non-synthetics cold segments.
        let now_ms = Utc::now().timestamp_millis();
        let make_cold = |id: &str, source_name: &str| ColdSegmentRef {
            segment_id: id.into(),
            object_key: format!("cold/{id}.parquet"),
            object_uri: format!("s3://bucket/cold/{id}.parquet"),
            provider: ColdTierProvider::S3,
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: now_ms - 60_000,
            max_event_time_ms: now_ms,
            row_count: 100,
            raw_wire_bytes: 1024,
            bytes: 512,
            source_type_ids: vec![nano_spool::ingest::deterministic_source_type_id(source_name)],
            source_type_names: BTreeMap::from([(
                nano_spool::ingest::deterministic_source_type_id(source_name),
                source_name.to_string(),
            )]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            sha256: "abc".into(),
            tiered_at_ms: now_ms,
            trailer_sha256: None,
        };
        let cold = vec![
            make_cold("c-synth", "synthetics"),
            make_cold("c-firewall", "palo_alto"),
        ];
        let kept = crate::nano_ocsf::risk_audit::filter_cold_segments_by_source_hint(
            &cold,
            "synthetics",
            Some(now_ms - 120_000),
            Some(now_ms + 60_000),
            &RbacScope::unrestricted(),
        );
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].segment_id, "c-synth");
    }

    #[test]
    fn nano_server_17_targeted_identity_lookup_finds_users_beyond_scan_cap_and_enforces_rbac() {
        let now = Utc::now();
        let t_target = (now - Duration::hours(10)).timestamp_millis();
        let t_noise_base = (now - Duration::minutes(5)).timestamp_millis();

        let mut target_recs = vec![
            // User 1: username + email + UID (buried far older than >20k noisy events).
            make_record(
                t_target,
                3002,
                "okta",
                json!({
                    "class_uid": 3002,
                    "user": {
                        "name": "mchen",
                        "uid": "uid-mchen-77",
                        "email_addr": "maya.chen@acme.io",
                        "full_name": "Maya Chen"
                    }
                }),
                1,
            ),
            // User 2: split across two events so synthesized UPN (`name@domain`) + full_name merge.
            make_record(
                t_target - 60_000,
                1007,
                "windows_ad",
                json!({
                    "class_uid": 1007,
                    "actor": {
                        "user": {
                            "name": "kpatel",
                            "domain": "corp.local"
                        }
                    }
                }),
                2,
            ),
            make_record(
                t_target,
                1007,
                "windows_ad",
                json!({
                    "class_uid": 1007,
                    "actor": {
                        "user": {
                            "name": "kpatel",
                            "full_name": "Kiran Patel"
                        }
                    }
                }),
                3,
            ),
            // User 3: empty source_type -> provider_id falls back to `"nanostore"`.
            make_record(
                t_target,
                3002,
                "",
                json!({
                    "class_uid": 3002,
                    "user": {
                        "name": "orphan_svc"
                    }
                }),
                4,
            ),
            // User 4: denied source to verify fail-closed ScopeSet enforcement.
            make_record(
                t_target,
                3002,
                "hr_secret",
                json!({
                    "class_uid": 3002,
                    "user": {
                        "name": "hidden_exec",
                        "uid": "uid-secret-99",
                        "email_addr": "hidden@acme.io"
                    }
                }),
                5,
            ),
        ];

        // Exceed `IDENTITY_SCAN_CAP` (20,000) with newer noisy user events so a full-directory scan
        // would truncate before ever reaching the older target users above.
        let noise_payload = json!({
            "class_uid": 3002,
            "user": { "name": "noisy_svc" }
        });
        let noise_wire_bytes = serde_json::to_vec(&noise_payload).unwrap().len();
        let noise_stid = deterministic_source_type_id("okta");
        let mut noise_recs = Vec::with_capacity(IDENTITY_SCAN_CAP + 50);
        for i in 0..(IDENTITY_SCAN_CAP + 50) {
            let ts = t_noise_base + (i as i64);
            noise_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, 10_000 + i as u64),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: noise_stid,
                source_type: "okta".to_string(),
                payload: noise_payload.clone(),
                wire_bytes: noise_wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        target_recs.extend(noise_recs);

        let store = seed_store("identity_pushdown", vec![("seg_id_pushdown", target_recs)]);
        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());
        let unrestricted = ScopeSet::unrestricted();

        // Lookup by username, case-insensitive email, and UID all succeed past 20k noisy events.
        let by_name = store
            .nano
            .lookup_identity_user_sync("mchen", &restricted)
            .unwrap()
            .expect("lookup by username must bypass 20k scan cap");
        assert_eq!(by_name.external_id, "uid-mchen-77");
        assert_eq!(by_name.email.as_deref(), Some("maya.chen@acme.io"));

        let by_email = store
            .nano
            .lookup_identity_user_sync("MAYA.CHEN@ACME.IO", &restricted)
            .unwrap()
            .expect("lookup by email must match case-insensitively");
        assert_eq!(by_email.id, by_name.id);

        let by_uid = store
            .nano
            .lookup_identity_user_sync("uid-mchen-77", &restricted)
            .unwrap()
            .expect("lookup by UID must succeed");
        assert_eq!(by_uid.username.as_deref(), Some("mchen"));

        // Lookup by synthesized `name@domain` UPN pushes down local part and merges both events.
        let by_upn = store
            .nano
            .lookup_identity_user_sync("kpatel@corp.local", &restricted)
            .unwrap()
            .expect("lookup by synthesized name@domain UPN must succeed");
        assert_eq!(by_upn.username.as_deref(), Some("kpatel"));
        assert_eq!(by_upn.upn.as_deref(), Some("kpatel@corp.local"));
        assert_eq!(by_upn.display_name.as_deref(), Some("Kiran Patel"));

        // Local-part match with wrong domain must still be rejected by exact UPN verification.
        assert!(store
            .nano
            .lookup_identity_user_sync("kpatel@other.local", &restricted)
            .unwrap()
            .is_none());

        // Direct composite-ID lookup succeeds for concrete providers & `"nanostore"` fallback,
        // and short-circuits malformed IDs without `'|'`.
        assert_eq!(
            store
                .nano
                .get_identity_user_sync("OKTA|UID-MCHEN-77", &restricted)
                .unwrap()
                .map(|u| u.id),
            Some("okta|uid-mchen-77".to_string())
        );
        assert_eq!(
            store
                .nano
                .get_identity_user_sync("windows_ad|kpatel", &restricted)
                .unwrap()
                .and_then(|u| u.upn),
            Some("kpatel@corp.local".to_string())
        );
        assert_eq!(
            store
                .nano
                .get_identity_user_sync("nanostore|orphan_svc", &unrestricted)
                .unwrap()
                .and_then(|u| u.username),
            Some("orphan_svc".to_string())
        );
        assert!(store
            .nano
            .get_identity_user_sync("no-pipe-delimiter", &restricted)
            .unwrap()
            .is_none());
        assert!(store
            .nano
            .get_identity_user_sync("okta|", &restricted)
            .unwrap()
            .is_none());

        // ScopeSet deny rules are strictly enforced on both lookup and get_identity_user_sync.
        assert!(store
            .nano
            .lookup_identity_user_sync("hidden_exec", &restricted)
            .unwrap()
            .is_none());
        assert!(store
            .nano
            .lookup_identity_user_sync("uid-secret-99", &restricted)
            .unwrap()
            .is_none());
        assert!(store
            .nano
            .get_identity_user_sync("hr_secret|uid-secret-99", &restricted)
            .unwrap()
            .is_none());
        assert!(store
            .nano
            .lookup_identity_user_sync("hidden_exec", &unrestricted)
            .unwrap()
            .is_some());
        assert!(store
            .nano
            .get_identity_user_sync("hr_secret|uid-secret-99", &unrestricted)
            .unwrap()
            .is_some());
    }

    #[test]
    fn build_nano_disk_health_report_matches_evictor_band_and_unknown_missing_fs() {
        use super::super::prevalence_cutover::NanoFsStats;

        let make_stats = |usage: Option<f64>| NanoStoreStorageStats {
            data_dir: "/var/cache/nanostore".to_string(),
            total_size_bytes: 1024 * 1024,
            total_size_pretty: "1 MiB".to_string(),
            uncompressed_size_bytes: 2 * 1024 * 1024,
            compression_ratio: 2.0,
            row_count: 100,
            segment_count: 2,
            utc_day_partition_count: 1,
            l0_segments: 2,
            l0_bytes: 1024 * 1024,
            l0_rows: 100,
            l1_segments: 0,
            l1_bytes: 0,
            l1_rows: 0,
            l2_segments: 0,
            l2_bytes: 0,
            l2_rows: 0,
            wal_bytes: 0,
            oldest_log: None,
            newest_log: None,
            fs_stats: usage.map(|u| NanoFsStats {
                total_bytes: 100_000,
                used_bytes: (100_000.0 * u) as u64,
                available_bytes: (100_000.0 * (1.0 - u)) as u64,
                usage_fraction: u,
            }),
            estimated_retention_days: None,
            configured_retention_days: None,
            max_data_bytes: 0,
        };
        let path = std::path::Path::new("/var/cache/nanostore");

        // 81% is below EvictorBand::DEFAULT warn (83%), so SIEM Health matches /health/detailed (Ok).
        // P1 #9: keeps `DiskComponent::Clickhouse` for N-1 rollback safety while displaying `"nano/spool"`.
        let ok_rep = build_nano_disk_health_report(&make_stats(Some(0.81)), path);
        assert_eq!(ok_rep.volumes.len(), 1);
        assert_eq!(ok_rep.volumes[0].component, DiskComponent::Clickhouse);
        assert_eq!(ok_rep.volumes[0].name, "nano/spool");
        assert!(ok_rep.volumes[0].detail.starts_with("nano/spool NVMe"));
        assert_eq!(ok_rep.volumes[0].level, DiskLevel::Ok);

        // 84% crosses EvictorBand::DEFAULT warn (83%) -> Warning.
        let warn_rep = build_nano_disk_health_report(&make_stats(Some(0.84)), path);
        assert_eq!(warn_rep.volumes[0].level, DiskLevel::Warning);

        // Missing filesystem stats -> Unknown (matching /health/detailed).
        let unknown_rep = build_nano_disk_health_report(&make_stats(None), path);
        assert_eq!(unknown_rep.volumes[0].level, DiskLevel::Unknown);
    }

    #[test]
    fn baseline_distribution_avoids_boundary_double_count_and_preserves_small_counts() {
        let day_ms: i64 = 86_400_000;
        let now_ms: i64 = 1_760_000_000_000;

        // 1. Point segment landing exactly on a day boundary (`now - 2d`) must belong to
        //    ONLY ONE bucket (`offset = 1`, `[now - 2d, now - 1d)`), never double-counted.
        let mut prior: BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]> = BTreeMap::new();
        distribute_segment_counts_across_baseline_days(
            now_ms - 2 * day_ms,
            now_ms - 2 * day_ms,
            now_ms,
            day_ms,
            &[("boundary_src".to_string(), 7)],
            &mut prior,
        );
        let b = prior["boundary_src"];
        assert_eq!(b.iter().sum::<u64>(), 7, "point segment on boundary must not double-count");
        assert_eq!(b[BASELINE_WINDOW_DAYS - 1], 7);
        assert_eq!(b[BASELINE_WINDOW_DAYS - 2], 0);

        // 2. `count = 1` straddling 3 days (`0.2 / 0.4 / 0.4`, span = 2.5d) must conserve exact
        //    total 1 (never vanish to 0 and never double to 2).
        let mut prior_small: BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]> = BTreeMap::new();
        distribute_segment_counts_across_baseline_days(
            now_ms - 3 * day_ms - day_ms / 2, // 0.5d in offset 3
            now_ms - day_ms,                  // 1.0d in offset 2, 1.0d in offset 1 -> total 2.5d (0.2 / 0.4 / 0.4)
            now_ms,
            day_ms,
            &[("tiny_3day".to_string(), 1)],
            &mut prior_small,
        );
        assert_eq!(
            prior_small["tiny_3day"].iter().sum::<u64>(),
            1,
            "count=1 straddling 3 days must conserve exact 1: {:?}",
            prior_small["tiny_3day"]
        );

        // 3. `count = 1` straddling 2 days 50/50 must assign 1 total (never double to 2).
        let mut prior_half: BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]> = BTreeMap::new();
        distribute_segment_counts_across_baseline_days(
            now_ms - 2 * day_ms - day_ms / 2,
            now_ms - 2 * day_ms + day_ms / 2,
            now_ms,
            day_ms,
            &[("tiny_half".to_string(), 1)],
            &mut prior_half,
        );
        assert_eq!(
            prior_half["tiny_half"].iter().sum::<u64>(),
            1,
            "count=1 straddling 50/50 must not double-count: {:?}",
            prior_half["tiny_half"]
        );
    }

    #[tokio::test]
    async fn siem_health_nano_snapshot_enforces_rbac_history_isolation_2004_customer_and_cold_tier() {
        use nano_spool::storage::object_store::ColdTierProvider;
        use nano_spool::storage::{ColdSegmentRef, ManifestCoordinator};
        use nano_spool::types::OcsfVersion;
        use nanosiem_core::siem_health::source_baseline::SourceCadence;

        let now = Utc::now();
        let day_ms: i64 = 86_400_000;
        let now_ms = now.timestamp_millis();

        // 1. Denied source with a 30-day-old segment + ancient dead allowed source (30d old)
        //    + allowed source only 36h old + customer class_uid=2004 GuardDuty findings over 4 days
        //    + internal class_uid=2004 signals over 4 days.
        let mut day_batches: Vec<(String, Vec<OcsfRecord>)> = Vec::new();
        day_batches.push((
            "denied_old_30d".to_string(),
            vec![make_record(
                now_ms - 30 * day_ms,
                4002,
                "secret_denied",
                json!({ "class_uid": 4002, "message": "secret" }),
                100,
            )],
        ));
        day_batches.push((
            "ancient_dead_30d".to_string(),
            vec![make_record(
                now_ms - 30 * day_ms,
                4002,
                "ancient_dead_feed",
                json!({ "class_uid": 4002, "message": "long gone" }),
                101,
            )],
        ));
        // Allowed `fresh_feed` has events ONLY in prior 24h (`now - 36h`) + today.
        day_batches.push((
            "fresh_prior".to_string(),
            vec![make_record(
                now_ms - 36 * 3_600_000,
                4002,
                "fresh_feed",
                json!({ "class_uid": 4002, "message": "yesterday" }),
                102,
            )],
        ));
        // Customer class_uid=2004 (`aws_guardduty`) + internal `signals` over days 1..=4.
        for d in 1..=4i64 {
            let ts = now_ms - d * day_ms - 3_600_000;
            day_batches.push((
                format!("gd_day{d}"),
                vec![make_record(
                    ts,
                    2004,
                    "aws_guardduty",
                    json!({ "class_uid": 2004, "message": "guardduty finding" }),
                    200 + d as u64,
                )],
            ));
            day_batches.push((
                format!("sig_day{d}"),
                vec![make_record(
                    ts,
                    2004,
                    "signals",
                    json!({ "class_uid": 2004, "message": "internal signal" }),
                    300 + d as u64,
                )],
            ));
        }

        let mut batches: Vec<(&str, Vec<OcsfRecord>)> = Vec::new();
        for (name, recs) in &day_batches {
            batches.push((name.as_str(), recs.clone()));
        }
        let store = seed_store("baselines_rbac_cold", batches);

        // P0 #1: Restricted caller denying `secret_denied` + `ancient_dead_feed` + `aws_guardduty` + `signals`
        // only sees `fresh_feed` (36h old -> `baseline_days == 1`, NEVER leaked to 14 by `secret_denied`!).
        let deny_most = BTreeSet::from([
            "secret_denied".to_string(),
            "ancient_dead_feed".to_string(),
            "aws_guardduty".to_string(),
            "signals".to_string(),
        ]);
        let scope_only_fresh = ScopeSet::from_denied(deny_most);
        let snap_fresh = store
            .nano
            .siem_health_nano_snapshot(&scope_only_fresh, now)
            .await
            .unwrap();
        let fresh_b = snap_fresh
            .source_baselines
            .get("fresh_feed")
            .expect("fresh_feed baseline present");
        assert_eq!(
            fresh_b.baseline_days, 1,
            "P0 #1: denied >15d segment must NOT advance baseline_days to 14: {fresh_b:?}"
        );
        assert!(!snap_fresh.source_baselines.contains_key("secret_denied"));

        // P2 #10 + P2 #13: Restricted caller denying only `secret_denied` and `signals` MUST
        // retain customer 2004 `aws_guardduty` 4-day baseline (LowVolume, NOT Learning!), drop
        // internal `signals`, and omit ancient 30d-old `ancient_dead_feed` from `source_baselines`.
        let deny_secret_and_signals =
            BTreeSet::from(["secret_denied".to_string(), "signals".to_string()]);
        let scope_guardduty = ScopeSet::from_denied(deny_secret_and_signals);
        let snap_gd = store
            .nano
            .siem_health_nano_snapshot(&scope_guardduty, now)
            .await
            .unwrap();
        let gd_b = snap_gd
            .source_baselines
            .get("aws_guardduty")
            .expect("P2 #10: customer class_uid=2004 GuardDuty must stay in baseline");
        assert_eq!(gd_b.cadence, SourceCadence::LowVolume);
        assert_eq!(gd_b.active_days, 4);
        assert!(!snap_gd.source_baselines.contains_key("signals"));
        assert!(
            !snap_gd.source_baselines.contains_key("ancient_dead_feed"),
            "P2 #13: ancient >15d dead source must not receive bogus Learning baseline"
        );

        // P1 #8: Offload 5 days of `cold_tiered_fw` (3,000 events/day) to cold `ColdSegmentRef`
        // entries with NO cold Parquet file on disk (proving zero S3/disk I/O!) and verify
        // `collect_nano_source_baselines` classifies the cold-only source as Steady + silent.
        let coord = ManifestCoordinator::open(&store.dir).unwrap();
        let cold_cfg = nano_spool::storage::object_store::ColdTierConfig::default();
        let cold_stid = nano_spool::ingest::deterministic_source_type_id("cold_tiered_fw");
        for d in 1..=5i64 {
            let ts = now_ms - d * day_ms - 3_600_000;
            let seg_id = format!("cold_seed_day{d}");
            let file_name = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &store.dir.join(&file_name),
                vec![make_record(
                    ts,
                    4001,
                    "cold_tiered_fw",
                    json!({ "class_uid": 4001, "message": "pre-offload" }),
                    500 + d as u64,
                )],
                WriterConfig {
                    segment_id: seg_id.clone(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, file_name, "l0"),
                    None,
                )
                .unwrap();
            let cref = ColdSegmentRef {
                segment_id: format!("cold-fw-day-{d}"),
                object_key: format!("cold/fw-day-{d}.parquet"),
                object_uri: format!("s3://bucket/cold/fw-day-{d}.parquet"),
                provider: ColdTierProvider::S3,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: ts,
                max_event_time_ms: ts + 60_000,
                row_count: 3_000,
                raw_wire_bytes: 300_000,
                bytes: 30_000,
                source_type_ids: vec![cold_stid],
                source_type_names: BTreeMap::from([(cold_stid, "cold_tiered_fw".to_string())]),
                source_type_counts: BTreeMap::from([(cold_stid, 3_000)]),
                tenant_ids: vec!["default".to_string()],
                sha256: "a".repeat(64),
                trailer_sha256: None,
                tiered_at_ms: now_ms,
            };
            coord
                .commit_cold_offload(&seg_id, cref, &cold_cfg, 0, now_ms)
                .unwrap();
        }
        let snap_cold = store
            .nano
            .siem_health_nano_snapshot(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();
        let cold_b = snap_cold
            .source_baselines
            .get("cold_tiered_fw")
            .expect("P1 #8: cold_segments must contribute to 14d baselines");
        assert_eq!(cold_b.cadence, SourceCadence::Steady);
        assert_eq!(cold_b.active_days, 5);
        assert_eq!(cold_b.median_daily, 3_000);
        assert!(cold_b.unexpectedly_silent);
        assert!(
            snap_cold.source_event_bounds.contains_key("cold_tiered_fw"),
            "cold-only source bounds must be recorded for NAN-5760 tombstone evidence"
        );

        // R2 P1 #1: Source with HOT events today (`last_24h > 0`, hot `prior_24h == 0`) AND
        // COLD events yesterday (`prior_24h = 200`) + days 2..=5 must NOT have yesterday's
        // cold count clobbered to 0 by the hot-only `overview.sources` overwrite!
        let hybrid_stid = nano_spool::ingest::deterministic_source_type_id("hot_today_cold_yday");
        let (today_meta, _) = write_segment_atomic_with_sidecar(
            &store.dir.join("hybrid_today.seg"),
            vec![make_record(
                now_ms - 300_000,
                4002,
                "hot_today_cold_yday",
                json!({ "class_uid": 4002, "message": "today hot" }),
                900,
            )],
            WriterConfig {
                segment_id: "hybrid_today".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&today_meta, "hybrid_today.seg".into(), "l0"),
                None,
            )
            .unwrap();
        for d in 1..=5i64 {
            let ts = now_ms - d * day_ms - 3_600_000;
            let seg_id = format!("hybrid_cold_seed_day{d}");
            let file_name = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &store.dir.join(&file_name),
                vec![make_record(
                    ts,
                    4002,
                    "hot_today_cold_yday",
                    json!({ "class_uid": 4002, "message": "prior cold" }),
                    910 + d as u64,
                )],
                WriterConfig {
                    segment_id: seg_id.clone(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, file_name, "l0"),
                    None,
                )
                .unwrap();
            let cref = ColdSegmentRef {
                segment_id: format!("hybrid-cold-day-{d}"),
                object_key: format!("cold/hybrid-day-{d}.parquet"),
                object_uri: format!("s3://bucket/cold/hybrid-day-{d}.parquet"),
                provider: ColdTierProvider::S3,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: ts,
                max_event_time_ms: ts + 60_000,
                row_count: 200,
                raw_wire_bytes: 20_000,
                bytes: 2_000,
                source_type_ids: vec![hybrid_stid],
                source_type_names: BTreeMap::from([(
                    hybrid_stid,
                    "hot_today_cold_yday".to_string(),
                )]),
                source_type_counts: BTreeMap::from([(hybrid_stid, 200)]),
                tenant_ids: vec!["default".to_string()],
                sha256: "b".repeat(64),
                trailer_sha256: None,
                tiered_at_ms: now_ms,
            };
            coord
                .commit_cold_offload(&seg_id, cref, &cold_cfg, 0, now_ms)
                .unwrap();
        }
        let snap_hybrid = store
            .nano
            .siem_health_nano_snapshot(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();
        let hybrid_b = snap_hybrid
            .source_baselines
            .get("hot_today_cold_yday")
            .expect("hybrid hot-today/cold-yesterday baseline present");
        assert_eq!(
            hybrid_b.active_days, 5,
            "R2 P1 #1: yesterday's cold count must NOT be overwritten to 0 by hot-only overview: {hybrid_b:?}"
        );
        assert_eq!(hybrid_b.cadence, SourceCadence::LowVolume);
        assert_eq!(hybrid_b.median_daily, 200);
        assert!(!hybrid_b.unexpectedly_silent);
    }

    #[tokio::test]
    async fn siem_health_nano_snapshot_computes_14d_source_baselines_for_low_volume_vs_steady() {
        use nanosiem_core::siem_health::source_baseline::SourceCadence;
        let now = Utc::now();
        let day_ms: i64 = 86_400_000;
        let mut batches: Vec<(&str, Vec<OcsfRecord>)> = Vec::new();
        // Group each day in its own segment so segment metadata cleanly reflects per-day windows.
        let mut day_batches: Vec<(String, Vec<OcsfRecord>)> = Vec::new();
        for d in 1..=5i64 {
            let ts = now.timestamp_millis() - d * day_ms - 3_600_000;
            let mut recs = Vec::with_capacity(2_210);
            for i in 0..10i64 {
                recs.push(make_record(
                    ts + i * 1000,
                    6003,
                    "audit",
                    json!({ "class_uid": 6003, "message": "low vol audit" }),
                    10,
                ));
            }
            for i in 0..2_200i64 {
                recs.push(make_record(
                    ts + i,
                    6003,
                    "gcp_audit",
                    json!({ "class_uid": 6003, "message": "steady gcp audit" }),
                    20,
                ));
            }
            day_batches.push((format!("day{d}"), recs));
        }
        day_batches.push((
            "today".to_string(),
            vec![make_record(
                now.timestamp_millis() - 60_000,
                4002,
                "cloudflare",
                json!({ "class_uid": 4002, "message": "edge req" }),
                30,
            )],
        ));
        for (name, recs) in &day_batches {
            batches.push((name.as_str(), recs.clone()));
        }

        let store = seed_store("baselines", batches);
        let snap = store
            .nano
            .siem_health_nano_snapshot(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();

        let audit = snap
            .source_baselines
            .get("audit")
            .expect("audit baseline present");
        assert_eq!(audit.cadence, SourceCadence::LowVolume);
        assert_eq!(audit.current_quiet_days, 1);
        assert!(
            !audit.unexpectedly_silent,
            "low-volume feed quiet for 1d should not be flagged silent: {audit:?}"
        );

        let gcp = snap
            .source_baselines
            .get("gcp_audit")
            .expect("gcp_audit baseline present");
        assert_eq!(gcp.cadence, SourceCadence::Steady);
        assert_eq!(gcp.current_quiet_days, 1);
        assert!(
            gcp.unexpectedly_silent,
            "steady high-volume feed quiet for 1d must be flagged silent: {gcp:?}"
        );
    }

    #[tokio::test]
    async fn astra_p1_23_unavailable_catalog_and_corrupt_segment_fail_backtest_and_mark_slo_incomplete() {
        use nano_spool::storage::catalog::{
            CatalogChanges, CatalogFilter, CatalogSegmentRecord, CatalogTier,
            InMemorySegmentCatalog, SegmentCatalog, SegmentFormat,
        };
        use nano_spool::storage::object_store::{
            ColdTierConfig, InMemoryObjectStore, ObjectStore,
        };
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ToggleCatalog {
            inner: InMemorySegmentCatalog,
            fail_polls: AtomicBool,
        }

        impl SegmentCatalog for ToggleCatalog {
            fn ensure_schema<'life0, 'async_trait>(
                &'life0 self,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.ensure_schema()
            }
            fn register_segment<'life0, 'async_trait>(
                &'life0 self,
                record: CatalogSegmentRecord,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.register_segment(record)
            }
            fn list_active_segments<'life0, 'life1, 'async_trait>(
                &'life0 self,
                filter: &'life1 CatalogFilter,
            ) -> Pin<
                Box<
                    dyn Future<Output = anyhow::Result<Vec<CatalogSegmentRecord>>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.list_active_segments(filter)
            }
            fn list_changes_since<'life0, 'async_trait>(
                &'life0 self,
                since_seq: u64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<CatalogChanges>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                Box::pin(async move {
                    if self.fail_polls.load(Ordering::Acquire) {
                        anyhow::bail!("simulated PostgreSQL catalog outage");
                    }
                    self.inner.list_changes_since(since_seq).await
                })
            }
            fn commit_compaction<'life0, 'life1, 'async_trait>(
                &'life0 self,
                old_ids: &'life1 [String],
                new_seg: CatalogSegmentRecord,
                tombstoned_at_ms: i64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner
                    .commit_compaction(old_ids, new_seg, tombstoned_at_ms)
            }
            fn tombstone_segments<'life0, 'life1, 'async_trait>(
                &'life0 self,
                ids: &'life1 [String],
                tombstoned_at_ms: i64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.tombstone_segments(ids, tombstoned_at_ms)
            }
            fn mark_expired_tombstones_at<'life0, 'async_trait>(
                &'life0 self,
                cutoff_ms: i64,
                tombstoned_at_ms: i64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner
                    .mark_expired_tombstones_at(cutoff_ms, tombstoned_at_ms)
            }
            fn list_reclaimable_tombstones<'life0, 'async_trait>(
                &'life0 self,
                gc_grace_cutoff_ms: i64,
            ) -> Pin<
                Box<
                    dyn Future<Output = anyhow::Result<Vec<CatalogSegmentRecord>>>
                        + Send
                        + 'async_trait,
                >,
            >
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.list_reclaimable_tombstones(gc_grace_cutoff_ms)
            }
            fn delete_tombstones<'life0, 'life1, 'async_trait>(
                &'life0 self,
                ids: &'life1 [String],
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.delete_tombstones(ids)
            }
            fn all_known_object_uris<'life0, 'async_trait>(
                &'life0 self,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<HashSet<String>>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.all_known_object_uris()
            }
            fn all_known_object_keys<'life0, 'async_trait>(
                &'life0 self,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<HashSet<String>>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.all_known_object_keys()
            }
            fn key_exists<'life0, 'life1, 'async_trait>(
                &'life0 self,
                key_or_uri: &'life1 str,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.key_exists(key_or_uri)
            }
            fn try_advisory_lock_fenced<'life0, 'life1, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<u64>>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.try_advisory_lock_fenced(holder_id)
            }
            fn verify_fencing_epoch<'life0, 'life1, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
                expected_epoch: u64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.verify_fencing_epoch(holder_id, expected_epoch)
            }
            fn commit_compaction_fenced<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
                fencing_epoch: u64,
                old_ids: &'life2 [String],
                new_seg: CatalogSegmentRecord,
                tombstoned_at_ms: i64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.commit_compaction_fenced(
                    holder_id,
                    fencing_epoch,
                    old_ids,
                    new_seg,
                    tombstoned_at_ms,
                )
            }
            fn mark_expired_tombstones_fenced<'life0, 'life1, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
                fencing_epoch: u64,
                cutoff_ms: i64,
                tombstoned_at_ms: i64,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.mark_expired_tombstones_fenced(
                    holder_id,
                    fencing_epoch,
                    cutoff_ms,
                    tombstoned_at_ms,
                )
            }
            fn delete_tombstones_fenced<'life0, 'life1, 'life2, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
                fencing_epoch: u64,
                ids: &'life2 [String],
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<usize>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                'life2: 'async_trait,
                Self: 'async_trait,
            {
                self.inner
                    .delete_tombstones_fenced(holder_id, fencing_epoch, ids)
            }
            fn release_advisory_lock<'life0, 'life1, 'async_trait>(
                &'life0 self,
                holder_id: &'life1 str,
            ) -> Pin<Box<dyn Future<Output = anyhow::Result<bool>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                self.inner.release_advisory_lock(holder_id)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "nano_p1_23_backtest_slo_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let catalog = Arc::new(ToggleCatalog {
            inner: InMemorySegmentCatalog::default(),
            fail_polls: AtomicBool::new(true),
        });
        let obj_store = Arc::new(InMemoryObjectStore::default());
        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog.clone(),
                obj_store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let win = TimeRangeInput {
            start: now - Duration::hours(1),
            end: now,
        };
        let scope = ScopeSet::unrestricted();
        let broad_query = r#"class_uid=3002 user.name=*"#;

        // 1. Cold/empty mirror + catalog outage:
        //    - Backtest MUST fail with Err (NEVER pass as 0 matches!).
        //    - SLO log fallback MUST report `complete = false` (NEVER `complete = true`!).
        let cold_bt_err = backend
            .evaluate_backtest_window(broad_query, &win, 100, &scope)
            .await
            .expect_err("cold catalog outage must fail agent detection backtest");
        assert!(
            cold_bt_err.to_string().contains("catalog unavailable"),
            "unexpected cold outage backtest error: {cold_bt_err}"
        );

        let cold_slo = backend
            .evaluate_slo_nano(
                "auth-svc",
                SloSliKind::Availability,
                None,
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(cold_slo.no_data);
        assert!(
            !cold_slo.complete,
            "SLO log fallback MUST NOT report complete=true during catalog outage"
        );

        // 2. Restore catalog with 1 healthy broad-matching segment + 1 corrupt segment:
        //    - Backtest MUST reject degraded window even when healthy rows exist (and even when
        //      only the corrupt segment overlaps!).
        //    - SLO log fallback MUST report `complete = false`!
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 60_000, 3002, 1, 1),
            event_time_ms: now_ms - 60_000,
            ingest_time_ms: now_ms - 60_000,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "auth".to_string(),
            payload: serde_json::json!({
                "class_uid": 3002,
                "service": { "name": "auth-svc" },
                "status_id": 1,
                "user": { "name": "alice" }
            }),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
        };
        let (good_bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-good-p1-23".into(),
                tenant_id: "default".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        obj_store.put("hot/good.seg", &good_bytes).unwrap();
        obj_store.put("hot/corrupt.seg", b"corrupt-seg").unwrap();

        let mut st_names = BTreeMap::new();
        st_names.insert(1u16, "auth".to_string());
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: meta.segment_id.clone(),
                node_id: "node-1".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "hot/good.seg".to_string(),
                object_key: "hot/good.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 60_000,
                row_count: 1,
                bytes: good_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: st_names.clone(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "a".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg-corrupt-p1-23".to_string(),
                node_id: "node-1".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "hot/corrupt.seg".to_string(),
                object_key: "hot/corrupt.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 60_000,
                row_count: 50,
                bytes: 11,
                raw_wire_bytes: 0,
                source_type_ids: vec![1],
                source_type_names: st_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "b".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        catalog.fail_polls.store(false, Ordering::Release);
        let corrupt_bt_err = backend
            .evaluate_backtest_window(broad_query, &win, 100, &scope)
            .await
            .expect_err("corrupt/unreadable segment must fail agent detection backtest");
        assert!(
            corrupt_bt_err.to_string().contains("incomplete")
                || corrupt_bt_err.to_string().contains("degraded"),
            "unexpected corrupt-segment backtest error: {corrupt_bt_err}"
        );

        let corrupt_slo = backend
            .evaluate_slo_nano(
                "other-absent-svc",
                SloSliKind::Availability,
                None,
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(
            !corrupt_slo.complete,
            "SLO log fallback MUST mark complete=false when an overlapping segment fails to open"
        );

        // P1-06 catch-up verification: `NanoOcsfDetectionRunner::tick` MUST surface segment-open
        // failures into `report.coverage_gaps` so degraded catch-up NEVER clears the gap!
        let catchup_spec = super::super::detections::NanoOcsfRuleSpec {
            id: "catchup-p1-06-auth".into(),
            name: "Catchup P1-06 Auth Rule".into(),
            npl_query: "class_uid=3002 | where user.name=\"nobody\"".into(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            ..Default::default()
        };
        let catchup_runner = super::super::detections::NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            super::super::detections::LateArrivalBackcheckConfig::default(),
        );
        let corrupt_catchup = catchup_runner
            .tick(std::slice::from_ref(&catchup_spec), now_ms)
            .unwrap();
        assert!(
            !corrupt_catchup.coverage_gaps.is_empty(),
            "P1-06: corrupt/unreadable segment during catch-up MUST populate coverage_gaps"
        );

        // 3. Remove corrupt segment -> healthy catalog passes backtest with the real match!
        catalog
            .tombstone_segments(&["seg-corrupt-p1-23".to_string()], now_ms)
            .await
            .unwrap();
        let healthy_rows = backend
            .evaluate_backtest_window(broad_query, &win, 100, &scope)
            .await
            .unwrap();
        assert_eq!(healthy_rows.len(), 1);

        // 4. Subsequent catalog outage on a WARM mirror (stale cached snapshot!) MUST still fail
        //    backtest and mark SLO incomplete!
        catalog.fail_polls.store(true, Ordering::Release);
        let stale_bt_err = backend
            .evaluate_backtest_window(broad_query, &win, 100, &scope)
            .await
            .expect_err("stale cached catalog snapshot must fail agent detection backtest");
        assert!(
            stale_bt_err.to_string().contains("degraded")
                || stale_bt_err.to_string().contains("stale"),
            "unexpected stale-catalog backtest error: {stale_bt_err}"
        );
        let stale_slo = backend
            .evaluate_slo_nano(
                "other-absent-svc",
                SloSliKind::Availability,
                None,
                1,
                &scope,
                now,
            )
            .await
            .unwrap();
        assert!(
            !stale_slo.complete,
            "SLO log fallback MUST mark complete=false when serving stale cached catalog"
        );
        let stale_catchup = catchup_runner
            .tick(std::slice::from_ref(&catchup_spec), now_ms)
            .unwrap();
        assert!(
            !stale_catchup.coverage_gaps.is_empty(),
            "P1-06: stale cached catalog snapshot during catch-up MUST populate coverage_gaps"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// R2-Track 5 `P1-23`:
    /// 1. On the SLO zero-denominator path (`total == 0`, e.g., latency SLO where every scanned
    ///    row up to `scan_cap` lacked a duration), `complete` MUST be `false` whenever the scan
    ///    hit its row cap!
    /// 2. Hot+cold catalog view snapshots MUST be published atomically under one versioned lock
    ///    so a segment moving hot -> cold never vanishes between reads during backtest overlap!
    #[tokio::test]
    async fn r2_p1_23_slo_zero_denominator_cap_and_atomic_hot_cold_backtest_snapshot() {
        use nano_spool::storage::catalog::{CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog, SegmentFormat};
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use nano_spool::storage::{ColdTierConfig, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::collections::BTreeMap;

        let dir = std::env::temp_dir().join(format!(
            "nano_r2_p1_23_atomic_slo_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let scope = ScopeSet::unrestricted();

        // Part A: Latency SLO scanning > scan_cap rows that all lack `duration` (`total == 0`).
        let mut recs = Vec::new();
        for i in 0..10u64 {
            let ts = now_ms - (i as i64 + 1) * 1_000;
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 4002, 1, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "http".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4002,
                    "service": { "name": "billing-api" },
                    "status_id": 1,
                    "message": format!("req-{i} without duration")
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, meta) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg-slo-nodur".into(),
                tenant_id: "default".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let catalog = Arc::new(InMemorySegmentCatalog::default());
        let obj_store = Arc::new(InMemoryObjectStore::default());
        obj_store.put("hot/slo_nodur.seg", &seg_bytes).unwrap();

        let mut st_names = BTreeMap::new();
        st_names.insert(1u16, "http".to_string());
        let hot_rec = CatalogSegmentRecord {
            segment_id: meta.segment_id.clone(),
            node_id: "ingest-0".to_string(),
            tier: CatalogTier::Hot,
            compaction_level: 1,
            format: SegmentFormat::Seg,
            object_uri: "mem://hot/slo_nodur.seg".to_string(),
            object_key: "hot/slo_nodur.seg".to_string(),
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: meta.row_count,
            bytes: seg_bytes.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: vec![1],
            source_type_names: st_names.clone(),
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["default".to_string()],
            sha256: nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes)),
            created_at_ms: now_ms,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        catalog.register_segment(hot_rec.clone()).await.unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog.clone(),
                obj_store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );

        // With scan_cap = 5 over 10 rows lacking durations: `total == 0`, `no_data == true`,
        // AND `complete` MUST be `false` because the scan was truncated!
        let slo_capped = backend
            .evaluate_slo_nano_sync_with_scan_cap(
                "billing-api",
                SloSliKind::Latency,
                Some(250.0),
                1,
                &scope,
                now,
                5,
            )
            .unwrap();
        assert_eq!(slo_capped.total, 0);
        assert!(slo_capped.no_data);
        assert!(
            !slo_capped.complete,
            "P1-23: zero-denominator SLO scan hitting row cap MUST return complete=false"
        );

        // With scan_cap = 100 (uncapped) over the same 10 rows: scan is NOT truncated.
        let slo_uncapped = backend
            .evaluate_slo_nano_sync_with_scan_cap(
                "billing-api",
                SloSliKind::Latency,
                Some(250.0),
                1,
                &scope,
                now,
                100,
            )
            .unwrap();
        assert_eq!(slo_uncapped.total, 0);
        assert!(slo_uncapped.no_data);
        assert!(
            slo_uncapped.complete,
            "uncapped zero-denominator scan without degradation remains complete=true"
        );

        // Part B: Atomic hot -> cold transition under a single versioned `PublishedCatalogView`:
        // Capture view #1 (segment in hot), transition hot -> cold in catalog, capture view #2
        // (segment in cold). BOTH views MUST see overlapping data for the window — the segment
        // can NEVER vanish between hot and cold reads!
        let (snap1, pinned1, warn1) = backend.straggler_pinned_snapshot_checked().unwrap();
        assert!(warn1.is_none());
        let v1 = pinned1.as_ref().unwrap().view_version;
        assert_eq!(pinned1.as_ref().unwrap().hot_catalog.len(), 1);
        assert!(snap1.cold_segments.is_empty());

        // Transition segment from Hot -> Cold in catalog (tombstone hot + register cold Parquet).
        catalog
            .tombstone_segments(&[hot_rec.segment_id.clone()], now_ms + 1_000)
            .await
            .unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg-slo-nodur-cold".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: "mem://cold/slo_nodur.parquet".to_string(),
                object_key: "cold/slo_nodur.parquet".to_string(),
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: 512,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![1],
                source_type_names: st_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "d".repeat(64),
                created_at_ms: now_ms + 1_000,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let (snap2, pinned2, warn2) = backend.straggler_pinned_snapshot_checked().unwrap();
        assert!(warn2.is_none());
        let v2 = pinned2.as_ref().unwrap().view_version;
        assert!(v2 > v1, "atomic view version must advance on hot->cold move");
        assert!(pinned2.as_ref().unwrap().hot_catalog.is_empty());
        assert_eq!(snap2.cold_segments.len(), 1);

        // Verify BOTH atomic views report overlapping data (zero gap!) — and view #1 still sees
        // its pinned hot snapshot even after view #2 moved the segment to cold!
        let rbac1 = backend.scope_set_to_rbac_for_snapshot(&scope, &snap1);
        let ov1 = backend
            .check_overlapping_data_for_window_pinned(
                &snap1,
                pinned1.as_ref(),
                &rbac1,
                Some(now_ms - 60_000),
                Some(now_ms),
                false,
            )
            .unwrap();
        assert!(ov1.has_data, "pinned view #1 must still see hot overlap atomically");

        let rbac2 = backend.scope_set_to_rbac_for_snapshot(&scope, &snap2);
        let ov2 = backend
            .check_overlapping_data_for_window_pinned(
                &snap2,
                pinned2.as_ref(),
                &rbac2,
                Some(now_ms - 60_000),
                Some(now_ms),
                false,
            )
            .unwrap();
        assert!(ov2.has_data, "pinned view #2 must see cold overlap atomically");

        // And because `cold/slo_nodur.parquet` is missing in object store, `evaluate_backtest_window`
        // on view #2 MUST fail closed (never return a false empty `Ok(vec![])`!).
        let win = TimeRangeInput {
            start: now - Duration::minutes(1),
            end: now,
        };
        let bt_err = backend
            .evaluate_backtest_window("class_uid=4002", &win, 50, &scope)
            .await
            .expect_err("unreadable cold segment after hot->cold transition must fail closed");
        assert!(
            bt_err.to_string().contains("incomplete") || bt_err.to_string().contains("degraded") || bt_err.to_string().contains("cold"),
            "unexpected backtest error: {bt_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P1-23 residual: Verify `execute_search_sync_with_depth_and_pinned` honors an already-pinned
    /// `PinnedMultiVmCatalogView` (reading hot segment from `v1` even after `published_view`
    /// advances to `v2` via hot->cold transition!) AND `evaluate_backtest_window` returns the
    /// exact matching row cleanly after a real hot->cold Parquet transition (zero blind spot!).
    #[tokio::test]
    async fn astra_r3_p1_23_federated_and_backtest_honor_pinned_hot_view() {
        use nano_spool::query::gear2_duckdb::export_segment_to_parquet_bytes;
        use nano_spool::storage::{
            CatalogSegmentRecord, CatalogTier, ColdTierConfig, InMemoryObjectStore,
            InMemorySegmentCatalog, ObjectStore, SegmentCatalog, SegmentFormat, SegmentReader,
            SegmentWriter, WriterConfig,
        };

        let dir = std::env::temp_dir().join(format!(
            "astra_r3_p1_23_pinned_{}",
            Uuid::now_v7()
        ));
        let scratch = dir.join("scratch");
        std::fs::create_dir_all(&scratch).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let ts = now_ms - 15_000;
        let rec = make_record(
            ts,
            4002,
            "nginx",
            json!({
                "class_uid": 4002,
                "time": ts,
                "message": "pinned-view-unique-event",
                "src_endpoint": { "ip": "10.23.23.23" }
            }),
            1,
        );
        let (seg_bytes, meta) = SegmentWriter::write_to_vec(
            vec![rec],
            WriterConfig {
                segment_id: "seg-p1-23-hot".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&seg_bytes));
        let seg_reader = SegmentReader::open_header(Arc::new(
            nano_spool::storage::MemoryByteReader::new(seg_bytes.clone()),
        ))
        .unwrap();
        let pq_bytes = export_segment_to_parquet_bytes(&seg_reader, &scratch).unwrap();
        let pq_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&pq_bytes));

        let obj_store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let hot_key = "segments/seg-p1-23-hot.seg";
        let cold_key = "cold/seg-p1-23-cold.parquet";
        obj_store.put(hot_key, &seg_bytes).unwrap();
        obj_store.put(cold_key, &pq_bytes).unwrap();

        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let nginx_st_id = deterministic_source_type_id("nginx");
        let nginx_st_names = BTreeMap::from([(nginx_st_id, "nginx".to_string())]);
        let hot_rec = CatalogSegmentRecord {
            segment_id: "seg-p1-23-hot".into(),
            node_id: "ingest-0".to_string(),
            tier: CatalogTier::Hot,
            compaction_level: 0,
            format: SegmentFormat::Seg,
            object_uri: format!("mem://{hot_key}"),
            object_key: hot_key.to_string(),
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_9,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: meta.row_count,
            bytes: seg_bytes.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: vec![nginx_st_id],
            source_type_names: nginx_st_names.clone(),
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: vec!["default".to_string()],
            sha256: seg_sha,
            created_at_ms: now_ms,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        catalog.register_segment(hot_rec.clone()).await.unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog.clone(),
                obj_store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        // 1. Capture pinned atomic view `v1` while the segment is in Hot!
        let (snap1, pinned1, warn1) = backend.straggler_pinned_snapshot_checked().unwrap();
        assert!(warn1.is_none());
        let pinned1 = pinned1.expect("multi-vm backend must return PinnedMultiVmCatalogView");
        assert_eq!(pinned1.hot_catalog.len(), 1);

        // 2. Transition the segment from Hot -> Cold in catalog and advance `published_view` -> `v2`!
        catalog
            .tombstone_segments(&[hot_rec.segment_id.clone()], now_ms + 1_000)
            .await
            .unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg-p1-23-cold".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: format!("mem://{cold_key}"),
                object_key: cold_key.to_string(),
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: pq_bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![nginx_st_id],
                source_type_names: nginx_st_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: pq_sha,
                created_at_ms: now_ms + 1_000,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        let (_snap2, pinned2, warn2) = backend.straggler_pinned_snapshot_checked().unwrap();
        assert!(warn2.is_none());
        let pinned2 = pinned2.unwrap();
        assert!(pinned2.view_version > pinned1.view_version);
        assert!(pinned2.hot_catalog.is_empty());

        // 3. Re-entering search with the ALREADY-PINNED `v1` hot view MUST still resolve & return
        //    the hot segment (not re-fetch empty `v2` hot catalog)!
        let search_input = SearchRequest {
            query: "class_uid=4002".to_string(),
            time_range: TimeRangeInput {
                start: now - Duration::minutes(5),
                end: now + Duration::minutes(1),
            },
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let res_pinned = backend
            .execute_search_sync_with_depth_and_pinned(
                &search_input,
                &scope,
                0,
                Some((snap1, Some(pinned1))),
                None,
            )
            .expect("P1-23: search honoring pinned hot view v1 must succeed even after v2 transition");
        assert_eq!(
            res_pinned.results.len(),
            1,
            "P1-23: pinned hot view v1 must return the matching hot event"
        );
        assert_eq!(
            res_pinned.results[0]["message"],
            json!("pinned-view-unique-event")
        );

        // 4. Backtest on the transitioned store (`v2`, segment now in Cold Parquet) ALSO returns
        //    the exact matching event cleanly with zero gap!
        let win = TimeRangeInput {
            start: now - Duration::minutes(5),
            end: now + Duration::minutes(1),
        };
        let bt_rows = backend
            .evaluate_backtest_window("class_uid=4002", &win, 50, &scope)
            .await
            .expect("P1-23: backtest after hot->cold Parquet transition must find the segment");
        assert_eq!(bt_rows.len(), 1);
        assert_eq!(bt_rows[0]["message"], json!("pinned-view-unique-event"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P3-W3: Verify Zero-Postgres & Zero-Segment-Rescan identity fast paths in `stragglers.rs`
    /// backed by an in-memory `EntityDirectorySnapshot`:
    /// - 3 rotating DHCP eras on one IP resolve exact historical hostnames & users in RAM with
    ///   NO `pg_pool` attached and NO segments in the store.
    /// - `display_name`, `department`, `email`, `title` populate from the synced RAM profile.
    /// - Windows SID (`S-1-5-21-...`) resolves to username + profile across both single & batch APIs.
    /// - Restricted RBAC denying `"dhcp"` skips the denied DHCP lease and returns the allowed EDR
    ///   lease (or falls back cleanly to RBAC-filtered segment scan while still enriching from RAM).
    #[tokio::test]
    async fn p3_w3_entity_directory_zero_pg_3_dhcp_eras_sid_and_rbac_fast_path() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            IdentitySensorObservation, PgUserRegistryInput, SegmentIdentitySidecar,
            ENTITY_DIR_PRIORITY_DHCP, ENTITY_DIR_PRIORITY_EDR_DEVICE,
        };
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use std::net::Ipv4Addr;

        let dir = std::env::temp_dir().join(format!("p3_w3_entity_dir_fast_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let t0 = (now - Duration::hours(6)).timestamp_millis();
        let h1 = 3_600_000i64;
        let ip = IpAddr::V4(Ipv4Addr::new(10, 50, 1, 99));
        let dhcp_id = deterministic_source_type_id("dhcp");
        let edr_id = deterministic_source_type_id("crowdstrike");
        let carol_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";

        let mut source_type_names = BTreeMap::new();
        source_type_names.insert(dhcp_id, "dhcp".to_string());
        source_type_names.insert(edr_id, "crowdstrike".to_string());

        let sidecar = SegmentIdentitySidecar {
            segment_id: "seg-ed-test".to_string(),
            tenant_id: "default".to_string(),
            min_event_time_ms: t0,
            max_event_time_ms: t0 + 6 * h1,
            source_type_names,
            sid_bindings: Vec::new(),
            sensor_bindings: vec![IdentitySensorObservation {
                sensor_id: "aid-9901".to_string(),
                hostname: "ws-era1".to_string(),
                fqdn: Some("ws-era1.corp.local".to_string()),
                os_name: Some("Windows 11".to_string()),
                source_type_id: edr_id,
                observed_at_ms: t0 + h1,
            }],
            ip_intervals: vec![
                // Era 1: [t0, t0 + 2h] -> ws-era1 / alice (DHCP)
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("ws-era1".to_string()),
                    user: Some("alice".to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: dhcp_id,
                    valid_from_ms: t0,
                    valid_to_ms: t0 + 2 * h1,
                },
                // Era 2: [t0 + 2h + 1ms, t0 + 4h] -> ws-era2 / bob (DHCP)
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("ws-era2".to_string()),
                    user: Some("bob".to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: dhcp_id,
                    valid_from_ms: t0 + 2 * h1 + 1,
                    valid_to_ms: t0 + 4 * h1,
                },
                // Era 2 concurrent allowed EDR lease (lower priority than DHCP, same-machine FQDN
                // so tightened `>= 2` overlapping-host ambiguity guard allows DHCP to win cleanly)
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("ws-era2.corp.local".to_string()),
                    user: Some("bob".to_string()),
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    source_type_id: edr_id,
                    valid_from_ms: t0 + 2 * h1 + 1,
                    valid_to_ms: t0 + 4 * h1,
                },
                // Era 3: [t0 + 4h + 1ms, t0 + 6h] -> ws-era3 / carol SID (DHCP)
                IdentityIpIntervalObservation {
                    ip,
                    hostname: Some("ws-era3".to_string()),
                    user: Some(carol_sid.to_string()),
                    priority: ENTITY_DIR_PRIORITY_DHCP,
                    source_type_id: dhcp_id,
                    valid_from_ms: t0 + 4 * h1 + 1,
                    valid_to_ms: t0 + 6 * h1,
                },
            ],
        };

        let mut builder = EntityDirectoryBuilder::new(90);
        builder.fold_sidecar(&sidecar);
        builder.apply_pg_user_registry(
            "default",
            vec![
                PgUserRegistryInput {
                    external_id: Some("ext-alice".to_string()),
                    username: "alice".to_string(),
                    upn: Some("alice@corp.io".to_string()),
                    email: Some("alice@corp.io".to_string()),
                    display_name: Some("Alice Anderson".to_string()),
                    department: Some("Security".to_string()),
                    title: Some("Staff SecEng".to_string()),
                },
                PgUserRegistryInput {
                    external_id: Some("ext-bob".to_string()),
                    username: "bob".to_string(),
                    upn: Some("bob@corp.io".to_string()),
                    email: Some("bob@corp.io".to_string()),
                    display_name: Some("Bob Builder".to_string()),
                    department: Some("Platform".to_string()),
                    title: Some("Principal SRE".to_string()),
                },
                PgUserRegistryInput {
                    external_id: Some(carol_sid.to_string()),
                    username: "carol".to_string(),
                    upn: Some("carol@corp.io".to_string()),
                    email: Some("carol@corp.io".to_string()),
                    display_name: Some("Carol Chen".to_string()),
                    department: Some("Finance".to_string()),
                    title: Some("VP Finance".to_string()),
                },
            ],
            (1, 3),
            now.timestamp_millis(),
        );
        let ed_snap = builder.build_snapshot(now.timestamp_millis(), 1, "test-rev-1".to_string());
        assert!(ed_snap.pg_user_registry_synced_at_ms().is_some());
        assert!(
            !allow_pg_user_registry_fallback(Some(&ed_snap)),
            "PG fallback must be disabled once EntityDirectorySnapshot has a PG sync timestamp"
        );
        assert!(parse_entity_dir_pg_fallback_value(None));
        assert!(parse_entity_dir_pg_fallback_value(Some("true")));
        assert!(parse_entity_dir_pg_fallback_value(Some("1")));
        assert!(!parse_entity_dir_pg_fallback_value(Some("false")));
        assert!(!parse_entity_dir_pg_fallback_value(Some("0")));
        save_entity_directory_snapshot(&dir, &ed_snap).unwrap();

        // Open backend with ZERO segments on disk and NO Postgres pool attached!
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        assert!(backend.pg_pool().is_none());
        let live_snap = backend.straggler_snapshot();
        assert!(live_snap.segments.is_empty());
        assert!(live_snap.entity_directory.is_some());

        let unrestricted = ScopeSet::unrestricted();
        let dt1 = DateTime::<Utc>::from_timestamp_millis(t0 + h1).unwrap();
        let dt2 = DateTime::<Utc>::from_timestamp_millis(t0 + 3 * h1).unwrap();
        let dt3 = DateTime::<Utc>::from_timestamp_millis(t0 + 5 * h1).unwrap();

        // 1. Single-IP point-in-time resolution across all 3 rotating DHCP eras (ZERO PG, ZERO segments).
        let obs1 = backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt1, &unrestricted, None)
            .unwrap()
            .expect("Era 1 hit");
        assert_eq!(obs1.hostname.as_deref(), Some("ws-era1"));
        assert_eq!(obs1.user.as_deref(), Some("alice"));
        assert_eq!(obs1.display_name.as_deref(), Some("Alice Anderson"));
        assert_eq!(obs1.department.as_deref(), Some("Security"));
        assert_eq!(obs1.email.as_deref(), Some("alice@corp.io"));
        assert_eq!(obs1.title.as_deref(), Some("Staff SecEng"));
        assert_eq!(obs1.source.as_deref(), Some("dhcp"));

        let obs2 = backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt2, &unrestricted, None)
            .unwrap()
            .expect("Era 2 hit");
        assert_eq!(obs2.hostname.as_deref(), Some("ws-era2"));
        assert_eq!(obs2.user.as_deref(), Some("bob"));
        assert_eq!(obs2.display_name.as_deref(), Some("Bob Builder"));
        assert_eq!(obs2.department.as_deref(), Some("Platform"));
        assert_eq!(obs2.email.as_deref(), Some("bob@corp.io"));
        assert_eq!(obs2.title.as_deref(), Some("Principal SRE"));

        let obs3 = backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt3, &unrestricted, None)
            .unwrap()
            .expect("Era 3 hit (with SID resolved to username)");
        assert_eq!(obs3.hostname.as_deref(), Some("ws-era3"));
        assert_eq!(obs3.user.as_deref(), Some("carol"));
        assert_eq!(obs3.display_name.as_deref(), Some("Carol Chen"));
        assert_eq!(obs3.department.as_deref(), Some("Finance"));
        assert_eq!(obs3.email.as_deref(), Some("carol@corp.io"));
        assert_eq!(obs3.title.as_deref(), Some("VP Finance"));

        // 2. Batch pipe resolution across the full 6-hour window preserves all 3 rotating DHCP eras.
        let batch_ip = backend.resolve_identities_batch_for_pipe_sync(
            "ip",
            &["10.50.1.99".to_string()],
            t0,
            t0 + 6 * h1,
            std::time::Duration::from_secs(86_400),
            &unrestricted,
            None,
        );
        let timeline = batch_ip
            .get("10.50.1.99")
            .expect("batch timeline present for 10.50.1.99");
        let asof_pick = |ts_ms: i64| -> &crate::nano_ocsf::pipes::ResolvedIdentity {
            let cut = timeline.partition_point(|(ts, _, _)| *ts <= ts_ms);
            timeline[..cut]
                .iter()
                .rev()
                .find(|(ts, _, _)| ts_ms - *ts <= 86_400_000)
                .map(|(_, _, id)| id)
                .expect("ASOF hit")
        };
        let b1 = asof_pick(t0 + h1);
        assert_eq!(b1.hostname.as_deref(), Some("ws-era1"));
        assert_eq!(b1.user.as_deref(), Some("alice"));
        assert_eq!(b1.department.as_deref(), Some("Security"));
        assert_eq!(b1.title.as_deref(), Some("Staff SecEng"));
        assert_eq!(b1.display_name.as_deref(), Some("Alice Anderson"));
        assert_eq!(b1.email.as_deref(), Some("alice@corp.io"));

        let b2 = asof_pick(t0 + 3 * h1);
        assert_eq!(b2.hostname.as_deref(), Some("ws-era2"));
        assert_eq!(b2.user.as_deref(), Some("bob"));
        assert_eq!(b2.department.as_deref(), Some("Platform"));

        let b3 = asof_pick(t0 + 5 * h1);
        assert_eq!(b3.hostname.as_deref(), Some("ws-era3"));
        assert_eq!(b3.user.as_deref(), Some("carol"));
        assert_eq!(b3.department.as_deref(), Some("Finance"));
        assert_eq!(b3.title.as_deref(), Some("VP Finance"));

        // 3. Direct SID resolution (single + batch) returns username + full profile with zero PG.
        let sid_single = backend
            .resolve_identity_value_for_pipe_sync(
                "user",
                carol_sid,
                t0 + 5 * h1,
                std::time::Duration::from_secs(86_400),
                &unrestricted,
                None,
            )
            .expect("SID resolved via single pipe resolver");
        assert_eq!(sid_single.user.as_deref(), Some("carol"));
        assert_eq!(sid_single.display_name.as_deref(), Some("Carol Chen"));
        assert_eq!(sid_single.department.as_deref(), Some("Finance"));
        assert_eq!(sid_single.email.as_deref(), Some("carol@corp.io"));
        assert_eq!(sid_single.title.as_deref(), Some("VP Finance"));

        let sid_batch = backend.resolve_identities_batch_for_pipe_sync(
            "user",
            &[carol_sid.to_string()],
            t0,
            t0 + 6 * h1,
            std::time::Duration::from_secs(86_400),
            &unrestricted,
            None,
        );
        let sid_entry = &sid_batch
            .get(&carol_sid.to_ascii_lowercase())
            .expect("SID resolved via batch pipe resolver")[0]
            .2;
        assert_eq!(sid_entry.user.as_deref(), Some("carol"));
        assert_eq!(sid_entry.display_name.as_deref(), Some("Carol Chen"));
        assert_eq!(sid_entry.department.as_deref(), Some("Finance"));
        assert_eq!(sid_entry.title.as_deref(), Some("VP Finance"));

        // 4. Sensor ID lookup resolves host + FQDN + user profile from RAM.
        let sensor_id_res = backend
            .resolve_identity_value_for_pipe_sync(
                "host",
                "aid-9901",
                t0 + h1,
                std::time::Duration::from_secs(86_400),
                &unrestricted,
                None,
            )
            .expect("sensor ID resolved from RAM");
        assert_eq!(sensor_id_res.hostname.as_deref(), Some("ws-era1"));
        assert_eq!(sensor_id_res.fqdn.as_deref(), Some("ws-era1.corp.local"));
        assert_eq!(sensor_id_res.user.as_deref(), Some("alice"));
        assert_eq!(sensor_id_res.department.as_deref(), Some("Security"));

        // 5. Async `enrich_user_registry_metadata` serves from RAM with zero PG pool.
        let (dn, dept, em, title) = backend.enrich_user_registry_metadata("alice").await;
        assert_eq!(dn.as_deref(), Some("Alice Anderson"));
        assert_eq!(dept.as_deref(), Some("Security"));
        assert_eq!(em.as_deref(), Some("alice@corp.io"));
        assert_eq!(title.as_deref(), Some("Staff SecEng"));

        // 6. Restricted RBAC denying "dhcp" skips the denied DHCP lease and resolves the allowed EDR lease.
        let deny_dhcp = ScopeSet::from_denied(["dhcp".to_string()].into_iter().collect());
        let edr_obs = backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt2, &deny_dhcp, None)
            .unwrap()
            .expect("allowed EDR lease must win when DHCP is denied");
        assert_eq!(edr_obs.hostname.as_deref(), Some("ws-era2.corp.local"));
        assert_eq!(edr_obs.source.as_deref(), Some("crowdstrike"));
        assert_eq!(edr_obs.user.as_deref(), Some("bob"));
        assert_eq!(edr_obs.department.as_deref(), Some("Platform"));

        let batch_deny_dhcp = backend.resolve_identities_batch_for_pipe_sync(
            "ip",
            &["10.50.1.99".to_string()],
            t0 + 2 * h1 + 1,
            t0 + 4 * h1,
            std::time::Duration::from_secs(86_400),
            &deny_dhcp,
            None,
        );
        let edr_batch = &batch_deny_dhcp
            .get("10.50.1.99")
            .expect("batch allowed EDR lease")[0]
            .2;
        assert_eq!(edr_batch.hostname.as_deref(), Some("ws-era2.corp.local"));
        assert_eq!(edr_batch.source.as_deref(), Some("crowdstrike"));

        // At Era 1 (only denied DHCP exists and zero segments on disk): must fail closed -> None.
        assert!(backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt1, &deny_dhcp, None)
            .unwrap()
            .is_none());

        // 7. When an allowed raw segment exists during Era 1, denied DHCP triggers RBAC-filtered
        //    segment fallback AND still enriches user profile from RAM with zero Postgres!
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("okta_fb.seg"),
            vec![make_record(
                t0 + 1_800_000,
                3002,
                "okta",
                json!({
                    "class_uid": 3002,
                    "src_endpoint": { "ip": "10.50.1.99", "hostname": "okta-fallback-host" },
                    "user": { "name": "alice", "email_addr": "alice@corp.io" }
                }),
                42,
            )],
            WriterConfig {
                segment_id: "okta_fb".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "okta_fb.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let fb_obs = backend
            .resolve_identity_ip_for_tenant_sync("10.50.1.99", dt1, &deny_dhcp, None)
            .unwrap()
            .expect("RBAC-filtered segment fallback must resolve allowed okta event");
        assert_eq!(fb_obs.hostname.as_deref(), Some("okta-fallback-host"));
        assert_eq!(fb_obs.source.as_deref(), Some("okta"));
        assert_eq!(fb_obs.user.as_deref(), Some("alice"));
        assert_eq!(fb_obs.display_name.as_deref(), Some("Alice Anderson"));
        assert_eq!(fb_obs.department.as_deref(), Some("Security"));
        assert_eq!(fb_obs.title.as_deref(), Some("Staff SecEng"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn entity_directory_ambiguous_nat_historical_host_user_and_restricted_profile_gates() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            PgUserRegistryInput, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_DHCP,
            ENTITY_DIR_PRIORITY_EDR_DEVICE,
        };

        let dir = std::env::temp_dir().join(format!(
            "p3_fable_fixes_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let t_now: i64 = 1_750_000_000_000;
        let day_ms: i64 = 86_400_000;
        let max_age = std::time::Duration::from_secs(86_400);
        let t_old = t_now - 20 * day_ms;
        let t_gap = t_now - 10 * day_ms;

        let st_dhcp = nano_spool::ingest::deterministic_source_type_id("dhcp");
        let st_okta = nano_spool::ingest::deterministic_source_type_id("okta");
        let st_hr = nano_spool::ingest::deterministic_source_type_id("hr_payroll");

        let mut builder = EntityDirectoryBuilder::new(90);
        // 1. Shared NAT IP (`10.200.0.1`) with 5 distinct hostnames within 2 minutes -> Ambiguous!
        let mut ip_intervals = Vec::new();
        for i in 1..=5u8 {
            ip_intervals.push(IdentityIpIntervalObservation {
                ip: "10.200.0.1".parse().unwrap(),
                hostname: Some(format!("nat-client-{i}")),
                user: Some(format!("nat_user_{i}")),
                source_type_id: st_dhcp,
                priority: ENTITY_DIR_PRIORITY_DHCP,
                valid_from_ms: t_now - 60_000,
                valid_to_ms: t_now,
            });
        }
        // 2. Host `wkstn-roam` + user `roamer`:
        //    - Era 1 (20 days ago): IP `10.1.1.10`
        //    - Gap (10 days ago): no active lease within 24h max_age
        //    - Era 2 (today): IP `10.1.2.20`
        ip_intervals.push(IdentityIpIntervalObservation {
            ip: "10.1.1.10".parse().unwrap(),
            hostname: Some("wkstn-roam".to_string()),
            user: Some("roamer".to_string()),
            source_type_id: st_okta,
            priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
            valid_from_ms: t_old - 3_600_000,
            valid_to_ms: t_old,
        });
        ip_intervals.push(IdentityIpIntervalObservation {
            ip: "10.1.2.20".parse().unwrap(),
            hostname: Some("wkstn-roam".to_string()),
            user: Some("roamer".to_string()),
            source_type_id: st_okta,
            priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
            valid_from_ms: t_now - 3_600_000,
            valid_to_ms: t_now,
        });
        // 3. `exec_cfo` observed ONLY in denied source `hr_payroll`; `alice` observed in allowed `okta`.
        ip_intervals.push(IdentityIpIntervalObservation {
            ip: "10.99.0.5".parse().unwrap(),
            hostname: Some("cfo-macbook".to_string()),
            user: Some("exec_cfo".to_string()),
            source_type_id: st_hr,
            priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
            valid_from_ms: t_now - 3_600_000,
            valid_to_ms: t_now,
        });
        ip_intervals.push(IdentityIpIntervalObservation {
            ip: "10.10.0.5".parse().unwrap(),
            hostname: Some("alice-laptop".to_string()),
            user: Some("alice".to_string()),
            source_type_id: st_okta,
            priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
            valid_from_ms: t_now - 3_600_000,
            valid_to_ms: t_now,
        });

        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-ed-fable".into(),
            tenant_id: "default".into(),
            min_event_time_ms: t_old - 3_600_000,
            max_event_time_ms: t_now,
            source_type_names: BTreeMap::from([
                (st_dhcp, "dhcp".into()),
                (st_okta, "okta".into()),
                (st_hr, "hr_payroll".into()),
            ]),
            sid_bindings: Vec::new(),
            sensor_bindings: Vec::new(),
            ip_intervals,
        });
        builder.apply_pg_user_registry(
            "default",
            vec![
                PgUserRegistryInput {
                    external_id: Some("ext-cfo".into()),
                    username: "exec_cfo".into(),
                    upn: Some("cfo@corp.io".into()),
                    email: Some("cfo@corp.io".into()),
                    display_name: Some("Chief Financial Officer".into()),
                    department: Some("Executive".into()),
                    title: Some("CFO".into()),
                },
                PgUserRegistryInput {
                    external_id: Some("ext-vip".into()),
                    username: "unseen_vip".into(),
                    upn: Some("vip@corp.io".into()),
                    email: Some("vip@corp.io".into()),
                    display_name: Some("Board Member".into()),
                    department: Some("Board".into()),
                    title: Some("Director".into()),
                },
                PgUserRegistryInput {
                    external_id: Some("ext-alice".into()),
                    username: "alice".into(),
                    upn: Some("alice@corp.io".into()),
                    email: Some("alice@corp.io".into()),
                    display_name: Some("Alice Anderson".into()),
                    department: Some("Security".into()),
                    title: Some("SecEng".into()),
                },
            ],
            (1, 3),
            t_now,
        );

        let ed_snap = builder.build_snapshot(t_now, 0, "rev-fable".into());
        save_entity_directory_snapshot(&dir, &ed_snap).unwrap();
        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let open_scope = ScopeSet::unrestricted();
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        // (A) Ambiguous NAT IP MUST refuse attribution (return None, never bind a random host).
        let dt_now = DateTime::<Utc>::from_timestamp_millis(t_now - 10_000).unwrap();
        assert!(
            backend
                .resolve_identity_ip_for_tenant_sync("10.200.0.1", dt_now, &open_scope, None)
                .unwrap()
                .is_none(),
            "NAT IP with 5 active hosts in 5m must return None (Ambiguous)"
        );
        assert!(
            backend
                .resolve_identity_value_for_pipe_sync(
                    "ip",
                    "10.200.0.1",
                    t_now - 10_000,
                    max_age,
                    &open_scope,
                    None,
                )
                .is_none()
        );

        // (B) Host & User resolution MUST respect `event_time_ms` and `max_age`!
        let host_old = backend
            .resolve_identity_value_for_pipe_sync(
                "host",
                "wkstn-roam",
                t_old - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("20-day-old host event must resolve to Era 1 IP");
        assert_eq!(host_old.ip.as_deref(), Some("10.1.1.10"));

        let host_gap = backend.resolve_identity_value_for_pipe_sync(
            "host",
            "wkstn-roam",
            t_gap,
            max_age,
            &open_scope,
            None,
        );
        assert!(
            host_gap.is_none(),
            "host event in 10-day gap outside max_age must NOT blindly attach today's lease: {host_gap:?}"
        );

        let host_now = backend
            .resolve_identity_value_for_pipe_sync(
                "host",
                "wkstn-roam",
                t_now - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("today's host event must resolve to Era 2 IP");
        assert_eq!(host_now.ip.as_deref(), Some("10.1.2.20"));

        let user_old = backend
            .resolve_identity_value_for_pipe_sync(
                "user",
                "roamer",
                t_old - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("20-day-old user event must resolve to Era 1 IP");
        assert_eq!(user_old.ip.as_deref(), Some("10.1.1.10"));

        let user_gap = backend.resolve_identity_value_for_pipe_sync(
            "user",
            "roamer",
            t_gap,
            max_age,
            &open_scope,
            None,
        );
        assert!(
            user_gap.is_none(),
            "user event in 10-day gap outside max_age must NOT blindly attach today's lease: {user_gap:?}"
        );

        // (C) Restricted RBAC caller MUST NOT receive org-wide directory profiles (`email`,
        //     `department`, `title`) for users not observed in an allowed source!
        assert!(
            backend
                .resolve_identity_value_for_pipe_sync(
                    "user",
                    "exec_cfo",
                    t_now - 1_000,
                    max_age,
                    &restricted,
                    None,
                )
                .is_none(),
            "restricted caller must not get directory profile for user seen only in denied source"
        );
        assert!(
            backend
                .resolve_identity_value_for_pipe_sync(
                    "user",
                    "unseen_vip",
                    t_now - 1_000,
                    max_age,
                    &restricted,
                    None,
                )
                .is_none(),
            "restricted caller must not enumerate org-wide user_registry profiles"
        );
        // Unrestricted admin CAN resolve org-wide directory profiles.
        let vip_open = backend
            .resolve_identity_value_for_pipe_sync(
                "user",
                "unseen_vip",
                t_now - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("unrestricted caller should resolve directory-only user");
        assert_eq!(vip_open.email.as_deref(), Some("vip@corp.io"));
        assert_eq!(vip_open.department.as_deref(), Some("Board"));
        assert_eq!(vip_open.title.as_deref(), Some("Director"));
        // Restricted caller CAN resolve `alice` because `alice` was observed in allowed source `okta`.
        let alice_restricted = backend
            .resolve_identity_value_for_pipe_sync(
                "user",
                "alice",
                t_now - 1_000,
                max_age,
                &restricted,
                None,
            )
            .expect("restricted caller should resolve user observed in allowed source");
        assert_eq!(alice_restricted.hostname.as_deref(), Some("alice-laptop"));
        assert_eq!(alice_restricted.department.as_deref(), Some("Security"));
        assert_eq!(alice_restricted.title.as_deref(), Some("SecEng"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn entity_directory_over_100k_entries_triggers_historical_fallback() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, IdentityIpIntervalObservation,
            IdentitySensorObservation, SegmentIdentitySidecar, ENTITY_DIR_PRIORITY_EDR_DEVICE,
        };
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };

        let dir = std::env::temp_dir().join(format!(
            "r2_ed_100k_fallback_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let t_now: i64 = 1_750_000_000_000;
        let day_ms: i64 = 86_400_000;
        let t_old = t_now - 10 * day_ms;
        let max_age = std::time::Duration::from_secs(86_400);
        let st_edr = nano_spool::ingest::deterministic_source_type_id("crowdstrike");

        // Build an `EntityDirectorySnapshot` exceeding the 100,000-entry reverse-scan cap
        // (`total_entries() > 100_000`) while holding a host/user whose latest lease is at `t_now`
        // and whose historical lease at `t_old` lives in a segment on disk.
        let mut builder = EntityDirectoryBuilder::new(90);
        let mut sensor_bindings = Vec::with_capacity(100_005);
        for i in 0..100_005u32 {
            sensor_bindings.push(IdentitySensorObservation {
                sensor_id: format!("s{i}"),
                hostname: format!("h{i}"),
                fqdn: None,
                os_name: None,
                source_type_id: st_edr,
                observed_at_ms: t_now,
            });
        }
        builder.fold_sidecar(&SegmentIdentitySidecar {
            segment_id: "seg-big-ed".into(),
            tenant_id: "default".into(),
            min_event_time_ms: t_old - 3_600_000,
            max_event_time_ms: t_now,
            source_type_names: BTreeMap::from([(st_edr, "crowdstrike".into())]),
            sid_bindings: Vec::new(),
            sensor_bindings,
            ip_intervals: vec![
                IdentityIpIntervalObservation {
                    ip: "10.77.1.10".parse().unwrap(),
                    hostname: Some("wkstn-big".into()),
                    user: Some("big_roamer".into()),
                    source_type_id: st_edr,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    valid_from_ms: t_old - 3_600_000,
                    valid_to_ms: t_old,
                },
                IdentityIpIntervalObservation {
                    ip: "10.77.2.20".parse().unwrap(),
                    hostname: Some("wkstn-big".into()),
                    user: Some("big_roamer".into()),
                    source_type_id: st_edr,
                    priority: ENTITY_DIR_PRIORITY_EDR_DEVICE,
                    valid_from_ms: t_now - 3_600_000,
                    valid_to_ms: t_now,
                },
            ],
        });
        let ed_snap = builder.build_snapshot(t_now, 0, "rev-100k".into());
        assert!(
            ed_snap.total_entries() > ENTITY_DIR_HISTORICAL_SCAN_MAX_ENTRIES,
            "expected >100k entries, got {}",
            ed_snap.total_entries()
        );

        let open_scope = ScopeSet::unrestricted();
        let rbac = RbacScope::unrestricted();

        // 1. Direct unit check: BOTH host & user reverse lookup MUST return `fallback_required = true`
        //    instead of silently returning `(None, false)` when `total_entries() > 100_000`!
        let (host_hit, host_fallback) = resolve_host_from_entity_directory(
            &ed_snap,
            "default",
            "wkstn-big",
            t_old - 1_000,
            max_age.as_millis() as i64,
            &rbac,
            &open_scope,
        );
        assert!(host_hit.is_none());
        assert!(
            host_fallback,
            "host reverse lookup over >100k entries MUST return fallback_required=true"
        );

        let (user_hit, _, user_fallback) = resolve_user_from_entity_directory(
            &ed_snap,
            "default",
            "big_roamer",
            t_old - 1_000,
            max_age.as_millis() as i64,
            &rbac,
            &open_scope,
        );
        assert!(user_hit.is_none());
        assert!(
            user_fallback,
            "user reverse lookup over >100k entries MUST return fallback_required=true"
        );

        // 2. End-to-end check: `NanoOcsfBackend` uses `fallback_required = true` to fall back to the
        //    raw segment on disk and recover the historical `10.77.1.10` IP for BOTH host & user!
        save_entity_directory_snapshot(&dir, &ed_snap).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("hist_fb.seg"),
            vec![make_record(
                t_old - 1_800_000,
                3002,
                "crowdstrike",
                json!({
                    "class_uid": 3002,
                    "src_endpoint": { "ip": "10.77.1.10", "hostname": "wkstn-big" },
                    "user": { "name": "big_roamer" }
                }),
                77,
            )],
            WriterConfig {
                segment_id: "hist_fb".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "hist_fb.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let resolved_host = backend
            .resolve_identity_value_for_pipe_sync(
                "host",
                "wkstn-big",
                t_old - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("segment-scan fallback must resolve historical host IP when ED > 100k entries");
        assert_eq!(resolved_host.ip.as_deref(), Some("10.77.1.10"));

        let resolved_user = backend
            .resolve_identity_value_for_pipe_sync(
                "user",
                "big_roamer",
                t_old - 1_000,
                max_age,
                &open_scope,
                None,
            )
            .expect("segment-scan fallback must resolve historical user IP when ED > 100k entries");
        assert_eq!(resolved_user.ip.as_deref(), Some("10.77.1.10"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fable_p2_12_enrich_user_registry_metadata_for_tenant_uses_caller_tenant() {
        use nano_spool::storage::entity_directory::{
            save_entity_directory_snapshot, EntityDirectoryBuilder, PgUserRegistryInput,
        };

        let dir = std::env::temp_dir().join(format!(
            "fable_p2_12_tenant_profile_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();
        let mut builder = EntityDirectoryBuilder::new(90);
        builder.apply_pg_user_registry(
            "tenant_a",
            vec![PgUserRegistryInput {
                username: "alice".to_string(),
                upn: Some("alice@tenant-a.example".to_string()),
                email: Some("alice@tenant-a.example".to_string()),
                display_name: Some("Alice TenantA".to_string()),
                department: Some("EngA".to_string()),
                title: Some("LeadA".to_string()),
                external_id: None,
            }],
            (now_ms, 1),
            now_ms,
        );
        builder.apply_pg_user_registry(
            "tenant_b",
            vec![PgUserRegistryInput {
                username: "alice".to_string(),
                upn: Some("alice@tenant-b.example".to_string()),
                email: Some("alice@tenant-b.example".to_string()),
                display_name: Some("Alice TenantB".to_string()),
                department: Some("FinB".to_string()),
                title: Some("DirB".to_string()),
                external_id: None,
            }],
            (now_ms, 1),
            now_ms,
        );
        let snap = builder.build_snapshot(now_ms, 0, "rev1".to_string());
        save_entity_directory_snapshot(&dir, &snap).unwrap();

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let (dn_a, dept_a, email_a, title_a) = backend
            .enrich_user_registry_metadata_for_tenant("alice", Some("tenant_a"))
            .await;
        assert_eq!(dn_a.as_deref(), Some("Alice TenantA"));
        assert_eq!(dept_a.as_deref(), Some("EngA"));
        assert_eq!(email_a.as_deref(), Some("alice@tenant-a.example"));
        assert_eq!(title_a.as_deref(), Some("LeadA"));

        let (dn_b, dept_b, email_b, title_b) = backend
            .enrich_user_registry_metadata_for_tenant("alice", Some("tenant_b"))
            .await;
        assert_eq!(dn_b.as_deref(), Some("Alice TenantB"));
        assert_eq!(dept_b.as_deref(), Some("FinB"));
        assert_eq!(email_b.as_deref(), Some("alice@tenant-b.example"));
        assert_eq!(title_b.as_deref(), Some("DirB"));

        let (dn_default, _, _, _) = backend
            .enrich_user_registry_metadata_for_tenant("alice", None)
            .await;
        assert!(dn_default.is_none(), "default tenant must not leak tenant_a/tenant_b profile");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v262_rc4_multi_vm_resolve_identity_zero_open_overlap_lazy_fallback_and_cancel() {
        use std::sync::atomic::AtomicBool;
        use std::sync::Mutex;

        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectMeta, ObjectStore};
        use nano_spool::storage::{ColdTierConfig, SegmentWriter, WriterConfig};
        use nano_spool::types::OcsfVersion;

        struct CountingStore {
            inner: InMemoryObjectStore,
            reads: Mutex<Vec<String>>,
        }
        impl CountingStore {
            fn new() -> Self {
                Self {
                    inner: InMemoryObjectStore::new(),
                    reads: Mutex::new(Vec::new()),
                }
            }
            fn take_reads(&self) -> Vec<String> {
                std::mem::take(&mut *self.reads.lock().unwrap())
            }
        }
        impl ObjectStore for CountingStore {
            fn head(&self, key: &str) -> nano_spool::storage::Result<ObjectMeta> {
                self.reads.lock().unwrap().push(key.to_string());
                self.inner.head(key)
            }
            fn get_range(
                &self,
                key: &str,
                offset: u64,
                len: usize,
            ) -> nano_spool::storage::Result<Vec<u8>> {
                self.reads.lock().unwrap().push(key.to_string());
                self.inner.get_range(key, offset, len)
            }
            fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
                self.reads.lock().unwrap().push(key.to_string());
                self.inner.get_all(key)
            }
            fn put(&self, key: &str, data: &[u8]) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put(key, data)
            }
            fn put_if_match(
                &self,
                key: &str,
                data: &[u8],
                expected_etag: Option<&str>,
            ) -> nano_spool::storage::Result<ObjectMeta> {
                self.inner.put_if_match(key, data, expected_etag)
            }
            fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
                self.inner.delete(key)
            }
            fn list_prefix(&self, prefix: &str) -> nano_spool::storage::Result<Vec<ObjectMeta>> {
                self.inner.list_prefix(prefix)
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "v262_rc4_mvm_resolve_id_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let store = Arc::new(CountingStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let now_ms = Utc::now().timestamp_millis();
        let st_okta = deterministic_source_type_id("okta");

        let (bytes, meta) = SegmentWriter::write_to_vec(
            vec![make_record(
                now_ms - 30_000,
                3002,
                "okta",
                json!({
                    "class_uid": 3002,
                    "src_endpoint": { "ip": "10.88.1.42", "hostname": "wkstn-mvm-42" },
                    "user": { "name": "alice.mvm" }
                }),
                1,
            )],
            WriterConfig {
                segment_id: "seg_mvm_id_1".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let key = "segments/seg_mvm_id_1.seg";
        let sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&bytes));
        store.put(key, &bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_id_1".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: format!("mem://{key}"),
                object_key: key.to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: meta.min_event_time_ms,
                max_event_time_ms: meta.max_event_time_ms,
                row_count: meta.row_count,
                bytes: bytes.len() as u64,
                raw_wire_bytes: meta.raw_wire_bytes,
                source_type_ids: vec![st_okta],
                source_type_names: BTreeMap::from([(st_okta, "okta".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: sha,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog,
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let scope = ScopeSet::unrestricted();
        let (snap, pinned, _) = backend.straggler_pinned_snapshot_checked().unwrap();
        let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &snap);

        // 1. Multi-VM `check_overlapping_data_for_window_pinned` MUST perform 0 remote `.seg` opens!
        let _ = store.take_reads();
        let ov = backend
            .check_overlapping_data_for_window_pinned(
                &snap,
                pinned.as_ref(),
                &rbac,
                Some(now_ms - 120_000),
                Some(now_ms),
                false,
            )
            .unwrap();
        assert!(ov.has_data, "expected Multi-VM overlap hit");
        assert!(
            store.take_reads().is_empty(),
            "check_overlapping_data_for_window_pinned MUST do 0 remote opens on Multi-VM"
        );

        // 2. Pre-cancelled post-pipe context aborts BOTH batch & single pipe identity resolvers
        //    with 0 remote opens AND surfaces cancellation out of `execute_post_pipeline`!
        let cancelled_flag = Arc::new(AtomicBool::new(true));
        let _ = store.take_reads();
        let batch_cancelled = crate::nano_ocsf::pipes::with_scoped_post_pipe_cancel(
            Arc::clone(&cancelled_flag),
            || {
                backend.resolve_identities_batch_for_pipe_sync(
                    "ip",
                    &["10.88.1.42".to_string()],
                    now_ms - 60_000,
                    now_ms,
                    std::time::Duration::from_secs(3_600),
                    &scope,
                    None,
                )
            },
        );
        assert!(batch_cancelled.is_empty());
        assert!(
            store.take_reads().is_empty(),
            "pre-cancelled batch pipe resolve MUST perform 0 remote opens"
        );

        let single_cancelled = crate::nano_ocsf::pipes::with_scoped_post_pipe_cancel(
            Arc::clone(&cancelled_flag),
            || {
                backend.resolve_identity_value_for_pipe_sync(
                    "ip",
                    "10.88.1.42",
                    now_ms,
                    std::time::Duration::from_secs(3_600),
                    &scope,
                    None,
                )
            },
        );
        assert!(single_cancelled.is_none());
        assert!(
            store.take_reads().is_empty(),
            "pre-cancelled single pipe resolve MUST perform 0 remote opens"
        );

        let stages = vec![crate::nano_ocsf::pipes::PostPipeStage::Command(
            nanosiem_core::query::Command::ResolveIdentity {
                field: "src_endpoint.ip".to_string(),
                max_age: std::time::Duration::from_secs(3_600),
            },
        )];
        let rt = backend.build_post_pipe_runtime(&scope, None, true);
        let ctx = crate::nano_ocsf::pipes::PostPipeContext::standalone(now_ms);
        let pipe_err = crate::nano_ocsf::pipes::with_scoped_post_pipe_runtime(rt, || {
            crate::nano_ocsf::pipes::with_scoped_post_pipe_cancel(
                Arc::clone(&cancelled_flag),
                || {
                    crate::nano_ocsf::pipes::execute_post_pipeline(
                        vec![json!({ "src_endpoint.ip": "10.88.1.42", "timestamp": now_ms })],
                        &stages,
                        &ctx,
                    )
                },
            )
        })
        .expect_err("cancelled | resolve_identity stage must return Err");
        assert!(
            pipe_err.to_ascii_lowercase().contains("cancel"),
            "expected cancellation error, got: {pipe_err}"
        );

        // 3. Uncancelled Multi-VM batch pipe fallback resolves cleanly via lazy LiveSegment waves!
        let resolved = backend.resolve_identities_batch_for_pipe_sync(
            "ip",
            &["10.88.1.42".to_string()],
            now_ms - 60_000,
            now_ms,
            std::time::Duration::from_secs(3_600),
            &scope,
            None,
        );
        let entries = resolved
            .get("10.88.1.42")
            .expect("lazy Multi-VM fallback must resolve 10.88.1.42");
        assert_eq!(entries[0].2.hostname.as_deref(), Some("wkstn-mvm-42"));
        assert_eq!(entries[0].2.user.as_deref(), Some("alice.mvm"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v262_rc4_r2_degraded_straggler_scan_and_chatty_ip_anti_starvation() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use nano_spool::storage::{ColdTierConfig, SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!(
            "v262_rc4_r2_stragglers_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let store = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let now_ms = Utc::now().timestamp_millis();
        let st_id = deterministic_source_type_id("windows_security");

        // Build 1 chatty IP (1_200 recent events -> exceeds 1_000 / 2_000 / 500 caps) + 3 quiet IPs
        // (1 older event each) to prove Fable P2-1 anti-starvation resolves ALL 4 needles!
        let mut recs: Vec<OcsfRecord> = Vec::with_capacity(1_203);
        for i in 0..3u64 {
            let ts = now_ms - 30_000 + (i as i64) * 100;
            let ip = format!("10.99.0.{}", i + 2);
            let host = format!("quiet-host-{}", i + 2);
            let user = format!("quiet.user.{}", i + 2);
            let payload = serde_json::json!({
                "class_uid": 3002,
                "time": ts,
                "device": { "hostname": host },
                "src_endpoint": { "ip": ip, "hostname": host },
                "user": { "name": user },
                "status": "Success"
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, st_id, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: "windows_security".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..2_200u64 {
            let ts = now_ms - 5_000 + (i as i64);
            let payload = serde_json::json!({
                "class_uid": 3002,
                "time": ts,
                "device": { "hostname": "chatty-gw" },
                "src_endpoint": { "ip": "10.99.0.1", "hostname": "chatty-gw" },
                "user": { "name": "chatty.svc" },
                "status": "Success"
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, st_id, 100 + i),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: "windows_security".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        let (good_bytes, good_meta) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg_good_r2".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let good_key = "segments/seg_good_r2.seg".to_string();
        let good_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&good_bytes));
        store.put(&good_key, &good_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_good_r2".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: format!("mem://{good_key}"),
                object_key: good_key,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: good_meta.min_event_time_ms,
                max_event_time_ms: good_meta.max_event_time_ms,
                row_count: good_meta.row_count,
                bytes: good_bytes.len() as u64,
                raw_wire_bytes: good_meta.raw_wire_bytes,
                source_type_ids: vec![st_id],
                source_type_names: BTreeMap::from([(st_id, "windows_security".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: good_sha,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        // 1. Fable P2-1: 1 chatty IP (2_200 rows > 4 * 500 = 2_000 cap) MUST NOT starve 3 quiet IPs!
        let resolved = backend.resolve_identities_batch_for_pipe_sync(
            "ip",
            &[
                "10.99.0.1".to_string(),
                "10.99.0.2".to_string(),
                "10.99.0.3".to_string(),
                "10.99.0.4".to_string(),
            ],
            now_ms - 60_000,
            now_ms + 10_000,
            std::time::Duration::from_secs(3_600),
            &scope,
            None,
        );
        assert_eq!(
            resolved.get("10.99.0.1").map(|v| v[0].2.hostname.as_deref()),
            Some(Some("chatty-gw")),
            "chatty IP must resolve"
        );
        for i in 2..=4 {
            let ip = format!("10.99.0.{i}");
            let want_host = format!("quiet-host-{i}");
            let entries = resolved
                .get(&ip)
                .unwrap_or_else(|| panic!("quiet IP {ip} was starved by chatty IP! resolved={:?}", resolved.keys().collect::<Vec<_>>()));
            assert_eq!(entries[0].2.hostname.as_deref(), Some(want_host.as_str()));
        }

        // 2. CRE P1-8 / Fable P2-4: Register a missing/unreachable remote segment alongside the
        //    healthy segment -> `scan_projected_rows_window_checked_pinned_with_cancel` MUST return
        //    partial healthy rows + `degraded == true` instead of hard-failing, AND still propagate
        //    `SearchError::Cancelled` when cancelled!
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_missing_r2".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "mem://segments/seg_missing_r2.seg".to_string(),
                object_key: "segments/seg_missing_r2.seg".to_string(),
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms + 10_000,
                row_count: 10,
                bytes: 4096,
                raw_wire_bytes: 4096,
                source_type_ids: vec![st_id],
                source_type_names: BTreeMap::from([(st_id, "windows_security".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "0".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let (snap, pinned) = backend.force_refresh_metadata_snapshot_pinned();
        let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &snap);
        let cols = ["event_time_ms", "src_endpoint.ip"];
        let (rows, degraded) = backend
            .scan_projected_rows_window_checked_pinned_with_cancel(
                &snap,
                pinned.as_ref(),
                &rbac,
                &scope,
                Some(now_ms - 60_000),
                Some(now_ms + 10_000),
                false,
                None,
                &cols,
                10,
                None,
                None,
            )
            .expect("partial Multi-VM outage must degrade gracefully instead of hard-failing");
        assert!(degraded, "partial Multi-VM outage must set degraded=true");
        assert!(
            !rows.is_empty(),
            "partial Multi-VM outage must preserve healthy rows from readable segments"
        );

        // Cancelled scan must still propagate `SearchError::Cancelled` (never swallowed by degraded mode).
        let cancel_ctx = QueryCancelContext::with_cancel_flag(Arc::new(AtomicBool::new(true)));
        let cancel_err = backend
            .scan_projected_rows_window_checked_pinned_with_cancel(
                &snap,
                pinned.as_ref(),
                &rbac,
                &scope,
                Some(now_ms - 60_000),
                Some(now_ms + 10_000),
                false,
                None,
                &cols,
                10,
                None,
                Some(&cancel_ctx),
            )
            .expect_err("cancelled straggler scan must return Err");
        assert!(
            matches!(cancel_err, SearchError::Cancelled),
            "expected SearchError::Cancelled, got {cancel_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn recon_census_snapshot_reads_multi_vm_hot_catalog_and_cold_segments() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use nano_spool::storage::{ColdTierConfig, SegmentWriter, WriterConfig};
        use nano_spool::types::OcsfVersion;

        let dir = std::env::temp_dir().join(format!(
            "nano_recon_mvm_census_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_14d_ms = (now - Duration::days(14)).timestamp_millis();

        let st_routeros = deterministic_source_type_id("routeros");
        let st_custom = deterministic_source_type_id("custom_homelab_edge");

        // 1. Multi-VM Hot Etch segment (RouterOS DNS 4003) — ZERO local disk segments!
        let (dns_bytes, dns_meta) = SegmentWriter::write_to_vec(
            vec![make_record(
                now_ms - 60_000,
                4003,
                "routeros",
                json!({
                    "class_uid": 4003,
                    "src_endpoint": { "ip": "192.168.1.100", "hostname": "mikrotik-gw" },
                    "query": { "hostname": "exfil.example.com", "type": "TXT" }
                }),
                1,
            )],
            WriterConfig {
                segment_id: "seg_mvm_recon_dns".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let dns_key = "segments/seg_mvm_recon_dns.seg";
        let dns_sha = nano_spool::storage::hex_encode(&nano_spool::storage::sha256(&dns_bytes));
        store.put(dns_key, &dns_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_recon_dns".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: format!("mem://{dns_key}"),
                object_key: dns_key.to_string(),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: dns_meta.min_event_time_ms,
                max_event_time_ms: dns_meta.max_event_time_ms,
                row_count: dns_meta.row_count,
                bytes: dns_bytes.len() as u64,
                raw_wire_bytes: dns_meta.raw_wire_bytes,
                source_type_ids: vec![st_routeros],
                source_type_names: BTreeMap::from([(st_routeros, "routeros".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: dns_sha.clone(),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // 2. Older 14d Hot catalog segment (NOT stored in `store` — proves 0 remote opens for >7d history!)
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_recon_old_14d".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 2,
                format: SegmentFormat::Seg,
                object_uri: "mem://segments/seg_mvm_recon_old_14d.seg".to_string(),
                object_key: "segments/seg_mvm_recon_old_14d.seg".to_string(),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: old_14d_ms,
                max_event_time_ms: old_14d_ms + 60_000,
                row_count: 50,
                bytes: 2048,
                raw_wire_bytes: 8192,
                source_type_ids: vec![st_routeros],
                source_type_names: BTreeMap::from([(st_routeros, "routeros".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "a".repeat(64),
                created_at_ms: old_14d_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // 3. Cold-tier catalog segment (`custom_homelab_edge` Email 4009) — metadata-only RAM read!
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_recon_cold_email".into(),
                node_id: "compactor-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: "mem://cold/seg_mvm_recon_cold_email.parquet".to_string(),
                object_key: "cold/seg_mvm_recon_cold_email.parquet".to_string(),
                class_uid: 4009,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 120_000,
                max_event_time_ms: now_ms - 60_000,
                row_count: 15,
                bytes: 4096,
                raw_wire_bytes: 12000,
                source_type_ids: vec![st_custom],
                source_type_names: BTreeMap::from([(st_custom, "custom_homelab_edge".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "b".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir,
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        // Part A: Metadata census (`include_deep=false`) reads Multi-VM hot segments, >7d hot
        // catalog history, AND cold Parquet catalog metadata (zero remote Parquet I/O!).
        let meta_snap = backend
            .recon_census_snapshot(now, false, &scope)
            .await
            .expect("Multi-VM + cold-tier metadata recon census snapshot must succeed");
        assert!(
            meta_snap.stats_7d.get("routeros").is_some_and(|s| s.events >= 1),
            "Multi-VM hot RouterOS segment must populate stats_7d: {:?}",
            meta_snap.stats_7d
        );
        assert_eq!(
            meta_snap.observed_class_uids.get("routeros"),
            Some(&vec![4003]),
            "Multi-VM hot RouterOS must report observed class_uid 4003"
        );
        assert!(
            meta_snap
                .history
                .get("routeros")
                .is_some_and(|dt| dt.timestamp_millis() <= old_14d_ms + 1_000),
            "Multi-VM >7d hot catalog segment must extend history without remote open: {:?}",
            meta_snap.history
        );
        assert!(
            meta_snap
                .stats_7d
                .get("custom_homelab_edge")
                .is_some_and(|s| s.events == 15),
            "Cold-tier segment must populate stats_7d: {:?}",
            meta_snap.stats_7d
        );
        assert_eq!(
            meta_snap.observed_class_uids.get("custom_homelab_edge"),
            Some(&vec![4009]),
            "Cold-tier segment must report observed class_uid 4009"
        );

        // Part B: Full deep Recon (`include_deep=true`) on Multi-VM hot catalog (without the
        // synthetic non-existent cold Parquet file) populates `deep` field population (`query`)
        // alongside `stats_7d` and `observed_class_uids` with zero local disk segments.
        let dir2 = std::env::temp_dir().join(format!(
            "nano_recon_mvm_deep_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir2).unwrap();
        let catalog2: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        catalog2
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_recon_dns".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: format!("mem://{dns_key}"),
                object_key: dns_key.to_string(),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: dns_meta.min_event_time_ms,
                max_event_time_ms: dns_meta.max_event_time_ms,
                row_count: dns_meta.row_count,
                bytes: dns_bytes.len() as u64,
                raw_wire_bytes: dns_meta.raw_wire_bytes,
                source_type_ids: vec![st_routeros],
                source_type_names: BTreeMap::from([(st_routeros, "routeros".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: dns_sha.clone(),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        let backend2 = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir2,
                catalog2,
                store,
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let deep_snap = backend2
            .recon_census_snapshot(now, true, &scope)
            .await
            .expect("Multi-VM deep recon census snapshot must succeed");
        let deep = deep_snap.deep.expect("deep probe populated");
        assert!(!deep_snap.degraded, "healthy Multi-VM deep recon must not be degraded");
        assert_eq!(
            deep.get("routeros")
                .and_then(|d| d.populated.get("query"))
                .copied(),
            Some(1),
            "deep probe must read Multi-VM hot RouterOS query.hostname"
        );
        assert_eq!(deep_snap.observed_class_uids.get("routeros"), Some(&vec![4003]));

        // Part C: Degraded Multi-VM outage (unreadable remote hot segment during deep scan) MUST
        // set `degraded = true` AND return `deep = None` so existing inferred capability bindings
        // are preserved rather than wiped, and callers stamp `source_types_complete = false`.
        let dir3 = std::env::temp_dir().join(format!(
            "nano_recon_mvm_degraded_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir3).unwrap();
        let catalog3: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        catalog3
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_mvm_recon_missing_hot".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "mem://segments/seg_mvm_recon_missing_hot.seg".to_string(),
                object_key: "segments/seg_mvm_recon_missing_hot.seg".to_string(),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 10_000,
                row_count: 5,
                bytes: 2048,
                raw_wire_bytes: 4096,
                source_type_ids: vec![st_routeros],
                source_type_names: BTreeMap::from([(st_routeros, "routeros".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "c".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        let backend3 = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir3,
                catalog3,
                Arc::new(InMemoryObjectStore::new()),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        let deg_snap = backend3
            .recon_census_snapshot(now, true, &scope)
            .await
            .expect("missing hot segment degrades deep scan instead of panicking");
        assert!(deg_snap.degraded, "missing remote hot segment must set degraded=true");
        assert!(
            deg_snap.deep.is_none(),
            "degraded deep scan must return deep=None to preserve existing inferred bindings"
        );

        // Part D: >7d multi-source cold Parquet preserves history WITHOUT falsely degrading,
        // while <7d multi-source cold Parquet preserves history + observed_class_uids AND flags
        // degradation; unrelated/tombstoned mixed-tenant segments do NOT degrade a tenant, while
        // an active caller-tenant mixed-tenant segment fails closed and flags degradation.
        let dir4 = std::env::temp_dir().join(format!(
            "nano_recon_mvm_multisrc_tenant_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir4).unwrap();
        let catalog4: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let st_a = deterministic_source_type_id("src_alpha");
        let st_b = deterministic_source_type_id("src_beta");
        let old_20d_ms = (now - Duration::days(20)).timestamp_millis();

        // >7d multi-source cold segment for tenant-a -> MUST extend history WITHOUT degrading!
        catalog4
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_cold_old_multisrc".into(),
                node_id: "compactor-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: "mem://cold/seg_cold_old_multisrc.parquet".to_string(),
                object_key: "cold/seg_cold_old_multisrc.parquet".to_string(),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: old_20d_ms,
                max_event_time_ms: old_20d_ms + 60_000,
                row_count: 100,
                bytes: 4096,
                raw_wire_bytes: 8192,
                source_type_ids: vec![st_a, st_b],
                source_type_names: BTreeMap::from([
                    (st_a, "src_alpha".to_string()),
                    (st_b, "src_beta".to_string()),
                ]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["tenant-a".to_string()],
                sha256: "d".repeat(64),
                created_at_ms: old_20d_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        // Unrelated mixed-tenant cold segment (`tenant-b`, `tenant-c`) -> MUST NOT degrade `tenant-a`!
        catalog4
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_cold_other_mixed".into(),
                node_id: "compactor-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: "mem://cold/seg_cold_other_mixed.parquet".to_string(),
                object_key: "cold/seg_cold_other_mixed.parquet".to_string(),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 10_000,
                row_count: 50,
                bytes: 2048,
                raw_wire_bytes: 4096,
                source_type_ids: vec![st_a],
                source_type_names: BTreeMap::from([(st_a, "src_alpha".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["tenant-b".to_string(), "tenant-c".to_string()],
                sha256: "e".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        // Tombstoned mixed-tenant hot record -> MUST NOT degrade `tenant-a`!
        catalog4
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_hot_tomb_mixed".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 1,
                format: SegmentFormat::Seg,
                object_uri: "mem://segments/seg_hot_tomb_mixed.seg".to_string(),
                object_key: "segments/seg_hot_tomb_mixed.seg".to_string(),
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 10_000,
                row_count: 25,
                bytes: 2048,
                raw_wire_bytes: 4096,
                source_type_ids: vec![st_a],
                source_type_names: BTreeMap::from([(st_a, "src_alpha".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["tenant-a".to_string(), "tenant-b".to_string()],
                sha256: "f".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: Some(now_ms),
                flush_id: None,
            })
            .await
            .unwrap();

        let backend4 = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &dir4,
                catalog4.clone(),
                Arc::new(InMemoryObjectStore::new()),
                ColdTierConfig::default(),
            )
            .unwrap(),
        )
        .for_tenant(Some("tenant-a".to_string()));
        let clean_snap = backend4
            .recon_census_snapshot(now, false, &scope)
            .await
            .unwrap();
        assert!(
            !clean_snap.degraded,
            ">7d multi-source cold + unrelated/tombstoned mixed-tenant must NOT degrade: {:?}",
            clean_snap.degraded_detail
        );
        assert!(clean_snap.history.contains_key("src_alpha"));
        assert!(clean_snap.history.contains_key("src_beta"));

        // Now add a <7d multi-source cold segment for tenant-a -> preserves class_uid 4009 AND degrades!
        catalog4
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_cold_7d_multisrc".into(),
                node_id: "compactor-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: "mem://cold/seg_cold_7d_multisrc.parquet".to_string(),
                object_key: "cold/seg_cold_7d_multisrc.parquet".to_string(),
                class_uid: 4009,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 60_000,
                max_event_time_ms: now_ms - 10_000,
                row_count: 30,
                bytes: 2048,
                raw_wire_bytes: 4096,
                source_type_ids: vec![st_a, st_b],
                source_type_names: BTreeMap::from([
                    (st_a, "src_alpha".to_string()),
                    (st_b, "src_beta".to_string()),
                ]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["tenant-a".to_string()],
                sha256: "1".repeat(64),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        let _ = backend4.force_refresh_metadata_snapshot_pinned();
        let ms_snap = backend4
            .recon_census_snapshot(now, false, &scope)
            .await
            .unwrap();
        assert!(ms_snap.degraded, "<7d multi-source cold without counts must flag degraded");
        assert_eq!(ms_snap.observed_class_uids.get("src_alpha"), Some(&vec![4009]));
        assert_eq!(ms_snap.observed_class_uids.get("src_beta"), Some(&vec![4009]));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
        let _ = std::fs::remove_dir_all(&dir4);
    }

    #[test]
    fn direct_ocsf_base_event_marker_distinguishes_healthy_base_events_from_parse_errors() {
        // Healthy direct OCSF Base Event carrying vendor unmapped fields + vendor `_fingerprint`
        let mut healthy = BTreeMap::new();
        healthy.insert("unmapped._nano_direct_ocsf".to_string(), json!(true));
        healthy.insert("unmapped._fingerprint".to_string(), json!("vendor-fp"));
        healthy.insert("unmapped.vendor_tag".to_string(), json!("tenzir"));
        assert!(row_is_direct_ocsf(&healthy));
        assert!(!row_has_vrl_error_marker(&healthy));

        // Direct OCSF event with genuine pipeline failure (`_vrl_error`) is still flagged
        let mut failed_pipe = healthy.clone();
        failed_pipe.insert("unmapped._vrl_error".to_string(), json!("vrl_runtime_error"));
        assert!(row_is_direct_ocsf(&failed_pipe));
        assert!(row_has_vrl_error_marker(&failed_pipe));

        // Internal `_nano_*` keys alone do not count as non-internal unmapped payload
        let mut only_internal = BTreeMap::new();
        only_internal.insert(
            "unmapped".to_string(),
            json!({ "_nano_direct_ocsf": true, "_nano_replay": true }),
        );
        assert!(row_is_direct_ocsf(&only_internal));
        assert!(!row_has_unmapped_payload(&only_internal));

        // Standard (non-direct) unparsed row with `_fingerprint` still flags parse error
        let mut standard_unparsed = BTreeMap::new();
        standard_unparsed.insert("unmapped._fingerprint".to_string(), json!("abc123"));
        assert!(!row_is_direct_ocsf(&standard_unparsed));
        assert!(row_has_parse_error_marker(&standard_unparsed));
    }

    #[tokio::test]
    async fn direct_ocsf_base_events_parser_health_snapshot_from_stored_segments() {
        let now = Utc::now();
        let ts = (now - Duration::minutes(10)).timestamp_millis();
        let mut recs = Vec::new();
        let mut seq = 1u64;

        // 1. Healthy direct OCSF Base Events carrying a vendor `_fingerprint` under `unmapped`:
        //    MUST be 100% classified and NOT flagged in `high_ext_sources`.
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "direct_with_fp",
                json!({
                    "class_uid": 0,
                    "category_uid": 0,
                    "activity_id": 0,
                    "type_uid": 0,
                    "severity_id": 1,
                    "metadata": { "version": "1.10.0", "log_source": "direct_with_fp" },
                    "message": format!("direct base with vendor fp #{i}"),
                    "unmapped": {
                        "_fingerprint": "vendor-fp-123",
                        "_nano_direct_ocsf": true
                    }
                }),
                seq,
            ));
            seq += 1;
        }

        // 2. Healthy direct OCSF Base Events with NO `message` and NO `metadata.event_code`:
        //    MUST still be 100% classified and NOT flagged in `high_ext_sources`.
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "direct_no_msg",
                json!({
                    "class_uid": 0,
                    "category_uid": 0,
                    "activity_id": 0,
                    "type_uid": 0,
                    "severity_id": 1,
                    "metadata": { "version": "1.10.0", "log_source": "direct_no_msg" },
                    "unmapped": {
                        "custom_vendor_blob": format!("val-{i}"),
                        "_nano_direct_ocsf": true
                    }
                }),
                seq,
            ));
            seq += 1;
        }

        // 3. Direct OCSF Base Events that hit a real tenant pipeline VRL failure (`_vrl_error`):
        //    MUST remain 0% classified and BE flagged in `high_ext_sources`.
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "direct_pipe_err",
                json!({
                    "class_uid": 0,
                    "category_uid": 0,
                    "activity_id": 0,
                    "type_uid": 0,
                    "severity_id": 1,
                    "metadata": { "version": "1.10.0", "log_source": "direct_pipe_err" },
                    "message": format!("pipeline failed #{i}"),
                    "unmapped": {
                        "_vrl_error": "vrl_runtime_error",
                        "_pipeline": "broken_pipe",
                        "_nano_direct_ocsf": true
                    }
                }),
                seq,
            ));
            seq += 1;
        }

        // 4. Standard (non-direct) unparsed events carrying `_fingerprint`:
        //    MUST remain 0% classified and BE flagged in `high_ext_sources`.
        for i in 0..120 {
            recs.push(make_record(
                ts + i,
                0,
                "std_unparsed_src",
                json!({
                    "class_uid": 0,
                    "metadata": { "log_source": "std_unparsed_src" },
                    "message": format!("raw unparsed #{i}"),
                    "unmapped": { "_fingerprint": "fp-std-999" }
                }),
                seq,
            ));
            seq += 1;
        }

        let store = seed_store("direct_ocsf_health", vec![("seg_direct_health", recs)]);
        let snap = store
            .nano
            .siem_health_nano_snapshot(&ScopeSet::unrestricted(), now)
            .await
            .unwrap();

        let cov_for = |src: &str| {
            snap.field_coverage
                .iter()
                .find(|c| c.source_type == src)
                .unwrap_or_else(|| panic!("missing field_coverage for {src}: {:?}", snap.field_coverage))
        };
        assert!(
            (cov_for("direct_with_fp").event_type_filled_pct - 100.0).abs() < 0.01,
            "direct_with_fp should be 100% classified: {:?}",
            cov_for("direct_with_fp")
        );
        assert!(
            (cov_for("direct_no_msg").event_type_filled_pct - 100.0).abs() < 0.01,
            "direct_no_msg should be 100% classified: {:?}",
            cov_for("direct_no_msg")
        );
        assert!(
            (cov_for("direct_pipe_err").event_type_filled_pct - 0.0).abs() < 0.01,
            "direct_pipe_err should be 0% classified: {:?}",
            cov_for("direct_pipe_err")
        );
        assert!(
            (cov_for("std_unparsed_src").event_type_filled_pct - 0.0).abs() < 0.01,
            "std_unparsed_src should be 0% classified: {:?}",
            cov_for("std_unparsed_src")
        );

        let flagged: Vec<&str> = snap
            .high_ext_sources
            .iter()
            .map(|s| s.source_type.as_str())
            .collect();
        assert!(
            !flagged.contains(&"direct_with_fp"),
            "healthy direct Base Event with vendor _fingerprint must not be flagged: {flagged:?}"
        );
        assert!(
            !flagged.contains(&"direct_no_msg"),
            "healthy direct Base Event without message must not be flagged: {flagged:?}"
        );
        assert!(
            flagged.contains(&"direct_pipe_err"),
            "direct Base Event with genuine _vrl_error must be flagged: {flagged:?}"
        );
        assert!(
            flagged.contains(&"std_unparsed_src"),
            "standard unparsed Base Event must be flagged: {flagged:?}"
        );
    }
}
