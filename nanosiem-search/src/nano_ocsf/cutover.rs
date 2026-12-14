// SPDX-License-Identifier: AGPL-3.0-or-later

//! Wave 2 API Cutover Helpers on `NanoOcsfBackend` (NAN-5996).
//!
//! Keeps all additive Wave 2 surface methods out of `backend.rs` to eliminate
//! merge conflicts while delivering zero-ClickHouse execution with fail-closed
//! `ScopeSet` RBAC across:
//! 1. Assets / Entity Dossier, paginated asset events, true time range & `asset-artifacts`
//! 2. Header-only `O(segments)` log telemetry, source volumes, health & hourly series
//! 3. Stepped detection rule live-testing (`HistoricalAnalysisResult`)

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use nano_spool::query::{
    optimize_plan, AggFunc, AggSpec, BinOp, EvalExpr, NplPlan, PipeStage, SortKey,
};
use nano_spool::storage::{LiveSegment, LiveStoreSnapshot, SegmentReader};
use nano_spool::types::{
    canonical_public_ip, extract_registered_domain, format_parent_child_process,
    normalize_prevalence_domain, normalize_prevalence_hex_hash, normalize_process_basename, CmpOp,
    FilterExpr, PrevalenceEntityKind, RbacScope,
};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::detection::{DailyMatchCount, HistoricalAnalysisResult, TimeBucket};
use nanosiem_core::log_sources::connect::SourceActivity;
use nanosiem_core::log_sources::health_series::{hour_floor, source_route_keys, HourlyCount};
use nanosiem_core::log_sources::{HealthStatus, IngestionTrend, LogSource, LogSourceHealth};
use nanosiem_core::search::{
    AssetActivityTimeline, AssetAuthSummary, AssetDnsSummary, AssetDossier, AssetEventFilters,
    AssetFacets, AssetFilesSummary, AssetIdentity, AssetLogSource, AssetNetworkSummary,
    AssetProcessesSummary, AuthRecent, CloudDossier, CloudDossierFacetFilters, CloudEventFilters,
    CloudFacets, CloudOverview, CloudUserActivity, CloudUserSessionSummary, DnsTop,
    EntityCrossReference, FileRecent, NetworkDest, NetworkRareCountry, ProcessRare, ProcessTop,
    RetroIndicatorSummary, RetroListRow, RetroPivotRow, RetroRequest, RetroResponse,
    RetroTopEntity, RetroVerdict,
};
use nanosiem_core::search::service::cloud_dossier::{
    CloudDossierActionRow, CloudDossierAssumeChain, CloudDossierAssumeHop,
    CloudDossierAuthPosture, CloudDossierErrorCode, CloudDossierErrorRate, CloudDossierFacetItem,
    CloudDossierFacets, CloudDossierIdentity, CloudDossierIp, CloudDossierKeyAction,
    CloudDossierPosturePrincipal, CloudDossierRegion, CloudDossierResource, CloudDossierRisk,
    CloudDossierRiskFactor, CloudDossierStreamEvent, CloudDossierTimeline,
    CloudDossierTimelineLane, CloudDossierTimelineMarker, CloudDossierUserAgent,
};
use nanosiem_core::search::service::cloud_overview::{
    CloudOverviewAccount, CloudOverviewAnomaly, CloudOverviewChange, CloudOverviewHeader,
    CloudOverviewOpenAlerts, CloudOverviewPrincipal, CloudOverviewProviderBreakdown,
    CloudOverviewServiceHealth, CloudOverviewTimeline, CloudOverviewTimelineLane,
    CloudOverviewTimelineMarker,
};
use nanosiem_core::{SearchRequest, TimeRangeInput};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use super::adapter::{
    compile_core_query, filter_2004_segments_for_scope, filter_2004_segments_with_masks,
    finding_origin_visible_row, prevalence_snapshot_direct_read_allowed, resolve_time_range_ms,
};
use super::backend::NanoOcsfBackend;
use super::fields::{format_epoch_ms_rfc3339, format_ocsf_row_for_ui};
use super::prevalence_extract::{
    extract_first_public_xff_value, is_web_flat_row, OCSF_PARENT_PROCESS_COLUMNS,
    OCSF_PROCESS_COLUMNS, PREVALENCE_DOMAIN_COLUMNS,
};
use crate::error::SearchError;
use crate::handlers::{ArtifactOccurrence, ArtifactPrevalence, AssetArtifactsResponse};

/// OCSF observable columns a Retro IOC hunt matches indicators against (OCSF paths only; the
/// matched column is reported verbatim in `matched_fields` / `field`).
const RETRO_OBSERVABLE_COLUMNS: &[&str] = &[
    "src_endpoint.ip",
    "dst_endpoint.ip",
    "device.ip",
    "dst_endpoint.hostname",
    "query.hostname",
    "http_request.url.hostname",
    "http_request.url.url_string",
    "file.hashes.sha256",
    "file.hashes.sha1",
    "file.hashes.md5",
    "file.hashes.value",
    "process.file.hashes.sha256",
    "process.file.hashes.sha1",
    "process.file.hashes.md5",
    "process.file.hashes.value",
    "actor.user.name",
    "user.name",
    "actor.user.uid",
    "user.uid",
    "actor.user.email_addr",
    "user.email_addr",
];
/// Named-host identity (first non-empty) for Retro distinct-host counts and the denominator.
const RETRO_HOST_COLUMNS: &[&str] = &["device.hostname", "src_endpoint.hostname"];
/// Most indicators one Retro view hunts; the rest is reported as partial, never silently dropped.
/// All of them are hunted in ONE hot + cold pass (one `InSet` per observable column).
const RETRO_MAX_INDICATORS: usize = 5_000;
/// Matched events kept by one Retro view.
const RETRO_VIEW_ROW_BUDGET: usize = 100_000;
const TIMELINE_BUCKETS: u32 = 28;
const TOP_LIMIT: usize = 8;
const RECENT_LIMIT: usize = 8;
const RARE_PROCESS_THRESHOLD_PCT: f32 = 10.0;
const ASSET_DOSSIER_SCAN_CAP: usize = 20_000;
const ASSET_EVENTS_SCAN_CAP: usize = 20_000;
const ASSET_ARTIFACTS_SCAN_CAP: usize = 20_000;
const MAX_OCCURRENCES_PER_ARTIFACT: usize = 100;
const MAX_UNIQUE_ARTIFACTS_PER_KIND: usize = 50;
const MAX_ASSET_VIEW_HOURS: i64 = 6;
const MAX_DETECTION_MATCHES_PER_WINDOW: usize = 10_000;
/// Hard scan cap for row-materializing `dataset=signals` / `risk` / `risk_rollup` queries.
pub const SIGNALS_RISK_SCAN_CAP: usize = 50_000;
/// Maximum single-page result limit for `dataset=signals` / `risk` / `risk_rollup`.
const SIGNALS_RISK_MAX_PAGE_LIMIT: usize = 10_000;
/// Maximum time span per pushed-down tuning bucket aggregation slice (1 day) so
/// cold Parquet LRU pin sets and DuckDB output row counts stay strictly bounded.
const TUNING_ROLLUP_MAX_SLICE_MS: i64 = 86_400_000;
/// Maximum dirty rule IDs per pushed-down `InSet` batch during distinct-entity
/// refreshes. Larger dirty sets are split into `<= 128`-rule batches so the
/// pushed-down bloom/dict rule filter is never dropped.
const TUNING_ENTITY_BATCH_SIZE: usize = 128;
/// Canonical `source_type` names emitted by internal NanoSIEM detection rules
/// (`class_uid = 2004`), unified with [`super::adapter::DETECTION_FINDING_SOURCE_NAMES`].
/// External vendor 2004 feeds (EDR/CSPM/DLP) use other `source_type` names and are pruned before open/download.
const INTERNAL_TUNING_SIGNAL_SOURCE_TYPES: &[&str] = super::adapter::DETECTION_FINDING_SOURCE_NAMES;
/// Compact delta-encoded gzip checkpoint filename for incremental tuning rollups.
const TUNING_ROLLUP_CHECKPOINT_FILENAME: &str = "tuning_rollup_checkpoint.zbin";

#[cfg(test)]
std::thread_local! {
    static TEST_SIGNALS_RISK_SCAN_CAP_OVERRIDE: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[inline]
fn effective_signals_risk_scan_cap() -> usize {
    #[cfg(test)]
    {
        if let Some(cap) = TEST_SIGNALS_RISK_SCAN_CAP_OVERRIDE.with(|c| c.get()) {
            return cap;
        }
    }
    SIGNALS_RISK_SCAN_CAP
}

const COMMON_COUNTRIES: &[&str] = &["US", "CA", "GB", "FR", "DE", "JP", "AU", "NL", "IE", "SG"];
const RARE_TLDS: &[&str] = &[".ru", ".cn", ".tk", ".top", ".xyz", ".ro"];
const OFFICE_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
];

// ============================================================================
// Header-Only O(segments) Telemetry Types
// ============================================================================

/// Header-only `O(segments)` telemetry metrics for one RBAC-authorized `source_type`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceTelemetrySummary {
    pub source_type: String,
    pub total_events: u64,
    pub events_last_24h: u64,
    pub events_prior_24h: u64,
    pub events_last_hour: u64,
    /// Proportional share of `SegmentMeta::raw_wire_bytes` across segments containing this source.
    pub estimated_raw_bytes: u64,
    pub segment_count: usize,
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
}

/// Header-only `O(segments)` fleet telemetry overview computed purely from `SegmentMeta`
/// without opening or decompressing any data stripe.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TelemetryOverview {
    pub total_segments: usize,
    pub total_events: u64,
    pub events_last_24h: u64,
    pub events_prior_24h: u64,
    pub events_last_hour: u64,
    pub total_raw_wire_bytes: u64,
    pub total_segment_file_bytes: u64,
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
    pub sources: Vec<SourceTelemetrySummary>,
}

/// Blocking-thread bridge for the async task-local [`nanosiem_core::search::view_memory::ViewMemoryLedger`]
/// so `nano_ocsf` product/retro views running inside `spawn_blocking` charge materialized row bytes
/// against both the per-request and process-wide view memory budgets (Carbon #480 #3).
#[derive(Clone)]
struct ViewMemoryBlockingCtx {
    ledger: Arc<nanosiem_core::search::view_memory::ViewMemoryLedger>,
    rt: tokio::runtime::Handle,
}

impl ViewMemoryBlockingCtx {
    fn capture() -> Option<Self> {
        let ledger = nanosiem_core::search::view_memory::current()?;
        let rt = tokio::runtime::Handle::try_current().ok()?;
        Some(Self { ledger, rt })
    }

    fn charge_rows(&self, rows: &[BTreeMap<String, Value>]) -> Result<(), SearchError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut bytes: u64 = 0;
        for row in rows {
            bytes = bytes.saturating_add(64);
            for (k, v) in row {
                bytes = bytes.saturating_add(k.len() as u64 + 24);
                bytes = bytes.saturating_add(estimate_view_value_bytes(v));
            }
        }
        if bytes > 0 {
            self.rt
                .block_on(self.ledger.charge(bytes))
                .map_err(SearchError::from)?;
        }
        Ok(())
    }
}

fn estimate_view_value_bytes(v: &Value) -> u64 {
    match v {
        Value::Null | Value::Bool(_) => 8,
        Value::Number(_) => 16,
        Value::String(s) => 24u64.saturating_add(s.len() as u64),
        Value::Array(arr) => arr
            .iter()
            .fold(24u64, |acc, item| acc.saturating_add(estimate_view_value_bytes(item))),
        Value::Object(map) => map.iter().fold(32u64, |acc, (k, item)| {
            acc.saturating_add(k.len() as u64 + 24)
                .saturating_add(estimate_view_value_bytes(item))
        }),
    }
}

// ============================================================================
// NanoOcsfBackend Wave 2 Cutover Methods
// ============================================================================

impl NanoOcsfBackend {
    /// Refresh `LiveOcsfStore` + sync prevalence snapshot via public APIs and return the
    /// active immutable `LiveStoreSnapshot`.
    fn current_snapshot(&self) -> Arc<LiveStoreSnapshot> {
        self.refresh_metadata_snapshot()
    }

    /// Gate a product/retro view blocking worker on `QueryLane::Interactive`, arm a
    /// [`CancelTokenDropGuard`] so client disconnect/timeout cancels in-flight scans immediately,
    /// and propagate `view_memory::current()` into `spawn_blocking` (Carbon #480 #3).
    async fn run_gated_product_view_blocking<T, F>(
        self: &Arc<Self>,
        worker_name: &'static str,
        f: F,
    ) -> Result<T, SearchError>
    where
        T: Send + 'static,
        F: FnOnce(
                Arc<Self>,
                Arc<super::agentlane::AgentLaneCancelToken>,
                Option<ViewMemoryBlockingCtx>,
            ) -> Result<T, SearchError>
            + Send
            + 'static,
    {
        let cancel = Arc::new(super::agentlane::AgentLaneCancelToken::new());
        let mut drop_cancel = super::CancelTokenDropGuard::new(Some(Arc::clone(&cancel)));
        let lane_permit = self
            .lane_controller()
            .acquire(super::lanes::QueryLane::Interactive, Some(cancel.as_ref()))
            .await?;
        let vm_ctx = ViewMemoryBlockingCtx::capture();
        let this = Arc::clone(self);
        let worker_cancel = Arc::clone(&cancel);
        let res = tokio::task::spawn_blocking(move || {
            let _lane_permit = lane_permit;
            if worker_cancel.is_cancelled() {
                return Err(SearchError::Cancelled);
            }
            f(this, worker_cancel, vm_ctx)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("{worker_name} worker failed: {e}")))?;
        drop_cancel.disarm();
        res
    }

    // ------------------------------------------------------------------------
    // 1. Assets / Entity Dossier, Events, True Time Range & Artifacts
    // ------------------------------------------------------------------------

    /// Build the redesigned Asset View dossier (`POST /api/search/asset-dossier`)
    /// directly from `LiveOcsfStore` + `PrevalenceSnapshot` with fail-closed `ScopeSet` RBAC.
    pub async fn asset_dossier(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
    ) -> Result<AssetDossier, SearchError> {
        self.asset_dossier_for_tenant(
            identifier_field,
            identifier_value,
            identities,
            time_range,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped Asset View dossier (`POST /api/search/asset-dossier`).
    pub async fn asset_dossier_for_tenant(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<AssetDossier, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let identifier_field = identifier_field.to_string();
        let identifier_value = identifier_value.to_string();
        let identities = identities.to_vec();
        let time_range = time_range.clone();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("asset_dossier", move |this, cancel, vm_ctx| {
            let snap = this.current_snapshot();
            let rbac = this.rbac_for_scope_and_tenant(&scope, &snap, tenant_owned.as_deref());
            let default_tenant =
                nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or(default_tenant.as_str());

            let (ips, hostnames, users) =
                collect_asset_identifiers(&identities, &identifier_field, &identifier_value);
            let Some(ident_filter) = build_asset_identity_filter(&ips, &hostnames, &users) else {
                return Ok(AssetDossier::default());
            };

            let start_ms = time_range.start.timestamp_millis();
            let end_ms = time_range.end.timestamp_millis();
            let search = with_time_bounds(ident_filter, Some(start_ms), Some(end_ms));

            let plan = optimize_plan(NplPlan {
                search,
                stages: vec![
                    PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }]),
                    PipeStage::Head(ASSET_DOSSIER_SCAN_CAP),
                    PipeStage::Table(asset_dossier_columns()),
                ],
            });
            let active_segs = this
                .resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    None,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                    Some(&cancel),
                )?
                .segments;
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(start_ms),
                Some(end_ms),
                &rbac,
            );
            if active_segs.is_empty() && !has_cold {
                return Ok(AssetDossier::default());
            }

            let qres = this.execute_plan_hot_and_cold_for_scope_with_cancel(
                &plan,
                &active_segs,
                &snap,
                &rbac,
                &scope,
                Some(&cancel),
            )?;
            if let Some(ref vm) = vm_ctx {
                vm.charge_rows(&qres.rows)?;
            }

            if qres.rows.is_empty() {
                return Ok(AssetDossier::default());
            }

            // Mythos f041: never leak global fleet prevalence counts to restricted-scope callers.
            let prev_snap = prevalence_snapshot_direct_read_allowed(&scope)
                .then(|| snap.prevalence.as_deref())
                .flatten();
            let fleet_size = estimate_fleet_size(prev_snap, &qres.rows, tenant_id);

            Ok(build_asset_dossier_from_rows(
                &qres.rows,
                &time_range,
                &hostnames,
                fleet_size,
                prev_snap,
                tenant_id,
            ))
        })
        .await
    }

    /// Fetch paginated asset events with facet counts (`POST /api/search/asset-events`)
    /// directly from `LiveOcsfStore` with fail-closed `ScopeSet` RBAC.
    #[allow(clippy::too_many_arguments)]
    pub async fn asset_events_paginated(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        offset: usize,
        limit: usize,
        filters: Option<&AssetEventFilters>,
        scope: &ScopeSet,
    ) -> Result<(Vec<Value>, u64, AssetFacets), SearchError> {
        self.asset_events_paginated_for_tenant(
            identifier_field,
            identifier_value,
            identities,
            time_range,
            offset,
            limit,
            filters,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped paginated asset events (`POST /api/search/asset-events`).
    #[allow(clippy::too_many_arguments)]
    pub async fn asset_events_paginated_for_tenant(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        offset: usize,
        limit: usize,
        filters: Option<&AssetEventFilters>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<Value>, u64, AssetFacets), SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let identifier_field = identifier_field.to_string();
        let identifier_value = identifier_value.to_string();
        let identities = identities.to_vec();
        let time_range = clamp_asset_time_range(time_range);
        let filters = filters.cloned();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("asset_events", move |this, cancel, vm_ctx| {
            let snap = this.current_snapshot();
            let rbac = this.rbac_for_scope_and_tenant(&scope, &snap, tenant_owned.as_deref());

            let (ips, hostnames, users) =
                collect_asset_identifiers(&identities, &identifier_field, &identifier_value);
            let Some(ident_filter) = build_asset_identity_filter(&ips, &hostnames, &users) else {
                return Ok((Vec::new(), 0, AssetFacets::default()));
            };

            let start_ms = time_range.start.timestamp_millis();
            let end_ms = time_range.end.timestamp_millis();
            let search = with_time_bounds(ident_filter, Some(start_ms), Some(end_ms));

            let capped_limit = limit.min(5_000);
            let plan = optimize_plan(NplPlan {
                search,
                stages: vec![
                    PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }]),
                    PipeStage::Head(ASSET_EVENTS_SCAN_CAP),
                ],
            });
            let active_segs = this
                .resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    None,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                    Some(&cancel),
                )?
                .segments;
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(start_ms),
                Some(end_ms),
                &rbac,
            );
            if active_segs.is_empty() && !has_cold {
                return Ok((Vec::new(), 0, AssetFacets::default()));
            }

            let qres = this.execute_plan_hot_and_cold_for_scope_with_cancel(
                &plan,
                &active_segs,
                &snap,
                &rbac,
                &scope,
                Some(&cancel),
            )?;
            if let Some(ref vm) = vm_ctx {
                vm.charge_rows(&qres.rows)?;
            }

            let has_filters = filters
                .as_ref()
                .is_some_and(asset_filters_active);

            let mut st_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut kind_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut user_counts: BTreeMap<String, u64> = BTreeMap::new();

            let mut matched_rows: Vec<(BTreeMap<String, Value>, &'static str)> = Vec::new();
            for row in qres.rows {
                let kind = classify_ocsf_event_kind(&row);
                if !has_filters {
                    if let Some(st) = row_non_empty_str(&row, &["source_type", "_source_type"]) {
                        *st_counts.entry(st.to_string()).or_insert(0) += 1;
                    }
                    *kind_counts.entry(kind.to_string()).or_insert(0) += 1;
                    if let Some(u) = row_non_empty_str(&row, &["actor.user.name", "user.name"]) {
                        *user_counts.entry(u.to_string()).or_insert(0) += 1;
                    }
                }
                if let Some(ref f) = filters {
                    if !row_matches_asset_filters(&row, kind, f) {
                        continue;
                    }
                }
                matched_rows.push((row, kind));
            }

            let total_count = matched_rows.len() as u64;
            let page: Vec<Value> = matched_rows
                .into_iter()
                .skip(offset)
                .take(capped_limit)
                .map(|(row, kind)| {
                    let mut val = format_ocsf_row_for_ui(&row, true);
                    ensure_uuid_id(&row, &mut val);
                    if let Some(obj) = val.as_object_mut() {
                        obj.insert("event_kind".to_string(), Value::String(kind.to_string()));
                    }
                    val
                })
                .collect();

            let facets = if has_filters {
                AssetFacets::default()
            } else {
                AssetFacets {
                    source_type: sort_facets(st_counts, 50),
                    event_kind: sort_facets(kind_counts, 50),
                    user: sort_facets(user_counts, 50),
                }
            };

            Ok((page, total_count, facets))
        })
        .await
    }

    /// Compute the true all-time `[first_seen, last_seen]` for an asset across all
    /// RBAC-authorized segments (`POST /api/search/asset-true-time-range`).
    pub async fn asset_true_time_range(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        scope: &ScopeSet,
    ) -> Result<(Option<String>, Option<String>), SearchError> {
        self.asset_true_time_range_for_tenant(
            identifier_field,
            identifier_value,
            identities,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped all-time `[first_seen, last_seen]` for an asset.
    pub async fn asset_true_time_range_for_tenant(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Option<String>, Option<String>), SearchError> {
        let identifier_field = identifier_field.to_string();
        let identifier_value = identifier_value.to_string();
        let identities = identities.to_vec();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking(
            "asset_true_time_range",
            move |this, cancel, vm_ctx| {
                let snap = this.current_snapshot();
                let rbac = this.rbac_for_scope_and_tenant(&scope, &snap, tenant_owned.as_deref());

                let (ips, hostnames, users) =
                    collect_asset_identifiers(&identities, &identifier_field, &identifier_value);
                let Some(ident_filter) = build_asset_identity_filter(&ips, &hostnames, &users)
                else {
                    return Ok((None, None));
                };

                let active_segs = this
                    .resolve_segments_for_query_with_hints_and_cancel(
                        &snap,
                        &rbac,
                        None,
                        None,
                        None,
                        None,
                        Some(&cancel),
                    )?
                    .segments;
                let has_cold = this.has_overlapping_cold_for_window(&snap, None, None, None, &rbac);
                if active_segs.is_empty() && !has_cold {
                    return Ok((None, None));
                }

                let plan = optimize_plan(NplPlan {
                    search: ident_filter,
                    stages: vec![PipeStage::Stats {
                        aggs: vec![
                            AggSpec {
                                func: AggFunc::Min("event_time_ms".to_string()),
                                alias: "first_ms".to_string(),
                            },
                            AggSpec {
                                func: AggFunc::Max("event_time_ms".to_string()),
                                alias: "last_ms".to_string(),
                            },
                        ],
                        by: Vec::new(),
                    }],
                });

                let qres = this.execute_plan_hot_and_cold_for_scope_with_cancel(
                    &plan,
                    &active_segs,
                    &snap,
                    &rbac,
                    &scope,
                    Some(&cancel),
                )?;
                if let Some(ref vm) = vm_ctx {
                    vm.charge_rows(&qres.rows)?;
                }

                let Some(row) = qres.rows.first() else {
                    return Ok((None, None));
                };
                let first = row
                    .get("first_ms")
                    .and_then(json_to_i64)
                    .filter(|&ms| ms > 0)
                    .map(format_rfc3339_secs);
                let last = row
                    .get("last_ms")
                    .and_then(json_to_i64)
                    .filter(|&ms| ms > 0)
                    .map(format_rfc3339_secs);
                Ok((first, last))
            },
        )
        .await
    }

    /// Fetch per-event asset artifact occurrences + `PrevalenceSnapshot` metadata
    /// (`POST /api/search/asset-artifacts`) with fail-closed `ScopeSet` RBAC.
    #[allow(clippy::too_many_arguments)]
    pub async fn asset_artifacts(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        max_host_count: u64,
        rarity_threshold: u64,
        scope: &ScopeSet,
    ) -> Result<AssetArtifactsResponse, SearchError> {
        self.asset_artifacts_for_tenant(
            identifier_field,
            identifier_value,
            identities,
            time_range,
            max_host_count,
            rarity_threshold,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped asset artifact occurrences + `PrevalenceSnapshot` metadata.
    #[allow(clippy::too_many_arguments)]
    pub async fn asset_artifacts_for_tenant(
        self: &Arc<Self>,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[Value],
        time_range: &TimeRangeInput,
        max_host_count: u64,
        rarity_threshold: u64,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<AssetArtifactsResponse, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let identifier_field = identifier_field.to_string();
        let identifier_value = identifier_value.to_string();
        let identities = identities.to_vec();
        let time_range = time_range.clone();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("asset_artifacts", move |this, cancel, vm_ctx| {
            let snap = this.current_snapshot();
            let rbac = this.rbac_for_scope_and_tenant(&scope, &snap, tenant_owned.as_deref());
            let default_tenant =
                nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or(default_tenant.as_str());

            let (ips, hostnames, users) =
                collect_asset_identifiers(&identities, &identifier_field, &identifier_value);
            let Some(ident_filter) = build_asset_identity_filter(&ips, &hostnames, &users) else {
                return Ok(AssetArtifactsResponse::empty(0));
            };

            let start_ms = time_range.start.timestamp_millis();
            let end_ms = time_range.end.timestamp_millis();
            let search = with_time_bounds(ident_filter, Some(start_ms), Some(end_ms));

            let active_segs = this
                .resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    None,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                    Some(&cancel),
                )?
                .segments;
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(start_ms),
                Some(end_ms),
                &rbac,
            );
            if active_segs.is_empty() && !has_cold {
                return Ok(AssetArtifactsResponse::empty(0));
            }

            let artifact_cols = vec![
                "event_time_ms".to_string(),
                "class_uid".to_string(),
                "file.hashes.sha256".to_string(),
                "file.hashes.md5".to_string(),
                "file.hashes.value".to_string(),
                "process.file.hashes.sha256".to_string(),
                "process.file.hashes.md5".to_string(),
                "process.file.hashes.value".to_string(),
                "actor.process.file.hashes.sha256".to_string(),
                "actor.process.file.hashes.md5".to_string(),
                "actor.process.file.hashes.value".to_string(),
                "dst_endpoint.hostname".to_string(),
                "dst_endpoint.domain".to_string(),
                "query.hostname".to_string(),
                "http_request.url.hostname".to_string(),
                "dst_endpoint.ip".to_string(),
                "src_endpoint.ip".to_string(),
                "http_request.x_forwarded_for".to_string(),
                "http_request.http_method".to_string(),
                "process.name".to_string(),
                "process.file.name".to_string(),
                "process.file.path".to_string(),
                "process.parent_process.name".to_string(),
                "process.parent_process.file.name".to_string(),
                "process.parent_process.file.path".to_string(),
                "actor.process.name".to_string(),
                "actor.process.file.name".to_string(),
                "actor.process.file.path".to_string(),
            ];
            let plan = optimize_plan(NplPlan {
                search,
                stages: vec![
                    PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }]),
                    PipeStage::Head(ASSET_ARTIFACTS_SCAN_CAP),
                    PipeStage::Table(artifact_cols),
                ],
            });

            let qres = this.execute_plan_hot_and_cold_for_scope_with_cancel(
                &plan,
                &active_segs,
                &snap,
                &rbac,
                &scope,
                Some(&cancel),
            )?;
            if let Some(ref vm) = vm_ctx {
                vm.charge_rows(&qres.rows)?;
            }

            // Map artifact -> sorted list of event timestamps (ms) observed on this asset
            // across all 8 prevalence entity kinds.
            let mut hash_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut domain_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut ip_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut registered_domain_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut src_ip_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut web_src_ip_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut process_events: HashMap<String, Vec<i64>> = HashMap::new();
            let mut parent_child_events: HashMap<String, Vec<i64>> = HashMap::new();

            for row in &qres.rows {
                let Some(ts_ms) = row.get("event_time_ms").and_then(json_to_i64) else {
                    continue;
                };
                // Deduplicate within a single event so sibling columns emit one dot per event.
                let mut row_hashes: BTreeSet<String> = BTreeSet::new();
                for col in [
                    "file.hashes.sha256",
                    "file.hashes.md5",
                    "file.hashes.value",
                    "process.file.hashes.sha256",
                    "process.file.hashes.md5",
                    "process.file.hashes.value",
                    "actor.process.file.hashes.sha256",
                    "actor.process.file.hashes.md5",
                    "actor.process.file.hashes.value",
                ] {
                    if let Some(val) = row.get(col) {
                        for raw in asset_json_strings(val) {
                            if let Some(norm) = normalize_prevalence_hex_hash(raw) {
                                if row_hashes.insert(norm.clone()) {
                                    hash_events.entry(norm).or_default().push(ts_ms);
                                }
                            }
                        }
                    }
                }

                let mut row_domains: BTreeSet<String> = BTreeSet::new();
                let mut row_reg_domains: BTreeSet<String> = BTreeSet::new();
                for &col in PREVALENCE_DOMAIN_COLUMNS {
                    if let Some(val) = row.get(col) {
                        for raw in asset_json_strings(val) {
                            if let Some(norm) = normalize_prevalence_domain(raw) {
                                if norm.contains('.') && row_domains.insert(norm.clone()) {
                                    domain_events.entry(norm).or_default().push(ts_ms);
                                }
                            }
                            if let Some(reg) = extract_registered_domain(raw) {
                                if row_reg_domains.insert(reg.clone()) {
                                    registered_domain_events.entry(reg).or_default().push(ts_ms);
                                }
                            }
                        }
                    }
                }

                if let Some(raw_dst) = row.get("dst_endpoint.ip").and_then(Value::as_str) {
                    if let Some((_, canon)) = canonical_public_ip(raw_dst) {
                        ip_events.entry(canon).or_default().push(ts_ms);
                    }
                }

                if is_web_flat_row(row) {
                    let web_ip = row
                        .get("http_request.x_forwarded_for")
                        .and_then(extract_first_public_xff_value)
                        .or_else(|| {
                            row.get("src_endpoint.ip")
                                .and_then(Value::as_str)
                                .and_then(|s| canonical_public_ip(s).map(|(_, canon)| canon))
                        });
                    if let Some(ip) = web_ip {
                        web_src_ip_events.entry(ip).or_default().push(ts_ms);
                    }
                } else if let Some(raw_src) = row.get("src_endpoint.ip").and_then(Value::as_str) {
                    if let Some((_, canon)) = canonical_public_ip(raw_src) {
                        src_ip_events.entry(canon).or_default().push(ts_ms);
                    }
                }

                let child_proc: Option<(&str, String)> = OCSF_PROCESS_COLUMNS
                    .iter()
                    .find_map(|&col| {
                        let raw = row.get(col)?.as_str()?;
                        let norm = normalize_process_basename(raw)?;
                        Some((raw, norm))
                    });
                if let Some((child_raw, proc_name)) = child_proc {
                    process_events.entry(proc_name).or_default().push(ts_ms);
                    let parent_child = OCSF_PARENT_PROCESS_COLUMNS
                        .iter()
                        .find_map(|&col| {
                            let parent_raw = row.get(col)?.as_str()?;
                            format_parent_child_process(parent_raw, child_raw)
                        });
                    if let Some(pair) = parent_child {
                        parent_child_events.entry(pair).or_default().push(ts_ms);
                    }
                }
            }

            if hash_events.is_empty()
                && domain_events.is_empty()
                && ip_events.is_empty()
                && registered_domain_events.is_empty()
                && src_ip_events.is_empty()
                && web_src_ip_events.is_empty()
                && process_events.is_empty()
                && parent_child_events.is_empty()
            {
                return Ok(AssetArtifactsResponse::empty(0));
            }

            // Mythos f041: never leak global fleet prevalence counts to restricted-scope callers.
            let prev_snap = prevalence_snapshot_direct_read_allowed(&scope)
                .then(|| snap.prevalence.as_deref())
                .flatten();
            let (hashes, hash_prevalence) = build_artifact_bundle(
                hash_events,
                PrevalenceEntityKind::FileHash,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (domains, domain_prevalence) = build_artifact_bundle(
                domain_events,
                PrevalenceEntityKind::Domain,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (ips, ip_prevalence) = build_artifact_bundle(
                ip_events,
                PrevalenceEntityKind::DestIp,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (registered_domains, registered_domain_prevalence) = build_artifact_bundle(
                registered_domain_events,
                PrevalenceEntityKind::RegisteredDomain,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (src_ips, src_ip_prevalence) = build_artifact_bundle(
                src_ip_events,
                PrevalenceEntityKind::SrcIp,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (web_src_ips, web_src_ip_prevalence) = build_artifact_bundle(
                web_src_ip_events,
                PrevalenceEntityKind::WebSrcIp,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (processes, process_prevalence) = build_artifact_bundle(
                process_events,
                PrevalenceEntityKind::ProcessName,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );
            let (parent_child_processes, parent_child_prevalence) = build_artifact_bundle(
                parent_child_events,
                PrevalenceEntityKind::ParentChildProcess,
                prev_snap,
                tenant_id,
                max_host_count,
                rarity_threshold,
            );

            Ok(AssetArtifactsResponse {
                hashes,
                domains,
                ips,
                registered_domains,
                src_ips,
                web_src_ips,
                processes,
                parent_child_processes,
                hash_prevalence,
                domain_prevalence,
                ip_prevalence,
                registered_domain_prevalence,
                src_ip_prevalence,
                web_src_ip_prevalence,
                process_prevalence,
                parent_child_prevalence,
                rarity_threshold,
            })
        })
        .await
    }

    // ------------------------------------------------------------------------
    // 2. Header-Only O(segments) Log Telemetry, Source Volume & Health Series
    // ------------------------------------------------------------------------

    /// Header-only `O(segments)` fleet telemetry overview reading ONLY `SegmentMeta`
    /// (`source_type_counts`, `source_type_names`, `raw_wire_bytes`, `min_event_time_ms`,
    /// `max_event_time_ms`) — ZERO stripe decompression, fail-closed `ScopeSet` RBAC.
    pub fn telemetry_overview(&self, scope: &ScopeSet, now: DateTime<Utc>) -> TelemetryOverview {
        self.telemetry_overview_with_open_count(scope, now).0
    }

    /// [`Self::telemetry_overview`] plus the number of hot segment files it had to open
    /// (only window-straddling segments; `0` when every segment sits inside one bucket).
    pub(crate) fn telemetry_overview_with_open_count(
        &self,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> (TelemetryOverview, usize) {
        let snap = self.current_snapshot();
        self.telemetry_overview_on_snapshot(&snap, scope, now)
    }

    /// Snapshot-pinned variant of [`Self::telemetry_overview_with_open_count`] so callers
    /// that read additional metadata (e.g. 14-day SIEM Health baselines) operate on the
    /// exact same [`LiveStoreSnapshot`] with zero rotation skew.
    pub(crate) fn telemetry_overview_on_snapshot(
        &self,
        snap: &LiveStoreSnapshot,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> (TelemetryOverview, usize) {
        // Carbon-33 P0-2 / Carbon-34 P0-1: preserve `self.tenant_filter` on snapshot RBAC.
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, snap);
        let now_ms = now.timestamp_millis();
        let cutoff_1h_ms = (now - Duration::hours(1)).timestamp_millis();
        let cutoff_24h_ms = (now - Duration::hours(24)).timestamp_millis();
        let cutoff_48h_ms = (now - Duration::hours(48)).timestamp_millis();

        let mut per_source: BTreeMap<String, SourceTelemetrySummary> = BTreeMap::new();
        let mut total_segments: usize = 0;
        let mut total_events: u64 = 0;
        let mut events_last_24h: u64 = 0;
        let mut events_prior_24h: u64 = 0;
        let mut events_last_hour: u64 = 0;
        let mut total_raw_wire_bytes: u64 = 0;
        let mut total_segment_file_bytes: u64 = 0;
        let mut min_event_time_ms: Option<i64> = None;
        let mut max_event_time_ms: Option<i64> = None;

        // Row-expand / overview P0 (2026-12-05): a segment wholly inside ONE window bucket (or
        // wholly outside the 48h horizon) is counted from `SegmentMeta` alone; only segments
        // straddling `cutoff_48h` / `cutoff_24h` / `cutoff_1h` / `now` are opened. Previously
        // every hot segment file was opened on each overview call.
        let mut segments_opened: usize = 0;
        let mut per_segment: Vec<(
            nano_spool::types::SegmentMeta,
            Vec<(String, u64)>,
            (BTreeMap<String, u64>, BTreeMap<String, u64>, BTreeMap<String, u64>),
        )> = Vec::new();
        let windows = TelemetryWindows {
            cutoff_1h_ms,
            cutoff_24h_ms,
            cutoff_48h_ms,
            now_ms,
        };
        if !self.has_multi_vm_catalog() {
            let mut seg_rbac = rbac.clone();
            if let Some(tid) = self.tenant_filter() {
                seg_rbac.tenant_id = Some(tid.to_string());
            }
            for live in &snap.segments {
                let meta = live.meta();
                if !seg_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                    || !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                {
                    continue;
                }
                if meta.class_uid == 2004
                    && scope.signals_denied()
                    && super::adapter::segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                if meta.class_uid == 2004 && scope.is_restricted() {
                    let reader = match live.open() {
                        Ok(r) => {
                            segments_opened += 1;
                            r
                        }
                        Err(err) => {
                            tracing::warn!(
                                segment_id = %meta.segment_id,
                                error = %err,
                                "telemetry overview could not open restricted class_uid=2004 segment; segment skipped"
                            );
                            continue;
                        }
                    };
                    for scoped_seg in filter_2004_segments_for_scope(&[reader], &rbac, scope, true)
                    {
                        let scoped_meta = scoped_seg.meta();
                        let seg_entries =
                            authorized_segment_source_counts(scoped_meta, &rbac, scope);
                        if seg_entries.is_empty() {
                            continue;
                        }
                        let counts = match windows
                            .classify(scoped_meta.min_event_time_ms, scoped_meta.max_event_time_ms)
                        {
                            Some(bucket) => bucket.counts_from_entries(&seg_entries),
                            None => exact_segment_three_window_source_counts_direct(
                                &scoped_seg,
                                scoped_meta,
                                &rbac,
                                scope,
                                cutoff_1h_ms,
                                cutoff_24h_ms,
                                cutoff_48h_ms,
                                now_ms,
                            ),
                        };
                        per_segment.push((scoped_meta.clone(), seg_entries, counts));
                    }
                    continue;
                }
                let seg_entries = authorized_segment_source_counts(meta, &rbac, scope);
                if seg_entries.is_empty() {
                    continue;
                }
                let counts = match windows.classify(meta.min_event_time_ms, meta.max_event_time_ms) {
                    Some(bucket) => bucket.counts_from_entries(&seg_entries),
                    None => match live.open() {
                        Ok(reader) => {
                            segments_opened += 1;
                            exact_segment_three_window_source_counts(
                                &reader,
                                reader.meta(),
                                &rbac,
                                scope,
                                cutoff_1h_ms,
                                cutoff_24h_ms,
                                cutoff_48h_ms,
                                now_ms,
                            )
                        }
                        Err(err) => {
                            // Audit P2-2: skip the segment from EVERY total (not just the
                            // window counts), like the multi-VM path drops unopenable readers;
                            // usually a concurrent GC removed it after the snapshot.
                            tracing::warn!(
                                segment_id = %meta.segment_id,
                                error = %err,
                                "telemetry overview could not open straddling segment; segment skipped"
                            );
                            continue;
                        }
                    },
                };
                per_segment.push((meta.clone(), seg_entries, counts));
            }
        } else {
            let active_segs = self.resolve_segments_for_query(snap, &rbac, None, None, None);
            for seg in &active_segs {
                let meta = seg.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.class_uid == 2004
                    && scope.signals_denied()
                    && super::adapter::segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                if meta.class_uid == 2004 && scope.is_restricted() {
                    for scoped_seg in
                        filter_2004_segments_for_scope(std::slice::from_ref(seg), &rbac, scope, true)
                    {
                        let scoped_meta = scoped_seg.meta();
                        let seg_entries =
                            authorized_segment_source_counts(scoped_meta, &rbac, scope);
                        if seg_entries.is_empty() {
                            continue;
                        }
                        let counts = match windows
                            .classify(scoped_meta.min_event_time_ms, scoped_meta.max_event_time_ms)
                        {
                            Some(bucket) => bucket.counts_from_entries(&seg_entries),
                            None => exact_segment_three_window_source_counts_direct(
                                &scoped_seg,
                                scoped_meta,
                                &rbac,
                                scope,
                                cutoff_1h_ms,
                                cutoff_24h_ms,
                                cutoff_48h_ms,
                                now_ms,
                            ),
                        };
                        per_segment.push((scoped_meta.clone(), seg_entries, counts));
                    }
                    continue;
                }
                let seg_entries = authorized_segment_source_counts(meta, &rbac, scope);
                if seg_entries.is_empty() {
                    continue;
                }
                let counts = match windows.classify(meta.min_event_time_ms, meta.max_event_time_ms) {
                    Some(bucket) => bucket.counts_from_entries(&seg_entries),
                    None => exact_segment_three_window_source_counts(
                        seg,
                        meta,
                        &rbac,
                        scope,
                        cutoff_1h_ms,
                        cutoff_24h_ms,
                        cutoff_48h_ms,
                        now_ms,
                    ),
                };
                per_segment.push((meta.clone(), seg_entries, counts));
            }
        }

        for (meta, seg_entries, (counts_1h, counts_24h, counts_prior_24h)) in per_segment {
            let meta = &meta;
            total_segments += 1;

            let seg_auth_rows: u64 = seg_entries.iter().map(|(_, c)| *c).sum();
            let seg_total_rows = meta.row_count.max(seg_auth_rows).max(1);
            let seg_auth_raw_bytes =
                proportional_bytes(meta.raw_wire_bytes, seg_auth_rows, seg_total_rows);
            let seg_auth_file_bytes =
                proportional_bytes(meta.segment_file_bytes, seg_auth_rows, seg_total_rows);

            total_raw_wire_bytes = total_raw_wire_bytes.saturating_add(seg_auth_raw_bytes);
            total_segment_file_bytes = total_segment_file_bytes.saturating_add(seg_auth_file_bytes);
            min_event_time_ms = min_opt(min_event_time_ms, meta.min_event_time_ms);
            max_event_time_ms = max_opt(max_event_time_ms, meta.max_event_time_ms);

            for (name, count) in seg_entries {
                let c_1h = counts_1h.get(&name).copied().unwrap_or(0);
                let c_24h = counts_24h.get(&name).copied().unwrap_or(0);
                let c_prior_24h = counts_prior_24h.get(&name).copied().unwrap_or(0);
                let raw_share = proportional_bytes(meta.raw_wire_bytes, count, seg_total_rows);

                total_events = total_events.saturating_add(count);
                events_last_hour = events_last_hour.saturating_add(c_1h);
                events_last_24h = events_last_24h.saturating_add(c_24h);
                events_prior_24h = events_prior_24h.saturating_add(c_prior_24h);

                let entry = per_source
                    .entry(name.clone())
                    .or_insert_with(|| SourceTelemetrySummary {
                        source_type: name,
                        total_events: 0,
                        events_last_24h: 0,
                        events_prior_24h: 0,
                        events_last_hour: 0,
                        estimated_raw_bytes: 0,
                        segment_count: 0,
                        min_event_time_ms: None,
                        max_event_time_ms: None,
                    });
                entry.total_events = entry.total_events.saturating_add(count);
                entry.events_last_24h = entry.events_last_24h.saturating_add(c_24h);
                entry.events_prior_24h = entry.events_prior_24h.saturating_add(c_prior_24h);
                entry.events_last_hour = entry.events_last_hour.saturating_add(c_1h);
                entry.estimated_raw_bytes = entry.estimated_raw_bytes.saturating_add(raw_share);
                entry.segment_count += 1;
                entry.min_event_time_ms = min_opt(entry.min_event_time_ms, meta.min_event_time_ms);
                entry.max_event_time_ms = max_opt(entry.max_event_time_ms, meta.max_event_time_ms);
            }
        }

        let mut sources: Vec<SourceTelemetrySummary> = per_source.into_values().collect();
        sources.sort_by(|a, b| {
            b.total_events
                .cmp(&a.total_events)
                .then_with(|| a.source_type.cmp(&b.source_type))
        });

        (
            TelemetryOverview {
                total_segments,
                total_events,
                events_last_24h,
                events_prior_24h,
                events_last_hour,
                total_raw_wire_bytes,
                total_segment_file_bytes,
                min_event_time_ms,
                max_event_time_ms,
                sources,
            },
            segments_opened,
        )
    }

    /// Exact per-`source_type` event counts in `time_range` (`GET /api/source-types`):
    /// uses header-only `O(segments)` `SegmentMeta::source_type_counts` for every segment
    /// wholly inside `[start, end]`, and scans ONLY boundary-straddling segments via Gear-1.
    pub async fn source_type_counts(
        self: &Arc<Self>,
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
    ) -> Result<Vec<(String, i64)>, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let this = Arc::clone(self);
        let start_ms = time_range.start.timestamp_millis();
        let end_ms = time_range.end.timestamp_millis();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);

            let mut counts: BTreeMap<String, u64> = BTreeMap::new();
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(start_ms),
                Some(end_ms),
                &rbac,
            );
            let mut straddling_live: Vec<Arc<nano_spool::storage::LiveSegment>> = Vec::new();
            let mut straddling_open: Vec<Arc<SegmentReader>> = Vec::new();

            if !this.has_multi_vm_catalog() {
                let window_live = this.filter_live_segments_for_query(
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
                    if meta.class_uid == 2004
                        && scope.signals_denied()
                        && super::adapter::segment_meta_is_pure_signal_2004(meta)
                    {
                        continue;
                    }
                    let requires_2004_row_scope = meta.class_uid == 2004 && scope.is_restricted();
                    let fully_contained =
                        meta.min_event_time_ms >= start_ms && meta.max_event_time_ms <= end_ms;
                    if fully_contained
                        && !meta.source_type_counts.is_empty()
                        && !requires_2004_row_scope
                    {
                        for (name, cnt) in authorized_segment_source_counts(meta, &rbac, &scope) {
                            *counts.entry(name).or_insert(0) += cnt;
                        }
                    } else {
                        straddling_live.push(live);
                    }
                }
            } else {
                let window_hot = this.resolve_segments_for_query(
                    &snap,
                    &rbac,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                );
                for seg in &window_hot {
                    let meta = seg.meta();
                    if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                        continue;
                    }
                    if meta.max_event_time_ms < start_ms || meta.min_event_time_ms > end_ms {
                        continue;
                    }
                    if meta.class_uid == 2004
                        && scope.signals_denied()
                        && super::adapter::segment_meta_is_pure_signal_2004(meta)
                    {
                        continue;
                    }
                    let requires_2004_row_scope = meta.class_uid == 2004 && scope.is_restricted();
                    let fully_contained =
                        meta.min_event_time_ms >= start_ms && meta.max_event_time_ms <= end_ms;
                    if fully_contained
                        && !meta.source_type_counts.is_empty()
                        && !requires_2004_row_scope
                    {
                        for (name, cnt) in authorized_segment_source_counts(meta, &rbac, &scope) {
                            *counts.entry(name).or_insert(0) += cnt;
                        }
                    } else {
                        straddling_open.push(Arc::clone(seg));
                    }
                }
            }

            if !straddling_live.is_empty() || !straddling_open.is_empty() || has_cold {
                let search = with_time_bounds(FilterExpr::True, Some(start_ms), Some(end_ms));
                let plan = optimize_plan(NplPlan {
                    search,
                    stages: vec![PipeStage::Stats {
                        aggs: vec![AggSpec {
                            func: AggFunc::Count,
                            alias: "count".to_string(),
                        }],
                        by: vec!["source_type".to_string()],
                    }],
                });
                let qres = if !this.has_multi_vm_catalog() {
                    this.execute_plan_live_hot_and_cold(&plan, &straddling_live, &snap, &rbac, &scope)?
                } else {
                    this.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &straddling_open,
                        &snap,
                        &rbac,
                        &scope,
                    )?
                };
                for row in qres.rows {
                    let Some(st) = row
                        .get("source_type")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    if scope_denies_source(&scope, st) {
                        continue;
                    }
                    let cnt = row.get("count").and_then(json_to_u64).unwrap_or(0);
                    if cnt > 0 {
                        *counts.entry(st.to_string()).or_insert(0) += cnt;
                    }
                }
            }

            let mut out: Vec<(String, i64)> = counts
                .into_iter()
                .map(|(st, cnt)| (st, i64::try_from(cnt).unwrap_or(i64::MAX)))
                .collect();
            out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            Ok(out)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("source_type_counts worker failed: {e}")))?
    }

    /// Header-only `O(segments)` `LogSourceHealth` (`GET /api/log-sources/{id}/health`)
    /// with fail-closed `ScopeSet` RBAC (denied sources produce zeroed `NoData`).
    pub fn log_source_health(
        &self,
        log_source: &LogSource,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> LogSourceHealth {
        let overview = self.telemetry_overview(scope, now);
        let keys: BTreeSet<String> = source_route_keys(log_source).into_iter().collect();

        let mut total_events: u64 = 0;
        let mut events_last_24h: u64 = 0;
        let mut events_prior_24h: u64 = 0;
        let mut events_last_hour: u64 = 0;
        let mut total_size_bytes: u64 = 0;
        let mut min_ms: Option<i64> = None;
        let mut max_ms: Option<i64> = None;

        for src in &overview.sources {
            if keys.contains(&src.source_type.to_lowercase()) {
                total_events = total_events.saturating_add(src.total_events);
                events_last_24h = events_last_24h.saturating_add(src.events_last_24h);
                events_prior_24h = events_prior_24h.saturating_add(src.events_prior_24h);
                events_last_hour = events_last_hour.saturating_add(src.events_last_hour);
                total_size_bytes = total_size_bytes.saturating_add(src.estimated_raw_bytes);
                if let Some(m) = src.min_event_time_ms {
                    min_ms = min_opt(min_ms, m);
                }
                if let Some(m) = src.max_event_time_ms {
                    max_ms = max_opt(max_ms, m);
                }
            }
        }

        let first_event_at = min_ms.and_then(DateTime::<Utc>::from_timestamp_millis);
        let last_event_at = max_ms.and_then(DateTime::<Utc>::from_timestamp_millis);
        let data_freshness_hours =
            last_event_at.map(|t| now.signed_duration_since(t).num_minutes().max(0) as f64 / 60.0);
        let avg_events_per_hour = match (first_event_at, last_event_at) {
            (Some(first), Some(last)) if total_events > 0 => {
                let hours = last.signed_duration_since(first).num_hours().max(1) as f64;
                total_events as f64 / hours
            }
            _ => 0.0,
        };
        let avg_event_size_bytes = if total_events > 0 {
            total_size_bytes as f64 / total_events as f64
        } else {
            0.0
        };

        let ingestion_rate_trend = if events_last_24h == 0 && events_prior_24h == 0 {
            IngestionTrend::Unknown
        } else if events_prior_24h == 0 {
            IngestionTrend::Increasing
        } else {
            let ratio = events_last_24h as f64 / events_prior_24h as f64;
            if ratio > 1.15 {
                IngestionTrend::Increasing
            } else if ratio < 0.85 {
                IngestionTrend::Decreasing
            } else {
                IngestionTrend::Stable
            }
        };

        let health_status = if !log_source.enabled {
            HealthStatus::Disabled
        } else if !log_source.deployed && total_events == 0 {
            HealthStatus::NoData
        } else if log_source.validation_error.is_some() {
            HealthStatus::Error
        } else if total_events == 0 {
            HealthStatus::NoData
        } else if events_last_hour == 0 && events_last_24h > 0 {
            HealthStatus::Stale
        } else {
            HealthStatus::Healthy
        };

        LogSourceHealth {
            log_source_id: log_source.id,
            log_source_name: log_source.name.clone(),
            total_events: i64::try_from(total_events).unwrap_or(i64::MAX),
            events_last_24h: i64::try_from(events_last_24h).unwrap_or(i64::MAX),
            events_last_hour: i64::try_from(events_last_hour).unwrap_or(i64::MAX),
            avg_events_per_hour,
            last_event_at,
            first_event_at,
            data_freshness_hours,
            ingestion_rate_trend,
            health_status,
            total_size_bytes: i64::try_from(total_size_bytes).unwrap_or(i64::MAX),
            avg_event_size_bytes,
            // nano/spool has no pre-sampling parser counter (ClickHouse's `parser_health_5m`
            // rollup): runtime failures are re-routed to `source_type = "parse_failure"` before
            // storage and segment headers carry no `unmapped.parse_fallback` tally. Report the
            // parser counters as UNKNOWN (no attempts, no rates) instead of a fabricated 100%
            // success / 0 fallbacks; the UI renders `—` for a `None` rate.
            error_rate_24h: 0.0,
            parse_errors_24h: 0,
            parse_attempts_24h: 0,
            parse_success_rate_24h: None,
            parse_fallbacks_24h: 0,
            parse_fallback_rate_24h: None,
            source_claims_ignored_24h: 0,
            collector_errors: Vec::new(),
            collector_errors_24h: 0,
            collector_error_hint: None,
        }
    }

    /// Header-only `O(segments)` `SourceActivity` list (`GET /api/log-sources/connect-status`,
    /// `GET /api/log-sources/unassigned`) with fail-closed `ScopeSet` RBAC.
    pub fn source_activity(
        &self,
        filter_keys: Option<&[String]>,
        window_hours: i64,
        scope: &ScopeSet,
        now: DateTime<Utc>,
    ) -> Vec<SourceActivity> {
        let snap = self.current_snapshot();
        // Carbon-33 P0-2 / Carbon-34 P0-1: preserve `self.tenant_filter` on snapshot RBAC.
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        let now_ms = now.timestamp_millis();
        let cutoff_ms = (now - Duration::hours(window_hours.max(1))).timestamp_millis();
        let filter_set: Option<BTreeSet<String>> = filter_keys.map(|keys| {
            keys.iter()
                .map(|k| k.trim().to_lowercase())
                .filter(|k| !k.is_empty())
                .collect()
        });

        let mut acc: BTreeMap<String, (u64, Option<i64>, Option<i64>)> = BTreeMap::new();
        // Zero-open fast path for local NVMe segments wholly inside `[cutoff_ms, now_ms]`, opening
        // ONLY straddling segments one at a time; Multi-VM resolves via its remote catalog.
        if !self.has_multi_vm_catalog() {
            let window_live = self.filter_live_segments_for_query(
                &snap,
                &rbac,
                None,
                None,
                Some(cutoff_ms),
                Some(now_ms),
                &[],
            );
            let scan_resistant = window_live.len() > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD;
            for live in &window_live {
                let meta = live.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.max_event_time_ms < cutoff_ms || meta.min_event_time_ms > now_ms {
                    continue;
                }
                if meta.class_uid == 2004
                    && scope.signals_denied()
                    && super::adapter::segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                if meta.class_uid == 2004 && scope.is_restricted() {
                    let opened = if scan_resistant {
                        live.open_uncached()
                    } else {
                        live.open()
                    };
                    let Ok(seg) = opened else {
                        continue;
                    };
                    for scoped_seg in filter_2004_segments_for_scope(&[seg], &rbac, scope, true) {
                        let sm = scoped_seg.meta();
                        if sm.max_event_time_ms < cutoff_ms || sm.min_event_time_ms > now_ms {
                            continue;
                        }
                        let fully_in =
                            sm.min_event_time_ms >= cutoff_ms && sm.max_event_time_ms <= now_ms;
                        let per_source_counts = if fully_in && !sm.source_type_counts.is_empty() {
                            authorized_segment_source_counts(sm, &rbac, scope)
                        } else {
                            exact_segment_window_source_counts_direct(
                                &scoped_seg,
                                sm,
                                &rbac,
                                scope,
                                cutoff_ms,
                                now_ms,
                            )
                            .into_iter()
                            .collect()
                        };
                        for (name, in_window) in per_source_counts {
                            let key = name.to_lowercase();
                            if let Some(ref wanted) = filter_set {
                                if !wanted.contains(&key) {
                                    continue;
                                }
                            }
                            if in_window == 0 {
                                continue;
                            }
                            let entry = acc.entry(key).or_insert((0, None, None));
                            entry.0 = entry.0.saturating_add(in_window);
                            entry.1 = min_opt(entry.1, sm.min_event_time_ms.max(cutoff_ms));
                            entry.2 = max_opt(entry.2, sm.max_event_time_ms.min(now_ms));
                        }
                    }
                    continue;
                }
                let fully_contained =
                    meta.min_event_time_ms >= cutoff_ms && meta.max_event_time_ms <= now_ms;
                let per_source_counts = if fully_contained && !meta.source_type_counts.is_empty() {
                    authorized_segment_source_counts(meta, &rbac, scope)
                } else {
                    let opened = if scan_resistant {
                        live.open_uncached()
                    } else {
                        live.open()
                    };
                    let Ok(seg) = opened else {
                        continue;
                    };
                    exact_segment_window_source_counts(
                        &seg, meta, &rbac, scope, cutoff_ms, now_ms,
                    )
                    .into_iter()
                    .collect()
                };
                for (name, in_window) in per_source_counts {
                    let key = name.to_lowercase();
                    if let Some(ref wanted) = filter_set {
                        if !wanted.contains(&key) {
                            continue;
                        }
                    }
                    if in_window == 0 {
                        continue;
                    }
                    let entry = acc.entry(key).or_insert((0, None, None));
                    entry.0 = entry.0.saturating_add(in_window);
                    entry.1 = min_opt(entry.1, meta.min_event_time_ms.max(cutoff_ms));
                    entry.2 = max_opt(entry.2, meta.max_event_time_ms.min(now_ms));
                }
            }
        } else {
            let active_segs =
                self.resolve_segments_for_query(&snap, &rbac, None, Some(cutoff_ms), Some(now_ms));
            for seg in &active_segs {
                let meta = seg.meta();
                if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                    continue;
                }
                if meta.max_event_time_ms < cutoff_ms || meta.min_event_time_ms > now_ms {
                    continue;
                }
                if meta.class_uid == 2004
                    && scope.signals_denied()
                    && super::adapter::segment_meta_is_pure_signal_2004(meta)
                {
                    continue;
                }
                if meta.class_uid == 2004 && scope.is_restricted() {
                    for scoped_seg in
                        filter_2004_segments_for_scope(std::slice::from_ref(seg), &rbac, scope, true)
                    {
                        let sm = scoped_seg.meta();
                        if sm.max_event_time_ms < cutoff_ms || sm.min_event_time_ms > now_ms {
                            continue;
                        }
                        let fully_in =
                            sm.min_event_time_ms >= cutoff_ms && sm.max_event_time_ms <= now_ms;
                        let per_source_counts = if fully_in && !sm.source_type_counts.is_empty() {
                            authorized_segment_source_counts(sm, &rbac, scope)
                        } else {
                            exact_segment_window_source_counts_direct(
                                &scoped_seg,
                                sm,
                                &rbac,
                                scope,
                                cutoff_ms,
                                now_ms,
                            )
                            .into_iter()
                            .collect()
                        };
                        for (name, in_window) in per_source_counts {
                            let key = name.to_lowercase();
                            if let Some(ref wanted) = filter_set {
                                if !wanted.contains(&key) {
                                    continue;
                                }
                            }
                            if in_window == 0 {
                                continue;
                            }
                            let entry = acc.entry(key).or_insert((0, None, None));
                            entry.0 = entry.0.saturating_add(in_window);
                            entry.1 = min_opt(entry.1, sm.min_event_time_ms.max(cutoff_ms));
                            entry.2 = max_opt(entry.2, sm.max_event_time_ms.min(now_ms));
                        }
                    }
                    continue;
                }
                for (name, in_window) in exact_segment_window_source_counts(
                    seg, meta, &rbac, scope, cutoff_ms, now_ms,
                ) {
                    let key = name.to_lowercase();
                    if let Some(ref wanted) = filter_set {
                        if !wanted.contains(&key) {
                            continue;
                        }
                    }
                    if in_window == 0 {
                        continue;
                    }
                    let entry = acc.entry(key).or_insert((0, None, None));
                    entry.0 = entry.0.saturating_add(in_window);
                    entry.1 = min_opt(entry.1, meta.min_event_time_ms.max(cutoff_ms));
                    entry.2 = max_opt(entry.2, meta.max_event_time_ms.min(now_ms));
                }
            }
        }

        let mut out: Vec<SourceActivity> = acc
            .into_iter()
            .map(|(route_key, (events_24h, first_ms, last_ms))| SourceActivity {
                route_key,
                events_24h,
                first_seen: first_ms.and_then(DateTime::<Utc>::from_timestamp_millis),
                last_seen: last_ms.and_then(DateTime::<Utc>::from_timestamp_millis),
            })
            .collect();
        out.sort_by(|a, b| {
            b.events_24h
                .cmp(&a.events_24h)
                .then_with(|| a.route_key.cmp(&b.route_key))
        });
        out
    }

    /// Hourly per-`source_type` event counts over the last `hours` hours
    /// (`GET /api/log-sources/health-series`, `GET /api/log-sources/ingestion-history`).
    ///
    /// Uses `O(1)` header-only `SegmentMeta::source_type_counts` for every segment contained
    /// inside a single UTC hour, and falls back to Gear-1 `Timechart(span=1h) by source_type`
    /// ONLY for segments spanning multiple hours.
    pub async fn hourly_source_counts(
        self: &Arc<Self>,
        filter_keys: Option<Vec<String>>,
        hours: i64,
        now: DateTime<Utc>,
        scope: &ScopeSet,
    ) -> Result<(Vec<HourlyCount>, DateTime<Utc>), SearchError> {
        let this = Arc::clone(self);
        let hours = hours.clamp(1, 24 * 365);
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);

            let current_hour = hour_floor(now);
            let data_start = current_hour - Duration::hours(hours);
            let start_ms = data_start.timestamp_millis();
            let end_ms = (current_hour + Duration::hours(1)).timestamp_millis() - 1;

            let filter_set: Option<BTreeSet<String>> = filter_keys.map(|keys| {
                keys.into_iter()
                    .map(|k| k.trim().to_lowercase())
                    .filter(|k| !k.is_empty())
                    .collect()
            });

            // (route_key_lower, hour_utc) -> (events, last_event_at)
            let mut buckets: BTreeMap<(String, DateTime<Utc>), (i64, Option<DateTime<Utc>>)> =
                BTreeMap::new();
            let mut multi_hour_live: Vec<Arc<nano_spool::storage::LiveSegment>> = Vec::new();
            let mut multi_hour_segs: Vec<Arc<SegmentReader>> = Vec::new();
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(start_ms),
                Some(end_ms),
                &rbac,
            );

            if !this.has_multi_vm_catalog() {
                let window_live = this.filter_live_segments_for_query(
                    &snap,
                    &rbac,
                    None,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                    &[],
                );
                let scan_resistant =
                    window_live.len() > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD;
                for live in window_live {
                    let meta = live.meta();
                    if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                        continue;
                    }
                    if meta.max_event_time_ms < start_ms || meta.min_event_time_ms > end_ms {
                        continue;
                    }
                    if meta.class_uid == 2004
                        && scope.signals_denied()
                        && super::adapter::segment_meta_is_pure_signal_2004(meta)
                    {
                        continue;
                    }
                    if meta.class_uid == 2004 && scope.is_restricted() {
                        multi_hour_live.push(live);
                        continue;
                    }
                    let min_dt = DateTime::<Utc>::from_timestamp_millis(meta.min_event_time_ms);
                    let max_dt = DateTime::<Utc>::from_timestamp_millis(meta.max_event_time_ms);
                    let single_hour = match (min_dt, max_dt) {
                        (Some(a), Some(b)) => hour_floor(a) == hour_floor(b),
                        _ => false,
                    };
                    if single_hour && !meta.source_type_counts.is_empty() {
                        let h = hour_floor(min_dt.unwrap());
                        let last_ev = max_dt.map(|t| t.min(now));
                        for (name, cnt) in authorized_segment_source_counts(meta, &rbac, &scope) {
                            let key = name.to_lowercase();
                            if let Some(ref wanted) = filter_set {
                                if !wanted.contains(&key) {
                                    continue;
                                }
                            }
                            let entry = buckets.entry((key, h)).or_insert((0, None));
                            entry.0 = entry
                                .0
                                .saturating_add(i64::try_from(cnt).unwrap_or(i64::MAX));
                            entry.1 = entry.1.max(last_ev);
                        }
                    } else {
                        // Probe `segment_hourly_rollup_cache` by header metadata BEFORE opening
                        // the multi-hour `.seg` file (0 opens on warm cache!). On a cache miss,
                        // open ONE segment at a time and drop immediately so 365d health series
                        // never pins 1,000+ readers in RAM.
                        let key = SegmentHourlyRollupKey::from_meta(meta);
                        let cached_rollup = segment_hourly_rollup_cache()
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .get(&key);
                        let rollup_opt = if let Some(cached) = cached_rollup {
                            SEGMENT_HOURLY_ROLLUP_HITS.fetch_add(1, Ordering::Relaxed);
                            Some(cached)
                        } else {
                            let opened = if scan_resistant {
                                live.open_uncached()
                            } else {
                                live.open()
                            };
                            match opened {
                                Ok(seg) => {
                                    let r = get_or_compute_segment_hourly_rollup(&seg, meta);
                                    drop(seg);
                                    Some(r)
                                }
                                Err(_) => None,
                            }
                        };
                        let Some(rollup) = rollup_opt else {
                            continue;
                        };
                        if rollup.all_stripes_exact && !rollup.had_io_error {
                            let names = &meta.source_type_names;
                            for (&h_ms, per_source) in &rollup.hours {
                                if h_ms + MS_PER_HOUR_I64 - 1 < start_ms || h_ms > end_ms {
                                    continue;
                                }
                                let Some(h) = DateTime::<Utc>::from_timestamp_millis(h_ms) else {
                                    continue;
                                };
                                for &(st_id, stat) in per_source {
                                    if !rbac.allows(st_id) || stat.count == 0 {
                                        continue;
                                    }
                                    let Some(name) = names
                                        .get(&st_id)
                                        .map(|s| s.trim())
                                        .filter(|s| {
                                            !s.is_empty()
                                                && !super::adapter::scope_denies_source_name_for_class(
                                                    &scope,
                                                    s,
                                                    meta.class_uid,
                                                )
                                        })
                                    else {
                                        continue;
                                    };
                                    let key = name.to_lowercase();
                                    if let Some(ref wanted) = filter_set {
                                        if !wanted.contains(&key) {
                                            continue;
                                        }
                                    }
                                    let last_ev =
                                        DateTime::<Utc>::from_timestamp_millis(stat.max_ts_ms)
                                            .map(|t| t.min(now))
                                            .or(Some(h));
                                    let entry = buckets.entry((key, h)).or_insert((0, None));
                                    entry.0 = entry.0.saturating_add(
                                        i64::try_from(stat.count).unwrap_or(i64::MAX),
                                    );
                                    entry.1 = entry.1.max(last_ev);
                                }
                            }
                        } else {
                            multi_hour_live.push(live);
                        }
                    }
                }
            } else {
                let window_hot = this.resolve_segments_for_query(
                    &snap,
                    &rbac,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                );
                for seg in &window_hot {
                    let meta = seg.meta();
                    if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                        continue;
                    }
                    if meta.max_event_time_ms < start_ms || meta.min_event_time_ms > end_ms {
                        continue;
                    }
                    if meta.class_uid == 2004
                        && scope.signals_denied()
                        && super::adapter::segment_meta_is_pure_signal_2004(meta)
                    {
                        continue;
                    }
                    if meta.class_uid == 2004 && scope.is_restricted() {
                        multi_hour_segs.push(Arc::clone(seg));
                        continue;
                    }
                    let min_dt = DateTime::<Utc>::from_timestamp_millis(meta.min_event_time_ms);
                    let max_dt = DateTime::<Utc>::from_timestamp_millis(meta.max_event_time_ms);
                    let single_hour = match (min_dt, max_dt) {
                        (Some(a), Some(b)) => hour_floor(a) == hour_floor(b),
                        _ => false,
                    };
                    if single_hour && !meta.source_type_counts.is_empty() {
                        let h = hour_floor(min_dt.unwrap());
                        let last_ev = max_dt.map(|t| t.min(now));
                        for (name, cnt) in authorized_segment_source_counts(meta, &rbac, &scope) {
                            let key = name.to_lowercase();
                            if let Some(ref wanted) = filter_set {
                                if !wanted.contains(&key) {
                                    continue;
                                }
                            }
                            let entry = buckets.entry((key, h)).or_insert((0, None));
                            entry.0 = entry
                                .0
                                .saturating_add(i64::try_from(cnt).unwrap_or(i64::MAX));
                            entry.1 = entry.1.max(last_ev);
                        }
                    } else {
                        // CP-11: Reuse the memoized immutable per-segment hourly rollup instead of
                        // re-running a Gear-1 timechart scan over multi-hour hot segments on every load.
                        let rollup = get_or_compute_segment_hourly_rollup(seg, meta);
                        if rollup.all_stripes_exact && !rollup.had_io_error {
                            let names = seg.source_type_names();
                            for (&h_ms, per_source) in &rollup.hours {
                                if h_ms + MS_PER_HOUR_I64 - 1 < start_ms || h_ms > end_ms {
                                    continue;
                                }
                                let Some(h) = DateTime::<Utc>::from_timestamp_millis(h_ms) else {
                                    continue;
                                };
                                for &(st_id, stat) in per_source {
                                    if !rbac.allows(st_id) || stat.count == 0 {
                                        continue;
                                    }
                                    let Some(name) = names
                                        .get(&st_id)
                                        .map(|s| s.trim())
                                        .filter(|s| {
                                            !s.is_empty()
                                                && !super::adapter::scope_denies_source_name_for_class(
                                                    &scope,
                                                    s,
                                                    meta.class_uid,
                                                )
                                        })
                                    else {
                                        continue;
                                    };
                                    let key = name.to_lowercase();
                                    if let Some(ref wanted) = filter_set {
                                        if !wanted.contains(&key) {
                                            continue;
                                        }
                                    }
                                    let last_ev =
                                        DateTime::<Utc>::from_timestamp_millis(stat.max_ts_ms)
                                            .map(|t| t.min(now))
                                            .or(Some(h));
                                    let entry = buckets.entry((key, h)).or_insert((0, None));
                                    entry.0 = entry.0.saturating_add(
                                        i64::try_from(stat.count).unwrap_or(i64::MAX),
                                    );
                                    entry.1 = entry.1.max(last_ev);
                                }
                            }
                        } else {
                            multi_hour_segs.push(Arc::clone(seg));
                        }
                    }
                }
            }

            if !multi_hour_live.is_empty() || !multi_hour_segs.is_empty() || has_cold {
                let search = with_time_bounds(FilterExpr::True, Some(start_ms), Some(end_ms));
                let plan = optimize_plan(NplPlan {
                    search,
                    stages: vec![PipeStage::Timechart {
                        span_ms: 3_600_000,
                        aggs: vec![
                            AggSpec {
                                func: AggFunc::Count,
                                alias: "count".to_string(),
                            },
                            AggSpec {
                                func: AggFunc::Max("event_time_ms".to_string()),
                                alias: "last_ms".to_string(),
                            },
                        ],
                        by: vec!["source_type".to_string()],
                    }],
                });
                let qres = if !this.has_multi_vm_catalog() {
                    this.execute_plan_live_hot_and_cold(&plan, &multi_hour_live, &snap, &rbac, &scope)?
                } else {
                    this.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &multi_hour_segs,
                        &snap,
                        &rbac,
                        &scope,
                    )?
                };

                for row in qres.rows {
                    let Some(ts_ms) = row.get("_time_bucket_ms").and_then(json_to_i64) else {
                        continue;
                    };
                    let Some(bucket_dt) = DateTime::<Utc>::from_timestamp_millis(ts_ms) else {
                        continue;
                    };
                    let h = hour_floor(bucket_dt);
                    let Some(st) = row
                        .get("source_type")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    if scope_denies_source(&scope, st) {
                        continue;
                    }
                    let key = st.to_lowercase();
                    if let Some(ref wanted) = filter_set {
                        if !wanted.contains(&key) {
                            continue;
                        }
                    }
                    let cnt = row.get("count").and_then(json_to_i64).unwrap_or(0);
                    if cnt <= 0 {
                        continue;
                    }
                    let last_ev = row
                        .get("last_ms")
                        .and_then(json_to_i64)
                        .and_then(DateTime::<Utc>::from_timestamp_millis)
                        .map(|t| t.min(now))
                        .or(Some(h));
                    let entry = buckets.entry((key, h)).or_insert((0, None));
                    entry.0 = entry.0.saturating_add(cnt);
                    entry.1 = entry.1.max(last_ev);
                }
            }

            let counts: Vec<HourlyCount> = buckets
                .into_iter()
                .map(|((route_key, hour), (events, last_event_at))| HourlyCount {
                    route_key,
                    hour,
                    events,
                    last_event_at,
                })
                .collect();

            Ok((counts, data_start))
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("hourly_source_counts worker failed: {e}"))
        })?
    }

    // ------------------------------------------------------------------------
    // 3. Detection Rule Live-Tester (Stepped Per-Window Evaluator)
    // ------------------------------------------------------------------------

    /// Execute a detection rule's nPL query across stepped `[tick - lookback, tick]`
    /// windows directly against `LiveOcsfStore` with fail-closed `ScopeSet` RBAC
    /// (`POST /api/rules/{id}/test` and `POST /api/rules/test`).
    #[allow(clippy::too_many_arguments)]
    pub async fn live_test_detection_query(
        self: &Arc<Self>,
        rule_id: Uuid,
        rule_name: String,
        query: &str,
        time_range: &TimeRangeInput,
        windows: Vec<TimeRangeInput>,
        bucket_size_seconds: u32,
        max_samples: usize,
        scope: &ScopeSet,
    ) -> Result<HistoricalAnalysisResult, SearchError> {
        self.live_test_detection_query_with_dataset(
            rule_id,
            rule_name,
            query,
            None,
            time_range,
            windows,
            bucket_size_seconds,
            max_samples,
            scope,
        )
        .await
    }

    /// [`Self::live_test_detection_query`] against an explicit derived dataset (`risk`,
    /// `signals`, `spans`, `metrics`, …), forwarded to every window's search exactly like a
    /// `dataset=` request field. `None` (or an in-query `dataset=` selector) behaves as before.
    #[allow(clippy::too_many_arguments)]
    pub async fn live_test_detection_query_with_dataset(
        self: &Arc<Self>,
        rule_id: Uuid,
        rule_name: String,
        query: &str,
        dataset: Option<&str>,
        time_range: &TimeRangeInput,
        windows: Vec<TimeRangeInput>,
        bucket_size_seconds: u32,
        max_samples: usize,
        scope: &ScopeSet,
    ) -> Result<HistoricalAnalysisResult, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let this = Arc::clone(self);
        let query = query.to_string();
        let dataset = dataset
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(str::to_string);
        let time_range = time_range.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let started = Instant::now();
            let now_ms = Utc::now().timestamp_millis();

            // Validate syntax upfront so parse errors surface immediately as 400.
            let compiled = super::adapter::compile_core_query_with_dataset(
                &query,
                dataset.as_deref(),
                Some(&time_range),
                now_ms,
            )
            .map_err(SearchError::ParseError)?;
            // The per-window "no overlapping segment" short-circuit only knows the raw event
            // segments; a derived dataset (risk / signals / spans / metrics) is always evaluated.
            let is_event_dataset = compiled
                .dataset
                .as_deref()
                .or(dataset.as_deref())
                .is_none_or(|d| {
                    matches!(d.trim().to_ascii_lowercase().as_str(), "" | "logs" | "events")
                });

            let snap = this.current_snapshot();
            // Carbon-15 P0-1 + Carbon-16 P1-6: preserve `self.tenant_filter` and check BOTH hot
            // (including Multi-VM) and cold Parquet segments when short-circuiting windows.
            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);

            // Distinct-event deduplication across overlapping lookback windows (NAN-5302):
            // each distinct event is attributed to the EARLIEST tick that matched it.
            let mut first_seen: HashMap<u64, DateTime<Utc>> = HashMap::new();
            let mut samples: HashMap<u64, Value> = HashMap::new();
            let mut ticks: Vec<DateTime<Utc>> = Vec::with_capacity(windows.len());
            let mut failed_windows: u32 = 0;
            let mut error_sample: Option<String> = None;

            for window in &windows {
                ticks.push(window.end);
                let (w_start, w_end) = match resolve_time_range_ms(Some(window), now_ms) {
                    Ok(bounds) => bounds,
                    Err(err) => {
                        failed_windows += 1;
                        if error_sample.is_none() {
                            error_sample = Some(err);
                        }
                        continue;
                    }
                };

                // O(segments) short-circuit: skip windows with zero overlapping authorized hot OR cold segments.
                let active_segs = open_filtered_segments(&snap.segments, &rbac, w_start, w_end);
                let has_cold = this.has_overlapping_cold_for_window(
                    &snap,
                    None,
                    w_start,
                    w_end,
                    &rbac,
                );
                let has_mvm = this.multi_vm_hot_catalog().iter().any(|rec| {
                    let time_ok = w_start.is_none_or(|s| rec.max_event_time_ms >= s)
                        && w_end.is_none_or(|e| rec.min_event_time_ms <= e);
                    let tenant_ok = rbac
                        .tenant_id
                        .as_deref()
                        .is_none_or(|t| rec.tenant_ids.iter().any(|ct| ct == t));
                    let source_ok = !rec.source_type_ids.is_empty()
                        && rec.source_type_ids.iter().any(|&id| rbac.allows(id));
                    time_ok && tenant_ok && source_ok
                });
                if is_event_dataset && active_segs.is_empty() && !has_cold && !has_mvm {
                    continue;
                }

                match this.execute_detection_window(&query, dataset.as_deref(), window, &scope) {
                    Ok(rows) => {
                        for row in rows {
                            let digest = detection_row_digest(&row);
                            let entry = first_seen.entry(digest).or_insert(window.end);
                            if window.end < *entry {
                                *entry = window.end;
                            }
                            if samples.len() < max_samples {
                                samples.entry(digest).or_insert(row);
                            }
                        }
                    }
                    Err(err) => {
                        failed_windows += 1;
                        if error_sample.is_none() {
                            error_sample = Some(err.to_string());
                        }
                    }
                }
            }

            let mut per_tick: BTreeMap<DateTime<Utc>, u64> = BTreeMap::new();
            for tick in &ticks {
                per_tick.entry(*tick).or_insert(0);
            }
            for tick in first_seen.values() {
                *per_tick.entry(*tick).or_insert(0) += 1;
            }
            let matches_by_bucket: Vec<TimeBucket> = per_tick
                .into_iter()
                .map(|(bucket_start, count)| TimeBucket {
                    bucket_start,
                    count,
                })
                .collect();

            let mut by_day: BTreeMap<String, u64> = BTreeMap::new();
            for b in &matches_by_bucket {
                let day = b.bucket_start.format("%Y-%m-%d").to_string();
                *by_day.entry(day).or_insert(0) += b.count;
            }
            let matches_by_day: Vec<DailyMatchCount> = by_day
                .into_iter()
                .map(|(date, count)| DailyMatchCount { date, count })
                .collect();

            let mut ordered_samples: Vec<(DateTime<Utc>, u64, Value)> = samples
                .into_iter()
                .map(|(digest, row)| {
                    let tick = first_seen.get(&digest).copied().unwrap_or(time_range.end);
                    (tick, digest, row)
                })
                .collect();
            ordered_samples.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let mut sample_events: Vec<Value> =
                ordered_samples.into_iter().map(|(_, _, row)| row).collect();
            nanosiem_core::detection::normalize_match_events_for_query(&mut sample_events, &query);

            Ok(HistoricalAnalysisResult {
                rule_id,
                rule_name,
                time_range,
                total_matches: first_seen.len() as u64,
                sample_events,
                matches_by_day,
                matches_by_bucket,
                bucket_size_seconds,
                execution_time_ms: started.elapsed().as_millis() as u64,
                failed_windows,
                error_sample,
            })
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("detection live-test worker failed: {e}"))
        })?
    }

    fn execute_detection_window(
        &self,
        query: &str,
        dataset: Option<&str>,
        window: &TimeRangeInput,
        scope: &ScopeSet,
    ) -> Result<Vec<Value>, SearchError> {
        let win_req = SearchRequest {
            query: query.to_string(),
            time_range: window.clone(),
            limit: Some(MAX_DETECTION_MATCHES_PER_WINDOW),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: dataset.map(str::to_string),
        };
        let resp = self.execute_search_sync_with_depth(&win_req, scope, 0)?;
        Ok(resp.results)
    }

    /// Execute an interactive `... | asset` query (e.g.
    /// `device.hostname="srv-proxy04.corp.local" | asset`) directly against
    /// `LiveOcsfStore` with fail-closed `ScopeSet` RBAC, returning the exact
    /// `DisplayType::Asset` view envelope expected by the React Entity View.
    pub async fn execute_asset_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        asset_info: &nanosiem_core::search::query_processing::AssetCommandInfo,
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_asset_view_search_for_tenant(req, parsed, asset_info, scope, None)
            .await
    }

    pub async fn execute_asset_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        asset_info: &nanosiem_core::search::query_processing::AssetCommandInfo,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::query_processing::extract_asset_identifier_from_query;
        use nanosiem_core::search::{DisplayType, QueryWarningOutput};
        use serde_json::json;

        const ASSET_EVENT_PAGE_SIZE: usize = 200;
        let started = Instant::now();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let requested_secs = (req.time_range.end - req.time_range.start).num_seconds();
        let clamped_range = clamp_asset_time_range(&req.time_range);
        let window_clamp_warning = if requested_secs > MAX_ASSET_VIEW_HOURS * 3600 {
            Some(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "WINDOW_CLAMPED".to_string(),
                message: format!(
                    "Asset view window clamped to the most recent {}h",
                    MAX_ASSET_VIEW_HOURS
                ),
                suggestion: Some("Narrow the time picker to focus on an earlier window".to_string()),
                impact: Some("Only the most recent 6 hours are shown".to_string()),
            })
        } else {
            None
        };

        // Step 1: Extract primary `(field, value)` directly from the AST fast-path,
        // or fall back to sampling up to 10 matching rows from `nanostore`.
        let pre_id = extract_asset_identifier_from_query(parsed, asset_info);
        let detected_id = if let Some(id) = pre_id {
            Some(id)
        } else {
            let this = Arc::clone(self);
            let query_str = req.query.clone();
            let tr = clamped_range.clone();
            let scope_clone = scope.clone();
            let tenant_for_detect = tenant_owned.clone();
            tokio::task::spawn_blocking(move || {
                let snap = this.current_snapshot();
                let now_ms = Utc::now().timestamp_millis();
                let rbac =
                    this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_for_detect.as_deref());
                let compiled = compile_core_query(&query_str, Some(&tr), now_ms)
                    .map_err(SearchError::ParseError)?;
                let start_ms = tr.start.timestamp_millis();
                let end_ms = tr.end.timestamp_millis();
                let active_segs = this.resolve_segments_for_query(
                    &snap,
                    &rbac,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                );
                let has_cold = this.has_overlapping_cold_for_window(
                    &snap,
                    None,
                    Some(start_ms),
                    Some(end_ms),
                    &rbac,
                );
                if active_segs.is_empty() && !has_cold {
                    return Ok(None);
                }
                let plan = optimize_plan(NplPlan {
                    search: compiled.plan.scan_filter,
                    stages: vec![
                        PipeStage::Sort(vec![SortKey {
                            field: "event_time_ms".to_string(),
                            descending: true,
                        }]),
                        PipeStage::Head(10),
                    ],
                });
                let qres = this.execute_plan_hot_and_cold_for_scope(
                    &plan,
                    &active_segs,
                    &snap,
                    &rbac,
                    &scope_clone,
                )?;
                for row in &qres.rows {
                    for (cand_col, canonical_field) in [
                        ("device.hostname", "src_host"),
                        ("src_endpoint.hostname", "src_host"),
                        ("src_endpoint.ip", "src_ip"),
                        ("actor.user.name", "user"),
                        ("user.name", "user"),
                    ] {
                        if let Some(v) = row_non_empty_str(row, &[cand_col]) {
                            return Ok(Some((canonical_field.to_string(), v.to_string())));
                        }
                    }
                }
                Ok::<_, SearchError>(None)
            })
            .await
            .map_err(|e| SearchError::InternalError(format!("asset detect worker failed: {e}")))??
        };

        let Some((identifier_field, identifier_value)) = detected_id else {
            let empty_view = json!({
                "_display_type": "asset",
                "_asset_profile": {
                    "primary_identifier": null,
                    "identities": [],
                    "first_seen": null,
                    "last_seen": null,
                },
                "_asset_events": [],
                "_asset_pagination": {
                    "total_count": 0,
                    "offset": 0,
                    "limit": ASSET_EVENT_PAGE_SIZE,
                    "has_more": false,
                    "facets": {
                        "source_type": [],
                        "event_kind": [],
                        "user": []
                    }
                }
            });
            let warnings = window_clamp_warning.map(|w| vec![w]);
            let truncated =
                nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
            return Ok(nanosiem_core::SearchResponse {
                results: vec![empty_view],
                total_count: 0,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings,
                cost_score: None,
                display_type: Some(DisplayType::Asset),
                column_order: None,
                truncated,
            });
        };

        let initial_identities = vec![seed_asset_identity_json(&identifier_field, &identifier_value)];

        // Step 2: Fetch first page + facets (and re-anchor to last seen if requested window is empty).
        let (mut paginated_events, mut total_count, mut facets) = self
            .asset_events_paginated_for_tenant(
                &identifier_field,
                &identifier_value,
                &initial_identities,
                &clamped_range,
                0,
                ASSET_EVENT_PAGE_SIZE,
                None,
                scope,
                tenant_owned.as_deref(),
            )
            .await?;

        let mut effective_range: Option<TimeRangeInput> = None;
        if total_count == 0 {
            if let Ok((_first, Some(last_seen_str))) = self
                .asset_true_time_range_for_tenant(
                    &identifier_field,
                    &identifier_value,
                    &initial_identities,
                    scope,
                    tenant_owned.as_deref(),
                )
                .await
            {
                if let Ok(ls) = DateTime::parse_from_rfc3339(&last_seen_str) {
                    let ls_utc = ls.with_timezone(&Utc);
                    if ls_utc < clamped_range.start || ls_utc > clamped_range.end {
                        let anchored = TimeRangeInput {
                            start: ls_utc - Duration::hours(MAX_ASSET_VIEW_HOURS),
                            end: ls_utc,
                        };
                        let (ev, tc, fc) = self
                            .asset_events_paginated_for_tenant(
                                &identifier_field,
                                &identifier_value,
                                &initial_identities,
                                &anchored,
                                0,
                                ASSET_EVENT_PAGE_SIZE,
                                None,
                                scope,
                                tenant_owned.as_deref(),
                            )
                            .await?;
                        paginated_events = ev;
                        total_count = tc;
                        facets = fc;
                        effective_range = Some(anchored);
                    }
                }
            }
        }

        // Step 3: Derive observed identities (host/ip/user tuples) from the matched rows
        // so the dossier header & downstream asset endpoints have rich context.
        let identities = build_identities_from_events(
            &paginated_events,
            &identifier_field,
            &identifier_value,
        );

        let asset_events: Vec<Value> = paginated_events
            .iter()
            .enumerate()
            .map(|(i, event)| {
                let id = event
                    .get("id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("event-{i}"));
                let timestamp = event
                    .get("timestamp")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let source_type = event
                    .get("source_type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_string();
                let event_kind = event
                    .get("event_kind")
                    .and_then(Value::as_str)
                    .unwrap_or("other")
                    .to_string();
                let summary = build_asset_event_summary(event, &event_kind);
                json!({
                    "id": id,
                    "timestamp": timestamp,
                    "source_type": source_type,
                    "event_kind": event_kind,
                    "summary": summary,
                    "details": event,
                })
            })
            .collect();

        let has_more = asset_events.len() < total_count as usize;
        let asset_view = json!({
            "_display_type": "asset",
            "_asset_profile": {
                "primary_identifier": {
                    "field": identifier_field,
                    "value": identifier_value,
                },
                "identities": identities,
                "first_seen": null,
                "last_seen": null,
                "reanchored": effective_range.is_some(),
                "effective_time_range": effective_range.as_ref().map(|r| json!({
                    "start": r.start.to_rfc3339(),
                    "end": r.end.to_rfc3339(),
                })),
            },
            "_asset_events": asset_events,
            "_asset_pagination": {
                "total_count": total_count,
                "offset": 0,
                "limit": ASSET_EVENT_PAGE_SIZE,
                "has_more": has_more,
                "facets": facets,
            }
        });

        let mut asset_warnings: Vec<QueryWarningOutput> = Vec::new();
        if let Some(w) = window_clamp_warning {
            asset_warnings.push(w);
        }
        if total_count >= ASSET_EVENTS_SCAN_CAP as u64 {
            asset_warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "ASSET_VIEW_SCAN_TRUNCATED".to_string(),
                message: format!(
                    "Asset view hit the {ASSET_EVENTS_SCAN_CAP}-event scan cap; facets and pagination may be partial"
                ),
                suggestion: Some("Narrow the time picker to inspect a smaller window".to_string()),
                impact: Some(format!(
                    "Truncated asset events to the newest {ASSET_EVENTS_SCAN_CAP} events"
                )),
            });
        }

        let warnings = (!asset_warnings.is_empty()).then_some(asset_warnings);
        let truncated =
            nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
        Ok(nanosiem_core::SearchResponse {
            results: vec![asset_view],
            total_count,
            execution_time_ms: started.elapsed().as_millis() as u64,
            server_wall_ms: None,
            queue_wait_ms: Some(0),
            fields: Vec::new(),
            generated_sql: None,
            histogram: None,
            warnings,
            cost_score: None,
            display_type: Some(DisplayType::Asset),
            column_order: None,
            truncated,
        })
    }

    // ------------------------------------------------------------------------
    // 4. Tier-B Investigation Views (`tree`, `lateral`, `cloud`, `risk`, `retro`, `baseline`)
    //    & Derived Datasets (`dataset=signals`, `dataset=risk`) — NAN-6007
    // ------------------------------------------------------------------------

    /// Execute `... | tree` (process ancestry or generic parent/child hierarchy) directly
    /// against `LiveOcsfStore` with fail-closed `ScopeSet` RBAC, emitting the exact
    /// `DisplayType::Tree` JSON envelope expected by the React Tree View.
    pub async fn execute_tree_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        tree_info: &nanosiem_core::search::query_processing::TreeCommandInfo,
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_tree_view_search_for_tenant(req, parsed, tree_info, scope, None)
            .await
    }

    pub async fn execute_tree_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        tree_info: &nanosiem_core::search::query_processing::TreeCommandInfo,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::DisplayType;

        let started = Instant::now();
        let this = Arc::clone(self);
        let req_clone = req.clone();
        let parsed_clone = parsed.clone();
        let tree_info = tree_info.clone();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let rbac =
                this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_owned.as_deref());
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or("default");

            let compiled = compile_core_query(&req_clone.query, Some(&req_clone.time_range), now_ms)
                .map_err(SearchError::ParseError)?;
            let (start_ms, end_ms) = resolve_time_range_ms(Some(&req_clone.time_range), now_ms)
                .map_err(SearchError::BadRequest)?;

            // When this is a process tree (`| tree` / `| tree process`) or web tree (`| tree web`)
            // with no explicit class filter, scope to OCSF 1007 (Process Activity) or 4002
            // (HTTP Activity) so non-matching classes never starve process/HTTP nodes.
            let is_process_tree = matches!(
                tree_info.child_field.as_str(),
                "process.pid" | "process.uid" | "process_guid" | "process_id"
            );
            let is_web_tree = matches!(
                tree_info.child_field.as_str(),
                "url" | "http_request.url.url_string" | "dest_host" | "http_request.url.hostname"
            ) || matches!(
                tree_info.parent_field.as_str(),
                "http_referrer" | "http_request.referrer"
            );
            let mut scan_filter = compiled.plan.scan_filter.clone();
            let mut class_hint = compiled.plan.class_uid_hint;
            if class_hint.is_none() {
                let inferred_cls = if is_process_tree {
                    Some(1007u32)
                } else if is_web_tree {
                    Some(4002u32)
                } else {
                    None
                };
                if let Some(cls) = inferred_cls {
                    class_hint = Some(cls);
                    let cls_cmp = FilterExpr::Compare {
                        field: "class_uid".to_string(),
                        op: CmpOp::Eq,
                        value: cls.to_string(),
                    };
                    scan_filter = match scan_filter {
                        FilterExpr::True => cls_cmp,
                        other => FilterExpr::And(vec![cls_cmp, other]),
                    };
                }
            }

            let active_segs =
                this.resolve_segments_for_query(&snap, &rbac, class_hint, start_ms, end_ms);
            let has_cold =
                this.has_overlapping_cold_for_window(&snap, class_hint, start_ms, end_ms, &rbac);

            const TREE_SCAN_CAP: usize = 10_000;
            let mut tree_truncated = false;
            let mut rows: Vec<Value> = if active_segs.is_empty() && !has_cold {
                Vec::new()
            } else {
                let mut plan = optimize_plan(NplPlan {
                    search: scan_filter,
                    stages: vec![
                        PipeStage::Sort(vec![SortKey {
                            field: "event_time_ms".to_string(),
                            descending: false,
                        }]),
                        PipeStage::Head(TREE_SCAN_CAP + 1),
                    ],
                });
                if plan.select_all_fields {
                    for col in ["_id", "event_time_ms", "class_uid", "source_type"] {
                        plan.required_columns.insert(col.to_string());
                        plan.pre_join_columns.insert(col.to_string());
                    }
                }
                let mut qres = this.execute_plan_hot_and_cold_for_scope(
                    &plan,
                    &active_segs,
                    &snap,
                    &rbac,
                    &scope_clone,
                )?;
                if qres.rows.len() > TREE_SCAN_CAP {
                    tree_truncated = true;
                    qres.rows.truncate(TREE_SCAN_CAP);
                }
                qres.rows
                    .into_iter()
                    .map(|r| {
                        let mut v = format_ocsf_row_for_ui(&r, true);
                        ensure_uuid_id(&r, &mut v);
                        v
                    })
                    .collect()
            };

            // Apply any non-tree pre-stages from `parsed_clone` if present (e.g. `| where`, `| eval`).
            let pre_cmds = collect_commands_before_view(&parsed_clone, |c| {
                matches!(c, nanosiem_core::query::Command::Tree { .. })
            });
            let post_cmds = collect_commands_after_view(&parsed_clone, |c| {
                matches!(c, nanosiem_core::query::Command::Tree { .. })
            });
            let mut warnings: Vec<nanosiem_core::search::QueryWarningOutput> = Vec::new();
            if tree_truncated {
                warnings.push(nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "TREE_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Process tree view hit the {TREE_SCAN_CAP}-event scan cap; tree may be incomplete"
                    ),
                    suggestion: Some(
                        "Narrow the time range or add a host/user/process filter before `| tree`"
                            .to_string(),
                    ),
                    impact: Some(format!("Truncated tree input to {TREE_SCAN_CAP} events")),
                });
            }
            let runtime = this.build_post_pipe_runtime(&scope_clone, rbac.tenant_id.as_deref());
            if !pre_cmds.is_empty() && !rows.is_empty() {
                let stages: Vec<super::pipes::PostPipeStage> = pre_cmds
                    .into_iter()
                    .map(super::pipes::PostPipeStage::Command)
                    .collect();
                let lookup_provider = this.lookup_provider();
                let ctx = super::pipes::PostPipeContext {
                    now_ms,
                    start_ms,
                    end_ms,
                    subsearch_depth: 0,
                    tenant_id,
                    prevalence: if prevalence_snapshot_direct_read_allowed(&scope_clone) {
                        snap.prevalence.as_deref()
                    } else {
                        None
                    },
                    lookups: None,
                    lookup_provider: lookup_provider.as_deref(),
                    subsearch_runner: None,
                };
                let pp = super::pipes::with_scoped_post_pipe_runtime(runtime.clone(), || {
                    super::pipes::execute_post_pipeline(rows, &stages, &ctx)
                })
                .map_err(SearchError::QueryError)?;
                warnings.extend(pp.warnings);
                rows = pp.rows;
            }

            let event_count = rows.len() as u64;
            let tree_prevalence = if prevalence_snapshot_direct_read_allowed(&scope_clone) {
                snap.prevalence.as_deref()
            } else {
                None
            };
            let mut tree_payload = build_ocsf_tree_envelope(
                &rows,
                &tree_info,
                tree_prevalence,
                tenant_id,
                this.rarity_threshold(),
            );
            if let Some(obj) = tree_payload.as_object_mut() {
                obj.insert("_tree_truncated".to_string(), Value::Bool(tree_truncated));
            }

            // Preserve post-tree pipes (e.g. `| tree | head 5`, `| tree | where ...`, `| tree | stats count`).
            if !post_cmds.is_empty() {
                let nodes_vec = tree_payload
                    .get("_tree_nodes")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let post_stages: Vec<super::pipes::PostPipeStage> = post_cmds
                    .into_iter()
                    .map(super::pipes::PostPipeStage::Command)
                    .collect();
                let lookup_provider = this.lookup_provider();
                let ctx = super::pipes::PostPipeContext {
                    now_ms,
                    start_ms,
                    end_ms,
                    subsearch_depth: 0,
                    tenant_id,
                    prevalence: if prevalence_snapshot_direct_read_allowed(&scope_clone) {
                        snap.prevalence.as_deref()
                    } else {
                        None
                    },
                    lookups: None,
                    lookup_provider: lookup_provider.as_deref(),
                    subsearch_runner: None,
                };
                let pp = super::pipes::with_scoped_post_pipe_runtime(runtime, || {
                    super::pipes::execute_post_pipeline(nodes_vec, &post_stages, &ctx)
                })
                .map_err(SearchError::QueryError)?;
                warnings.extend(pp.warnings);

                if pp.rows_are_aggregated || pp.column_order.is_some() {
                    let row_count = pp.rows.len() as u64;
                    let warnings = (!warnings.is_empty()).then_some(warnings);
                    let truncated = nanosiem_core::search::compute_truncated_from_warnings(
                        warnings.as_deref(),
                    );
                    return Ok(nanosiem_core::SearchResponse {
                        results: pp.rows,
                        total_count: row_count,
                        execution_time_ms: started.elapsed().as_millis() as u64,
                        server_wall_ms: None,
                        queue_wait_ms: Some(0),
                        fields: Vec::new(),
                        generated_sql: None,
                        histogram: None,
                        warnings,
                        cost_score: None,
                        display_type: Some(DisplayType::Table),
                        column_order: pp.column_order,
                        truncated,
                    });
                }
                if let Some(obj) = tree_payload.as_object_mut() {
                    obj.insert("_tree_nodes".to_string(), Value::Array(pp.rows));
                }
            }

            let warnings = (!warnings.is_empty()).then_some(warnings);
            let truncated =
                nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
            Ok(nanosiem_core::SearchResponse {
                results: vec![tree_payload],
                total_count: event_count,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings,
                cost_score: None,
                display_type: Some(DisplayType::Tree),
                column_order: None,
                truncated,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("tree view worker failed: {e}")))?
    }

    /// Execute `... | lateral` host-to-host lateral movement graph directly against
    /// `LiveOcsfStore` (`class_uid` 3002 auth, 4001 network, 1007 process) with fail-closed
    /// `ScopeSet` RBAC, emitting the exact `DisplayType::Lateral` JSON envelope.
    pub async fn execute_lateral_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        lateral_info: &nanosiem_core::search::query_processing::LateralCommandInfo,
        post_commands: &[nanosiem_core::query::Command],
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_lateral_view_search_for_tenant(
            req,
            parsed,
            lateral_info,
            post_commands,
            scope,
            None,
        )
        .await
    }

    pub async fn execute_lateral_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        lateral_info: &nanosiem_core::search::query_processing::LateralCommandInfo,
        post_commands: &[nanosiem_core::query::Command],
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::query::{LateralMethod, LateralSeedType};
        use nanosiem_core::search::DisplayType;
        use serde_json::json;

        let started = Instant::now();
        let this = Arc::clone(self);
        let req_clone = req.clone();
        let parsed_clone = parsed.clone();
        let lateral_info = lateral_info.clone();
        let post_commands = post_commands.to_vec();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let rbac =
                this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_owned.as_deref());
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or("default");

            let (start_ms, end_ms) = resolve_time_range_ms(Some(&req_clone.time_range), now_ms)
                .map_err(SearchError::BadRequest)?;
            let effective_start_ms = match (lateral_info.time_window, end_ms) {
                (Some(win), Some(e)) => Some(e.saturating_sub(win.as_millis() as i64)),
                _ => start_ms,
            };

            let active_segs =
                this.resolve_segments_for_query(&snap, &rbac, None, effective_start_ms, end_ms);
            let has_cold_any = this.has_overlapping_cold_for_window(
                &snap,
                None,
                effective_start_ms,
                end_ms,
                &rbac,
            );

            // Step 1: Resolve seed `(seed_field, seed_value)` from AST or matching rows.
            let seed = detect_lateral_seed_from_ast(&parsed_clone, &lateral_info).or_else(|| {
                if active_segs.is_empty() && !has_cold_any {
                    return None;
                }
                let compiled =
                    compile_core_query(&req_clone.query, Some(&req_clone.time_range), now_ms).ok()?;
                let plan = optimize_plan(NplPlan {
                    search: compiled.plan.scan_filter,
                    stages: vec![PipeStage::Head(25)],
                });
                let qres = this
                    .execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &active_segs,
                        &snap,
                        &rbac,
                        &scope_clone,
                    )
                    .ok()?;
                detect_lateral_seed_from_rows(&qres.rows, &lateral_info)
            });

            let Some((seed_field, seed_value)) = seed else {
                let method_names: Vec<&str> =
                    lateral_info.methods.iter().map(|m| m.as_str()).collect();
                let empty = json!({
                    "_display_type": "lateral",
                    "_lateral_config": {
                        "seed_field": lateral_info.entity_field.as_deref().unwrap_or("src_host"),
                        "seed_value": "",
                        "max_hops": lateral_info.max_hops,
                        "methods": method_names,
                        "total_edges": 0,
                        "unique_hosts": 0,
                        "elapsed_ms": started.elapsed().as_millis(),
                    },
                    "_lateral_graph": {
                        "nodes": [],
                        "edges": [],
                        "critical_path": [],
                        "critical_edges": [],
                        "evidence": {},
                        "summary": {
                            "seed": { "kind": "host", "id": "" },
                            "method": "auto",
                            "maxHops": 0,
                            "windowLabel": "",
                            "windowStart": "",
                            "windowEnd": "",
                            "hops": 0,
                            "nodes": 0,
                            "edges": 0,
                            "reachCritical": 0,
                            "reachCrown": 0,
                            "deadEnds": 0,
                            "truncated": false,
                            "originalNodes": 0,
                        }
                    }
                });
                return Ok(nanosiem_core::SearchResponse {
                    results: vec![empty],
                    total_count: 0,
                    execution_time_ms: started.elapsed().as_millis() as u64,
                    server_wall_ms: None,
                    queue_wait_ms: Some(0),
                    fields: Vec::new(),
                    generated_sql: None,
                    histogram: None,
                    warnings: None,
                    cost_score: None,
                    display_type: Some(DisplayType::Lateral),
                    column_order: None,
                    truncated: false,
                });
            };

            let max_hops = lateral_info.max_hops.clamp(1, 6);
            let want_auth = lateral_info.methods.is_empty()
                || lateral_info.methods.contains(&LateralMethod::Auth);
            let want_net = lateral_info.methods.is_empty()
                || lateral_info.methods.contains(&LateralMethod::Network);
            let want_proc = lateral_info.methods.is_empty()
                || lateral_info.methods.contains(&LateralMethod::Process);

            let is_user_seed = seed_field == "user"
                || seed_field.contains("user")
                || lateral_info.seed_type == LateralSeedType::User;
            let seed_user = is_user_seed.then(|| seed_value.to_ascii_lowercase());

            let mut visited_hosts: BTreeSet<String> = BTreeSet::new();
            let mut frontier_hosts: BTreeSet<String> = BTreeSet::new();
            if !is_user_seed {
                frontier_hosts.insert(normalize_short_host(&seed_value));
            }

            // Collect candidate lateral events once across authorized 3002/4001/1007 segments.
            let mut target_classes: Vec<u32> = Vec::new();
            if want_auth {
                target_classes.push(3002);
            }
            if want_net {
                target_classes.push(4001);
            }
            if want_proc {
                target_classes.push(1007);
            }
            let lat_segs: Vec<Arc<SegmentReader>> = active_segs
                .iter()
                .filter(|s| target_classes.contains(&s.meta().class_uid))
                .cloned()
                .collect();
            let has_cold_lat = target_classes.iter().any(|&cls| {
                this.has_overlapping_cold_for_window(
                    &snap,
                    Some(cls),
                    effective_start_ms,
                    end_ms,
                    &rbac,
                )
            });

            const LATERAL_HOP_SCAN_CAP: usize = 20_000;
            const LATERAL_MAX_EDGES: usize = 5_000;
            const LATERAL_MAX_PUSHDOWN_FRONTIER: usize = 64;

            let lat_cols = vec![
                "event_time_ms".to_string(),
                "class_uid".to_string(),
                "source_type".to_string(),
                "user.name".to_string(),
                "actor.user.name".to_string(),
                "device.hostname".to_string(),
                "src_endpoint.hostname".to_string(),
                "src_endpoint.ip".to_string(),
                "src_endpoint.port".to_string(),
                "dst_endpoint.hostname".to_string(),
                "dst_endpoint.ip".to_string(),
                "dst_endpoint.port".to_string(),
                "process.name".to_string(),
                "process.cmd_line".to_string(),
                "logon_type".to_string(),
                "logon_type_id".to_string(),
                "status".to_string(),
                "activity_name".to_string(),
            ];

            // BFS hop expansion pushing seed & active frontier predicates BEFORE `Head(...)`
            // so high-volume unrelated fleet traffic never starves the lateral graph!
            let mut all_edges: Vec<NanoLateralEdge> = Vec::new();
            let mut lateral_truncated = false;
            if !lat_segs.is_empty() || has_cold_lat {
                let class_filter_opt: Option<FilterExpr> = match target_classes.len() {
                    0 => None,
                    1 => Some(FilterExpr::Compare {
                        field: "class_uid".to_string(),
                        op: CmpOp::Eq,
                        value: target_classes[0].to_string(),
                    }),
                    _ => Some(FilterExpr::Or(
                        target_classes
                            .iter()
                            .map(|c| FilterExpr::Compare {
                                field: "class_uid".to_string(),
                                op: CmpOp::Eq,
                                value: c.to_string(),
                            })
                            .collect(),
                    )),
                };
                for hop in 0..max_hops {
                    let mut hop_or: Vec<FilterExpr> = Vec::new();
                    if let Some(ref su) = seed_user {
                        for col in ["user.name", "actor.user.name"] {
                            hop_or.push(FilterExpr::Compare {
                                field: col.to_string(),
                                op: CmpOp::ContainsIgnoreCase,
                                value: su.clone(),
                            });
                        }
                    }
                    let push_frontier = frontier_hosts.len() <= LATERAL_MAX_PUSHDOWN_FRONTIER;
                    if push_frontier {
                        for host_or_ip in &frontier_hosts {
                            for col in [
                                "device.hostname",
                                "src_endpoint.hostname",
                                "src_endpoint.ip",
                            ] {
                                hop_or.push(FilterExpr::Compare {
                                    field: col.to_string(),
                                    op: CmpOp::ContainsIgnoreCase,
                                    value: host_or_ip.clone(),
                                });
                            }
                        }
                    }
                    let base_hop_filter = if push_frontier && !hop_or.is_empty() {
                        if hop_or.len() == 1 {
                            hop_or.pop().unwrap()
                        } else {
                            FilterExpr::Or(hop_or)
                        }
                    } else {
                        FilterExpr::True
                    };
                    let hop_with_class = match (&class_filter_opt, base_hop_filter) {
                        (Some(cf), FilterExpr::True) => cf.clone(),
                        (Some(cf), other) => FilterExpr::And(vec![cf.clone(), other]),
                        (None, other) => other,
                    };
                    let search = with_time_bounds(hop_with_class, effective_start_ms, end_ms);
                    let plan = optimize_plan(NplPlan {
                        search,
                        stages: vec![
                            PipeStage::Sort(vec![SortKey {
                                field: "event_time_ms".to_string(),
                                descending: false,
                            }]),
                            PipeStage::Head(LATERAL_HOP_SCAN_CAP + 1),
                            PipeStage::Table(lat_cols.clone()),
                        ],
                    });
                    let mut qres = this.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &lat_segs,
                        &snap,
                        &rbac,
                        &scope_clone,
                    )?;
                    if qres.rows.len() > LATERAL_HOP_SCAN_CAP {
                        lateral_truncated = true;
                        qres.rows.truncate(LATERAL_HOP_SCAN_CAP);
                    }

                    let mut hop_edges: Vec<NanoLateralEdge> = Vec::new();
                    for row in &qres.rows {
                        let Some(edge) =
                            extract_nano_lateral_edge(row, hop, want_auth, want_net, want_proc)
                        else {
                            continue;
                        };
                        let matches_hop = if let Some(ref su) = seed_user {
                            edge.user.eq_ignore_ascii_case(su)
                                || (!frontier_hosts.is_empty()
                                    && (frontier_hosts.contains(&normalize_short_host(&edge.src_host))
                                        || frontier_hosts
                                            .contains(&edge.src_ip.to_ascii_lowercase())))
                        } else {
                            let s_host = normalize_short_host(&edge.src_host);
                            let s_ip = edge.src_ip.to_ascii_lowercase();
                            frontier_hosts.contains(&s_host) || frontier_hosts.contains(&s_ip)
                        };
                        if matches_hop {
                            hop_edges.push(edge);
                        }
                    }
                    if hop_edges.is_empty() {
                        break;
                    }
                    let mut next_frontier = BTreeSet::new();
                    for e in &hop_edges {
                        let dh = normalize_short_host(&e.dest_host);
                        if !dh.is_empty() && !visited_hosts.contains(&dh) {
                            next_frontier.insert(dh);
                        }
                        let di = e.dest_ip.to_ascii_lowercase();
                        if !di.is_empty() && !visited_hosts.contains(&di) {
                            next_frontier.insert(di);
                        }
                    }
                    visited_hosts.extend(std::mem::take(&mut frontier_hosts));
                    if hop == 0 && seed_user.is_some() {
                        for e in &hop_edges {
                            let sh = normalize_short_host(&e.src_host);
                            if !sh.is_empty() {
                                visited_hosts.insert(sh);
                            }
                        }
                    }
                    frontier_hosts = next_frontier;
                    all_edges.extend(hop_edges);
                    if all_edges.len() >= LATERAL_MAX_EDGES {
                        lateral_truncated = true;
                        all_edges.truncate(LATERAL_MAX_EDGES);
                        break;
                    }
                    if frontier_hosts.is_empty() && seed_user.is_none() {
                        break;
                    }
                }
            }

            // Deduplicate edges by `(src, dest, method, minute)`.
            all_edges.sort_by_key(|e| e.ts_ms);
            let mut dedup_seen: BTreeSet<(String, String, String, i64)> = BTreeSet::new();
            let deduped: Vec<NanoLateralEdge> = all_edges
                .into_iter()
                .filter(|e| {
                    let src = if !e.src_host.is_empty() {
                        normalize_short_host(&e.src_host)
                    } else {
                        e.src_ip.to_ascii_lowercase()
                    };
                    let dst = if !e.dest_host.is_empty() {
                        normalize_short_host(&e.dest_host)
                    } else {
                        e.dest_ip.to_ascii_lowercase()
                    };
                    dedup_seen.insert((src, dst, e.method.clone(), e.ts_ms / 60_000))
                })
                .collect();

            let (mut meta_row, mut edge_rows) = build_nano_lateral_output(
                &deduped,
                &seed_field,
                &seed_value,
                &lateral_info,
                started.elapsed().as_millis(),
            );
            if lateral_truncated {
                if let Some(obj) = meta_row.as_object_mut() {
                    obj.insert("_lateral_truncated".to_string(), Value::Bool(true));
                    if let Some(summary) = obj
                        .get_mut("_lateral_graph")
                        .and_then(Value::as_object_mut)
                        .and_then(|g| g.get_mut("summary"))
                        .and_then(Value::as_object_mut)
                    {
                        summary.insert("truncated".to_string(), Value::Bool(true));
                    }
                }
            }

            let mut warnings: Vec<nanosiem_core::search::QueryWarningOutput> = Vec::new();
            if lateral_truncated {
                warnings.push(nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "LATERAL_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Lateral movement expansion hit scan/edge limits ({LATERAL_HOP_SCAN_CAP} rows/hop or {LATERAL_MAX_EDGES} edges); graph may be incomplete"
                    ),
                    suggestion: Some(
                        "Narrow the time window, reduce `max_hops`, or restrict `method=`".to_string(),
                    ),
                    impact: Some("Lateral movement graph was truncated".to_string()),
                });
            }

            if !post_commands.is_empty() {
                let stages: Vec<super::pipes::PostPipeStage> = post_commands
                    .into_iter()
                    .map(super::pipes::PostPipeStage::Command)
                    .collect();
                let lookup_provider = this.lookup_provider();
                let ctx = super::pipes::PostPipeContext {
                    now_ms,
                    start_ms: effective_start_ms,
                    end_ms,
                    subsearch_depth: 0,
                    tenant_id,
                    prevalence: if prevalence_snapshot_direct_read_allowed(&scope_clone) {
                        snap.prevalence.as_deref()
                    } else {
                        None
                    },
                    lookups: None,
                    lookup_provider: lookup_provider.as_deref(),
                    subsearch_runner: None,
                };
                let runtime = this.build_post_pipe_runtime(&scope_clone, rbac.tenant_id.as_deref());
                let pp = super::pipes::with_scoped_post_pipe_runtime(runtime, || {
                    super::pipes::execute_post_pipeline(edge_rows, &stages, &ctx)
                })
                .map_err(SearchError::QueryError)?;
                warnings.extend(pp.warnings);
                edge_rows = pp.rows;
            }

            let total_edges = edge_rows.len() as u64;
            let mut results = Vec::with_capacity(edge_rows.len() + 1);
            results.push(meta_row);
            results.extend(edge_rows);

            let warnings = (!warnings.is_empty()).then_some(warnings);
            let truncated =
                nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
            Ok(nanosiem_core::SearchResponse {
                results,
                total_count: total_edges,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings,
                cost_score: None,
                display_type: Some(DisplayType::Lateral),
                column_order: None,
                truncated,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("lateral view worker failed: {e}")))?
    }

    /// Execute `... | cloud` cloud account/principal/service activity dossier directly against
    /// `LiveOcsfStore` (OCSF cloud classes `6003`/`3001`/`3002`/`3003`/`3004`/`3005`/`3006`/
    /// `6001`/`6002`) with fail-closed `ScopeSet` RBAC, emitting the exact `DisplayType::Cloud`
    /// JSON envelope expected by the React Cloud View.
    pub async fn execute_cloud_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        cloud_info: &nanosiem_core::search::query_processing::CloudCommandInfo,
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_cloud_view_search_for_tenant(req, cloud_info, scope, None)
            .await
    }

    pub async fn execute_cloud_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        cloud_info: &nanosiem_core::search::query_processing::CloudCommandInfo,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::DisplayType;

        let started = Instant::now();
        let this = Arc::clone(self);
        let req_clone = req.clone();
        let cloud_info = cloud_info.clone();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        tokio::task::spawn_blocking(move || {
            const CLOUD_SCAN_CAP: usize = 20_000;
            let (rows, cloud_truncated) = this.scan_cloud_rows_for_tenant_sync(
                Some(&req_clone.query),
                &req_clone.time_range,
                None,
                cloud_info.account.as_deref(),
                cloud_info.principal.as_deref(),
                &scope_clone,
                tenant_owned.as_deref(),
                CLOUD_SCAN_CAP,
            )?;

            let total_count = rows.len() as u64;
            let cloud_view =
                build_ocsf_cloud_view_envelope(&rows, &cloud_info, &req_clone.query);
            let cloud_warnings = cloud_truncated.then(|| {
                vec![nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "CLOUD_VIEW_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Cloud activity view hit the {CLOUD_SCAN_CAP}-event scan cap; summary counts may be partial"
                    ),
                    suggestion: Some(
                        "Narrow the time window or filter by `account=` / `principal=`".to_string(),
                    ),
                    impact: Some(format!("Truncated cloud input to {CLOUD_SCAN_CAP} events")),
                }]
            });

            let truncated = nanosiem_core::search::compute_truncated_from_warnings(
                cloud_warnings.as_deref(),
            );
            Ok(nanosiem_core::SearchResponse {
                results: vec![cloud_view],
                total_count,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings: cloud_warnings,
                cost_score: None,
                display_type: Some(DisplayType::Cloud),
                column_order: None,
                truncated,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("cloud view worker failed: {e}")))?
    }

    /// Execute `ioc=... | retro [by asset|user]` directly against `LiveOcsfStore` with
    /// fail-closed `ScopeSet` RBAC, emitting the exact `DisplayType::Retro` envelope enriched
    /// with live match summary statistics.
    pub async fn execute_retro_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_retro_view_search_for_tenant(req, parsed, scope, None)
            .await
    }

    pub async fn execute_retro_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::DisplayType;
        use serde_json::json;

        let started = Instant::now();
        let this = Arc::clone(self);
        let req_clone = req.clone();
        let parsed_clone = parsed.clone();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let rbac =
                this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_owned.as_deref());
            let (start_ms, end_ms) = resolve_time_range_ms(Some(&req_clone.time_range), now_ms)
                .map_err(SearchError::BadRequest)?;

            let (axis, literal_indicators, feed_name, feed_arg, lookup_table) =
                extract_retro_spec(&parsed_clone);
            let indicators = this.resolve_retro_indicators_sync(
                &literal_indicators,
                feed_name.as_deref(),
                feed_arg.as_deref(),
                lookup_table.as_deref(),
                &snap,
                &rbac,
                &scope_clone,
                start_ms,
                end_ms,
            );
            let submode = match axis {
                nanosiem_core::query::RetroAxis::Asset | nanosiem_core::query::RetroAxis::User => {
                    "pivot"
                }
                nanosiem_core::query::RetroAxis::Indicator => {
                    if feed_name.is_some() || lookup_table.is_some() || indicators.len() > 1 {
                        "list"
                    } else {
                        "summary"
                    }
                }
            };
            let single_indicator = if submode == "summary" {
                indicators.first().cloned()
            } else {
                None
            };

            const RETRO_SCAN_CAP: usize = 10_000;
            let active_segs =
                this.resolve_segments_for_query(&snap, &rbac, None, start_ms, end_ms);
            let has_cold =
                this.has_overlapping_cold_for_window(&snap, None, start_ms, end_ms, &rbac);
            let mut matched_rows: Vec<BTreeMap<String, Value>> = Vec::new();
            let mut retro_truncated = false;
            let mut retro_indicators_truncated = false;
            if (!active_segs.is_empty() || has_cold) && !indicators.is_empty() {
                // Hunt up to `RETRO_MAX_INDICATORS` indicators in batches until the hit cap;
                // anything beyond is flagged (`RETRO_INDICATORS_TRUNCATED`), never dropped silently.
                let hunted: Vec<String> =
                    indicators.iter().take(RETRO_MAX_INDICATORS).cloned().collect();
                retro_indicators_truncated = indicators.len() > hunted.len();
                // Fable rc15 P2-3: every hunted indicator in ONE hot + cold pass (a row is
                // fetched once however many indicators it matches, so nothing double-counts).
                if let Some(obs_filter) = retro_indicator_filter(&hunted) {
                    let search = with_time_bounds(obs_filter, start_ms, end_ms);
                    let plan = optimize_plan(NplPlan {
                        search,
                        stages: vec![
                            PipeStage::Sort(vec![SortKey {
                                field: "event_time_ms".to_string(),
                                descending: true,
                            }]),
                            PipeStage::Head(RETRO_SCAN_CAP + 1),
                        ],
                    });
                    let qres = this.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &active_segs,
                        &snap,
                        &rbac,
                        &scope_clone,
                    )?;
                    retro_truncated |= qres.truncated;
                    matched_rows = qres.rows;
                }
                if matched_rows.len() > RETRO_SCAN_CAP {
                    retro_truncated = true;
                    matched_rows.sort_by(|x, y| {
                        let tx = x.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
                        let ty = y.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
                        ty.cmp(&tx)
                    });
                    matched_rows.truncate(RETRO_SCAN_CAP);
                }
            }

            let mut host_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut user_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut source_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut min_ts: Option<i64> = None;
            let mut max_ts: Option<i64> = None;

            for row in &matched_rows {
                if let Some(ts) = row.get("event_time_ms").and_then(json_to_i64) {
                    min_ts = min_opt(min_ts, ts);
                    max_ts = max_opt(max_ts, ts);
                }
                if let Some(h) =
                    row_non_empty_str(row, &["device.hostname", "src_endpoint.hostname"])
                {
                    *host_counts.entry(h.to_string()).or_insert(0) += 1;
                }
                if let Some(u) = row_non_empty_str(row, &["actor.user.name", "user.name"]) {
                    *user_counts.entry(u.to_string()).or_insert(0) += 1;
                }
                if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
                    *source_counts.entry(st.to_string()).or_insert(0) += 1;
                }
            }

            let total_hits = matched_rows.len() as u64;
            let distinct_hosts = host_counts.len() as u64;
            let distinct_users = user_counts.len() as u64;
            let verdict = if total_hits == 0 {
                "not_seen"
            } else if distinct_hosts <= 2 {
                "rare"
            } else if distinct_hosts <= 10 {
                "uncommon"
            } else {
                "common"
            };

            let mut top_entities: Vec<Value> = match axis {
                nanosiem_core::query::RetroAxis::User => user_counts
                    .iter()
                    .map(|(k, &c)| json!({ "id": k, "kind": "user", "hits": c }))
                    .collect(),
                _ => host_counts
                    .iter()
                    .map(|(k, &c)| json!({ "id": k, "kind": "host", "hits": c }))
                    .collect(),
            };
            top_entities.sort_by(|a, b| {
                b["hits"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["hits"].as_u64().unwrap_or(0))
            });
            top_entities.truncate(20);

            let marker = json!({
                "_display_type": "retro",
                "_retro_submode": submode,
                "_retro_axis": axis.as_str(),
                "_retro_indicator": single_indicator,
                "_retro_feed": feed_name,
                "_retro_feed_arg": feed_arg,
                "_retro_lookup": lookup_table,
                "_retro_summary": {
                    "indicators": indicators,
                    "total_hits": total_hits,
                    "distinct_hosts": distinct_hosts,
                    "distinct_users": distinct_users,
                    "first_seen": min_ts.map(format_epoch_ms_rfc3339),
                    "last_seen": max_ts.map(format_epoch_ms_rfc3339),
                    "verdict": verdict,
                    "top_entities": top_entities,
                    "sources": source_counts,
                }
            });

            let mut retro_warning_list = Vec::new();
            if retro_truncated {
                retro_warning_list.push(nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "RETRO_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Retro IOC hunt hit the {RETRO_SCAN_CAP}-hit scan cap; hit counts and verdict may be partial"
                    ),
                    suggestion: Some(
                        "Narrow the time window or hunt fewer indicators per query".to_string(),
                    ),
                    impact: Some(format!("Truncated retro matches to {RETRO_SCAN_CAP} events")),
                });
            }
            if retro_indicators_truncated {
                retro_warning_list.push(nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "RETRO_INDICATORS_TRUNCATED".to_string(),
                    message: format!(
                        "Only the first {RETRO_MAX_INDICATORS} of {} indicators were hunted",
                        indicators.len()
                    ),
                    suggestion: Some("Split the indicator list into smaller hunts".to_string()),
                    impact: Some(format!(
                        "{} indicators were not searched",
                        indicators.len() - RETRO_MAX_INDICATORS
                    )),
                });
            }
            let retro_warnings = (!retro_warning_list.is_empty()).then_some(retro_warning_list);

            let truncated = nanosiem_core::search::compute_truncated_from_warnings(
                retro_warnings.as_deref(),
            );
            Ok(nanosiem_core::SearchResponse {
                results: vec![marker],
                total_count: total_hits.max(1),
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings: retro_warnings,
                cost_score: None,
                display_type: Some(DisplayType::Retro),
                column_order: None,
                truncated,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("retro view worker failed: {e}")))?
    }

    /// Execute `... | baseline [host=|user=|ip=...] [window=7d] [dims=...]` directly against
    /// `LiveOcsfStore` with fail-closed `ScopeSet` RBAC, emitting the exact `DisplayType::Baseline`
    /// new-to-entity comparison rows.
    pub async fn execute_baseline_view_search(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        baseline_info: &nanosiem_core::search::query_processing::BaselineCommandInfo,
        scope: &ScopeSet,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_baseline_view_search_for_tenant(req, parsed, baseline_info, scope, None)
            .await
    }

    pub async fn execute_baseline_view_search_for_tenant(
        self: &Arc<Self>,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        baseline_info: &nanosiem_core::search::query_processing::BaselineCommandInfo,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::query_processing::resolve_baseline_entity;
        use nanosiem_core::search::DisplayType;
        use serde_json::json;

        const MAX_BASELINE_LOOKBACK_DAYS: u64 = 90;

        let requested_days = baseline_info.window.as_secs() / 86_400;
        if requested_days > MAX_BASELINE_LOOKBACK_DAYS {
            return Err(SearchError::BadRequest(format!(
                "| baseline window is limited to {MAX_BASELINE_LOOKBACK_DAYS} days (requested {requested_days}d)"
            )));
        }
        let lookback_days = requested_days.max(1) as i64;

        let started = Instant::now();
        let this = Arc::clone(self);
        let req_clone = req.clone();
        let parsed_clone = parsed.clone();
        let baseline_info = baseline_info.clone();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        tokio::task::spawn_blocking(move || {
            let snap = this.current_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let rbac =
                this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_owned.as_deref());

            let (start_ms_opt, end_ms_opt) =
                resolve_time_range_ms(Some(&req_clone.time_range), now_ms)
                    .map_err(SearchError::BadRequest)?;
            let current_start_ms = start_ms_opt.unwrap_or(now_ms - 86_400_000);
            let current_end_ms = end_ms_opt.unwrap_or(now_ms);
            let lookback_start_ms = current_start_ms - lookback_days * 86_400_000;

            let entity = resolve_baseline_entity(&parsed_clone, &baseline_info).or_else(|| {
                let has_cold = this.has_overlapping_cold_for_window(
                    &snap,
                    None,
                    Some(current_start_ms),
                    Some(current_end_ms),
                    &rbac,
                );
                let compiled =
                    compile_core_query(&req_clone.query, Some(&req_clone.time_range), now_ms)
                        .ok()?;
                let plan = optimize_plan(NplPlan {
                    search: compiled.plan.scan_filter,
                    stages: vec![PipeStage::Head(10)],
                });
                let qres = if !this.has_multi_vm_catalog() {
                    let live = this.filter_live_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        None,
                        Some(current_start_ms),
                        Some(current_end_ms),
                        &[],
                    );
                    if live.is_empty() && !has_cold {
                        return None;
                    }
                    this.execute_plan_live_hot_and_cold(&plan, &live, &snap, &rbac, &scope_clone)
                        .ok()?
                } else {
                    let segs = this.resolve_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        Some(current_start_ms),
                        Some(current_end_ms),
                    );
                    if segs.is_empty() && !has_cold {
                        return None;
                    }
                    this.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &segs,
                        &snap,
                        &rbac,
                        &scope_clone,
                    )
                    .ok()?
                };
                for row in &qres.rows {
                    if let Some(h) =
                        row_non_empty_str(row, &["device.hostname", "src_endpoint.hostname"])
                    {
                        return Some(("host".to_string(), h.to_string()));
                    }
                    if let Some(u) = row_non_empty_str(row, &["actor.user.name", "user.name"]) {
                        return Some(("user".to_string(), u.to_string()));
                    }
                    if let Some(ip) = row_non_empty_str(row, &["src_endpoint.ip"]) {
                        return Some(("ip".to_string(), ip.to_string()));
                    }
                }
                None
            });

            let Some((entity_type, entity_value)) = entity else {
                return Err(SearchError::BadRequest(
                    "| baseline could not determine the entity — add host=/user=/ip=\"...\" or a host/ip/user filter"
                        .to_string(),
                ));
            };

            let ident_field = match entity_type.as_str() {
                "user" => "user",
                "ip" => "src_ip",
                _ => "src_host",
            };
            let (ips, hosts, users) = collect_asset_identifiers(&[], ident_field, &entity_value);
            let Some(entity_filter) = build_asset_identity_filter(&ips, &hosts, &users) else {
                return Err(SearchError::BadRequest("Invalid baseline entity".to_string()));
            };

            const BASELINE_CURRENT_CAP: usize = 50_000;
            const BASELINE_LOOKBACK_CAP: usize = 100_000;

            let dim_specs: Vec<(&str, &[&str])> = vec![
                ("process_name", &["process.name", "actor.process.name"]),
                ("dest_ip", &["dst_endpoint.ip"]),
                ("dest_port", &["dst_endpoint.port"]),
                ("domain", &["query.hostname", "http_request.url.hostname", "dst_endpoint.hostname"]),
                ("user", &["actor.user.name", "user.name"]),
                ("host", &["device.hostname", "src_endpoint.hostname"]),
                ("api_operation", &["api.operation"]),
            ];
            let wanted_dims: Option<BTreeSet<String>> = baseline_info.dims.as_ref().map(|ds| {
                ds.iter()
                    .map(|d| normalize_baseline_dim_label(d))
                    .collect()
            });

            // Project ONLY `event_time_ms` + active baseline dimension columns (never `SELECT *`),
            // and scan the current window and lookback window separately with `entity_filter` pushed
            // down BEFORE `Head(...)` so 90-day history can NEVER starve current-window anomalies!
            let mut baseline_cols: Vec<String> = vec!["event_time_ms".to_string()];
            for (dim_label, cols) in &dim_specs {
                if wanted_dims
                    .as_ref()
                    .is_none_or(|wanted| wanted.contains(*dim_label))
                {
                    for &c in *cols {
                        if !baseline_cols.iter().any(|existing| existing == c) {
                            baseline_cols.push(c.to_string());
                        }
                    }
                }
            }

            let mut baseline_truncated = false;
            let mut rows: Vec<BTreeMap<String, Value>> = Vec::new();

            // 1. Current window `[current_start_ms .. current_end_ms]` (newest first, bounded waves).
            let has_cold_current = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(current_start_ms),
                Some(current_end_ms),
                &rbac,
            );
            {
                let search = with_time_bounds(
                    entity_filter.clone(),
                    Some(current_start_ms),
                    Some(current_end_ms),
                );
                let plan = optimize_plan(NplPlan {
                    search,
                    stages: vec![
                        PipeStage::Sort(vec![SortKey {
                            field: "event_time_ms".to_string(),
                            descending: true,
                        }]),
                        PipeStage::Head(BASELINE_CURRENT_CAP + 1),
                        PipeStage::Table(baseline_cols.clone()),
                    ],
                });
                let maybe_qres = if !this.has_multi_vm_catalog() {
                    let current_live = this.filter_live_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        None,
                        Some(current_start_ms),
                        Some(current_end_ms),
                        &[],
                    );
                    if !current_live.is_empty() || has_cold_current {
                        Some(this.execute_plan_live_hot_and_cold(
                            &plan,
                            &current_live,
                            &snap,
                            &rbac,
                            &scope_clone,
                        )?)
                    } else {
                        None
                    }
                } else {
                    let current_segs = this.resolve_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        Some(current_start_ms),
                        Some(current_end_ms),
                    );
                    if !current_segs.is_empty() || has_cold_current {
                        Some(this.execute_plan_hot_and_cold_for_scope(
                            &plan,
                            &current_segs,
                            &snap,
                            &rbac,
                            &scope_clone,
                        )?)
                    } else {
                        None
                    }
                };
                if let Some(mut qres) = maybe_qres {
                    if qres.rows.len() > BASELINE_CURRENT_CAP {
                        baseline_truncated = true;
                        qres.rows.truncate(BASELINE_CURRENT_CAP);
                    }
                    rows.extend(qres.rows);
                }
            }

            // 2. Historical lookback window `[lookback_start_ms .. current_start_ms - 1]` (newest first, bounded waves).
            if lookback_start_ms < current_start_ms {
                let lookback_end_ms = current_start_ms.saturating_sub(1);
                let has_cold_lookback = this.has_overlapping_cold_for_window(
                    &snap,
                    None,
                    Some(lookback_start_ms),
                    Some(lookback_end_ms),
                    &rbac,
                );
                let search = with_time_bounds(
                    entity_filter,
                    Some(lookback_start_ms),
                    Some(lookback_end_ms),
                );
                let plan = optimize_plan(NplPlan {
                    search,
                    stages: vec![
                        PipeStage::Sort(vec![SortKey {
                            field: "event_time_ms".to_string(),
                            descending: true,
                        }]),
                        PipeStage::Head(BASELINE_LOOKBACK_CAP + 1),
                        PipeStage::Table(baseline_cols),
                    ],
                });
                let maybe_qres = if !this.has_multi_vm_catalog() {
                    let lookback_live = this.filter_live_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        None,
                        Some(lookback_start_ms),
                        Some(lookback_end_ms),
                        &[],
                    );
                    if !lookback_live.is_empty() || has_cold_lookback {
                        Some(this.execute_plan_live_hot_and_cold(
                            &plan,
                            &lookback_live,
                            &snap,
                            &rbac,
                            &scope_clone,
                        )?)
                    } else {
                        None
                    }
                } else {
                    let lookback_segs = this.resolve_segments_for_query(
                        &snap,
                        &rbac,
                        None,
                        Some(lookback_start_ms),
                        Some(lookback_end_ms),
                    );
                    if !lookback_segs.is_empty() || has_cold_lookback {
                        Some(this.execute_plan_hot_and_cold_for_scope(
                            &plan,
                            &lookback_segs,
                            &snap,
                            &rbac,
                            &scope_clone,
                        )?)
                    } else {
                        None
                    }
                };
                if let Some(mut qres) = maybe_qres {
                    if qres.rows.len() > BASELINE_LOOKBACK_CAP {
                        baseline_truncated = true;
                        qres.rows.truncate(BASELINE_LOOKBACK_CAP);
                    }
                    rows.extend(qres.rows);
                }
            }

            // Track active lookback hours for coverage classification.
            let mut lookback_hours: BTreeSet<i64> = BTreeSet::new();
            // dim_label -> value -> (seen_in_lookback, current_count, first_seen_ms)
            let mut per_dim: BTreeMap<&str, BTreeMap<String, (bool, u64, i64)>> = BTreeMap::new();

            for row in &rows {
                let Some(ts) = row.get("event_time_ms").and_then(json_to_i64) else {
                    continue;
                };
                let in_lookback = ts < current_start_ms;
                if in_lookback {
                    lookback_hours.insert(ts.div_euclid(3_600_000));
                }
                for (dim_label, cols) in &dim_specs {
                    if let Some(ref wanted) = wanted_dims {
                        if !wanted.contains(*dim_label) {
                            continue;
                        }
                    }
                    let Some(val) = row_non_empty_str(row, cols) else {
                        continue;
                    };
                    if val == "-" || val == "--" || val == "0" {
                        continue;
                    }
                    let entry = per_dim
                        .entry(*dim_label)
                        .or_default()
                        .entry(val.to_string())
                        .or_insert((false, 0, ts));
                    if in_lookback {
                        entry.0 = true;
                    } else {
                        entry.1 += 1;
                    }
                    if ts < entry.2 {
                        entry.2 = ts;
                    }
                }
            }

            let coverage_label = if lookback_hours.is_empty() {
                "blind"
            } else if lookback_hours.len() >= 12 {
                "full"
            } else {
                "partial"
            };
            let is_blind = coverage_label == "blind";

            let mut out: Vec<Value> = Vec::new();
            if !is_blind {
                for (dim_label, vals) in per_dim {
                    for (val, (seen_in_lookback, cur_cnt, first_ms)) in vals {
                        if !seen_in_lookback && cur_cnt > 0 {
                            out.push(json!({
                                "entity": entity_value,
                                "entity_type": entity_type,
                                "dimension": dim_label,
                                "value": val,
                                "count": cur_cnt,
                                "first_seen": format_epoch_ms_rfc3339(first_ms),
                                "coverage": coverage_label,
                                "baseline_unknown": false,
                            }));
                        }
                    }
                }
                out.sort_by(|a, b| {
                    b["count"]
                        .as_u64()
                        .unwrap_or(0)
                        .cmp(&a["count"].as_u64().unwrap_or(0))
                        .then_with(|| {
                            a["dimension"]
                                .as_str()
                                .unwrap_or("")
                                .cmp(b["dimension"].as_str().unwrap_or(""))
                        })
                });
            }

            if out.is_empty() {
                let note = if is_blind {
                    format!(
                        "no activity in the last {lookback_days}d — baseline UNKNOWN, cannot judge what is new for this {entity_type}"
                    )
                } else {
                    format!(
                        "nothing new in the last {lookback_days}d for this {entity_type} (coverage: {coverage_label})"
                    )
                };
                out.push(json!({
                    "entity": entity_value,
                    "entity_type": entity_type,
                    "dimension": Value::Null,
                    "value": Value::Null,
                    "count": 0,
                    "first_seen": Value::Null,
                    "coverage": coverage_label,
                    "baseline_unknown": is_blind,
                    "note": note,
                }));
            }

            let baseline_warnings = baseline_truncated.then(|| {
                vec![nanosiem_core::search::QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "BASELINE_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Baseline scan exceeded per-window row caps (current={BASELINE_CURRENT_CAP}, lookback={BASELINE_LOOKBACK_CAP}); results may be incomplete"
                    ),
                    suggestion: Some(
                        "Reduce baseline `window=` lookback or filter to specific `dims=`".to_string(),
                    ),
                    impact: Some("Baseline evaluation hit per-window row cap".to_string()),
                }]
            });

            let total_count = out.len() as u64;
            let truncated = nanosiem_core::search::compute_truncated_from_warnings(
                baseline_warnings.as_deref(),
            );
            Ok(nanosiem_core::SearchResponse {
                results: out,
                total_count,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings: baseline_warnings,
                cost_score: None,
                display_type: Some(DisplayType::Baseline),
                column_order: Some(vec![
                    "entity".to_string(),
                    "entity_type".to_string(),
                    "dimension".to_string(),
                    "value".to_string(),
                    "count".to_string(),
                    "first_seen".to_string(),
                    "coverage".to_string(),
                ]),
                truncated,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("baseline view worker failed: {e}")))?
    }

    /// Execute `dataset=signals` (mapped to OCSF `class_uid = 2004` Findings/signals),
    /// `dataset=risk` (entity-aggregated decayed risk view over `class_uid = 2004`), or
    /// bare `| risk` entity risk rollup, with fail-closed `ScopeSet` RBAC.
    #[allow(dead_code)]
    pub(crate) fn execute_signals_or_risk_dataset_sync(
        &self,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        dataset_kind: &str, // "signals" | "risk" | "risk_rollup"
        scope: &ScopeSet,
        subsearch_depth: usize,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_signals_or_risk_dataset_sync_for_tenant(
            req,
            parsed,
            dataset_kind,
            scope,
            subsearch_depth,
            None,
        )
    }

    pub(crate) fn execute_signals_or_risk_dataset_sync_for_tenant(
        &self,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        dataset_kind: &str, // "signals" | "risk" | "risk_rollup"
        scope: &ScopeSet,
        subsearch_depth: usize,
        tenant_id: Option<&str>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        self.execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
            req,
            parsed,
            dataset_kind,
            scope,
            subsearch_depth,
            tenant_id,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
        &self,
        req: &SearchRequest,
        parsed: &nanosiem_core::Query,
        dataset_kind: &str, // "signals" | "risk" | "risk_rollup"
        scope: &ScopeSet,
        subsearch_depth: usize,
        tenant_id: Option<&str>,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<nanosiem_core::SearchResponse, SearchError> {
        use nanosiem_core::search::DisplayType;

        let cancel = cancel.or_else(|| self.default_cancel_token());
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }

        let started = Instant::now();
        let is_signals = dataset_kind == "signals";
        // P0-9 + Carbon-61 P0: `dataset=signals`, `dataset=risk`, and bare `| risk` all read
        // class_uid=2004 findings and strictly require `detections:view` (`!scope.signals_denied()`).
        if scope.signals_denied() {
            return Ok(nanosiem_core::SearchResponse {
                results: Vec::new(),
                total_count: 0,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields: Vec::new(),
                generated_sql: None,
                histogram: None,
                warnings: None,
                cost_score: None,
                display_type: Some(DisplayType::Events),
                column_order: None,
                truncated: false,
            });
        }

        // Unwind parsed query up-front so plain-listing and simple-stats projection decisions
        // know `is_star_base` and `cmds` before building the scan plan.
        let (base_expr, cmds) = unwind_parsed_query(parsed);
        let is_star_base = matches!(
            base_expr,
            nanosiem_core::query::SearchExpr::Keyword(k) if k.trim().is_empty() || k.trim() == "*"
        );
        let offset = req.offset.unwrap_or(0);
        let requested_limit = req.limit.unwrap_or(500);
        let limit = requested_limit.min(SIGNALS_RISK_MAX_PAGE_LIMIT);

        let mut snap = self.current_snapshot();
        let now_ms = Utc::now().timestamp_millis();
        // `dataset=risk` / `risk_rollup` is allowed without `detections:view` (authz_guard contract)
        // while STILL enforcing strict `scope.is_restricted()` origin provenance on every 2004 row.
        let effective_rbac_scope = if is_signals {
            scope.clone()
        } else {
            scope.clone().with_signals_denied(false)
        };
        let requested_tenant_id = tenant_id;
        let mut rbac =
            self.rbac_for_scope_and_tenant(&effective_rbac_scope, &snap, requested_tenant_id);
        let tenant_id_str = rbac.tenant_id.as_deref().unwrap_or("default").to_string();
        let tenant_id = tenant_id_str.as_str();

        let (start_ms, end_ms) = resolve_time_range_ms(Some(&req.time_range), now_ms)
            .map_err(SearchError::BadRequest)?;
        let end_anchor_ms = end_ms.unwrap_or(now_ms);
        let risk_seven_days_before = end_anchor_ms.saturating_sub(7 * 86_400_000);
        let risk_from_hour = super::risk_aggregate::hour_floor(risk_seven_days_before);
        let scan_start_ms = if dataset_kind == "risk" || dataset_kind == "risk_rollup" {
            // `dataset=risk` and `| risk` compute 24h + 7d decayed entity risk anchored at
            // `end_anchor_ms` (`RiskDatasetCutoffs::band` discards rows older than 7d). Align
            // segment discovery with `risk_aggregate`'s `from_hour` so wide 30d/90d/365d pickers
            // never scan days 8..365 only to discard every row, while covering the exact hourly
            // fold boundary for the aggregate fast path.
            Some(risk_from_hour)
        } else {
            start_ms
        };
        let raw_scan_start_ms = if dataset_kind == "risk" || dataset_kind == "risk_rollup" {
            Some(risk_seven_days_before)
        } else {
            scan_start_ms
        };

        let mut open_2004 = self.resolve_segments_for_query_with_hints_and_cancel(
            &snap,
            &rbac,
            Some(2004),
            None,
            scan_start_ms,
            end_ms,
            cancel,
        )?;
        if open_2004.skipped_corrupt_segments > 0 && !self.is_multi_vm() {
            let fresh_snap = self.refresh_metadata_snapshot();
            if fresh_snap.generation != snap.generation {
                snap = fresh_snap;
                rbac = self.rbac_for_scope_and_tenant(
                    &effective_rbac_scope,
                    &snap,
                    requested_tenant_id,
                );
                open_2004 = self.resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    Some(2004),
                    None,
                    scan_start_ms,
                    end_ms,
                    cancel,
                )?;
            }
        }
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let mut skipped_corrupt_segments = open_2004.skipped_corrupt_segments;
        let mut failed_segment_ids = open_2004.failed_segment_ids.clone();
        // P0-9: Zero-rewrite fail-closed origin provenance filtering on all class_uid = 2004 segments.
        let mut active_segs = filter_2004_segments_with_masks(
            &open_2004.segments,
            &mut rbac,
            scope,
            is_signals,
            cancel,
            true,
        )?;
        let mut has_cold =
            self.has_overlapping_cold_for_window(&snap, Some(2004), scan_start_ms, end_ms, &rbac);

        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        let signals_risk_scan_cap = effective_signals_risk_scan_cap();
        let mut signals_truncated = false;
        // The tenant's decay curve / `risk_clears` / watchlist weights, so `dataset=risk` and
        // `| risk` score exactly like `/api/risk` and the ClickHouse risk source.
        let risk_inputs = if is_signals {
            Arc::new(RiskDatasetInputs::default())
        } else {
            // Fable rc15 R2-1: the caller's watchlist tenant, as on the Risk page.
            self.risk_dataset_inputs(scope.watch_tenant())
        };
        // Design 2B: `dataset=risk` (and bare `* | risk` rollup) reads the incremental hourly
        // entity-risk aggregate instead of re-scanning 7 days of raw findings behind
        // `signals_risk_scan_cap`.
        // For restricted scopes (e.g. any analyst lacking `audit:view`), fail closed UNLESS
        // `filter_2004_segments_with_masks` has already proven that 100% of hot `2004` segments
        // for this tenant in `[risk_from_hour .. end_ms]` are completely unmasked (`AllVisible`)
        // AND zero cold `2004` segments overlap — in which case the visible finding set is
        // mathematically identical to the unrestricted tenant set (so reading/folding via the
        // shared tenant cache is 100% RBAC-sound and zero-poisoning).
        let mut agg_entity_rows: Option<Vec<Value>> = None;
        let agg_eligible_dataset =
            dataset_kind == "risk" || (dataset_kind == "risk_rollup" && is_star_base);
        if agg_eligible_dataset && super::risk_aggregate::aggregate_enabled() {
            let agg_rbac_opt = if !scope.is_restricted() {
                Some((rbac.clone(), open_2004.segments.as_slice()))
            } else if !self.is_multi_vm() {
                // Single-VM exact provenance proof: verify that `open_2004` opened the exact same
                // segment-ID set as `unrestricted_rbac` (no segment dropped by RBAC), zero cold
                // 2004 segments overlap, and every opened segment was verified `AllVisible`
                // (`Arc::ptr_eq`, empty row masks). Multi-VM fails closed here because
                // `filter_live_segments_for_query` only inspects local `snap.segments`.
                let unrestricted_rbac = self.rbac_for_scope_and_tenant(
                    &ScopeSet::unrestricted(),
                    &snap,
                    requested_tenant_id,
                );
                let unrestricted_hot = self.filter_live_segments_for_query(
                    &snap,
                    &unrestricted_rbac,
                    Some(2004),
                    None,
                    scan_start_ms,
                    end_ms,
                    &[],
                );
                let has_unrestricted_cold = self.has_overlapping_cold_for_window(
                    &snap,
                    Some(2004),
                    scan_start_ms,
                    None,
                    &unrestricted_rbac,
                );
                let unrestricted_ids: std::collections::HashSet<&str> = unrestricted_hot
                    .iter()
                    .map(|s| s.meta().segment_id.as_str())
                    .collect();
                let opened_matches_unrestricted = open_2004.segments.len() == unrestricted_ids.len()
                    && open_2004
                        .segments
                        .iter()
                        .all(|s| unrestricted_ids.contains(s.meta().segment_id.as_str()));
                let all_2004_unmasked_for_tenant = !has_unrestricted_cold
                    && skipped_corrupt_segments == 0
                    && opened_matches_unrestricted
                    && rbac.segment_row_masks.as_ref().is_none_or(|m| m.is_empty())
                    && active_segs.len() == open_2004.segments.len()
                    && active_segs
                        .iter()
                        .zip(open_2004.segments.iter())
                        .all(|(a, b)| Arc::ptr_eq(a, b));
                all_2004_unmasked_for_tenant.then_some((unrestricted_rbac, active_segs.as_slice()))
            } else {
                None
            };
            if let Some((agg_rbac, agg_hot)) = agg_rbac_opt {
                match self.risk_dataset_rows_via_aggregate_with_inputs_and_cancel(
                    &snap,
                    &agg_rbac,
                    end_ms,
                    end_anchor_ms,
                    Some(agg_hot),
                    &risk_inputs,
                    cancel,
                ) {
                    Ok(Some((rows, truncated))) => {
                        signals_truncated = truncated;
                        agg_entity_rows = Some(rows);
                    }
                    Ok(None) => {}
                    Err(err)
                        if !self.is_multi_vm()
                            && super::backend::is_transient_compaction_enoent(&err) =>
                    {
                        // A hot segment was unlinked by compaction between `open_2004` and folding:
                        // fall through cleanly to the raw scan path, which refreshes the snapshot
                        // and retries once on ENOENT.
                        tracing::info!(
                            dataset = dataset_kind,
                            error = %err,
                            "Hot 2004 segment disappeared during risk_aggregate fold; falling back to snapshot-refreshing raw scan"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        let attach_select_all_2004_columns = |plan: &mut nano_spool::query::OptimizedNplPlan| {
            if plan.select_all_fields {
                for col in [
                    "_id",
                    "event_time_ms",
                    "class_uid",
                    "source_type",
                    "attacks",
                    "attacks[].tactics",
                    "attacks.tactics.uid",
                    "attacks.tactics.name",
                    "observables",
                    "resources",
                    "evidences",
                    "finding_info.types",
                    "finding_info.data_sources",
                    "metadata.labels",
                    "unmapped.origin_source_types",
                    "unmapped.origin_source_types_csv",
                    "unmapped_tail",
                ] {
                    plan.required_columns.insert(col.to_string());
                    plan.pre_join_columns.insert(col.to_string());
                }
            }
        };

        let mut fast_path_total_count: Option<u64> = None;
        let mut raw_2004_rows: Vec<BTreeMap<String, Value>> = Vec::new();
        let mut fast_path_handled = false;
        let mut fast_path_pre_sliced = false;

        // Fast path for plain `dataset=signals` listings (`*` with no pipes and hot-only 2004
        // segments): run a 1-column `Count` first for exact `total_count` / truncation status,
        // then fetch ONLY `Head(offset + limit)` full-width rows instead of 50,001 rows.
        if agg_entity_rows.is_none()
            && dataset_kind == "signals"
            && is_star_base
            && cmds.is_empty()
            && !has_cold
            && !active_segs.is_empty()
        {
            let search = with_time_bounds(
                FilterExpr::Compare {
                    field: "class_uid".to_string(),
                    op: CmpOp::Eq,
                    value: "2004".to_string(),
                },
                scan_start_ms,
                end_ms,
            );
            let count_plan = optimize_plan(NplPlan {
                search: search.clone(),
                stages: vec![PipeStage::Stats {
                    aggs: vec![AggSpec {
                        func: AggFunc::Count,
                        alias: "count".to_string(),
                    }],
                    by: Vec::new(),
                }],
            });
            let extract_count = |qres: &nano_spool::query::QueryResult| -> u64 {
                qres.rows
                    .first()
                    .and_then(|r| r.get("count"))
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                            .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
                    })
                    .unwrap_or(0)
            };

            let mut retried_enoent = false;
            loop {
                if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                    return Err(SearchError::Cancelled);
                }
                let count_res = match self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                    &count_plan,
                    &active_segs,
                    &[],
                    &rbac,
                    lane,
                    cancel,
                ) {
                    Ok(res) => res,
                    Err(err)
                        if !retried_enoent
                            && !self.is_multi_vm()
                            && super::backend::is_transient_compaction_enoent(&err) =>
                    {
                        retried_enoent = true;
                        let fresh_snap = self.refresh_metadata_snapshot();
                        if fresh_snap.generation == snap.generation {
                            return Err(err);
                        }
                        tracing::info!(
                            dataset = dataset_kind,
                            old_generation = snap.generation,
                            new_generation = fresh_snap.generation,
                            error = %err,
                            "Hot signal segment disappeared during count fast path after manifest update (compaction unlink); retrying once on fresh snapshot"
                        );
                        snap = fresh_snap;
                        rbac = self.rbac_for_scope_and_tenant(
                            &effective_rbac_scope,
                            &snap,
                            requested_tenant_id,
                        );
                        let retry_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
                            &snap,
                            &rbac,
                            Some(2004),
                            None,
                            scan_start_ms,
                            end_ms,
                            cancel,
                        )?;
                        skipped_corrupt_segments = retry_outcome.skipped_corrupt_segments;
                        failed_segment_ids = retry_outcome.failed_segment_ids;
                        active_segs = filter_2004_segments_with_masks(
                            &retry_outcome.segments,
                            &mut rbac,
                            scope,
                            is_signals,
                            cancel,
                            true,
                        )?;
                        has_cold = self.has_overlapping_cold_for_window(
                            &snap,
                            Some(2004),
                            scan_start_ms,
                            end_ms,
                            &rbac,
                        );
                        if active_segs.is_empty() && !has_cold {
                            signals_truncated = false;
                            fast_path_total_count = Some(0);
                            fast_path_handled = true;
                            break;
                        }
                        if has_cold {
                            // Snapshot now overlaps cold Parquet; fall back to unified hot+cold scan.
                            break;
                        }
                        continue;
                    }
                    Err(err) => return Err(err),
                };

                if count_res.truncated {
                    // Defensive fallback to the full-scan path if the count plan ever reports truncation.
                    break;
                }
                let exact_total = extract_count(&count_res);
                let is_truncated = exact_total > signals_risk_scan_cap as u64;
                let capped_total = exact_total.min(signals_risk_scan_cap as u64);

                if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                    return Err(SearchError::Cancelled);
                }
                if offset as u64 >= capped_total || limit == 0 {
                    signals_truncated = is_truncated;
                    fast_path_total_count = Some(capped_total);
                    fast_path_handled = true;
                    break;
                }

                let page_head = offset.saturating_add(limit).min(signals_risk_scan_cap);
                let mut page_plan = optimize_plan(NplPlan {
                    search: search.clone(),
                    stages: vec![
                        PipeStage::Sort(vec![
                            SortKey {
                                field: "event_time_ms".to_string(),
                                descending: true,
                            },
                            SortKey {
                                field: "_id".to_string(),
                                descending: true,
                            },
                        ]),
                        PipeStage::Head(page_head),
                    ],
                });
                attach_select_all_2004_columns(&mut page_plan);

                match self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                    &page_plan,
                    &active_segs,
                    &[],
                    &rbac,
                    lane,
                    cancel,
                ) {
                    Ok(page_res) => {
                        let target_end = offset
                            .saturating_add(limit)
                            .min(usize::try_from(capped_total).unwrap_or(usize::MAX));
                        if page_res.truncated && offset > 0 && page_res.rows.len() < target_end {
                            drop(page_res);
                            let (duck_cfg, _spill_guard) =
                                self.try_duckdb_config_for_lane_with_cancel(lane, cancel)?;
                            let deep_limit = limit.min(
                                usize::try_from(capped_total)
                                    .unwrap_or(usize::MAX)
                                    .saturating_sub(offset),
                            );
                            let push_res = super::duckdb_pushdown::execute_duckdb_deep_page_raw(
                                &search,
                                &active_segs,
                                &rbac,
                                scope,
                                duck_cfg,
                                now_ms,
                                scan_start_ms,
                                end_ms,
                                Some(2004),
                                offset,
                                deep_limit,
                                cancel,
                                lane,
                                None,
                            )
                            .map_err(|err| super::backend::map_nano_execution_error(err, cancel))?;
                            signals_truncated = is_truncated || push_res.truncated;
                            fast_path_total_count = Some(capped_total);
                            raw_2004_rows = push_res
                                .rows
                                .into_iter()
                                .filter_map(|v| match v {
                                    Value::Object(map) => {
                                        Some(map.into_iter().collect::<BTreeMap<String, Value>>())
                                    }
                                    _ => None,
                                })
                                .filter(|row| finding_origin_visible_row(row, scope))
                                .collect();
                            fast_path_pre_sliced = true;
                            fast_path_handled = true;
                            break;
                        }
                        signals_truncated = is_truncated || page_res.truncated;
                        fast_path_total_count = Some(capped_total);
                        raw_2004_rows = page_res
                            .rows
                            .into_iter()
                            .filter(|row| finding_origin_visible_row(row, scope))
                            .collect();
                        fast_path_handled = true;
                        break;
                    }
                    Err(err)
                        if !retried_enoent
                            && !self.is_multi_vm()
                            && super::backend::is_transient_compaction_enoent(&err) =>
                    {
                        retried_enoent = true;
                        let fresh_snap = self.refresh_metadata_snapshot();
                        if fresh_snap.generation == snap.generation {
                            return Err(err);
                        }
                        tracing::info!(
                            dataset = dataset_kind,
                            old_generation = snap.generation,
                            new_generation = fresh_snap.generation,
                            error = %err,
                            "Hot signal segment disappeared during page fast path after manifest update (compaction unlink); retrying once on fresh snapshot"
                        );
                        snap = fresh_snap;
                        rbac = self.rbac_for_scope_and_tenant(
                            &effective_rbac_scope,
                            &snap,
                            requested_tenant_id,
                        );
                        let retry_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
                            &snap,
                            &rbac,
                            Some(2004),
                            None,
                            scan_start_ms,
                            end_ms,
                            cancel,
                        )?;
                        skipped_corrupt_segments = retry_outcome.skipped_corrupt_segments;
                        failed_segment_ids = retry_outcome.failed_segment_ids;
                        active_segs = filter_2004_segments_with_masks(
                            &retry_outcome.segments,
                            &mut rbac,
                            scope,
                            is_signals,
                            cancel,
                            true,
                        )?;
                        has_cold = self.has_overlapping_cold_for_window(
                            &snap,
                            Some(2004),
                            scan_start_ms,
                            end_ms,
                            &rbac,
                        );
                        if active_segs.is_empty() && !has_cold {
                            signals_truncated = false;
                            fast_path_total_count = Some(0);
                            fast_path_handled = true;
                            break;
                        }
                        if has_cold {
                            break;
                        }
                        // Loop once to re-run both count and page on the refreshed snapshot.
                        continue;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        if !fast_path_handled
            && agg_entity_rows.is_none()
            && (!active_segs.is_empty() || has_cold)
        {
            let class_filter = FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "2004".to_string(),
            };
            // For `dataset=risk` and `risk_rollup`, push live bake-in exclusion straight into the
            // scan filter so a noisy RuleMode::Live bake-in rule can NEVER crowd real Alerting
            // findings out of the `signals_risk_scan_cap` top-K cutoff!
            let base_filter = if dataset_kind == "risk" || dataset_kind == "risk_rollup" {
                FilterExpr::And(vec![class_filter, not_live_bakein_finding_filter()])
            } else {
                class_filter
            };
            let search = with_time_bounds(base_filter, raw_scan_start_ms, end_ms);
            let mut stages = vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(signals_risk_scan_cap + 1),
            ];
            // `dataset=risk` (and bare `* | risk` rollup) only feeds `rollup_entity_risk_rows` and
            // never returns raw 2004 rows to `base_expr` or downstream pipes. Project strictly the
            // columns read by origin provenance filtering, normalization, and entity risk rollups —
            // skipping wide `raw_data` and full `evidences` payloads (projecting only the narrow
            // `evidences.data.source_type` leaf when `scope.is_restricted()`).
            if dataset_kind == "risk" || (dataset_kind == "risk_rollup" && is_star_base) {
                stages.push(PipeStage::Table(risk_dataset_2004_projection_columns(
                    scope.is_restricted(),
                )));
            } else if dataset_kind == "signals" && is_star_base {
                // For simple `dataset=signals` aggregations (e.g. `* | stats count by severity_id`)
                // whose fields never reference `raw_data` or full `evidences`, project only the
                // needed columns so wide payloads are not materialized across 50k rows.
                if let Some(cols) =
                    signals_simple_stats_projection_columns(&cmds, scope.is_restricted())
                {
                    stages.push(PipeStage::Table(cols));
                }
            }
            let mut plan = optimize_plan(NplPlan { search, stages });
            attach_select_all_2004_columns(&mut plan);
            let (mut rows, plan_truncated) = match self
                .execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                    &plan,
                    &active_segs,
                    &snap.cold_segments,
                    &rbac,
                    lane,
                    cancel,
                ) {
                Ok(res) => (res.rows, res.truncated),
                Err(err)
                    if !self.is_multi_vm()
                        && super::backend::is_transient_compaction_enoent(&err) =>
                {
                    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                        return Err(SearchError::Cancelled);
                    }
                    let fresh_snap = self.refresh_metadata_snapshot();
                    if fresh_snap.generation == snap.generation {
                        return Err(err);
                    }
                    tracing::info!(
                        dataset = dataset_kind,
                        old_generation = snap.generation,
                        new_generation = fresh_snap.generation,
                        error = %err,
                        "Hot signal segment disappeared during scan after manifest update (compaction unlink); retrying once on fresh snapshot"
                    );
                    snap = fresh_snap;
                    rbac = self.rbac_for_scope_and_tenant(
                        &effective_rbac_scope,
                        &snap,
                        requested_tenant_id,
                    );
                    let retry_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
                        &snap,
                        &rbac,
                        Some(2004),
                        None,
                        scan_start_ms,
                        end_ms,
                        cancel,
                    )?;
                    skipped_corrupt_segments = retry_outcome.skipped_corrupt_segments;
                    failed_segment_ids = retry_outcome.failed_segment_ids;
                    active_segs = filter_2004_segments_with_masks(
                        &retry_outcome.segments,
                        &mut rbac,
                        scope,
                        is_signals,
                        cancel,
                        true,
                    )?;
                    let retry_has_cold = self.has_overlapping_cold_for_window(
                        &snap,
                        Some(2004),
                        scan_start_ms,
                        end_ms,
                        &rbac,
                    );
                    if active_segs.is_empty() && !retry_has_cold {
                        (Vec::new(), false)
                    } else {
                        let res = self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                            &plan,
                            &active_segs,
                            &snap.cold_segments,
                            &rbac,
                            lane,
                            cancel,
                        )?;
                        (res.rows, res.truncated)
                    }
                }
                Err(err) => return Err(err),
            };
            if rows.len() > signals_risk_scan_cap || plan_truncated {
                signals_truncated = true;
                rows.truncate(signals_risk_scan_cap);
            }
            raw_2004_rows = rows
                .into_iter()
                .filter(|row| finding_origin_visible_row(row, scope))
                .collect();
        }

        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }

        let mut signal_rows: Vec<Value> = raw_2004_rows
            .iter()
            .map(normalize_signal_row_from_ocsf_2004)
            .collect();

        let mut working_rows = if dataset_kind == "risk_rollup" {
            // Bare `... | risk`: filter findings first (unless already served via `risk_aggregate`
            // for `* | risk`), then roll up entity risk scores.
            if let Some(rows) = agg_entity_rows.take() {
                rows
            } else {
                if !is_star_base {
                    let mask = super::pipes::eval_condition_mask(&signal_rows, base_expr)
                        .map_err(SearchError::QueryError)?;
                    signal_rows = signal_rows
                        .into_iter()
                        .zip(mask)
                        .filter_map(|(r, keep)| keep.then_some(r))
                        .collect();
                }
                rollup_entity_risk_rows_with_inputs(&signal_rows, end_anchor_ms, &risk_inputs)
            }
        } else if dataset_kind == "risk" {
            let mut entity_rows = match agg_entity_rows.take() {
                Some(rows) => rows,
                None => {
                    rollup_entity_risk_rows_with_inputs(&signal_rows, end_anchor_ms, &risk_inputs)
                }
            };
            if !is_star_base {
                let mask = super::pipes::eval_condition_mask(&entity_rows, base_expr)
                    .map_err(SearchError::QueryError)?;
                entity_rows = entity_rows
                    .into_iter()
                    .zip(mask)
                    .filter_map(|(r, keep)| keep.then_some(r))
                    .collect();
            }
            entity_rows
        } else {
            // `dataset=signals`
            if !is_star_base {
                let mask = super::pipes::eval_condition_mask(&signal_rows, base_expr)
                    .map_err(SearchError::QueryError)?;
                signal_rows = signal_rows
                    .into_iter()
                    .zip(mask)
                    .filter_map(|(r, keep)| keep.then_some(r))
                    .collect();
            }
            signal_rows
        };

        let mut column_order: Option<Vec<String>> = if dataset_kind == "risk"
            || dataset_kind == "risk_rollup"
        {
            Some(vec![
                "entity".to_string(),
                "entity_type".to_string(),
                "score_24h".to_string(),
                "score_7d".to_string(),
                "raw_score_24h".to_string(),
                "raw_score_7d".to_string(),
                "findings_24h".to_string(),
                "findings_7d".to_string(),
                "distinct_rules_24h".to_string(),
                "distinct_rules_7d".to_string(),
                "last_finding_at".to_string(),
                "last_rule_name".to_string(),
                "last_severity".to_string(),
            ])
        } else {
            None
        };
        let retained_visible_findings = fast_path_total_count
            .map(|n| n as usize)
            .unwrap_or_else(|| raw_2004_rows.len());
        let mut warnings = Vec::new();
        if skipped_corrupt_segments > 0 {
            let sample = if failed_segment_ids.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", failed_segment_ids.join(", "))
            };
            warnings.push(nanosiem_core::search::QueryWarningOutput {
                severity: "warning".to_string(),
                code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                message: format!(
                    "Skipped {skipped_corrupt_segments} unreadable or corrupt finding segment(s) during {dataset_kind} scan{sample}; results may be incomplete"
                ),
                suggestion: Some(
                    "Retry the query or inspect nano/spool segment health if the warning persists"
                        .to_string(),
                ),
                impact: Some(format!(
                    "{skipped_corrupt_segments} matching finding segment(s) could not be opened"
                )),
            });
        }
        if signals_truncated {
            tracing::warn!(
                dataset = dataset_kind,
                scan_cap = signals_risk_scan_cap,
                tenant_id = tenant_id,
                start_ms = ?scan_start_ms,
                end_ms = ?end_ms,
                restricted_scope = scope.is_restricted(),
                "Detection findings scan hit row cap; results truncated"
            );
            let impact = if scope.is_restricted() {
                format!(
                    "Truncated detection findings input to the newest {signals_risk_scan_cap} rows (dataset={dataset_kind}, scan_cap={signals_risk_scan_cap})"
                )
            } else {
                format!(
                    "Truncated detection findings input to the newest {signals_risk_scan_cap} rows (dataset={dataset_kind}, scan_cap={signals_risk_scan_cap}, retained_rows={retained_visible_findings})"
                )
            };
            warnings.push(nanosiem_core::search::QueryWarningOutput {
                severity: "warning".to_string(),
                code: if is_signals {
                    "SIGNALS_SCAN_TRUNCATED".to_string()
                } else {
                    "RISK_SCAN_TRUNCATED".to_string()
                },
                message: format!(
                    "Detection findings scan for dataset '{dataset_kind}' hit the {signals_risk_scan_cap}-row scan cap; results and downstream rollups may be partial"
                ),
                suggestion: Some(
                    "Narrow the time range, filter to a specific rule/entity, or use pushed-down aggregation".to_string(),
                ),
                impact: Some(impact),
            });
        }
        let mut display_type = if dataset_kind == "risk" || dataset_kind == "risk_rollup" {
            DisplayType::Table
        } else {
            DisplayType::Events
        };

        if !cmds.is_empty() {
            if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            let stages: Vec<super::pipes::PostPipeStage> = cmds
                .into_iter()
                .map(|c| super::pipes::PostPipeStage::Command(c.clone()))
                .collect();
            let sub_warnings =
                std::sync::Mutex::new(Vec::<nanosiem_core::search::QueryWarningOutput>::new());
            let sub_runner = |sub_q: &nanosiem_core::Query,
                              sub_ds: Option<nanosiem_core::query::Dataset>,
                              next_depth: usize| {
                self.execute_subsearch_ast_sync_collecting_warnings(
                    sub_q,
                    sub_ds,
                    &req.time_range,
                    scope,
                    rbac.tenant_id.as_deref(),
                    next_depth,
                    cancel,
                    Some(&sub_warnings),
                )
            };
            let lookup_provider = self.lookup_provider();
            let ctx = super::pipes::PostPipeContext {
                now_ms,
                start_ms,
                end_ms,
                subsearch_depth,
                tenant_id,
                prevalence: if prevalence_snapshot_direct_read_allowed(scope) {
                    snap.prevalence.as_deref()
                } else {
                    None
                },
                lookups: None,
                lookup_provider: lookup_provider.as_deref(),
                subsearch_runner: Some(&sub_runner),
            };
            let runtime = self.build_post_pipe_runtime(scope, rbac.tenant_id.as_deref());
            let pp = super::pipes::with_scoped_post_pipe_runtime(runtime, || {
                super::backend::with_optional_post_pipe_cancel(cancel, || {
                    super::pipes::execute_post_pipeline(working_rows, &stages, &ctx)
                })
            })
            .map_err(super::backend::map_post_pipeline_error)?;
            working_rows = pp.rows;
            if let Some(cols) = pp.column_order {
                column_order = Some(cols);
            }
            if pp.rows_are_aggregated {
                display_type = DisplayType::Table;
            }
            warnings.extend(pp.warnings);
            if let Ok(mut collected) = sub_warnings.lock() {
                super::backend::extend_warnings_dedup(
                    &mut warnings,
                    std::mem::take(&mut *collected),
                );
            };
        }

        let total_count = fast_path_total_count.unwrap_or(working_rows.len() as u64);
        if requested_limit > SIGNALS_RISK_MAX_PAGE_LIMIT
            && total_count.saturating_sub(offset as u64) > limit as u64
        {
            tracing::warn!(
                dataset = dataset_kind,
                requested_limit,
                applied_limit = limit,
                total_count,
                "Signals/risk query limit clamped to maximum page size"
            );
            warnings.push(nanosiem_core::search::QueryWarningOutput {
                severity: "warning".to_string(),
                code: if is_signals {
                    "SIGNALS_RESULT_LIMIT_CLAMPED".to_string()
                } else {
                    "RISK_RESULT_LIMIT_CLAMPED".to_string()
                },
                message: format!(
                    "Requested limit {requested_limit} exceeded the {SIGNALS_RISK_MAX_PAGE_LIMIT}-row page cap for dataset '{dataset_kind}'; page results were clamped"
                ),
                suggestion: Some(
                    "Paginate with offset/limit <= 10000 or use pushed-down aggregation".to_string(),
                ),
                impact: Some(format!(
                    "Returned {limit} of {total_count} matching rows (dataset={dataset_kind}, max_page_limit={SIGNALS_RISK_MAX_PAGE_LIMIT})"
                )),
            });
        }
        let page_skip = if fast_path_pre_sliced { 0 } else { offset };
        let page: Vec<Value> = working_rows
            .into_iter()
            .skip(page_skip)
            .take(limit)
            .map(|r| super::pipes::finalize_post_pipeline_row_for_ui(r, dataset_kind == "signals"))
            .collect();

        let warnings = (!warnings.is_empty()).then_some(warnings);
        let truncated =
            nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
        Ok(nanosiem_core::SearchResponse {
            results: page,
            total_count,
            execution_time_ms: started.elapsed().as_millis() as u64,
            server_wall_ms: None,
            queue_wait_ms: Some(0),
            fields: Vec::new(),
            generated_sql: None,
            histogram: None,
            warnings,
            cost_score: None,
            display_type: Some(display_type),
            column_order,
            truncated,
        })
    }

    /// Return the default writable checkpoint path for the incremental tuning rollup state.
    ///
    /// Never writes into `:ro` `self.store().data_dir()`. Precedence:
    /// `NANOSIEM_DATA_DIR` (persistent jobs/api volume) -> `NANO_OCSF_SCRATCH_DIR` -> `self.scratch_dir()`.
    pub fn tuning_rollup_checkpoint_path(&self) -> std::path::PathBuf {
        resolve_tuning_rollup_checkpoint_path_from(
            |key| std::env::var(key).ok(),
            self.scratch_dir(),
            self.tenant_filter(),
        )
    }

    /// Execute one pushed-down internal tuning aggregation plan fail-closed:
    /// - Refreshes the metadata snapshot via `refresh_metadata_snapshot_checked()` and
    ///   refuses degraded/stale catalog snapshots so the watermark never advances on partial data.
    /// - Builds RBAC via `rbac_for_scope_and_tenant(&ScopeSet::unrestricted(), &snap, None)` so
    ///   `self.tenant_filter()` isolates multi-tenant cold Parquet and hot segments.
    /// - Prunes segments by `class_uid = 2004` + `INTERNAL_TUNING_SIGNAL_SOURCE_TYPES` + time
    ///   bounds via `resolve_segments_for_query_with_hints_and_cancel`, retrying ONCE on single-node
    ///   manifest rotation if an unlinked/unreadable segment or compaction ENOENT occurs, and
    ///   failing closed if any corrupt/unreadable segment remains or if `qres.truncated` is true.
    fn execute_tuning_plan_strict(
        &self,
        start_ms: i64,
        end_ms: i64,
        plan: &nano_spool::query::OptimizedNplPlan,
        label: &str,
    ) -> Result<Option<nano_spool::query::QueryResult>, SearchError> {
        let (mut snap, degraded) = self.refresh_metadata_snapshot_checked()?;
        if let Some(reason) = degraded {
            tracing::warn!(
                stage = label,
                start_ms,
                end_ms,
                reason = %reason,
                "nano/spool metadata snapshot is degraded; refusing partial tuning rollup"
            );
            return Err(SearchError::InternalError(format!(
                "nano/spool tuning {label} refused degraded metadata snapshot: {reason}"
            )));
        }

        let source_hints: Vec<String> = INTERNAL_TUNING_SIGNAL_SOURCE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let mut rbac = self.rbac_for_scope_and_tenant(&ScopeSet::unrestricted(), &snap, None);
        let mut open_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
            &snap,
            &rbac,
            Some(2004),
            Some(&source_hints),
            Some(start_ms),
            Some(end_ms),
            None,
        )?;

        if open_outcome.skipped_corrupt_segments > 0 && !self.is_multi_vm() {
            let (fresh_snap, fresh_degraded) = self.refresh_metadata_snapshot_checked()?;
            if let Some(reason) = fresh_degraded {
                return Err(SearchError::InternalError(format!(
                    "nano/spool tuning {label} refused degraded metadata snapshot on retry: {reason}"
                )));
            }
            if fresh_snap.generation != snap.generation {
                tracing::info!(
                    stage = label,
                    old_generation = snap.generation,
                    new_generation = fresh_snap.generation,
                    skipped = open_outcome.skipped_corrupt_segments,
                    "Hot 2004 segment disappeared during tuning open after manifest update; retrying once on fresh snapshot"
                );
                snap = fresh_snap;
                rbac = self.rbac_for_scope_and_tenant(&ScopeSet::unrestricted(), &snap, None);
                open_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    Some(2004),
                    Some(&source_hints),
                    Some(start_ms),
                    Some(end_ms),
                    None,
                )?;
            }
        }

        if open_outcome.skipped_corrupt_segments > 0 {
            tracing::warn!(
                stage = label,
                start_ms,
                end_ms,
                skipped_corrupt_segments = open_outcome.skipped_corrupt_segments,
                failed_segment_ids = ?open_outcome.failed_segment_ids,
                "nano/spool tuning rollup encountered unreadable/corrupt 2004 segment(s); refusing partial scan"
            );
            return Err(SearchError::InternalError(format!(
                "nano/spool tuning {label} refused partial scan after {} unreadable/corrupt class_uid=2004 segment(s): {:?}",
                open_outcome.skipped_corrupt_segments, open_outcome.failed_segment_ids
            )));
        }

        self.ensure_no_quarantined_tuning_2004_segments(
            start_ms,
            end_ms,
            &rbac,
            &source_hints,
            label,
        )?;

        let has_cold_store = self.effective_cold_store().is_some();
        let matching_cold = matching_internal_tuning_cold_segments(
            &snap.cold_segments,
            start_ms,
            end_ms,
            &rbac,
            &source_hints,
        );
        if !matching_cold.is_empty() && !has_cold_store {
            tracing::warn!(
                stage = label,
                start_ms,
                end_ms,
                cold_segments = matching_cold.len(),
                "nano/spool tuning rollup overlaps cold Parquet 2004 segments with no cold object store configured; refusing partial scan"
            );
            return Err(SearchError::QueryError(format!(
                "nano/spool tuning {label} overlaps {} cold Parquet class_uid=2004 segment(s), but no cold object store is configured on this node",
                matching_cold.len()
            )));
        }
        if open_outcome.segments.is_empty() && matching_cold.is_empty() {
            return Ok(None);
        }

        // RC8 cross-track seam (Track 1 + Track 2): execute internal pushed-down tuning rollups
        // strictly on Priority 0 so ad-hoc interactive search traffic can never starve tuning
        // metrics or block tuning rollups behind normal DuckDB/scratch pools.
        let _lane_permit = self
            .lane_controller()
            .acquire_blocking_with_timeout(super::lanes::QueryLane::Priority0, None, None)?;

        let qres = match super::lanes::with_active_search_lane(
            super::duckdb_pushdown::SearchLane::Priority0,
            || {
                self.execute_plan_hot_and_cold_refs_with_lane(
                    plan,
                    &open_outcome.segments,
                    &matching_cold,
                    &rbac,
                    super::duckdb_pushdown::SearchLane::Priority0,
                )
            },
        ) {
            Ok(res) => res,
            Err(err)
                if !self.is_multi_vm() && super::backend::is_transient_compaction_enoent(&err) =>
            {
                let (fresh_snap, fresh_degraded) = self.refresh_metadata_snapshot_checked()?;
                if let Some(reason) = fresh_degraded {
                    return Err(SearchError::InternalError(format!(
                        "nano/spool tuning {label} refused degraded metadata snapshot on ENOENT retry: {reason}"
                    )));
                }
                if fresh_snap.generation == snap.generation {
                    return Err(err);
                }
                tracing::info!(
                    stage = label,
                    old_generation = snap.generation,
                    new_generation = fresh_snap.generation,
                    error = %err,
                    "Hot 2004 segment unlinked during tuning rollup scan (compaction); retrying once on fresh snapshot"
                );
                snap = fresh_snap;
                rbac = self.rbac_for_scope_and_tenant(&ScopeSet::unrestricted(), &snap, None);
                let retry_outcome = self.resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    Some(2004),
                    Some(&source_hints),
                    Some(start_ms),
                    Some(end_ms),
                    None,
                )?;
                if retry_outcome.skipped_corrupt_segments > 0 {
                    return Err(SearchError::InternalError(format!(
                        "nano/spool tuning {label} refused partial scan on retry after {} unreadable/corrupt class_uid=2004 segment(s): {:?}",
                        retry_outcome.skipped_corrupt_segments, retry_outcome.failed_segment_ids
                    )));
                }
                self.ensure_no_quarantined_tuning_2004_segments(
                    start_ms,
                    end_ms,
                    &rbac,
                    &source_hints,
                    label,
                )?;
                let retry_cold = matching_internal_tuning_cold_segments(
                    &snap.cold_segments,
                    start_ms,
                    end_ms,
                    &rbac,
                    &source_hints,
                );
                if !retry_cold.is_empty() && !has_cold_store {
                    return Err(SearchError::QueryError(format!(
                        "nano/spool tuning {label} overlaps {} cold Parquet class_uid=2004 segment(s) on retry, but no cold object store is configured on this node",
                        retry_cold.len()
                    )));
                }
                if retry_outcome.segments.is_empty() && retry_cold.is_empty() {
                    return Ok(None);
                }
                super::lanes::with_active_search_lane(
                    super::duckdb_pushdown::SearchLane::Priority0,
                    || {
                        self.execute_plan_hot_and_cold_refs_with_lane(
                            plan,
                            &retry_outcome.segments,
                            &retry_cold,
                            &rbac,
                            super::duckdb_pushdown::SearchLane::Priority0,
                        )
                    },
                )?
            }
            Err(err) => return Err(err),
        };

        if qres.truncated {
            tracing::warn!(
                stage = label,
                start_ms,
                end_ms,
                rows = qres.rows.len(),
                "Pushed-down tuning rollup hit result limit; refusing silent truncation"
            );
            return Err(SearchError::QueryError(format!(
                "Pushed-down tuning {label} query exceeded result limit"
            )));
        }

        Ok(Some(qres))
    }

    /// Local `LiveOcsfStore::refresh_if_changed()` isolates corrupt manifest segments into
    /// `unreadable_segments` instead of failing store load. Verify that no quarantined local
    /// segment overlaps this internal `class_uid = 2004` tuning window so the watermark never
    /// advances across missing findings (zero I/O when `unreadable_segment_count() == 0`).
    fn ensure_no_quarantined_tuning_2004_segments(
        &self,
        start_ms: i64,
        end_ms: i64,
        rbac: &RbacScope,
        source_hints: &[String],
        label: &str,
    ) -> Result<(), SearchError> {
        if self.is_multi_vm() || self.store().unreadable_segment_count() == 0 {
            return Ok(());
        }
        let quarantined = self.store().unreadable_segments();
        let quarantined_set: std::collections::HashSet<&str> =
            quarantined.iter().map(String::as_str).collect();
        let matching_quarantined: Vec<String> =
            match nano_spool::storage::SegmentManifest::load(self.store().data_dir()) {
                Ok(Some(manifest)) => manifest
                    .segments
                    .iter()
                    .filter(|e| {
                        quarantined_set.contains(e.file_name.as_str())
                            && e.class_uid == 2004
                            && rbac.allows_segment(&e.tenant_id, &e.source_type_ids)
                            && nano_spool::query::source_type_hint_matches_names(
                                Some(source_hints),
                                &e.source_type_names,
                            )
                            && e.max_event_time_ms >= start_ms
                            && e.min_event_time_ms <= end_ms
                    })
                    .map(|e| e.segment_id.clone())
                    .collect(),
                Ok(None) => Vec::new(),
                Err(_) => quarantined.clone(),
            };
        if !matching_quarantined.is_empty() {
            tracing::warn!(
                stage = label,
                start_ms,
                end_ms,
                quarantined_segments = ?matching_quarantined,
                "nano/spool tuning rollup found quarantined unreadable/corrupt 2004 segment(s) overlapping window; refusing partial scan"
            );
            return Err(SearchError::InternalError(format!(
                "nano/spool tuning {label} refused partial scan after {} quarantined unreadable/corrupt class_uid=2004 segment(s): {:?}",
                matching_quarantined.len(),
                matching_quarantined
            )));
        }
        Ok(())
    }

    /// Pushed-down `class_uid = 2004` bucketed tuning rollup over `[start_ms, end_ms]`
    /// grouped into aligned `bucket_ms` slots via `nano/spool` columnar / DuckDB `Timechart`.
    ///
    /// Executes with zero 50k scan cap, zero raw JSON row materialization in Rust, and
    /// `O(active rules * non-empty buckets)` memory. Windows exceeding 1 day are automatically
    /// sliced along aligned bucket boundaries so cold Parquet LRU pin sets and DuckDB output
    /// sizes stay strictly bounded.
    pub async fn aggregate_tuning_signal_buckets(
        self: &Arc<Self>,
        start_ms: i64,
        end_ms: i64,
        bucket_ms: i64,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalBucketRow>, SearchError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            this.aggregate_tuning_signal_buckets_sync(start_ms, end_ms, bucket_ms)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("tuning signal bucket rollup worker failed: {e}"))
        })?
    }

    /// Synchronous implementation of [`Self::aggregate_tuning_signal_buckets`].
    pub fn aggregate_tuning_signal_buckets_sync(
        &self,
        start_ms: i64,
        end_ms: i64,
        bucket_ms: i64,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalBucketRow>, SearchError> {
        if bucket_ms <= 0 {
            return Err(SearchError::BadRequest(
                "bucket_ms must be positive".to_string(),
            ));
        }
        if start_ms > end_ms {
            return Ok(Vec::new());
        }

        let slice_span_ms = (TUNING_ROLLUP_MAX_SLICE_MS / bucket_ms)
            .max(1)
            .saturating_mul(bucket_ms);

        let mut merged: BTreeMap<(Uuid, i64), nanosiem_core::tuning::TuningSignalBucketRow> =
            BTreeMap::new();
        let mut cursor_start = start_ms;

        while cursor_start <= end_ms {
            let aligned_next = nanosiem_core::tuning::bucket_floor_ms(cursor_start, bucket_ms)
                .saturating_add(slice_span_ms);
            let slice_end = aligned_next.saturating_sub(1).min(end_ms).max(cursor_start);

            let search = build_internal_tuning_2004_filter(cursor_start, slice_end, None);
            let mut stages = vec![eval_tuning_rule_id_stage(), eval_tuning_origins_stage()];
            stages.extend(eval_tuning_severity_stages());
            stages.push(PipeStage::Timechart {
                span_ms: bucket_ms,
                aggs: vec![
                    AggSpec {
                        func: AggFunc::Count,
                        alias: "finding_count".to_string(),
                    },
                    AggSpec {
                        func: AggFunc::Sum("_tuning_sev".to_string()),
                        alias: "severity_sum".to_string(),
                    },
                    AggSpec {
                        func: AggFunc::Sum("_tuning_sev_present".to_string()),
                        alias: "severity_count".to_string(),
                    },
                ],
                by: vec![
                    "_tuning_rule_id".to_string(),
                    "_tuning_origins".to_string(),
                ],
            });
            let plan = optimize_plan(NplPlan { search, stages });
            if let Some(qres) = self.execute_tuning_plan_strict(
                cursor_start,
                slice_end,
                &plan,
                "bucket-rollup",
            )? {
                for row in &qres.rows {
                    let Some(rule_id) = row
                        .get("_tuning_rule_id")
                        .and_then(Value::as_str)
                        .and_then(|s| Uuid::parse_str(s.trim()).ok())
                    else {
                        continue;
                    };
                    let Some(b_start) = row.get("_time_bucket_ms").and_then(json_to_i64) else {
                        continue;
                    };
                    let finding_count = row
                        .get("finding_count")
                        .and_then(json_to_u64_exact)
                        .unwrap_or(0);
                    if finding_count == 0 {
                        continue;
                    }
                    let severity_sum = row
                        .get("severity_sum")
                        .and_then(json_to_f64_finite)
                        .unwrap_or(0.0);
                    let severity_count = row
                        .get("severity_count")
                        .and_then(json_to_u64_exact)
                        .unwrap_or(0);
                    let (sources, is_unattributed) =
                        extract_origins_from_agg_value(row.get("_tuning_origins"));
                    let unattributed_add = if is_unattributed { finding_count } else { 0 };

                    merged
                        .entry((rule_id, b_start))
                        .and_modify(|acc| {
                            acc.finding_count = acc.finding_count.saturating_add(finding_count);
                            acc.severity_sum += severity_sum;
                            acc.severity_count = acc.severity_count.saturating_add(severity_count);
                            acc.unattributed_count =
                                acc.unattributed_count.saturating_add(unattributed_add);
                            acc.source_types.extend(sources.iter().cloned());
                        })
                        .or_insert_with(|| nanosiem_core::tuning::TuningSignalBucketRow {
                            rule_id,
                            bucket_start_ms: b_start,
                            finding_count,
                            severity_sum,
                            severity_count,
                            source_types: sources,
                            unattributed_count: unattributed_add,
                        });
                }
            }

            if slice_end >= end_ms {
                break;
            }
            cursor_start = slice_end.saturating_add(1);
        }

        Ok(merged.into_values().collect())
    }

    /// Pushed-down exact per-rule totals over `[start_ms, end_ms]` (used to resolve
    /// `< bucket_ms` straddling boundary slices with millisecond precision).
    pub async fn aggregate_tuning_signal_window_totals(
        self: &Arc<Self>,
        start_ms: i64,
        end_ms: i64,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalWindowTotals>, SearchError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            this.aggregate_tuning_signal_window_totals_sync(start_ms, end_ms)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("tuning signal window totals worker failed: {e}"))
        })?
    }

    /// Synchronous implementation of [`Self::aggregate_tuning_signal_window_totals`].
    pub fn aggregate_tuning_signal_window_totals_sync(
        &self,
        start_ms: i64,
        end_ms: i64,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalWindowTotals>, SearchError> {
        if start_ms > end_ms {
            return Ok(Vec::new());
        }

        let search = build_internal_tuning_2004_filter(start_ms, end_ms, None);
        let mut stages = vec![eval_tuning_rule_id_stage(), eval_tuning_origins_stage()];
        stages.extend(eval_tuning_severity_stages());
        stages.push(PipeStage::Stats {
            aggs: vec![
                AggSpec {
                    func: AggFunc::Count,
                    alias: "finding_count".to_string(),
                },
                AggSpec {
                    func: AggFunc::Sum("_tuning_sev".to_string()),
                    alias: "severity_sum".to_string(),
                },
                AggSpec {
                    func: AggFunc::Sum("_tuning_sev_present".to_string()),
                    alias: "severity_count".to_string(),
                },
            ],
            by: vec![
                "_tuning_rule_id".to_string(),
                "_tuning_origins".to_string(),
            ],
        });
        let plan = optimize_plan(NplPlan { search, stages });
        let Some(qres) =
            self.execute_tuning_plan_strict(start_ms, end_ms, &plan, "window-totals")?
        else {
            return Ok(Vec::new());
        };

        let mut merged: BTreeMap<Uuid, nanosiem_core::tuning::TuningSignalWindowTotals> =
            BTreeMap::new();
        for row in &qres.rows {
            let Some(rule_id) = row
                .get("_tuning_rule_id")
                .and_then(Value::as_str)
                .and_then(|s| Uuid::parse_str(s.trim()).ok())
            else {
                continue;
            };
            let finding_count = row
                .get("finding_count")
                .and_then(json_to_u64_exact)
                .unwrap_or(0);
            if finding_count == 0 {
                continue;
            }
            let severity_sum = row
                .get("severity_sum")
                .and_then(json_to_f64_finite)
                .unwrap_or(0.0);
            let severity_count = row
                .get("severity_count")
                .and_then(json_to_u64_exact)
                .unwrap_or(0);
            let (sources, is_unattributed) =
                extract_origins_from_agg_value(row.get("_tuning_origins"));
            let unattributed_add = if is_unattributed { finding_count } else { 0 };

            merged
                .entry(rule_id)
                .and_modify(|acc| {
                    acc.finding_count = acc.finding_count.saturating_add(finding_count);
                    acc.severity_sum += severity_sum;
                    acc.severity_count = acc.severity_count.saturating_add(severity_count);
                    acc.unattributed_count =
                        acc.unattributed_count.saturating_add(unattributed_add);
                    acc.source_types.extend(sources.iter().cloned());
                })
                .or_insert_with(|| nanosiem_core::tuning::TuningSignalWindowTotals {
                    rule_id,
                    finding_count,
                    severity_sum,
                    severity_count,
                    source_types: sources,
                    unattributed_count: unattributed_add,
                });
        }

        Ok(merged.into_values().collect())
    }

    /// Pushed-down exact distinct entity counts (`unique_users`, `unique_hosts`, `unique_ips`)
    /// per rule over `[start_ms, end_ms]` executed via spillable DuckDB `GROUP BY GROUPING SETS`
    /// (`dc(...)`), with zero Rust `HashSet<String>` materialization and `O(active rules)` RAM.
    ///
    /// When `rule_ids` is `Some`, dirty rule IDs are deduplicated and split into `<= 128`-rule
    /// batches so the pushed-down bloom/dict `InSet` filter is never dropped.
    pub async fn aggregate_tuning_signal_distinct_entities(
        self: &Arc<Self>,
        start_ms: i64,
        end_ms: i64,
        rule_ids: Option<Vec<Uuid>>,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalDistinctEntities>, SearchError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            this.aggregate_tuning_signal_distinct_entities_sync(
                start_ms,
                end_ms,
                rule_ids.as_deref(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("tuning signal distinct-entities worker failed: {e}"))
        })?
    }

    /// Synchronous implementation of [`Self::aggregate_tuning_signal_distinct_entities`].
    pub fn aggregate_tuning_signal_distinct_entities_sync(
        &self,
        start_ms: i64,
        end_ms: i64,
        rule_ids: Option<&[Uuid]>,
    ) -> Result<Vec<nanosiem_core::tuning::TuningSignalDistinctEntities>, SearchError> {
        if start_ms > end_ms {
            return Ok(Vec::new());
        }
        if matches!(rule_ids, Some([])) {
            return Ok(Vec::new());
        }

        let run_batch = |batch_ids: Option<&[Uuid]>| -> Result<
            Vec<nanosiem_core::tuning::TuningSignalDistinctEntities>,
            SearchError,
        > {
            let batch_strs: Option<Arc<Vec<String>>> = batch_ids
                .map(|ids| Arc::new(ids.iter().map(Uuid::to_string).collect()));

            let extra_filter = batch_strs.as_ref().map(|ids_arc| {
                // Push down stripe-level bloom/dict filter across canonical and legacy rule-id columns.
                // Never include `finding_info.uid` (per-event finding ID, not a rule ID).
                FilterExpr::Or(vec![
                    FilterExpr::InSet {
                        field: "finding_info.analytic.uid".to_string(),
                        values: Arc::clone(ids_arc),
                    },
                    FilterExpr::InSet {
                        field: "unmapped.rule_id".to_string(),
                        values: Arc::clone(ids_arc),
                    },
                    FilterExpr::InSet {
                        field: "rule_id".to_string(),
                        values: Arc::clone(ids_arc),
                    },
                ])
            });

            let search = build_internal_tuning_2004_filter(start_ms, end_ms, extra_filter);
            let mut stages = vec![eval_tuning_rule_id_stage()];
            if let Some(ref ids_arc) = batch_strs {
                stages.push(PipeStage::Where(FilterExpr::InSet {
                    field: "_tuning_rule_id".to_string(),
                    values: Arc::clone(ids_arc),
                }));
            }
            stages.extend(eval_tuning_entity_stages());
            stages.push(PipeStage::Stats {
                aggs: vec![
                    AggSpec {
                        func: AggFunc::DistinctCount("_tuning_user".to_string()),
                        alias: "unique_users".to_string(),
                    },
                    AggSpec {
                        func: AggFunc::DistinctCount("_tuning_host".to_string()),
                        alias: "unique_hosts".to_string(),
                    },
                    AggSpec {
                        func: AggFunc::DistinctCount("_tuning_ip".to_string()),
                        alias: "unique_ips".to_string(),
                    },
                ],
                by: vec!["_tuning_rule_id".to_string()],
            });

            let plan = optimize_plan(NplPlan { search, stages });
            let Some(qres) =
                self.execute_tuning_plan_strict(start_ms, end_ms, &plan, "distinct-entities")?
            else {
                return Ok(Vec::new());
            };

            let mut batch_out = Vec::with_capacity(qres.rows.len());
            for row in &qres.rows {
                let Some(rule_id) = row
                    .get("_tuning_rule_id")
                    .and_then(Value::as_str)
                    .and_then(|s| Uuid::parse_str(s.trim()).ok())
                else {
                    continue;
                };
                batch_out.push(nanosiem_core::tuning::TuningSignalDistinctEntities {
                    rule_id,
                    unique_users: row
                        .get("unique_users")
                        .and_then(json_to_u64_exact)
                        .unwrap_or(0),
                    unique_hosts: row
                        .get("unique_hosts")
                        .and_then(json_to_u64_exact)
                        .unwrap_or(0),
                    unique_ips: row
                        .get("unique_ips")
                        .and_then(json_to_u64_exact)
                        .unwrap_or(0),
                });
            }
            Ok(batch_out)
        };

        let Some(ids) = rule_ids else {
            return run_batch(None);
        };

        let mut unique_ids: Vec<Uuid> = ids.to_vec();
        unique_ids.sort_unstable();
        unique_ids.dedup();

        let mut out = Vec::with_capacity(unique_ids.len());
        for chunk in unique_ids.chunks(TUNING_ENTITY_BATCH_SIZE) {
            out.extend(run_batch(Some(chunk))?);
        }
        Ok(out)
    }
}

fn resolve_tuning_rollup_checkpoint_path_from<F>(
    env_lookup: F,
    scratch_dir: &std::path::Path,
    tenant_filter: Option<&str>,
) -> std::path::PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    let lookup_non_empty = |key: &str| {
        env_lookup(key)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };
    let base_dir = lookup_non_empty("NANOSIEM_DATA_DIR")
        .or_else(|| lookup_non_empty("NANO_OCSF_SCRATCH_DIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| scratch_dir.to_path_buf());
    let file_name = match tenant_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tid) => {
            let safe: String = tid
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            format!("tuning_rollup_checkpoint_{safe}.zbin")
        }
        None => TUNING_ROLLUP_CHECKPOINT_FILENAME.to_string(),
    };
    base_dir.join(file_name)
}

/// Pre-filter cold Parquet segment references before download/pinning so external vendor
/// `class_uid = 2004` Parquet objects (EDR/CSPM/DLP) are never downloaded into `NvmeLruCache`
/// during 7-day tuning distinct-entity refreshes or 6h reconciles.
fn matching_internal_tuning_cold_segments(
    cold_segments: &[nano_spool::storage::ColdSegmentRef],
    start_ms: i64,
    end_ms: i64,
    rbac: &RbacScope,
    source_hints: &[String],
) -> Vec<nano_spool::storage::ColdSegmentRef> {
    if cold_segments.is_empty() {
        return Vec::new();
    }
    let (surviving, _) = nano_spool::query::prune_cold_segments(
        cold_segments,
        Some(2004),
        (Some(start_ms), Some(end_ms)),
        rbac,
    );
    surviving
        .into_iter()
        .filter(|cref| {
            nano_spool::query::source_type_hint_matches_names(
                Some(source_hints),
                &cref.source_type_names,
            )
        })
        .cloned()
        .collect()
}

fn build_internal_tuning_2004_filter(
    start_ms: i64,
    end_ms: i64,
    extra_filter: Option<FilterExpr>,
) -> FilterExpr {
    let class_filter = FilterExpr::Compare {
        field: "class_uid".to_string(),
        op: CmpOp::Eq,
        value: "2004".to_string(),
    };
    let source_filter = FilterExpr::InSet {
        field: "source_type".to_string(),
        values: Arc::new(
            INTERNAL_TUNING_SIGNAL_SOURCE_TYPES
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        ),
    };
    let mut parts = vec![class_filter, source_filter];
    if let Some(extra) = extra_filter {
        parts.push(extra);
    }
    with_time_bounds(FilterExpr::And(parts), Some(start_ms), Some(end_ms))
}

fn eval_tuning_rule_id_stage() -> PipeStage {
    let trim_field = |name: &str| EvalExpr::FuncCall {
        name: "trim".to_string(),
        args: vec![EvalExpr::Field(name.to_string())],
    };
    // Intentionally excludes `finding_info.uid` (which is a per-event finding UUID on
    // external/canonical findings, never a detection rule ID).
    PipeStage::Eval {
        target: "_tuning_rule_id".to_string(),
        expr: EvalExpr::FuncCall {
            name: "coalesce".to_string(),
            args: vec![
                trim_field("finding_info.analytic.uid"),
                trim_field("unmapped.rule_id"),
                trim_field("rule_id"),
            ],
        },
    }
}

fn eval_tuning_origins_stage() -> PipeStage {
    PipeStage::Eval {
        target: "_tuning_origins".to_string(),
        expr: EvalExpr::FuncCall {
            name: "coalesce".to_string(),
            args: vec![
                EvalExpr::Field("finding_info.data_sources".to_string()),
                EvalExpr::Field("unmapped.origin_source_types".to_string()),
                EvalExpr::Field("unmapped.origin_source_types_csv".to_string()),
            ],
        },
    }
}

fn eval_tuning_severity_stages() -> Vec<PipeStage> {
    let sev_lc = EvalExpr::FuncCall {
        name: "lower".to_string(),
        args: vec![EvalExpr::FuncCall {
            name: "trim".to_string(),
            args: vec![EvalExpr::Field("severity".to_string())],
        }],
    };
    let sev_eq = |lit: &str| EvalExpr::Binary {
        op: BinOp::Eq,
        left: Box::new(sev_lc.clone()),
        right: Box::new(EvalExpr::StrLit(lit.to_string())),
    };
    let sev_id_num = EvalExpr::FuncCall {
        name: "tonumber".to_string(),
        args: vec![EvalExpr::Field("severity_id".to_string())],
    };
    let sev_id_valid = EvalExpr::Binary {
        op: BinOp::And,
        left: Box::new(EvalExpr::Binary {
            op: BinOp::Gte,
            left: Box::new(sev_id_num.clone()),
            right: Box::new(EvalExpr::NumLit(1.0)),
        }),
        right: Box::new(EvalExpr::Binary {
            op: BinOp::Lte,
            left: Box::new(sev_id_num.clone()),
            right: Box::new(EvalExpr::NumLit(5.0)),
        }),
    };
    let sev_score_expr = EvalExpr::FuncCall {
        name: "case".to_string(),
        args: vec![
            sev_eq("critical"),
            EvalExpr::NumLit(5.0),
            sev_eq("high"),
            EvalExpr::NumLit(4.0),
            sev_eq("medium"),
            EvalExpr::NumLit(3.0),
            sev_eq("low"),
            EvalExpr::NumLit(2.0),
            EvalExpr::Binary {
                op: BinOp::Or,
                left: Box::new(sev_eq("informational")),
                right: Box::new(sev_eq("info")),
            },
            EvalExpr::NumLit(1.0),
            sev_id_valid,
            sev_id_num,
            EvalExpr::NumLit(0.0),
        ],
    };
    let sev_present_expr = EvalExpr::FuncCall {
        name: "if".to_string(),
        args: vec![
            EvalExpr::Binary {
                op: BinOp::Gt,
                left: Box::new(EvalExpr::Field("_tuning_sev".to_string())),
                right: Box::new(EvalExpr::NumLit(0.0)),
            },
            EvalExpr::NumLit(1.0),
            EvalExpr::NumLit(0.0),
        ],
    };
    vec![
        PipeStage::Eval {
            target: "_tuning_sev".to_string(),
            expr: sev_score_expr,
        },
        PipeStage::Eval {
            target: "_tuning_sev_present".to_string(),
            expr: sev_present_expr,
        },
    ]
}

fn eval_tuning_entity_stages() -> Vec<PipeStage> {
    let trim_field = |name: &str| EvalExpr::FuncCall {
        name: "trim".to_string(),
        args: vec![EvalExpr::Field(name.to_string())],
    };
    vec![
        PipeStage::Eval {
            target: "_tuning_user".to_string(),
            expr: EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: vec![
                    trim_field("actor.user.name"),
                    trim_field("user.name"),
                    trim_field("resources.user.name"),
                ],
            },
        },
        PipeStage::Eval {
            target: "_tuning_host".to_string(),
            expr: EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: vec![
                    trim_field("device.hostname"),
                    trim_field("src_endpoint.hostname"),
                    trim_field("resources.hostname"),
                ],
            },
        },
        PipeStage::Eval {
            target: "_tuning_ip".to_string(),
            expr: EvalExpr::FuncCall {
                name: "coalesce".to_string(),
                args: vec![trim_field("src_endpoint.ip"), trim_field("resources.ip")],
            },
        },
    ]
}

fn extract_origins_from_agg_value(val: Option<&Value>) -> (BTreeSet<String>, bool) {
    match val {
        None | Some(Value::Null) => (BTreeSet::new(), true),
        Some(Value::String(s)) => nanosiem_core::tuning::parse_origin_source_list(s),
        Some(Value::Array(arr)) => match serde_json::to_string(arr) {
            Ok(encoded) => nanosiem_core::tuning::parse_origin_source_list(&encoded),
            Err(_) => (BTreeSet::new(), true),
        },
        _ => (BTreeSet::new(), true),
    }
}

fn json_to_u64_exact(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok()))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f.round() as u64)
            }),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn json_to_f64_finite(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// OCSF 1.10.0 classes carrying cloud control-plane, IAM, authentication, and web-resource events.
const OCSF_CLOUD_CLASSES: &[u32] = &[6003, 3001, 3002, 3003, 3004, 3005, 3006, 6001, 6002];
const MAX_CLOUD_VIEW_HOURS: i64 = 168;

/// Mythos f040: the Detection Finding gate for investigation views. Non-finding rows pass; a
/// `class_uid = 2004` row needs `detections:view` AND fail-closed origin provenance under the
/// caller's source scope (identical to `finding_origin_visible_row` on the search path).
fn investigation_row_visible(row: &BTreeMap<String, Value>, scope: &ScopeSet) -> bool {
    let cls = row.get("class_uid").and_then(json_to_i64).unwrap_or(0);
    if cls != 2004 {
        return true;
    }
    !scope.signals_denied() && finding_origin_visible_row(row, scope)
}

fn is_cloud_row_ocsf(row: &BTreeMap<String, Value>) -> bool {
    let cls = row.get("class_uid").and_then(json_to_i64).unwrap_or(0) as u32;
    if cls == 6003 || cls == 6001 || cls == 6002 {
        return true;
    }
    if row_non_empty_str(
        row,
        &[
            "cloud.provider",
            "cloud.account.uid",
            "cloud.account.name",
            "cloud.region",
            "api.service.name",
        ],
    )
    .is_some()
    {
        return true;
    }
    if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
        let lc = st.to_ascii_lowercase();
        if lc.contains("cloud")
            || lc.contains("aws")
            || lc.contains("gcp")
            || lc.contains("azure")
            || lc.contains("entra")
            || lc.contains("okta")
            || lc.contains("iam")
        {
            return true;
        }
    }
    false
}

fn cloud_row_provider(row: &BTreeMap<String, Value>) -> String {
    if let Some(p) = row_non_empty_str(row, &["cloud.provider"]) {
        return p.to_ascii_lowercase();
    }
    if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
        let lc = st.to_ascii_lowercase();
        if lc.contains("aws") || lc.contains("cloudtrail") {
            return "aws".to_string();
        }
        if lc.contains("gcp") || lc.contains("google") {
            return "gcp".to_string();
        }
        if lc.contains("azure") || lc.contains("entra") || lc.contains("o365") {
            return "azure".to_string();
        }
        if lc.contains("okta") {
            return "okta".to_string();
        }
    }
    String::new()
}

fn cloud_row_service(row: &BTreeMap<String, Value>) -> String {
    row_non_empty_str(
        row,
        &["api.service.name", "metadata.product.name", "source_type", "_source_type"],
    )
    .unwrap_or("")
    .to_string()
}

fn cloud_row_region(row: &BTreeMap<String, Value>) -> String {
    row_non_empty_str(row, &["cloud.region"])
        .unwrap_or("")
        .to_string()
}

fn cloud_row_account(row: &BTreeMap<String, Value>) -> String {
    row_non_empty_str(row, &["cloud.account.uid", "cloud.account.name"])
        .unwrap_or("")
        .to_string()
}

fn cloud_row_user(row: &BTreeMap<String, Value>) -> String {
    row_non_empty_str(
        row,
        &[
            "actor.user.name",
            "user.name",
            "actor.user.email_addr",
            "user.email_addr",
            "actor.user.uid",
            "user.uid",
        ],
    )
    .unwrap_or("")
    .to_string()
}

fn cloud_row_operation(row: &BTreeMap<String, Value>) -> String {
    row_non_empty_str(row, &["api.operation", "activity_name", "message"])
        .unwrap_or("")
        .to_string()
}

fn cloud_row_change_type(row: &BTreeMap<String, Value>) -> &'static str {
    let act_id = row.get("activity_id").and_then(json_to_i64).unwrap_or(0);
    let op_lc = cloud_row_operation(row).to_ascii_lowercase();
    if op_lc.contains("policy")
        || op_lc.contains("role")
        || op_lc.contains("grant")
        || op_lc.contains("permission")
        || op_lc.contains("attach")
        || op_lc.contains("setiampolicy")
    {
        return "permission_change";
    }
    match act_id {
        1 => "create",
        2 => "read",
        3 => "update",
        4 => "delete",
        _ => {
            if op_lc.starts_with("delete") || op_lc.starts_with("remove") || op_lc.starts_with("terminate") {
                "delete"
            } else if op_lc.starts_with("create") || op_lc.starts_with("put") || op_lc.starts_with("add") {
                "create"
            } else if op_lc.starts_with("update") || op_lc.starts_with("modify") {
                "update"
            } else if op_lc.starts_with("get") || op_lc.starts_with("list") || op_lc.starts_with("describe") {
                "read"
            } else {
                ""
            }
        }
    }
}

fn cloud_row_is_failed(row: &BTreeMap<String, Value>) -> bool {
    let status_id = row.get("status_id").and_then(json_to_i64).unwrap_or(0);
    if status_id == 2 {
        return true;
    }
    let http_code = row
        .get("http_response.code")
        .or_else(|| row.get("api.response.code"))
        .and_then(json_to_i64)
        .unwrap_or(0);
    if http_code >= 400 {
        return true;
    }
    if let Some(st) = row_non_empty_str(row, &["status", "api.response.error", "status_code"]) {
        let lc = st.to_ascii_lowercase();
        if lc.contains("fail")
            || lc.contains("error")
            || lc.contains("denied")
            || lc.contains("unauthorized")
            || lc.contains("forbidden")
        {
            return true;
        }
    }
    false
}

fn cloud_row_is_denied(row: &BTreeMap<String, Value>) -> bool {
    let http_code = row
        .get("http_response.code")
        .or_else(|| row.get("api.response.code"))
        .and_then(json_to_i64)
        .unwrap_or(0);
    if http_code == 401 || http_code == 403 {
        return true;
    }
    for col in ["status", "status_code", "status_detail", "api.response.error", "api.response.message"] {
        if let Some(v) = row_non_empty_str(row, &[col]) {
            let lc = v.to_ascii_lowercase();
            if lc.contains("denied")
                || lc.contains("unauthorized")
                || lc.contains("forbidden")
                || lc.contains("accessdenied")
            {
                return true;
            }
        }
    }
    false
}

fn cloud_row_error_code(row: &BTreeMap<String, Value>) -> Option<String> {
    row_non_empty_str(row, &["api.response.error", "status_code", "status_detail"])
        .map(str::to_string)
        .or_else(|| {
            let code = row
                .get("http_response.code")
                .or_else(|| row.get("api.response.code"))
                .and_then(json_to_i64)
                .unwrap_or(0);
            (code >= 400).then(|| format!("HTTP_{code}"))
        })
        .or_else(|| cloud_row_is_failed(row).then(|| "FAILURE".to_string()))
}

fn cloud_row_resource_fields(row: &BTreeMap<String, Value>) -> (String, String, String) {
    let rid = row_non_empty_str(row, &["resources.uid", "resource.uid", "dst_endpoint.uid"])
        .unwrap_or("")
        .to_string();
    let rname = row_non_empty_str(row, &["resources.name", "resource.name"])
        .unwrap_or(&rid)
        .to_string();
    let rtype = row_non_empty_str(row, &["resources.type", "resource.type"])
        .unwrap_or("")
        .to_string();
    (rid, rname, rtype)
}

fn cloud_row_to_ui_event(row: &BTreeMap<String, Value>) -> Value {
    let mut ev = format_ocsf_row_for_ui(row, true);
    ensure_uuid_id(row, &mut ev);
    let provider = cloud_row_provider(row);
    let service = cloud_row_service(row);
    let region = cloud_row_region(row);
    let account = cloud_row_account(row);
    let user = cloud_row_user(row);
    let src_ip = row_non_empty_str(row, &["src_endpoint.ip"])
        .unwrap_or("")
        .to_string();
    let operation = cloud_row_operation(row);
    let change_type = cloud_row_change_type(row);
    let (res_id, res_name, res_type) = cloud_row_resource_fields(row);
    let mfa_used = row.get("actor.session.is_mfa").and_then(Value::as_bool);
    let status_code = row
        .get("http_response.code")
        .or_else(|| row.get("api.response.code"))
        .and_then(json_to_i64);

    if let Some(obj) = ev.as_object_mut() {
        obj.insert("cloud_provider".to_string(), Value::String(provider));
        obj.insert("cloud_service".to_string(), Value::String(service));
        obj.insert("cloud_region".to_string(), Value::String(region));
        obj.insert("cloud_account_id".to_string(), Value::String(account));
        obj.insert("user".to_string(), Value::String(user));
        obj.insert("src_ip".to_string(), Value::String(src_ip));
        obj.insert("action".to_string(), Value::String(operation.clone()));
        obj.insert("event_type".to_string(), Value::String(operation));
        obj.insert("change_type".to_string(), Value::String(change_type.to_string()));
        if !res_id.is_empty() {
            obj.insert("resource_id".to_string(), Value::String(res_id));
        }
        if !res_name.is_empty() {
            obj.insert("resource_name".to_string(), Value::String(res_name));
        }
        if !res_type.is_empty() {
            obj.insert("resource_type".to_string(), Value::String(res_type));
        }
        if let Some(mfa) = mfa_used {
            obj.insert("mfa_used".to_string(), Value::Bool(mfa));
        }
        if let Some(code) = status_code {
            obj.insert("http_status_code".to_string(), serde_json::json!(code));
        }
        if let Some(ec) = cloud_row_error_code(row) {
            obj.insert("error_code".to_string(), Value::String(ec));
        }
    }
    ev
}

fn format_window_label(range: &TimeRangeInput) -> String {
    let secs = (range.end - range.start).num_seconds().max(0);
    if secs < 3_600 {
        format!("{}m", (secs / 60).max(1))
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

fn cloud_risk_band(score: u32) -> &'static str {
    if score >= 75 {
        "critical"
    } else if score >= 50 {
        "high"
    } else if score >= 25 {
        "medium"
    } else {
        "low"
    }
}

fn cloud_filters_active(f: &CloudEventFilters) -> bool {
    f.cloud_providers.as_ref().is_some_and(|v| !v.is_empty())
        || f.cloud_services.as_ref().is_some_and(|v| !v.is_empty())
        || f.cloud_regions.as_ref().is_some_and(|v| !v.is_empty())
        || f.cloud_account_ids.as_ref().is_some_and(|v| !v.is_empty())
        || f.resource_types.as_ref().is_some_and(|v| !v.is_empty())
        || f.change_types.as_ref().is_some_and(|v| !v.is_empty())
        || f.search_text
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

fn row_matches_cloud_filters(row: &BTreeMap<String, Value>, f: &CloudEventFilters) -> bool {
    let in_list = |list: &Option<Vec<String>>, actual: &str| -> bool {
        let Some(allowed) = list else { return true };
        if allowed.is_empty() {
            return true;
        }
        allowed.iter().any(|a| a.eq_ignore_ascii_case(actual))
    };
    if !in_list(&f.cloud_providers, &cloud_row_provider(row)) {
        return false;
    }
    if !in_list(&f.cloud_services, &cloud_row_service(row)) {
        return false;
    }
    if !in_list(&f.cloud_regions, &cloud_row_region(row)) {
        return false;
    }
    if !in_list(&f.cloud_account_ids, &cloud_row_account(row)) {
        return false;
    }
    let (res_id, res_name, res_type) = cloud_row_resource_fields(row);
    if !in_list(&f.resource_types, &res_type) {
        return false;
    }
    if !in_list(&f.change_types, cloud_row_change_type(row)) {
        return false;
    }
    if let Some(needle) = f.search_text.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let nl = needle.to_ascii_lowercase();
        let haystacks = [
            cloud_row_operation(row),
            cloud_row_user(row),
            row_non_empty_str(row, &["src_endpoint.ip"]).unwrap_or("").to_string(),
            res_id,
            res_name,
            row_non_empty_str(row, &["message"]).unwrap_or("").to_string(),
            row_non_empty_str(row, &["http_request.user_agent"]).unwrap_or("").to_string(),
        ];
        if !haystacks.iter().any(|h| h.to_ascii_lowercase().contains(&nl)) {
            return false;
        }
    }
    true
}

fn infer_ioc_type(indicator: &str) -> &'static str {
    let v = indicator.trim();
    if v.parse::<std::net::IpAddr>().is_ok() {
        return "ip";
    }
    let lc = v.to_ascii_lowercase();
    if lc.starts_with("http://") || lc.starts_with("https://") {
        return "url";
    }
    if matches!(v.len(), 32 | 40 | 64) && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        return "hash";
    }
    if v.contains('@') {
        return "user";
    }
    if v.contains('.') && !v.contains(' ') {
        return "domain";
    }
    "other"
}

fn extract_indicators_from_lookup_rows(rows: &[Value]) -> Vec<String> {
    const CANDIDATE_COLS: &[&str] = &[
        "ioc",
        "indicator",
        "value",
        "observable",
        "ip",
        "src_ip",
        "dest_ip",
        "domain",
        "hostname",
        "hash",
        "sha256",
        "md5",
        "sha1",
        "url",
    ];
    let mut out = BTreeSet::new();
    for row in rows {
        let Some(obj) = row.as_object() else { continue };
        let mut found = None;
        for &col in CANDIDATE_COLS {
            if let Some(s) = obj
                .get(col)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                found = Some(s.to_string());
                break;
            }
        }
        if found.is_none() {
            found = obj
                .values()
                .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string));
        }
        if let Some(ind) = found {
            out.insert(ind);
        }
    }
    out.into_iter().collect()
}

impl NanoOcsfBackend {
    /// Scan OCSF cloud events (`6003`, `3001`, `3002`, `3003`, `3004`, `3005`, `3006`, `6001`,
    /// `6002`) under strict `(ScopeSet, tenant_id)` RBAC.
    #[allow(clippy::too_many_arguments)]
    fn scan_cloud_rows_for_tenant_sync(
        &self,
        query_opt: Option<&str>,
        time_range: &TimeRangeInput,
        provider: Option<&str>,
        account: Option<&str>,
        principal: Option<&str>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        cap: usize,
    ) -> Result<(Vec<BTreeMap<String, Value>>, bool), SearchError> {
        self.scan_cloud_rows_for_tenant_sync_with_cancel(
            query_opt, time_range, provider, account, principal, scope, tenant_id, cap, None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_cloud_rows_for_tenant_sync_with_cancel(
        &self,
        query_opt: Option<&str>,
        time_range: &TimeRangeInput,
        provider: Option<&str>,
        account: Option<&str>,
        principal: Option<&str>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        cap: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
        vm_ctx: Option<&ViewMemoryBlockingCtx>,
    ) -> Result<(Vec<BTreeMap<String, Value>>, bool), SearchError> {
        if cancel.is_some_and(|c| c.is_cancelled()) {
            return Err(SearchError::Cancelled);
        }
        let snap = self.current_snapshot();
        let now_ms = Utc::now().timestamp_millis();
        let mut rbac = self.rbac_for_scope_and_tenant(scope, &snap, tenant_id);

        let clamped_end = time_range.end;
        let max_span = Duration::hours(MAX_CLOUD_VIEW_HOURS);
        let clamped_start = if clamped_end - time_range.start > max_span {
            clamped_end - max_span
        } else {
            time_range.start
        };
        let clamped_tr = TimeRangeInput::new(clamped_start, clamped_end);
        let (start_ms, end_ms) = resolve_time_range_ms(Some(&clamped_tr), now_ms)
            .map_err(SearchError::BadRequest)?;

        let mut filters: Vec<FilterExpr> = Vec::new();
        let mut class_hint: Option<u32> = None;

        if let Some(q) = query_opt.map(str::trim).filter(|s| !s.is_empty() && *s != "*") {
            let compiled = compile_core_query(q, Some(&clamped_tr), now_ms)
                .map_err(SearchError::ParseError)?;
            if !matches!(compiled.plan.scan_filter, FilterExpr::True) {
                filters.push(compiled.plan.scan_filter);
            }
            class_hint = compiled.plan.class_uid_hint;
        }
        if let Some(acct) = account.map(str::trim).filter(|s| !s.is_empty()) {
            filters.push(FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "cloud.account.uid".to_string(),
                    op: CmpOp::Eq,
                    value: acct.to_string(),
                },
                FilterExpr::Compare {
                    field: "cloud.account.name".to_string(),
                    op: CmpOp::Eq,
                    value: acct.to_string(),
                },
            ]));
        }
        if let Some(p) = principal.map(str::trim).filter(|s| !s.is_empty()) {
            filters.push(FilterExpr::Or(vec![
                FilterExpr::Compare {
                    field: "actor.user.name".to_string(),
                    op: CmpOp::Eq,
                    value: p.to_string(),
                },
                FilterExpr::Compare {
                    field: "user.name".to_string(),
                    op: CmpOp::Eq,
                    value: p.to_string(),
                },
                FilterExpr::Compare {
                    field: "actor.user.uid".to_string(),
                    op: CmpOp::Eq,
                    value: p.to_string(),
                },
                FilterExpr::Compare {
                    field: "actor.user.email_addr".to_string(),
                    op: CmpOp::Eq,
                    value: p.to_string(),
                },
            ]));
        }

        let scan_filter = match filters.len() {
            0 => FilterExpr::True,
            1 => filters.pop().unwrap(),
            _ => FilterExpr::And(filters),
        };
        let scan_filter = with_time_bounds(scan_filter, start_ms, end_ms);

        // Select segments belonging to cloud OCSF classes (or explicit class_hint).
        let all_segs = self
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                class_hint,
                None,
                start_ms,
                end_ms,
                cancel,
            )?
            .segments;
        // Mythos f040: a caller-supplied query can steer this scan at Detection Finding
        // (`class_uid = 2004`) segments; apply the SAME zero-rewrite fail-closed origin-provenance
        // mask filter the signals/search paths use (and the `detections:view` gate) before reading.
        let all_segs =
            filter_2004_segments_with_masks(&all_segs, &mut rbac, scope, true, cancel, true)?;
        let active_segs: Vec<Arc<SegmentReader>> = if class_hint.is_some() {
            all_segs
        } else {
            all_segs
                .into_iter()
                .filter(|seg| OCSF_CLOUD_CLASSES.contains(&seg.meta().class_uid))
                .collect()
        };
        let has_cold =
            self.has_overlapping_cold_for_window(&snap, class_hint, start_ms, end_ms, &rbac);

        if active_segs.is_empty() && !has_cold {
            return Ok((Vec::new(), false));
        }

        let mut plan = optimize_plan(NplPlan {
            search: scan_filter,
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(cap + 1),
            ],
        });
        // Mythos f040: the provenance columns the row-level 2004 check reads.
        if plan.select_all_fields {
            for col in [
                "class_uid",
                "source_type",
                "evidences",
                "finding_info.data_sources",
                "unmapped.origin_source_types",
                "unmapped.origin_source_types_csv",
                "unmapped_tail",
            ] {
                plan.required_columns.insert(col.to_string());
                plan.pre_join_columns.insert(col.to_string());
            }
        }
        let qres = self.execute_plan_hot_and_cold_for_scope_with_cancel(
            &plan,
            &active_segs,
            &snap,
            &rbac,
            scope,
            cancel,
        )?;
        if let Some(ctx) = vm_ctx {
            ctx.charge_rows(&qres.rows)?;
        }
        let truncated = qres.rows.len() > cap;
        let provider_norm = provider
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        let mut rows: Vec<BTreeMap<String, Value>> = Vec::with_capacity(qres.rows.len().min(cap));
        for row in qres.rows.into_iter().take(cap) {
            // Mythos f040: row-level origin provenance (cold segments, mixed segments).
            if !investigation_row_visible(&row, scope) {
                continue;
            }
            if class_hint.is_none() && !is_cloud_row_ocsf(&row) {
                continue;
            }
            if let Some(ref want_prov) = provider_norm {
                if cloud_row_provider(&row) != *want_prov {
                    continue;
                }
            }
            rows.push(row);
        }
        Ok((rows, truncated))
    }

    /// Build `CloudOverview` for `POST /api/search/cloud-overview` over OCSF cloud classes
    /// (`6003`/`3001`/`3002`/`3003`/`3004`/`3005`/`3006`/`6001`/`6002`) with fail-closed
    /// `(ScopeSet, tenant_id)` RBAC.
    pub async fn cloud_overview_section_for_tenant(
        self: &Arc<Self>,
        section: Option<&str>,
        provider: Option<&str>,
        account: Option<&str>,
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<CloudOverview, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let section = section.map(str::to_string);
        let provider = provider.map(str::to_string);
        let account = account.map(str::to_string);
        let tr = time_range.clone();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("cloud_overview", move |this, cancel, vm_ctx| {
            const OVERVIEW_SCAN_CAP: usize = 25_000;
            let (rows, _) = this.scan_cloud_rows_for_tenant_sync_with_cancel(
                None,
                &tr,
                provider.as_deref(),
                account.as_deref(),
                None,
                &scope,
                tenant_owned.as_deref(),
                OVERVIEW_SCAN_CAP,
                Some(cancel.as_ref()),
                vm_ctx.as_ref(),
            )?;

            let start_ms = tr.start.timestamp_millis();
            let end_ms = tr.end.timestamp_millis();
            let span_ms = (end_ms - start_ms).max(1);
            let bucket_count: u32 = 48;
            let trend_buckets: usize = 12;

            let mut provider_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut region_set: BTreeSet<String> = BTreeSet::new();
            let mut principal_set: BTreeSet<String> = BTreeSet::new();
            // account -> (provider, events, fails, denied, principals, regions, principal_counts)
            #[allow(clippy::type_complexity)]
            let mut acct_stats: BTreeMap<
                String,
                (String, u64, u64, u64, BTreeSet<String>, BTreeSet<String>, HashMap<String, u64>),
            > = BTreeMap::new();
            // principal -> (account, events, fails, denied, perms, deletes, no_mfa, regions, last_ms, sparkline)
            #[allow(clippy::type_complexity)]
            let mut princ_stats: BTreeMap<
                String,
                (String, u64, u64, u64, u64, u64, u64, BTreeSet<String>, i64, Vec<u64>),
            > = BTreeMap::new();
            // service -> (events, errors, top_error_counts, trend)
            let mut svc_stats: BTreeMap<String, (u64, u64, HashMap<String, u64>, Vec<u64>)> =
                BTreeMap::new();
            let mut timeline_counts: BTreeMap<(u32, String), u64> = BTreeMap::new();
            let mut changes: Vec<CloudOverviewChange> = Vec::new();
            let mut events_failed: u64 = 0;
            let mut events_denied: u64 = 0;

            for row in &rows {
                let ts_ms = row.get("event_time_ms").and_then(json_to_i64).unwrap_or(start_ms);
                let prov = cloud_row_provider(row);
                let svc = cloud_row_service(row);
                let reg = cloud_row_region(row);
                let acct = cloud_row_account(row);
                let user = cloud_row_user(row);
                let op = cloud_row_operation(row);
                let ctype = cloud_row_change_type(row);
                let failed = cloud_row_is_failed(row);
                let denied = cloud_row_is_denied(row);
                let mfa = row.get("actor.session.is_mfa").and_then(Value::as_bool);
                let (res_id, res_name, _) = cloud_row_resource_fields(row);

                if failed {
                    events_failed += 1;
                }
                if denied {
                    events_denied += 1;
                }
                if !prov.is_empty() {
                    *provider_counts.entry(prov.clone()).or_insert(0) += 1;
                }
                if !reg.is_empty() {
                    region_set.insert(reg.clone());
                }
                if !user.is_empty() {
                    principal_set.insert(user.clone());
                }

                let rel = (ts_ms - start_ms).clamp(0, span_ms - 1);
                let tl_bucket = ((rel as u128 * bucket_count as u128) / span_ms as u128)
                    .min((bucket_count - 1) as u128) as u32;
                let trend_idx = ((rel as u128 * trend_buckets as u128) / span_ms as u128)
                    .min((trend_buckets - 1) as u128) as usize;

                let acct_key = if acct.is_empty() {
                    "default".to_string()
                } else {
                    acct.clone()
                };
                *timeline_counts.entry((tl_bucket, acct_key.clone())).or_insert(0) += 1;

                let a = acct_stats.entry(acct_key.clone()).or_insert_with(|| {
                    (
                        if prov.is_empty() { "cloud".to_string() } else { prov.clone() },
                        0,
                        0,
                        0,
                        BTreeSet::new(),
                        BTreeSet::new(),
                        HashMap::new(),
                    )
                });
                a.1 += 1;
                if failed {
                    a.2 += 1;
                }
                if denied {
                    a.3 += 1;
                }
                if !user.is_empty() {
                    a.4.insert(user.clone());
                    *a.6.entry(user.clone()).or_insert(0) += 1;
                }
                if !reg.is_empty() {
                    a.5.insert(reg.clone());
                }

                if !user.is_empty() {
                    let p = princ_stats.entry(user.clone()).or_insert_with(|| {
                        (
                            acct_key.clone(),
                            0,
                            0,
                            0,
                            0,
                            0,
                            0,
                            BTreeSet::new(),
                            ts_ms,
                            vec![0u64; trend_buckets],
                        )
                    });
                    p.1 += 1;
                    if failed {
                        p.2 += 1;
                    }
                    if denied {
                        p.3 += 1;
                    }
                    if ctype == "permission_change" {
                        p.4 += 1;
                    }
                    if ctype == "delete" {
                        p.5 += 1;
                    }
                    if mfa == Some(false) {
                        p.6 += 1;
                    }
                    if !reg.is_empty() {
                        p.7.insert(reg.clone());
                    }
                    p.8 = p.8.max(ts_ms);
                    p.9[trend_idx] += 1;
                }

                let svc_key = if svc.is_empty() { "unknown".to_string() } else { svc.clone() };
                let s = svc_stats
                    .entry(svc_key)
                    .or_insert_with(|| (0, 0, HashMap::new(), vec![0u64; trend_buckets]));
                s.0 += 1;
                if failed {
                    s.1 += 1;
                    if let Some(ec) = cloud_row_error_code(row) {
                        *s.2.entry(ec).or_insert(0) += 1;
                    }
                }
                s.3[trend_idx] += 1;

                if matches!(ctype, "permission_change" | "delete" | "create") && changes.len() < 50 {
                    let sev = if ctype == "permission_change" || denied {
                        "high"
                    } else if ctype == "delete" {
                        "medium"
                    } else {
                        "low"
                    };
                    changes.push(CloudOverviewChange {
                        at: format_epoch_ms_rfc3339(ts_ms),
                        kind: ctype.to_string(),
                        severity: sev.to_string(),
                        account: acct_key,
                        actor: user,
                        action: op,
                        target: if !res_name.is_empty() { res_name } else { res_id },
                        detail: row_non_empty_str(row, &["message"]).map(str::to_string),
                    });
                }
            }

            // Pull cloud-related detection findings (`class_uid = 2004`) if caller holds `detections:view`.
            let mut anomalies: Vec<CloudOverviewAnomaly> = Vec::new();
            let mut open_alerts = CloudOverviewOpenAlerts::default();
            if !scope.signals_denied() {
                if cancel.is_cancelled() {
                    return Err(SearchError::Cancelled);
                }
                let snap = this.current_snapshot();
                let mut rbac =
                    this.rbac_for_scope_and_tenant(&scope, &snap, tenant_owned.as_deref());
                let raw_2004 = this
                    .resolve_segments_for_query_with_hints_and_cancel(
                        &snap,
                        &rbac,
                        Some(2004),
                        None,
                        Some(start_ms),
                        Some(end_ms),
                        Some(cancel.as_ref()),
                    )?
                    .segments;
                let active_2004 = filter_2004_segments_with_masks(
                    &raw_2004,
                    &mut rbac,
                    &scope,
                    true,
                    Some(cancel.as_ref()),
                    true,
                )?;
                if !active_2004.is_empty() {
                    let plan_2004 = optimize_plan(NplPlan {
                        search: with_time_bounds(
                            FilterExpr::Compare {
                                field: "class_uid".to_string(),
                                op: CmpOp::Eq,
                                value: "2004".to_string(),
                            },
                            Some(start_ms),
                            Some(end_ms),
                        ),
                        stages: vec![
                            PipeStage::Sort(vec![SortKey {
                                field: "event_time_ms".to_string(),
                                descending: true,
                            }]),
                            PipeStage::Head(100),
                        ],
                    });
                    match this.execute_plan_hot_and_cold_for_scope_with_cancel(
                        &plan_2004,
                        &active_2004,
                        &snap,
                        &rbac,
                        &scope,
                        Some(cancel.as_ref()),
                    ) {
                        Ok(q2004) => {
                            if let Some(ref ctx) = vm_ctx {
                                ctx.charge_rows(&q2004.rows)?;
                            }
                            for frow in q2004.rows {
                                if !finding_origin_visible_row(&frow, &scope) {
                                    continue;
                                }
                                let sev = row_non_empty_str(&frow, &["severity", "unmapped.severity"])
                                    .unwrap_or("medium")
                                    .to_ascii_lowercase();
                                match sev.as_str() {
                                    "critical" => open_alerts.critical += 1,
                                    "high" => open_alerts.high += 1,
                                    "medium" => open_alerts.medium += 1,
                                    _ => {}
                                }
                                if anomalies.len() < 25 {
                                    let ts = frow
                                        .get("event_time_ms")
                                        .and_then(json_to_i64)
                                        .unwrap_or(start_ms);
                                    let id = row_non_empty_str(&frow, &["_id", "metadata.uid"])
                                        .unwrap_or("")
                                        .to_string();
                                    let title = row_non_empty_str(
                                        &frow,
                                        &["finding_info.title", "finding_info.analytic.name", "message"],
                                    )
                                    .unwrap_or("Cloud Detection")
                                    .to_string();
                                    anomalies.push(CloudOverviewAnomaly {
                                        id,
                                        at: format_epoch_ms_rfc3339(ts),
                                        severity: sev,
                                        kind: "detection".to_string(),
                                        title,
                                        detail: row_non_empty_str(&frow, &["message"])
                                            .unwrap_or("")
                                            .to_string(),
                                        principal: row_non_empty_str(
                                            &frow,
                                            &["actor.user.name", "user.name"],
                                        )
                                        .map(str::to_string),
                                        account: row_non_empty_str(&frow, &["cloud.account.uid"])
                                            .map(str::to_string),
                                        service: row_non_empty_str(&frow, &["api.service.name"])
                                            .map(str::to_string),
                                    });
                                }
                            }
                        }
                        Err(SearchError::Cancelled) => return Err(SearchError::Cancelled),
                        Err(_) => {}
                    }
                }
            }

            let mut risky_principals: Vec<CloudOverviewPrincipal> = princ_stats
                .into_iter()
                .map(|(pid, (acct, evs, fails, denied, perms, dels, no_mfa, regs, last_ms, spark))| {
                    let mut risk: u32 = 0;
                    let mut reasons: Vec<String> = Vec::new();
                    if denied > 0 {
                        risk += (denied.min(10) as u32) * 5;
                        reasons.push(format!("{denied} access denied calls"));
                    }
                    if perms > 0 {
                        risk += (perms.min(10) as u32) * 6;
                        reasons.push(format!("{perms} IAM/permission changes"));
                    }
                    if dels > 0 {
                        risk += (dels.min(10) as u32) * 4;
                        reasons.push(format!("{dels} delete operations"));
                    }
                    if no_mfa > 0 {
                        risk += 15;
                        reasons.push("Activity without MFA".to_string());
                    }
                    if regs.len() > 2 {
                        risk += 10;
                        reasons.push(format!("Active across {} regions", regs.len()));
                    }
                    if fails > 0 && evs > 0 && (fails as f64 / evs as f64) > 0.25 {
                        risk += 15;
                        reasons.push("Elevated API error rate".to_string());
                    }
                    let risk = risk.min(100);
                    let ptype = if pid.to_ascii_lowercase().contains("role")
                        || pid.to_ascii_lowercase().contains("assumed-role")
                    {
                        "role"
                    } else if pid.to_ascii_lowercase().contains("service")
                        || pid.ends_with(".gserviceaccount.com")
                    {
                        "service_account"
                    } else {
                        "user"
                    };
                    CloudOverviewPrincipal {
                        id: pid,
                        principal_type: ptype.to_string(),
                        account: acct,
                        risk,
                        band: cloud_risk_band(risk).to_string(),
                        delta: 0,
                        events_24h: evs,
                        reasons,
                        last_seen: Some(format_epoch_ms_rfc3339(last_ms)),
                        sparkline: spark,
                    }
                })
                .collect();
            risky_principals
                .sort_by(|a, b| b.risk.cmp(&a.risk).then_with(|| b.events_24h.cmp(&a.events_24h)));
            let risk_by_principal: HashMap<String, u32> = risky_principals
                .iter()
                .map(|p| (p.id.clone(), p.risk))
                .collect();
            risky_principals.truncate(8);

            let mut accounts: Vec<CloudOverviewAccount> = acct_stats
                .into_iter()
                .map(|(aid, (prov, evs, fails, denied, princs, regs, pcounts))| {
                    let top_p = pcounts
                        .into_iter()
                        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
                        .map(|(p, _)| p);
                    let top_pr = top_p
                        .as_deref()
                        .and_then(|p| risk_by_principal.get(p).copied())
                        .unwrap_or(0);
                    let risk = top_pr
                        .max(((denied.min(10) * 6 + fails.min(10) * 3) as u32).min(100));
                    CloudOverviewAccount {
                        id: aid.clone(),
                        name: aid,
                        provider: prov,
                        events: evs,
                        risk,
                        band: cloud_risk_band(risk).to_string(),
                        delta: 0,
                        alerts: 0,
                        principals: princs.len() as u64,
                        regions: regs.len() as u64,
                        top_principal: top_p,
                        top_principal_risk: top_pr,
                    }
                })
                .collect();
            accounts.sort_by(|a, b| b.events.cmp(&a.events));

            let lane_accents = ["#3b82f6", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6"];
            let top_lanes: Vec<CloudOverviewTimelineLane> = accounts
                .iter()
                .take(5)
                .enumerate()
                .map(|(i, a)| CloudOverviewTimelineLane {
                    id: a.id.clone(),
                    label: a.name.clone(),
                    accent: lane_accents[i % lane_accents.len()].to_string(),
                })
                .collect();
            let lane_ids: BTreeSet<&str> = top_lanes.iter().map(|l| l.id.as_str()).collect();
            let tl_points: Vec<Value> = timeline_counts
                .into_iter()
                .filter(|((_, aid), _)| lane_ids.contains(aid.as_str()))
                .map(|((b, aid), cnt)| serde_json::json!([b, aid, cnt]))
                .collect();

            let mut service_health: Vec<CloudOverviewServiceHealth> = svc_stats
                .into_iter()
                .enumerate()
                .map(|(i, (sid, (evs, errs, err_codes, trend)))| {
                    let rate = if evs > 0 {
                        (errs as f64 / evs as f64) * 100.0
                    } else {
                        0.0
                    };
                    let status = if rate >= 20.0 {
                        "degraded"
                    } else if rate >= 5.0 {
                        "elevated"
                    } else {
                        "healthy"
                    };
                    let top_error = err_codes
                        .into_iter()
                        .max_by_key(|(_, c)| *c)
                        .map(|(code, _)| code);
                    CloudOverviewServiceHealth {
                        id: sid.clone(),
                        label: sid,
                        events: evs,
                        errors: errs,
                        error_rate: rate,
                        delta: 0.0,
                        accent: lane_accents[i % lane_accents.len()].to_string(),
                        status: status.to_string(),
                        top_error,
                        trend,
                    }
                })
                .collect();
            service_health.sort_by(|a, b| b.events.cmp(&a.events));
            service_health.truncate(12);

            let providers_list: Vec<CloudOverviewProviderBreakdown> = provider_counts
                .into_iter()
                .map(|(id, events)| CloudOverviewProviderBreakdown {
                    label: id.to_ascii_uppercase(),
                    id,
                    events,
                })
                .collect();
            let events_total = rows.len() as u64;
            let penalty = ((events_denied.min(20) * 2)
                + (open_alerts.critical * 10)
                + (open_alerts.high * 5))
                .min(90) as u32;
            let posture_score = 100u32.saturating_sub(penalty);
            let window_label = format_window_label(&tr);

            Ok(CloudOverview {
                header: CloudOverviewHeader {
                    org: tenant_owned.clone().unwrap_or_else(|| "Organization".to_string()),
                    org_id: tenant_owned.unwrap_or_else(|| "default".to_string()),
                    window_label: window_label.clone(),
                    accounts: accounts.len() as u64,
                    principals: principal_set.len() as u64,
                    regions: region_set.len() as u64,
                    providers: providers_list,
                    events_total,
                    events_failed,
                    events_denied,
                    open_alerts,
                    posture_score,
                    posture_delta: 0,
                    posture_reason: (events_denied > 0)
                        .then(|| format!("{events_denied} denied cloud calls in window")),
                },
                accounts,
                risky_principals,
                timeline: CloudOverviewTimeline {
                    label: window_label,
                    buckets: bucket_count,
                    lanes: top_lanes,
                    points: tl_points,
                    markers: Vec::<CloudOverviewTimelineMarker>::new(),
                },
                anomalies,
                service_health,
                changes,
                section,
            })
        })
        .await
    }

    /// Build `CloudDossier` for `POST /api/search/cloud-dossier` over OCSF cloud classes
    /// with fail-closed `(ScopeSet, tenant_id)` RBAC.
    #[allow(clippy::too_many_arguments)]
    pub async fn cloud_dossier_for_tenant(
        self: &Arc<Self>,
        principal: &str,
        account: Option<&str>,
        provider: Option<&str>,
        facets: &CloudDossierFacetFilters,
        time_range: &TimeRangeInput,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<CloudDossier, SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let principal = principal.trim().to_string();
        let account = account.map(str::to_string);
        let provider = provider.map(str::to_string);
        let facets = facets.clone();
        let tr = time_range.clone();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("cloud_dossier", move |this, cancel, vm_ctx| {
            const DOSSIER_SCAN_CAP: usize = 20_000;
            let (raw_rows, _) = this.scan_cloud_rows_for_tenant_sync_with_cancel(
                None,
                &tr,
                provider.as_deref(),
                account.as_deref(),
                Some(&principal),
                &scope,
                tenant_owned.as_deref(),
                DOSSIER_SCAN_CAP,
                Some(cancel.as_ref()),
                vm_ctx.as_ref(),
            )?;

            // Narrow by facet filters if specified.
            let rows: Vec<BTreeMap<String, Value>> = raw_rows
                .into_iter()
                .filter(|r| {
                    if !facets.services.is_empty()
                        && !facets
                            .services
                            .iter()
                            .any(|s| s.eq_ignore_ascii_case(&cloud_row_service(r)))
                    {
                        return false;
                    }
                    if !facets.regions.is_empty()
                        && !facets
                            .regions
                            .iter()
                            .any(|rg| rg.eq_ignore_ascii_case(&cloud_row_region(r)))
                    {
                        return false;
                    }
                    if !facets.accounts.is_empty()
                        && !facets
                            .accounts
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(&cloud_row_account(r)))
                    {
                        return false;
                    }
                    let (_, _, rtype) = cloud_row_resource_fields(r);
                    if !facets.resource_types.is_empty()
                        && !facets
                            .resource_types
                            .iter()
                            .any(|rt| rt.eq_ignore_ascii_case(&rtype))
                    {
                        return false;
                    }
                    if !facets.change_types.is_empty()
                        && !facets
                            .change_types
                            .iter()
                            .any(|ct| ct.eq_ignore_ascii_case(cloud_row_change_type(r)))
                    {
                        return false;
                    }
                    true
                })
                .collect();

            let start_ms = tr.start.timestamp_millis();
            let end_ms = tr.end.timestamp_millis();
            let span_ms = (end_ms - start_ms).max(1);
            let tl_buckets: u32 = 45;

            let mut first_ms: Option<i64> = None;
            let mut last_ms: Option<i64> = None;
            let mut first_acct: Option<String> = account.clone();
            let mut mfa_true = 0u64;
            let mut mfa_false = 0u64;
            let mut console_calls = 0u64;
            let mut console_no_mfa = 0u64;
            let mut priv_calls = 0u64;
            let mut priv_no_mfa = 0u64;
            let mut failed_calls = 0u64;
            let mut denied_calls = 0u64;

            let mut prov_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut svc_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut reg_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut acct_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut rtype_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut ctype_facets: BTreeMap<String, u64> = BTreeMap::new();
            let mut ua_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut ip_stats: BTreeMap<String, (u64, i64, i64)> = BTreeMap::new();
            let mut action_stats: BTreeMap<(String, String), (u64, u64, bool)> = BTreeMap::new();
            let mut res_stats: BTreeMap<String, (String, String, u64, i64, BTreeSet<String>)> =
                BTreeMap::new();
            let mut err_counts: BTreeMap<String, u64> = BTreeMap::new();
            let mut tl_counts: BTreeMap<(u32, String), u64> = BTreeMap::new();
            let mut assumed_roles: BTreeSet<String> = BTreeSet::new();
            let mut assume_hops: Vec<CloudDossierAssumeHop> = Vec::new();
            let mut key_actions: Vec<CloudDossierKeyAction> = Vec::new();
            let mut stream: Vec<CloudDossierStreamEvent> = Vec::new();

            for row in &rows {
                let ts_ms = row.get("event_time_ms").and_then(json_to_i64).unwrap_or(start_ms);
                first_ms = min_opt(first_ms, ts_ms);
                last_ms = max_opt(last_ms, ts_ms);

                let prov = cloud_row_provider(row);
                let svc = cloud_row_service(row);
                let reg = cloud_row_region(row);
                let acct = cloud_row_account(row);
                let op = cloud_row_operation(row);
                let ctype = cloud_row_change_type(row);
                let src_ip = row_non_empty_str(row, &["src_endpoint.ip"])
                    .unwrap_or("")
                    .to_string();
                let ua = row_non_empty_str(row, &["http_request.user_agent"])
                    .unwrap_or("")
                    .to_string();
                let (res_id, res_name, res_type) = cloud_row_resource_fields(row);
                let mfa = row.get("actor.session.is_mfa").and_then(Value::as_bool);
                let failed = cloud_row_is_failed(row);
                let denied = cloud_row_is_denied(row);
                let sensitive = ctype == "permission_change"
                    || ctype == "delete"
                    || op.to_ascii_lowercase().contains("assume")
                    || op.to_ascii_lowercase().contains("secret");

                if first_acct.is_none() && !acct.is_empty() {
                    first_acct = Some(acct.clone());
                }
                match mfa {
                    Some(true) => mfa_true += 1,
                    Some(false) => mfa_false += 1,
                    None => {}
                }
                if op.to_ascii_lowercase().contains("consolelogin")
                    || row.get("class_uid").and_then(json_to_i64) == Some(3002)
                {
                    console_calls += 1;
                    if mfa == Some(false) {
                        console_no_mfa += 1;
                    }
                }
                if sensitive {
                    priv_calls += 1;
                    if mfa == Some(false) {
                        priv_no_mfa += 1;
                    }
                }
                if failed {
                    failed_calls += 1;
                    if let Some(ec) = cloud_row_error_code(row) {
                        *err_counts.entry(ec).or_insert(0) += 1;
                    }
                }
                if denied {
                    denied_calls += 1;
                }

                if !prov.is_empty() {
                    *prov_facets.entry(prov).or_insert(0) += 1;
                }
                if !svc.is_empty() {
                    *svc_facets.entry(svc.clone()).or_insert(0) += 1;
                }
                if !reg.is_empty() {
                    *reg_facets.entry(reg.clone()).or_insert(0) += 1;
                }
                if !acct.is_empty() {
                    *acct_facets.entry(acct.clone()).or_insert(0) += 1;
                }
                if !res_type.is_empty() {
                    *rtype_facets.entry(res_type.clone()).or_insert(0) += 1;
                }
                if !ctype.is_empty() {
                    *ctype_facets.entry(ctype.to_string()).or_insert(0) += 1;
                }
                if !ua.is_empty() {
                    *ua_counts.entry(ua).or_insert(0) += 1;
                }
                if !src_ip.is_empty() {
                    let ip_e = ip_stats.entry(src_ip.clone()).or_insert((0, ts_ms, ts_ms));
                    ip_e.0 += 1;
                    ip_e.1 = ip_e.1.min(ts_ms);
                    ip_e.2 = ip_e.2.max(ts_ms);
                }
                if !op.is_empty() {
                    let act = action_stats
                        .entry((op.clone(), svc.clone()))
                        .or_insert((0, 0, false));
                    act.0 += 1;
                    if failed {
                        act.1 += 1;
                    }
                    act.2 |= sensitive;
                }
                if !res_id.is_empty() {
                    let re = res_stats.entry(res_id.clone()).or_insert_with(|| {
                        (
                            res_type.clone(),
                            acct.clone(),
                            0,
                            ts_ms,
                            BTreeSet::new(),
                        )
                    });
                    re.2 += 1;
                    re.3 = re.3.max(ts_ms);
                    if !op.is_empty() {
                        re.4.insert(op.clone());
                    }
                }
                let rel = (ts_ms - start_ms).clamp(0, span_ms - 1);
                let b = ((rel as u128 * tl_buckets as u128) / span_ms as u128)
                    .min((tl_buckets - 1) as u128) as u32;
                let lane_key = if svc.is_empty() { "other".to_string() } else { svc.clone() };
                *tl_counts.entry((b, lane_key)).or_insert(0) += 1;

                if op.to_ascii_lowercase().contains("assumerole") && assume_hops.len() < 20 {
                    let target_role = if !res_id.is_empty() {
                        res_id.clone()
                    } else {
                        res_name.clone()
                    };
                    if !target_role.is_empty() {
                        assumed_roles.insert(target_role.clone());
                    }
                    assume_hops.push(CloudDossierAssumeHop {
                        at: format_epoch_ms_rfc3339(ts_ms),
                        session_name: row_non_empty_str(row, &["actor.session.uid"])
                            .unwrap_or(&principal)
                            .to_string(),
                        via: op.clone(),
                        to_label: target_role,
                        to_account: (!acct.is_empty()).then_some(acct.clone()),
                        permissions: Vec::new(),
                        calls: 1,
                        note: None,
                        sensitive: true,
                    });
                }
                if sensitive && key_actions.len() < 20 {
                    key_actions.push(CloudDossierKeyAction {
                        at: format_epoch_ms_rfc3339(ts_ms),
                        role: principal.clone(),
                        action: op.clone(),
                        target: if !res_id.is_empty() { res_id.clone() } else { res_name.clone() },
                        severity: if denied { "high".to_string() } else { "medium".to_string() },
                        detail: row_non_empty_str(row, &["message"]).map(str::to_string),
                    });
                }
                if stream.len() < 200 {
                    let ev_id = row_non_empty_str(row, &["_id", "metadata.uid"])
                        .unwrap_or("")
                        .to_string();
                    stream.push(CloudDossierStreamEvent {
                        id: ev_id,
                        ts: format_epoch_ms_rfc3339(ts_ms),
                        r#type: if ctype.is_empty() { "api".to_string() } else { ctype.to_string() },
                        event_name: op,
                        service: svc,
                        user: cloud_row_user(row),
                        account: acct,
                        region: reg,
                        source_ip: src_ip,
                        resource: if !res_name.is_empty() { res_name } else { res_id },
                        error_code: cloud_row_error_code(row),
                        summary: serde_json::json!({
                            "status": row_non_empty_str(row, &["status"]).unwrap_or("ok"),
                            "failed": failed,
                        }),
                        detail: cloud_row_to_ui_event(row),
                        interesting: sensitive || failed || denied,
                    });
                }
            }

            let to_dossier_facets = |m: BTreeMap<String, u64>| -> Vec<CloudDossierFacetItem> {
                let mut pairs: Vec<(String, u64)> = m.into_iter().collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                pairs.truncate(20);
                pairs
                    .into_iter()
                    .map(|(name, count)| CloudDossierFacetItem {
                        name,
                        count,
                        label: None,
                        anomaly: false,
                    })
                    .collect()
            };

            let events_total = rows.len() as u64;
            let mut risk_score: u32 = 0;
            let mut risk_factors: Vec<CloudDossierRiskFactor> = Vec::new();
            if denied_calls > 0 {
                let w = (denied_calls.min(10) as u32) * 5;
                risk_score += w;
                risk_factors.push(CloudDossierRiskFactor {
                    w,
                    label: "Access denied".to_string(),
                    detail: format!("{denied_calls} denied API calls"),
                });
            }
            if priv_calls > 0 {
                let w = (priv_calls.min(10) as u32) * 5;
                risk_score += w;
                risk_factors.push(CloudDossierRiskFactor {
                    w,
                    label: "Sensitive operations".to_string(),
                    detail: format!("{priv_calls} IAM/delete/assume operations"),
                });
            }
            if mfa_false > 0 {
                risk_score += 15;
                risk_factors.push(CloudDossierRiskFactor {
                    w: 15,
                    label: "No MFA".to_string(),
                    detail: format!("{mfa_false} calls without MFA"),
                });
            }
            let risk_score = risk_score.min(100);

            let top_svcs: Vec<String> = {
                let mut v: Vec<(String, u64)> = svc_facets.iter().map(|(k, &c)| (k.clone(), c)).collect();
                v.sort_by(|a, b| b.1.cmp(&a.1));
                v.into_iter().take(5).map(|(k, _)| k).collect()
            };
            let accents = ["#3b82f6", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6"];
            let lanes: Vec<CloudDossierTimelineLane> = top_svcs
                .iter()
                .enumerate()
                .map(|(i, s)| CloudDossierTimelineLane {
                    id: s.clone(),
                    label: s.clone(),
                    accent: accents[i % accents.len()].to_string(),
                })
                .collect();
            let lane_set: BTreeSet<&str> = top_svcs.iter().map(String::as_str).collect();
            let points: Vec<Value> = tl_counts
                .into_iter()
                .filter(|((_, l), _)| lane_set.contains(l.as_str()))
                .map(|((b, l), c)| serde_json::json!([b, l, c]))
                .collect();

            let mut top_actions: Vec<CloudDossierActionRow> = action_stats
                .into_iter()
                .map(|((name, service), (count, errors, sensitive))| CloudDossierActionRow {
                    name,
                    count,
                    errors,
                    service,
                    principal: Some(principal.clone()),
                    sensitive,
                    anomaly: errors > 0 && sensitive,
                })
                .collect();
            top_actions.sort_by(|a, b| b.count.cmp(&a.count));
            top_actions.truncate(16);

            let mut top_resources: Vec<CloudDossierResource> = res_stats
                .into_iter()
                .map(|(arn, (rtype, acct, changes, last_at, touched))| CloudDossierResource {
                    arn,
                    r#type: rtype,
                    account: acct,
                    changes,
                    last_at: format_epoch_ms_rfc3339(last_at),
                    severity: "low".to_string(),
                    spark: Vec::new(),
                    touched: touched.into_iter().take(5).collect(),
                })
                .collect();
            top_resources.sort_by(|a, b| b.changes.cmp(&a.changes));
            top_resources.truncate(8);

            let mut top_errors: Vec<CloudDossierErrorCode> = err_counts
                .into_iter()
                .map(|(code, count)| CloudDossierErrorCode {
                    code,
                    count,
                    pct: if failed_calls > 0 {
                        (count as f64 / failed_calls as f64) * 100.0
                    } else {
                        0.0
                    },
                    severity: "medium".to_string(),
                })
                .collect();
            top_errors.sort_by(|a, b| b.count.cmp(&a.count));
            top_errors.truncate(10);

            let ips: Vec<CloudDossierIp> = ip_stats
                .into_iter()
                .map(|(ip, (event_count, f_ms, l_ms))| CloudDossierIp {
                    ip,
                    first_seen: Some(format_epoch_ms_rfc3339(f_ms)),
                    last_seen: Some(format_epoch_ms_rfc3339(l_ms)),
                    event_count,
                    geo: None,
                    asn: None,
                    anomaly: None,
                    risk: None,
                })
                .collect();
            let origin_ip = ips.first().map(|i| i.ip.clone());
            let user_agents: Vec<CloudDossierUserAgent> = ua_counts
                .into_iter()
                .map(|(ua, count)| CloudDossierUserAgent {
                    kind: if ua.to_ascii_lowercase().contains("aws-cli") {
                        "cli"
                    } else if ua.to_ascii_lowercase().contains("boto") {
                        "sdk"
                    } else {
                        "browser"
                    }
                    .to_string(),
                    ua,
                    count,
                })
                .collect();
            let regions: Vec<CloudDossierRegion> = reg_facets
                .iter()
                .map(|(id, &count)| CloudDossierRegion {
                    id: id.clone(),
                    label: None,
                    count,
                    anomaly: None,
                    new_for_principal: false,
                })
                .collect();

            let mfa_state = if mfa_true > 0 && mfa_false == 0 {
                Some(true)
            } else if mfa_false > 0 {
                Some(false)
            } else {
                None
            };
            let is_role = principal.to_ascii_lowercase().contains("role");
            let window_label = format_window_label(&tr);

            Ok(CloudDossier {
                identity: CloudDossierIdentity {
                    id: principal.clone(),
                    principal_type: if is_role { "role" } else { "user" }.to_string(),
                    arn: None,
                    account: first_acct.clone(),
                    account_name: first_acct.clone(),
                    first_seen: first_ms.map(format_epoch_ms_rfc3339),
                    last_seen: last_ms.map(format_epoch_ms_rfc3339),
                    created_by: None,
                    key_age_days: None,
                    mfa: mfa_state,
                    mfa_policy_required: false,
                    console: console_calls > 0,
                    api_only: console_calls == 0 && events_total > 0,
                    assumed_roles: assumed_roles.into_iter().collect(),
                    groups: Vec::new(),
                    tags: Vec::new(),
                    user_agents,
                    ips,
                },
                risk: CloudDossierRisk {
                    score: risk_score,
                    band: cloud_risk_band(risk_score).to_string(),
                    delta: 0,
                    factors: risk_factors,
                },
                facets: CloudDossierFacets {
                    provider: to_dossier_facets(prov_facets),
                    service: to_dossier_facets(svc_facets),
                    region: to_dossier_facets(reg_facets),
                    account: to_dossier_facets(acct_facets),
                    resource_type: to_dossier_facets(rtype_facets),
                    change_type: to_dossier_facets(ctype_facets),
                },
                assume_chain: CloudDossierAssumeChain {
                    origin_label: principal.clone(),
                    origin_account: first_acct,
                    origin_ip,
                    origin_first_at: first_ms.map(format_epoch_ms_rfc3339),
                    origin_note: None,
                    hops: assume_hops,
                    key_actions,
                },
                timeline: CloudDossierTimeline {
                    label: window_label.clone(),
                    buckets: tl_buckets,
                    lanes,
                    points,
                    markers: Vec::<CloudDossierTimelineMarker>::new(),
                },
                regions,
                top_actions,
                top_resources,
                auth_posture: CloudDossierAuthPosture {
                    total_principals: u64::from(events_total > 0),
                    with_mfa: u64::from(mfa_true > 0 && mfa_false == 0),
                    without_mfa: u64::from(mfa_false > 0),
                    privileged_without_mfa: u64::from(priv_no_mfa > 0),
                    privileged_calls_without_mfa: priv_no_mfa,
                    console_logins: console_calls,
                    console_logins_without_mfa: console_no_mfa,
                    api_key_only_principals: u64::from(console_calls == 0 && events_total > 0),
                    oldest_key_days: 0,
                    principals: if events_total > 0 {
                        vec![CloudDossierPosturePrincipal {
                            name: principal,
                            mfa: mfa_state,
                            privileged: priv_calls > 0,
                            key_age_days: None,
                            last_call: last_ms.map(format_epoch_ms_rfc3339),
                            privileged_calls: priv_calls,
                            anomaly: priv_no_mfa > 0 || denied_calls > 0,
                            is_role,
                        }]
                    } else {
                        Vec::new()
                    },
                },
                error_rate: CloudDossierErrorRate {
                    events_total,
                    events_allowed: events_total.saturating_sub(failed_calls),
                    events_failed: failed_calls,
                    events_denied: denied_calls,
                    top_errors,
                },
                stream,
                window_label,
            })
        })
        .await
    }

    /// Paginated cloud events + facets + optional filtered resources & user activity
    /// (`POST /api/search/cloud-events`).
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub async fn cloud_events_paginated_for_tenant(
        self: &Arc<Self>,
        query_str: &str,
        time_range: &TimeRangeInput,
        offset: usize,
        limit: usize,
        filters: Option<&CloudEventFilters>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<
        (
            Vec<Value>,
            u64,
            CloudFacets,
            Option<Vec<Value>>,
            Option<Vec<CloudUserActivity>>,
        ),
        SearchError,
    > {
        time_range.validate().map_err(SearchError::from)?;
        let query_str = query_str.to_string();
        let tr = time_range.clone();
        let filters = filters.cloned();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("cloud_events", move |this, cancel, vm_ctx| {
            const CLOUD_EVENTS_SCAN_CAP: usize = 20_000;
            let (rows, _) = this.scan_cloud_rows_for_tenant_sync_with_cancel(
                Some(&query_str),
                &tr,
                None,
                None,
                None,
                &scope,
                tenant_owned.as_deref(),
                CLOUD_EVENTS_SCAN_CAP,
                Some(cancel.as_ref()),
                vm_ctx.as_ref(),
            )?;

            let active_filters = filters.as_ref().is_some_and(cloud_filters_active);
            let mut providers: BTreeMap<String, u64> = BTreeMap::new();
            let mut services: BTreeMap<String, u64> = BTreeMap::new();
            let mut regions: BTreeMap<String, u64> = BTreeMap::new();
            let mut accounts: BTreeMap<String, u64> = BTreeMap::new();
            let mut res_types: BTreeMap<String, u64> = BTreeMap::new();
            let mut change_types: BTreeMap<String, u64> = BTreeMap::new();

            let mut matched: Vec<BTreeMap<String, Value>> = Vec::new();
            for row in rows {
                let prov = cloud_row_provider(&row);
                let svc = cloud_row_service(&row);
                let reg = cloud_row_region(&row);
                let acct = cloud_row_account(&row);
                let (_, _, rtype) = cloud_row_resource_fields(&row);
                let ctype = cloud_row_change_type(&row);

                if !prov.is_empty() {
                    *providers.entry(prov).or_insert(0) += 1;
                }
                if !svc.is_empty() {
                    *services.entry(svc).or_insert(0) += 1;
                }
                if !reg.is_empty() {
                    *regions.entry(reg).or_insert(0) += 1;
                }
                if !acct.is_empty() {
                    *accounts.entry(acct).or_insert(0) += 1;
                }
                if !rtype.is_empty() {
                    *res_types.entry(rtype).or_insert(0) += 1;
                }
                if !ctype.is_empty() {
                    *change_types.entry(ctype.to_string()).or_insert(0) += 1;
                }

                if let Some(ref f) = filters {
                    if !row_matches_cloud_filters(&row, f) {
                        continue;
                    }
                }
                matched.push(row);
            }

            let facets = CloudFacets {
                cloud_provider: sort_facets(providers, 50),
                cloud_service: sort_facets(services, 50),
                cloud_region: sort_facets(regions, 50),
                cloud_account_id: sort_facets(accounts, 50),
                resource_type: sort_facets(res_types, 50),
                change_type: sort_facets(change_types, 50),
            };

            let (opt_resources, opt_users) = if offset == 0 && active_filters {
                let mut res_map: BTreeMap<String, (String, String, u64, i64, i64, BTreeSet<String>)> =
                    BTreeMap::new();
                #[allow(clippy::type_complexity)]
                let mut user_map: BTreeMap<
                    String,
                    (u64, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, u64, u64, u64, u64, u64),
                > = BTreeMap::new();
                for r in &matched {
                    let ts_ms = r.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
                    let (rid, rname, rtype) = cloud_row_resource_fields(r);
                    let ctype = cloud_row_change_type(r);
                    if !rid.is_empty() {
                        let e = res_map.entry(rid).or_insert_with(|| {
                            (rname, rtype, 0, ts_ms, ts_ms, BTreeSet::new())
                        });
                        e.2 += 1;
                        e.3 = e.3.min(ts_ms);
                        e.4 = e.4.max(ts_ms);
                        if !ctype.is_empty() {
                            e.5.insert(ctype.to_string());
                        }
                    }
                    let u = cloud_row_user(r);
                    if !u.is_empty() {
                        let ue = user_map.entry(u).or_insert_with(|| {
                            (0, BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), 0, 0, 0, 0, 0)
                        });
                        ue.0 += 1;
                        let svc = cloud_row_service(r);
                        if !svc.is_empty() {
                            ue.1.insert(svc);
                        }
                        let reg = cloud_row_region(r);
                        if !reg.is_empty() {
                            ue.2.insert(reg);
                        }
                        if let Some(ip) = row_non_empty_str(r, &["src_endpoint.ip"]) {
                            ue.3.insert(ip.to_string());
                        }
                        if cloud_row_is_failed(r) {
                            ue.4 += 1;
                        }
                        if ctype == "permission_change" {
                            ue.5 += 1;
                        }
                        if ctype == "delete" {
                            ue.6 += 1;
                        }
                        match r.get("actor.session.is_mfa").and_then(Value::as_bool) {
                            Some(true) => ue.7 += 1,
                            Some(false) => ue.8 += 1,
                            None => {}
                        }
                    }
                }
                let mut res_vec: Vec<Value> = res_map
                    .into_iter()
                    .map(|(rid, (name, rtype, cnt, f_ms, l_ms, cts))| {
                        serde_json::json!({
                            "resource_id": rid,
                            "resource_name": name,
                            "resource_type": rtype,
                            "event_count": cnt,
                            "first_seen": format_epoch_ms_rfc3339(f_ms),
                            "last_seen": format_epoch_ms_rfc3339(l_ms),
                            "change_types": cts.into_iter().collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                res_vec.sort_by(|a, b| {
                    b["event_count"].as_u64().cmp(&a["event_count"].as_u64())
                });
                res_vec.truncate(100);

                let mut u_vec: Vec<CloudUserActivity> = user_map
                    .into_iter()
                    .map(|(user, (cnt, svcs, regs, ips, fails, perms, dels, mfa_y, mfa_n))| {
                        let mut indicators = Vec::new();
                        if cnt > 0 && (fails as f64 / cnt as f64) > 0.3 {
                            indicators.push("high_fail_rate".to_string());
                        }
                        if mfa_n > 0 {
                            indicators.push("no_mfa".to_string());
                        }
                        if regs.len() > 2 {
                            indicators.push("multi_region".to_string());
                        }
                        CloudUserActivity {
                            user,
                            event_count: cnt,
                            distinct_services: svcs.len() as u64,
                            distinct_regions: regs.len() as u64,
                            distinct_ips: ips.len() as u64,
                            fail_count: fails,
                            permission_change_count: perms,
                            delete_count: dels,
                            mfa_count: mfa_y,
                            no_mfa_count: mfa_n,
                            risk_indicators: indicators,
                        }
                    })
                    .collect();
                u_vec.sort_by(|a, b| b.event_count.cmp(&a.event_count));
                (Some(res_vec), Some(u_vec))
            } else {
                (None, None)
            };

            let total_count = matched.len() as u64;
            let capped_limit = limit.min(5_000);
            let page: Vec<Value> = matched
                .into_iter()
                .skip(offset)
                .take(capped_limit)
                .map(|r| cloud_row_to_ui_event(&r))
                .collect();

            Ok((page, total_count, facets, opt_resources, opt_users))
        })
        .await
    }

    /// Chronological cloud activity timeline + session summary for one user
    /// (`POST /api/search/cloud-user-timeline`).
    pub async fn cloud_user_timeline_for_tenant(
        self: &Arc<Self>,
        query_str: &str,
        time_range: &TimeRangeInput,
        user: &str,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<Value>, CloudUserSessionSummary), SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let query_str = query_str.to_string();
        let tr = time_range.clone();
        let user = user.trim().to_string();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("cloud_user_timeline", move |this, cancel, vm_ctx| {
            let (mut rows, _) = this.scan_cloud_rows_for_tenant_sync_with_cancel(
                Some(&query_str),
                &tr,
                None,
                None,
                Some(&user),
                &scope,
                tenant_owned.as_deref(),
                5_000,
                Some(cancel.as_ref()),
                vm_ctx.as_ref(),
            )?;
            rows.sort_by_key(|r| r.get("event_time_ms").and_then(json_to_i64).unwrap_or(0));

            let mut services = BTreeSet::new();
            let mut regions = BTreeSet::new();
            let mut ips = BTreeSet::new();
            let mut fail_count = 0u64;
            let mut permission_change_count = 0u64;
            let mut delete_count = 0u64;
            let mut has_no_mfa = false;

            let events: Vec<Value> = rows
                .iter()
                .map(|r| {
                    let svc = cloud_row_service(r);
                    if !svc.is_empty() {
                        services.insert(svc);
                    }
                    let reg = cloud_row_region(r);
                    if !reg.is_empty() {
                        regions.insert(reg);
                    }
                    if let Some(ip) = row_non_empty_str(r, &["src_endpoint.ip"]) {
                        ips.insert(ip.to_string());
                    }
                    if cloud_row_is_failed(r) {
                        fail_count += 1;
                    }
                    let ct = cloud_row_change_type(r);
                    if ct == "permission_change" {
                        permission_change_count += 1;
                    }
                    if ct == "delete" {
                        delete_count += 1;
                    }
                    if r.get("actor.session.is_mfa").and_then(Value::as_bool) == Some(false) {
                        has_no_mfa = true;
                    }
                    cloud_row_to_ui_event(r)
                })
                .collect();

            let event_count = events.len() as u64;
            let mut risk_indicators = Vec::new();
            if event_count > 0 && (fail_count as f64 / event_count as f64) > 0.3 {
                risk_indicators.push("high_fail_rate".to_string());
            }
            if permission_change_count > 0 && fail_count > 0 {
                risk_indicators.push("privilege_escalation".to_string());
            }
            if regions.len() > 2 {
                risk_indicators.push("multi_region".to_string());
            }
            if has_no_mfa {
                risk_indicators.push("no_mfa".to_string());
            }
            if delete_count > 5 {
                risk_indicators.push("high_delete".to_string());
            }

            let summary = CloudUserSessionSummary {
                services: services.into_iter().collect(),
                regions: regions.into_iter().collect(),
                ips: ips.into_iter().collect(),
                event_count,
                fail_count,
                permission_change_count,
                delete_count,
                has_no_mfa,
                risk_indicators,
            };
            Ok((events, summary))
        })
        .await
    }

    /// Cloud entity cross-reference pivot (`POST /api/search/cloud-entity-pivot`).
    pub async fn cloud_entity_pivot_for_tenant(
        self: &Arc<Self>,
        query_str: &str,
        time_range: &TimeRangeInput,
        entity_type: &str,
        entity_value: &str,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<Value>, Vec<EntityCrossReference>, Value), SearchError> {
        time_range.validate().map_err(SearchError::from)?;
        let et = entity_type.trim().to_ascii_lowercase();
        if !matches!(et.as_str(), "user" | "ip" | "resource") {
            return Err(SearchError::BadRequest(format!(
                "Invalid entity_type '{entity_type}': expected 'user', 'ip', or 'resource'"
            )));
        }
        let query_str = query_str.to_string();
        let tr = time_range.clone();
        let ev = entity_value.trim().to_string();
        let scope = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("cloud_entity_pivot", move |this, cancel, vm_ctx| {
            let principal_opt = (et == "user").then_some(ev.as_str());
            let (rows, _) = this.scan_cloud_rows_for_tenant_sync_with_cancel(
                Some(&query_str),
                &tr,
                None,
                None,
                principal_opt,
                &scope,
                tenant_owned.as_deref(),
                10_000,
                Some(cancel.as_ref()),
                vm_ctx.as_ref(),
            )?;

            let mut matched: Vec<BTreeMap<String, Value>> = rows
                .into_iter()
                .filter(|r| match et.as_str() {
                    "user" => cloud_row_user(r).eq_ignore_ascii_case(&ev),
                    "ip" => row_non_empty_str(r, &["src_endpoint.ip"])
                        .is_some_and(|ip| ip.eq_ignore_ascii_case(&ev)),
                    "resource" => {
                        let (rid, rname, _) = cloud_row_resource_fields(r);
                        rid.eq_ignore_ascii_case(&ev) || rname.eq_ignore_ascii_case(&ev)
                    }
                    _ => false,
                })
                .collect();
            matched.sort_by_key(|r| r.get("event_time_ms").and_then(json_to_i64).unwrap_or(0));
            matched.truncate(5_000);

            let mut xref_ips: BTreeMap<String, u64> = BTreeMap::new();
            let mut xref_users: BTreeMap<String, u64> = BTreeMap::new();
            let mut xref_resources: BTreeMap<String, u64> = BTreeMap::new();
            let mut fail_count = 0u64;
            let mut first_ms: Option<i64> = None;
            let mut last_ms: Option<i64> = None;
            let mut change_types = BTreeSet::new();
            let mut services = BTreeSet::new();

            let events: Vec<Value> = matched
                .iter()
                .map(|r| {
                    if let Some(ts) = r.get("event_time_ms").and_then(json_to_i64) {
                        first_ms = min_opt(first_ms, ts);
                        last_ms = max_opt(last_ms, ts);
                    }
                    if cloud_row_is_failed(r) {
                        fail_count += 1;
                    }
                    let ct = cloud_row_change_type(r);
                    if !ct.is_empty() {
                        change_types.insert(ct.to_string());
                    }
                    let svc = cloud_row_service(r);
                    if !svc.is_empty() {
                        services.insert(svc);
                    }
                    let u = cloud_row_user(r);
                    if !u.is_empty() {
                        *xref_users.entry(u).or_insert(0) += 1;
                    }
                    if let Some(ip) = row_non_empty_str(r, &["src_endpoint.ip"]) {
                        *xref_ips.entry(ip.to_string()).or_insert(0) += 1;
                    }
                    let (rid, _, _) = cloud_row_resource_fields(r);
                    if !rid.is_empty() {
                        *xref_resources.entry(rid).or_insert(0) += 1;
                    }
                    cloud_row_to_ui_event(r)
                })
                .collect();

            let mut xrefs: Vec<EntityCrossReference> = Vec::new();
            let mut push_top = |kind: &str, map: BTreeMap<String, u64>| {
                let mut pairs: Vec<(String, u64)> = map.into_iter().collect();
                pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                pairs.truncate(50);
                for (entity_value, event_count) in pairs {
                    xrefs.push(EntityCrossReference {
                        entity_type: kind.to_string(),
                        entity_value,
                        event_count,
                    });
                }
            };
            match et.as_str() {
                "user" => {
                    push_top("ip", xref_ips);
                    push_top("resource", xref_resources);
                }
                "ip" => {
                    push_top("user", xref_users);
                    push_top("resource", xref_resources);
                }
                "resource" => {
                    push_top("user", xref_users);
                    push_top("ip", xref_ips);
                }
                _ => {}
            }

            let summary = serde_json::json!({
                "event_count": events.len() as u64,
                "fail_count": fail_count,
                "first_seen": first_ms.map(format_epoch_ms_rfc3339),
                "last_seen": last_ms.map(format_epoch_ms_rfc3339),
                "change_types": change_types.into_iter().collect::<Vec<_>>(),
                "services": services.into_iter().collect::<Vec<_>>(),
            });

            Ok((events, xrefs, summary))
        })
        .await
    }

    /// Resolve retro-hunt indicators from literal `ioc=`, `ioc in lookup("tbl")`, and
    /// `ioc in feed("arg")` (via PG `ioc_enrichments` / `custom_enrichment_results`,
    /// `lookup_provider`, and live nanostore enrichment metadata).
    #[allow(clippy::too_many_arguments)]
    fn resolve_retro_indicators_sync(
        &self,
        literal_indicators: &[String],
        feed_name: Option<&str>,
        feed_arg: Option<&str>,
        lookup_table: Option<&str>,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    ) -> Vec<String> {
        let mut out: BTreeSet<String> = BTreeSet::new();
        for ind in literal_indicators {
            let trimmed = ind.trim();
            if !trimmed.is_empty() {
                out.insert(trimmed.to_string());
            }
        }

        // 1. `ioc in lookup("table_name")` via attached `LookupTableProvider`.
        let tenant_key = rbac.tenant_id.as_deref().unwrap_or("default");
        if let Some(tbl) = lookup_table.map(str::trim).filter(|s| !s.is_empty()) {
            if let Some(provider) = self.lookup_provider() {
                if let Some(indexed) = provider.get_indexed_table(tenant_key, tbl) {
                    if let Some(pk) = indexed.primary_key() {
                        for row in indexed.rows() {
                            if let Some(val) = row.as_object().and_then(|o| o.get(pk)) {
                                let s = match val {
                                    Value::String(s) => s.trim().to_string(),
                                    Value::Number(n) => n.to_string(),
                                    Value::Bool(b) => b.to_string(),
                                    _ => String::new(),
                                };
                                if !s.is_empty() {
                                    out.insert(s);
                                }
                            }
                        }
                    } else {
                        for ind in extract_indicators_from_lookup_rows(indexed.rows()) {
                            out.insert(ind);
                        }
                    }
                }
            }
        }

        // 2. `ioc in feed("arg")` / `ioc in threatfox("apt29")`.
        if let Some(fname) = feed_name.map(str::trim).filter(|s| !s.is_empty()) {
            let farg = feed_arg.map(str::trim).unwrap_or("");
            // 2a. Resolve directly from enrichment feeds dir (`ioc_lists.json`, `platform_ioc.json`,
            //     `custom_<name>.json`, `ioc.json`) with live expiry enforcement.
            let feeds_dir = super::adapter::resolve_enrichment_feeds_dir_from_env().unwrap_or_else(
                || {
                    self.store()
                        .data_dir()
                        .join(nanosiem_core::enrichment::nano_feeds::NANO_ENRICHMENT_FEEDS_SUBDIR)
                },
            );
            for ind in super::adapter::load_ioc_values_from_feeds_dir(&feeds_dir, fname, farg) {
                let t = ind.trim();
                if !t.is_empty() {
                    out.insert(t.to_string());
                }
            }

            // 2b. Try PostgreSQL `ioc_list_indicators` / `ioc_enrichments` / `custom_enrichment_results`
            //     when feeds_dir had no entries and PG pool is attached.
            if out.is_empty() {
                if let Some(pool) = self.pg_pool() {
                    if let Some(handle) = self.runtime_handle() {
                        let fname_owned = fname.to_ascii_lowercase();
                        let farg_owned = farg.to_ascii_lowercase();
                        let (list_target, list_subfilter) = if fname_owned == "feed" {
                            if let Some((name, sub)) = farg_owned.split_once(':') {
                                (name.trim().to_string(), sub.trim().to_string())
                            } else {
                                (farg_owned.clone(), String::new())
                            }
                        } else {
                            (fname_owned.clone(), farg_owned.clone())
                        };
                        let fetch = async move {
                            let mut found = Vec::new();
                            if !list_target.is_empty() {
                                if let Ok(Ok(rows)) = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    sqlx::query_scalar::<_, String>(
                                        r#"SELECT DISTINCT i.value
                                           FROM ioc_list_indicators i
                                           INNER JOIN ioc_lists l ON l.id = i.list_id
                                           WHERE l.published_revision IS NOT NULL
                                             AND lower(l.name) = $1
                                             AND (i.expires_at IS NULL OR i.expires_at > now())
                                             AND ($2 = '' OR lower(l.threat_type) = $2
                                                  OR lower(i.ioc_type) = $2
                                                  OR EXISTS (
                                                      SELECT 1 FROM unnest(i.tags) AS t
                                                      WHERE lower(t) = $2
                                                  ))
                                           LIMIT 500"#,
                                    )
                                    .bind(&list_target)
                                    .bind(&list_subfilter)
                                    .fetch_all(&pool),
                                )
                                .await
                                {
                                    found.extend(rows);
                                }
                            }
                            if found.is_empty() {
                                let pattern = format!("%{farg_owned}%");
                                if let Ok(Ok(rows)) = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    sqlx::query_scalar::<_, String>(
                                        r#"SELECT DISTINCT ioc_value
                                           FROM ioc_enrichments
                                           WHERE (lower(provider) = $1 OR $1 = 'feed')
                                             AND ($2 = '' OR lower(coalesce(malware_family, '')) LIKE $3
                                                  OR lower(coalesce(threat_type, '')) LIKE $3
                                                  OR lower(coalesce(tags::text, '')) LIKE $3)
                                           LIMIT 500"#,
                                    )
                                    .bind(&fname_owned)
                                    .bind(&farg_owned)
                                    .bind(&pattern)
                                    .fetch_all(&pool),
                                )
                                .await
                                {
                                    found.extend(rows);
                                }
                            }
                            if found.is_empty() {
                                if let Ok(Ok(rows)) = tokio::time::timeout(
                                    std::time::Duration::from_secs(3),
                                    sqlx::query_scalar::<_, String>(
                                        r#"SELECT DISTINCT key_value
                                           FROM custom_enrichment_results
                                           WHERE lower(enrichment_name) = $1
                                              OR ($2 != '' AND lower(enrichment_name) = $2)
                                           LIMIT 500"#,
                                    )
                                    .bind(&fname_owned)
                                    .bind(&farg_owned)
                                    .fetch_all(&pool),
                                )
                                .await
                                {
                                    found.extend(rows);
                                }
                            }
                            found
                        };
                        let in_rt = tokio::runtime::Handle::try_current().is_ok();
                        let is_multi = tokio::runtime::Handle::try_current()
                            .map(|h| h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
                            .unwrap_or(false);
                        let pg_inds = if !in_rt {
                            handle.block_on(fetch)
                        } else if is_multi {
                            tokio::task::block_in_place(|| handle.block_on(fetch))
                        } else {
                            Vec::new()
                        };
                        for ind in pg_inds {
                            let t = ind.trim();
                            if !t.is_empty() {
                                out.insert(t.to_string());
                            }
                        }
                    }
                }
            }

            // 2c. Try lookup provider by feed_arg or feed_name (supports custom feeds & tests).
            if out.is_empty() {
                if let Some(provider) = self.lookup_provider() {
                    for cand in [farg, fname] {
                        if !cand.is_empty() {
                            if let Some(rows) = provider.get_table(cand) {
                                for ind in extract_indicators_from_lookup_rows(&rows) {
                                    out.insert(ind);
                                }
                            }
                        }
                    }
                }
            }

            // 2d. Fall back to nanostore events tagged with matching OCSF `enrichments[]` metadata.
            if out.is_empty() {
                let active_segs =
                    self.resolve_segments_for_query(snap, rbac, None, start_ms, end_ms);
                if !active_segs.is_empty() {
                    let needle = if !farg.is_empty() { farg } else { fname };
                    let needle_lc = needle.to_ascii_lowercase();
                    let feed_filter = FilterExpr::Or(vec![
                        FilterExpr::ArrayElemMatch {
                            array_path: "enrichments".to_string(),
                            predicates: vec![(
                                "provider".to_string(),
                                CmpOp::Contains,
                                needle.to_string(),
                            )],
                        },
                        FilterExpr::ArrayElemMatch {
                            array_path: "enrichments".to_string(),
                            predicates: vec![(
                                "name".to_string(),
                                CmpOp::Contains,
                                needle.to_string(),
                            )],
                        },
                        FilterExpr::Compare {
                            field: "enrichments.provider".to_string(),
                            op: CmpOp::Contains,
                            value: needle.to_string(),
                        },
                        FilterExpr::Compare {
                            field: "enrichments.name".to_string(),
                            op: CmpOp::Contains,
                            value: needle.to_string(),
                        },
                    ]);
                    let plan = optimize_plan(NplPlan {
                        search: with_time_bounds(feed_filter, start_ms, end_ms),
                        stages: vec![PipeStage::Head(500)],
                    });
                    if let Ok(qres) = self.execute_plan_hot_and_cold_for_scope(
                        &plan,
                        &active_segs,
                        snap,
                        rbac,
                        scope,
                    ) {
                        for row in &qres.rows {
                            let mut extracted_any = false;
                            if let Some(Value::Array(enrs)) = row.get("enrichments") {
                                for enr in enrs {
                                    let Some(obj) = enr.as_object() else {
                                        continue;
                                    };
                                    let matches_provider = obj
                                        .get("provider")
                                        .and_then(|v| v.as_str())
                                        .is_some_and(|s| s.to_ascii_lowercase().contains(&needle_lc));
                                    let matches_name = obj
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .is_some_and(|s| s.to_ascii_lowercase().contains(&needle_lc));
                                    if matches_provider || matches_name {
                                        if let Some(val) = obj
                                            .get("value")
                                            .and_then(|v| v.as_str())
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                        {
                                            out.insert(val.to_string());
                                            extracted_any = true;
                                        }
                                    }
                                }
                            }
                            if !extracted_any {
                                if let Some(val) = row_non_empty_str(
                                    row,
                                    &[
                                        "enrichments.value",
                                        "dst_endpoint.ip",
                                        "query.hostname",
                                        "file.hashes.sha256",
                                    ],
                                ) {
                                    out.insert(val.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }

        out.into_iter().take(500).collect()
    }

    /// Execute the companion IOC retro-hunt rollup (`POST /api/search/retro`) directly over
    /// `LiveOcsfStore` with strict `(ScopeSet, tenant_id)` RBAC, supporting summary, list, and
    /// asset/user pivot submodes as well as literal `ioc=`, `ioc in lookup(...)`, and
    /// `ioc in feed(...)`.
    pub async fn retro_view_for_tenant(
        self: &Arc<Self>,
        req: &RetroRequest,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<RetroResponse, SearchError> {
        req.time_range.validate().map_err(SearchError::from)?;
        let req_clone = req.clone();
        let scope_clone = scope.clone();
        let tenant_owned = tenant_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        self.run_gated_product_view_blocking("retro_view", move |this, cancel, vm_ctx| {
            let snap = this.current_snapshot();
            let now_ms = Utc::now().timestamp_millis();
            let rbac =
                this.rbac_for_scope_and_tenant(&scope_clone, &snap, tenant_owned.as_deref());
            let (start_ms, end_ms) = resolve_time_range_ms(Some(&req_clone.time_range), now_ms)
                .map_err(SearchError::BadRequest)?;

            let parsed = nanosiem_core::query::parse_query(&req_clone.query)
                .map_err(|e| SearchError::ParseError(e.to_string()))?;
            let (parsed_axis, literal_indicators, feed_name, feed_arg, lookup_table) =
                extract_retro_spec(&parsed);

            let effective_axis = if !req_clone.axis.trim().is_empty() {
                nanosiem_core::query::RetroAxis::from_str(&req_clone.axis).unwrap_or(parsed_axis)
            } else {
                parsed_axis
            };

            let indicators = this.resolve_retro_indicators_sync(
                &literal_indicators,
                feed_name.as_deref(),
                feed_arg.as_deref(),
                lookup_table.as_deref(),
                &snap,
                &rbac,
                &scope_clone,
                start_ms,
                end_ms,
            );
            if cancel.is_cancelled() {
                return Err(SearchError::Cancelled);
            }

            let submode = match effective_axis {
                nanosiem_core::query::RetroAxis::Asset | nanosiem_core::query::RetroAxis::User => {
                    "pivot"
                }
                nanosiem_core::query::RetroAxis::Indicator => {
                    if feed_name.is_some() || lookup_table.is_some() || indicators.len() > 1 {
                        "list"
                    } else {
                        "summary"
                    }
                }
            };

            let active_segs = this
                .resolve_segments_for_query_with_hints_and_cancel(
                    &snap,
                    &rbac,
                    None,
                    None,
                    start_ms,
                    end_ms,
                    Some(cancel.as_ref()),
                )?
                .segments;
            let has_cold =
                this.has_overlapping_cold_for_window(&snap, None, start_ms, end_ms, &rbac);

            // Rarity denominator: the number of distinct named hosts the caller can see in the
            // window, from a grouped `stats count by device.hostname, src_endpoint.hostname`
            // (the same host identity the numerator uses), not a raw 5k-row sample.
            let mut env_hosts: BTreeSet<String> = BTreeSet::new();
            if !active_segs.is_empty() || has_cold {
                let host_plan = optimize_plan(NplPlan {
                    search: with_time_bounds(FilterExpr::True, start_ms, end_ms),
                    stages: vec![PipeStage::Stats {
                        aggs: vec![AggSpec {
                            func: AggFunc::Count,
                            alias: "count".to_string(),
                        }],
                        by: RETRO_HOST_COLUMNS.iter().map(|c| c.to_string()).collect(),
                    }],
                });
                match this.execute_plan_hot_and_cold_for_scope_with_cancel(
                    &host_plan,
                    &active_segs,
                    &snap,
                    &rbac,
                    &scope_clone,
                    Some(cancel.as_ref()),
                ) {
                    Ok(hres) => {
                        if let Some(ref ctx) = vm_ctx {
                            ctx.charge_rows(&hres.rows)?;
                        }
                        for row in &hres.rows {
                            if let Some(h) = row_non_empty_str(row, RETRO_HOST_COLUMNS) {
                                env_hosts.insert(h.to_ascii_lowercase());
                            }
                        }
                    }
                    Err(SearchError::Cancelled) => return Err(SearchError::Cancelled),
                    Err(err) => {
                        tracing::warn!(error = %err, "retro view: fleet host count failed");
                    }
                }
            }

            // Every indicator is matched, in batches, against the OCSF observable columns (no
            // silent 200-IOC cap). Anything beyond `RETRO_MAX_INDICATORS` / the row budget is
            // reported in the response's SQL note rather than dropped silently.
            let scanned_indicators: Vec<String> = indicators
                .iter()
                .map(|i| i.trim().to_string())
                .filter(|i| !i.is_empty())
                .take(RETRO_MAX_INDICATORS)
                .collect();
            let indicators_capped = indicators
                .iter()
                .filter(|i| !i.trim().is_empty())
                .count()
                > scanned_indicators.len();
            let mut rows_capped = false;
            let mut matched_rows: Vec<BTreeMap<String, Value>> = Vec::new();
            if (!active_segs.is_empty() || has_cold) && !scanned_indicators.is_empty() {
                let mut projection: Vec<String> =
                    RETRO_OBSERVABLE_COLUMNS.iter().map(|c| c.to_string()).collect();
                projection.extend(
                    ["event_time_ms", "device.hostname", "src_endpoint.hostname"]
                        .into_iter()
                        .map(String::from),
                );
                // Fable rc15 P2-3: ONE hot + cold pass over every scanned indicator (one
                // `InSet` per observable column), not up to 50 sequential batch scans. Each row
                // is fetched once however many indicators it matches.
                if let Some(obs_filter) = retro_indicator_filter(&scanned_indicators) {
                    let plan = optimize_plan(NplPlan {
                        search: with_time_bounds(obs_filter, start_ms, end_ms),
                        stages: vec![
                            PipeStage::Sort(vec![SortKey {
                                field: "event_time_ms".to_string(),
                                descending: true,
                            }]),
                            PipeStage::Head(RETRO_VIEW_ROW_BUDGET + 1),
                            PipeStage::Table(projection),
                        ],
                    });
                    let mut qres = this.execute_plan_hot_and_cold_for_scope_with_cancel(
                        &plan,
                        &active_segs,
                        &snap,
                        &rbac,
                        &scope_clone,
                        Some(cancel.as_ref()),
                    )?;
                    if qres.rows.len() > RETRO_VIEW_ROW_BUDGET || qres.truncated {
                        rows_capped = true;
                        qres.rows.truncate(RETRO_VIEW_ROW_BUDGET);
                    }
                    if let Some(ref ctx) = vm_ctx {
                        ctx.charge_rows(&qres.rows)?;
                    }
                    matched_rows = qres.rows;
                }
            }
            if indicators_capped || rows_capped {
                tracing::warn!(
                    indicators = indicators.len(),
                    scanned = scanned_indicators.len(),
                    rows_capped,
                    "retro view: partial results (indicator or row cap reached)"
                );
            }

            // Index per-indicator and per-entity statistics.
            let norm_ind_map: HashMap<String, String> = indicators
                .iter()
                .map(|i| (i.trim().to_ascii_lowercase(), i.trim().to_string()))
                .collect();

            struct IndAgg {
                hits: u64,
                hosts: BTreeSet<String>,
                users: BTreeSet<String>,
                entity_hits: HashMap<(String, String), u64>,
                field_hits: BTreeMap<String, u64>,
                first_ms: Option<i64>,
                last_ms: Option<i64>,
            }
            let mut per_ind: HashMap<String, IndAgg> = HashMap::new();
            struct PivotAgg {
                iocs: BTreeSet<String>,
                first_ms: Option<i64>,
                last_ms: Option<i64>,
                sub: Option<String>,
            }
            let mut per_entity: HashMap<String, PivotAgg> = HashMap::new();

            for row in &matched_rows {
                let ts_ms = row.get("event_time_ms").and_then(json_to_i64);
                let host = row_non_empty_str(row, &["device.hostname", "src_endpoint.hostname"])
                    .map(str::to_string);
                let user = row_non_empty_str(row, &["actor.user.name", "user.name"])
                    .map(str::to_string);
                let ip = row_non_empty_str(row, &["src_endpoint.ip"]).map(str::to_string);

                let mut matched_inds_in_row: BTreeSet<String> = BTreeSet::new();
                for &ocsf_col in RETRO_OBSERVABLE_COLUMNS {
                    // Array leaves (`file.hashes.value`, ...) carry several values per cell.
                    for val in row_cell_strs(row, ocsf_col) {
                        let lc = val.trim().to_ascii_lowercase();
                        let Some(canonical_ind) = norm_ind_map.get(&lc) else {
                            continue;
                        };
                        matched_inds_in_row.insert(canonical_ind.clone());
                        let agg = per_ind.entry(canonical_ind.clone()).or_insert_with(|| IndAgg {
                            hits: 0,
                            hosts: BTreeSet::new(),
                            users: BTreeSet::new(),
                            entity_hits: HashMap::new(),
                            field_hits: BTreeMap::new(),
                            first_ms: None,
                            last_ms: None,
                        });
                        agg.hits += 1;
                        *agg.field_hits.entry(ocsf_col.to_string()).or_insert(0) += 1;
                        if let Some(ts) = ts_ms {
                            agg.first_ms = min_opt(agg.first_ms, ts);
                            agg.last_ms = max_opt(agg.last_ms, ts);
                        }
                        if let Some(ref h) = host {
                            agg.hosts.insert(h.clone());
                            env_hosts.insert(h.to_ascii_lowercase());
                            *agg.entity_hits
                                .entry((h.clone(), "asset".to_string()))
                                .or_insert(0) += 1;
                        }
                        if let Some(ref u) = user {
                            agg.users.insert(u.clone());
                            *agg.entity_hits
                                .entry((u.clone(), "user".to_string()))
                                .or_insert(0) += 1;
                        }
                    }
                }

                if !matched_inds_in_row.is_empty() {
                    let (entity_id, sub_val) = match effective_axis {
                        nanosiem_core::query::RetroAxis::User => (user.clone(), host.clone()),
                        _ => (host.clone().or_else(|| ip.clone()), ip.clone()),
                    };
                    if let Some(eid) = entity_id {
                        let pe = per_entity.entry(eid).or_insert_with(|| PivotAgg {
                            iocs: BTreeSet::new(),
                            first_ms: None,
                            last_ms: None,
                            sub: sub_val.clone(),
                        });
                        for ind in matched_inds_in_row {
                            pe.iocs.insert(ind);
                        }
                        if let Some(ts) = ts_ms {
                            pe.first_ms = min_opt(pe.first_ms, ts);
                            pe.last_ms = max_opt(pe.last_ms, ts);
                        }
                    }
                }
            }

            let total_hosts = (env_hosts.len() as u64).max(1);
            let verdict_for = |distinct_hosts: u64| -> RetroVerdict {
                RetroVerdict::from_ratio(distinct_hosts as f64 / total_hosts as f64)
            };

            let mut note = format!(
                "-- nano-ocsf retro submode={submode} axis={} indicators={} scanned={}",
                effective_axis.as_str(),
                indicators.len(),
                scanned_indicators.len()
            );
            if indicators_capped {
                note.push_str(&format!(
                    "\n-- PARTIAL: only the first {RETRO_MAX_INDICATORS} indicators were hunted"
                ));
            }
            if rows_capped {
                note.push_str(&format!(
                    "\n-- PARTIAL: matched events capped ({RETRO_VIEW_ROW_BUDGET} total); hit counts \
                     are lower bounds"
                ));
            }
            let sql_note =
                nanosiem_core::search::display_sql::DisplaySql::for_scope(note, &scope_clone);

            match submode {
                "summary" => {
                    let ind_val = indicators
                        .first()
                        .map(|i| i.trim().to_string())
                        .unwrap_or_default();
                    let agg = per_ind.remove(&ind_val);
                    let (hits, distinct_hosts, first_seen, last_seen, matched_fields, top_entities) =
                        match agg {
                            Some(a) => {
                                let mut mf: Vec<(String, u64)> = a.field_hits.into_iter().collect();
                                mf.sort_by(|x, y| y.1.cmp(&x.1));
                                let mut te: Vec<RetroTopEntity> = a
                                    .entity_hits
                                    .into_iter()
                                    .map(|((id, kind), hits)| RetroTopEntity { id, hits, kind })
                                    .collect();
                                te.sort_by(|x, y| y.hits.cmp(&x.hits).then_with(|| x.id.cmp(&y.id)));
                                te.truncate(20);
                                (
                                    a.hits,
                                    a.hosts.len() as u64,
                                    a.first_ms.map(format_epoch_ms_rfc3339),
                                    a.last_ms.map(format_epoch_ms_rfc3339),
                                    mf,
                                    te,
                                )
                            }
                            None => (0, 0, None, None, Vec::new(), Vec::new()),
                        };
                    let verdict = verdict_for(distinct_hosts).as_str().to_string();
                    let source = feed_name
                        .clone()
                        .or_else(|| lookup_table.clone())
                        .unwrap_or_else(|| "query".to_string());
                    Ok(RetroResponse {
                        submode: "summary".to_string(),
                        axis: effective_axis.as_str().to_string(),
                        total_hosts,
                        generated_sql: Some(sql_note),
                        indicator: Some(RetroIndicatorSummary {
                            indicator_type: infer_ioc_type(&ind_val).to_string(),
                            value: ind_val,
                            source,
                            campaign: feed_arg,
                            confidence: 0,
                            hits,
                            first_seen,
                            last_seen,
                            matched_fields,
                            distinct_hosts,
                            total_hosts,
                            verdict,
                            top_entities,
                        }),
                        total_indicators: None,
                        rows: None,
                        no_hits: None,
                        pivot_rows: None,
                        offset: None,
                        limit: None,
                        has_more: None,
                    })
                }
                "list" => {
                    let mut list_rows: Vec<RetroListRow> = Vec::new();
                    let mut no_hits: Vec<String> = Vec::new();
                    for ind in &scanned_indicators {
                        if let Some(a) = per_ind.get(ind) {
                            let hosts = a.hosts.len() as u64;
                            let field = a
                                .field_hits
                                .iter()
                                .max_by_key(|(_, &c)| c)
                                .map(|(f, _)| f.clone())
                                .unwrap_or_else(|| "ioc".to_string());
                            list_rows.push(RetroListRow {
                                value: ind.clone(),
                                indicator_type: infer_ioc_type(ind).to_string(),
                                hits: a.hits,
                                hosts,
                                total_hosts,
                                first_seen: a.first_ms.map(format_epoch_ms_rfc3339),
                                last_seen: a.last_ms.map(format_epoch_ms_rfc3339),
                                field,
                                verdict: verdict_for(hosts).as_str().to_string(),
                            });
                        } else {
                            no_hits.push(ind.clone());
                        }
                    }
                    match req_clone.sort.as_deref() {
                        Some("hits") => list_rows.sort_by(|a, b| b.hits.cmp(&a.hits)),
                        Some("last_seen") => list_rows.sort_by(|a, b| b.last_seen.cmp(&a.last_seen)),
                        _ => list_rows.sort_by(|a, b| {
                            a.hosts.cmp(&b.hosts).then_with(|| b.hits.cmp(&a.hits))
                        }),
                    }
                    let total_indicators = list_rows.len() as u64;
                    let offset = req_clone.offset.unwrap_or(0);
                    let limit = req_clone.limit.unwrap_or(100).clamp(1, 1_000);
                    let has_more = offset.saturating_add(limit) < list_rows.len();
                    let page: Vec<RetroListRow> =
                        list_rows.into_iter().skip(offset).take(limit).collect();

                    Ok(RetroResponse {
                        submode: "list".to_string(),
                        axis: effective_axis.as_str().to_string(),
                        total_hosts,
                        generated_sql: Some(sql_note),
                        indicator: None,
                        total_indicators: Some(total_indicators),
                        rows: Some(page),
                        no_hits: Some(no_hits),
                        pivot_rows: None,
                        offset: Some(offset),
                        limit: Some(limit),
                        has_more: Some(has_more),
                    })
                }
                _ => {
                    let mut pivot_rows: Vec<RetroPivotRow> = per_entity
                        .into_iter()
                        .map(|(eid, pe)| {
                            let worst_rank = pe
                                .iocs
                                .iter()
                                .map(|ind| {
                                    let h = per_ind
                                        .get(ind)
                                        .map(|a| a.hosts.len() as u64)
                                        .unwrap_or(0);
                                    match verdict_for(h) {
                                        RetroVerdict::Rare => 0u8,
                                        RetroVerdict::Uncommon => 1u8,
                                        RetroVerdict::Common => 2u8,
                                    }
                                })
                                .min()
                                .unwrap_or(0);
                            let worst_verdict = match worst_rank {
                                0 => "rare",
                                1 => "uncommon",
                                _ => "common",
                            };
                            RetroPivotRow {
                                name: eid.clone(),
                                id: eid,
                                sub: pe.sub,
                                iocs: pe.iocs.len() as u64,
                                indicators: pe.iocs.into_iter().take(20).collect(),
                                first_seen: pe.first_ms.map(format_epoch_ms_rfc3339),
                                last_seen: pe.last_ms.map(format_epoch_ms_rfc3339),
                                worst_verdict: worst_verdict.to_string(),
                            }
                        })
                        .collect();
                    pivot_rows.sort_by(|a, b| b.iocs.cmp(&a.iocs).then_with(|| a.id.cmp(&b.id)));
                    let offset = req_clone.offset.unwrap_or(0);
                    let limit = req_clone.limit.unwrap_or(100).clamp(1, 1_000);
                    let has_more = offset.saturating_add(limit) < pivot_rows.len();
                    let page: Vec<RetroPivotRow> =
                        pivot_rows.into_iter().skip(offset).take(limit).collect();

                    Ok(RetroResponse {
                        submode: "pivot".to_string(),
                        axis: effective_axis.as_str().to_string(),
                        total_hosts,
                        generated_sql: Some(sql_note),
                        indicator: None,
                        total_indicators: None,
                        rows: None,
                        no_hits: None,
                        pivot_rows: Some(page),
                        offset: Some(offset),
                        limit: Some(limit),
                        has_more: Some(has_more),
                    })
                }
            }
        })
        .await
    }
}

// ============================================================================
// Tier-B View & Signals/Risk Pure Builders
// ============================================================================

/// Case-insensitive equality OR-filter matching `indicators` against every
/// [`RETRO_OBSERVABLE_COLUMNS`] column (indicators are trimmed + lowercased; blanks skipped).
/// One `InSet` per observable column over every (trimmed, lowercased, de-duplicated)
/// indicator, sharing one `Arc` value list: the same pattern the retro-hunt job uses, so a
/// multi-indicator Retro hunt runs as ONE hot + cold scan (Fable rc15 P2-3). `None` when no
/// indicator is non-empty.
fn retro_indicator_filter(indicators: &[String]) -> Option<FilterExpr> {
    let mut seen = std::collections::HashSet::new();
    let values: Vec<String> = indicators
        .iter()
        .map(|ind| ind.trim().to_ascii_lowercase())
        .filter(|norm| !norm.is_empty() && seen.insert(norm.clone()))
        .collect();
    if values.is_empty() {
        return None;
    }
    let values = Arc::new(values);
    Some(FilterExpr::Or(
        RETRO_OBSERVABLE_COLUMNS
            .iter()
            .map(|&col| FilterExpr::InSet {
                field: col.to_string(),
                values: Arc::clone(&values),
            })
            .collect(),
    ))
}

fn collect_commands_before_view<F>(
    query: &nanosiem_core::Query,
    is_view: F,
) -> Vec<nanosiem_core::query::Command>
where
    F: Fn(&nanosiem_core::query::Command) -> bool,
{
    let (_, all_cmds) = unwind_parsed_query(query);
    let mut out = Vec::new();
    for cmd in all_cmds {
        if is_view(cmd) {
            break;
        }
        out.push(cmd.clone());
    }
    out
}

fn collect_commands_after_view<F>(
    query: &nanosiem_core::Query,
    is_view: F,
) -> Vec<nanosiem_core::query::Command>
where
    F: Fn(&nanosiem_core::query::Command) -> bool,
{
    let (_, all_cmds) = unwind_parsed_query(query);
    let mut seen_view = false;
    let mut out = Vec::new();
    for cmd in all_cmds {
        if seen_view {
            out.push(cmd.clone());
        } else if is_view(cmd) {
            seen_view = true;
        }
    }
    out
}

fn unwind_parsed_query(
    query: &nanosiem_core::Query,
) -> (&nanosiem_core::query::SearchExpr, Vec<&nanosiem_core::query::Command>) {
    let mut cmds = Vec::new();
    let mut cur = query;
    while let nanosiem_core::Query::Piped { source, command } = cur {
        cmds.push(command);
        cur = source;
    }
    cmds.reverse();
    match cur {
        nanosiem_core::Query::Search(expr) => (expr, cmds),
        nanosiem_core::Query::Piped { .. } => unreachable!(),
    }
}

fn tree_field_candidates<'a>(field: &'a str) -> Vec<&'a str> {
    match field {
        "parent_process_guid" | "parent_process_id" => vec![
            "process.parent_process.uid",
            "process.parent_process.pid",
            "parent_process_guid",
            "parent_process_id",
        ],
        "process_guid" | "process_id" => {
            vec!["process.uid", "process.pid", "process_guid", "process_id"]
        }
        "process_name" => vec!["process.name", "actor.process.name", "process_name"],
        "command_line" => vec!["process.cmd_line", "actor.process.cmd_line", "command_line"],
        "process_hash" => vec![
            "process.file.hashes.sha256",
            "process.file.hashes.value",
            "process_hash",
        ],
        "http_referrer" => vec!["http_request.referrer", "http_referrer"],
        "url" => vec!["http_request.url.url_string", "url"],
        "dest_host" => vec!["http_request.url.hostname", "dst_endpoint.hostname", "dest_host"],
        other => vec![other],
    }
}

fn read_tree_field_string(row: &Value, field: &str) -> Option<String> {
    for cand in tree_field_candidates(field) {
        if let Some(v) = super::pipes::get_row_field(row, cand) {
            let s = super::pipes::json_to_raw_string(v);
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed != "-" && trimmed != "--" {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// The ONE rarity rule (strict `<` against the configured threshold), matching the prevalence
/// repository, `handlers/assets.rs` and the `| prevalence` pipe.
fn prevalence_is_rare(host_count: u64, rarity_threshold: u64) -> bool {
    host_count < rarity_threshold
}

fn build_ocsf_tree_envelope(
    rows: &[Value],
    tree_info: &nanosiem_core::search::query_processing::TreeCommandInfo,
    prev_snap: Option<&nano_spool::types::PrevalenceSnapshot>,
    tenant_id: &str,
    rarity_threshold: u64,
) -> Value {
    use serde_json::json;

    if rows.is_empty() {
        return json!({
            "_display_type": "tree",
            "_tree_config": {
                "parent_field": tree_info.parent_field,
                "child_field": tree_info.child_field,
                "label_field": tree_info.label_field,
                "detail_field": tree_info.detail_field,
                "prevalence_field": tree_info.prevalence_field,
                "root_filter": tree_info.root_filter,
            },
            "_tree_nodes": [],
            "_tree_truncated": false,
            "_tree_note": Value::Null,
        });
    }

    let mut nodes_by_id: HashMap<String, &Value> = HashMap::new();
    let mut parent_of: HashMap<String, String> = HashMap::new();
    let mut children_of: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut all_child_ids: BTreeSet<String> = BTreeSet::new();
    let mut occurrence_counts: HashMap<String, usize> = HashMap::new();

    for row in rows {
        let Some(child_id) = read_tree_field_string(row, &tree_info.child_field) else {
            continue;
        };
        if child_id == "0" {
            continue;
        }
        all_child_ids.insert(child_id.clone());
        nodes_by_id.insert(child_id.clone(), row);
        *occurrence_counts.entry(child_id.clone()).or_insert(0) += 1;

        if !tree_info.parent_field.is_empty() {
            if let Some(parent_id) = read_tree_field_string(row, &tree_info.parent_field) {
                if parent_id != "0" && parent_id != child_id {
                    parent_of.insert(child_id.clone(), parent_id.clone());
                    children_of.entry(parent_id).or_default().insert(child_id);
                }
            }
        }
    }

    let root_ids: Vec<String> = all_child_ids
        .iter()
        .filter(|id| {
            parent_of
                .get(*id)
                .is_none_or(|p| !all_child_ids.contains(p))
        })
        .cloned()
        .collect();

    let mut flat_nodes: HashMap<String, Value> = HashMap::new();
    for id in &all_child_ids {
        let row = nodes_by_id.get(id).copied();
        let label = row
            .and_then(|r| read_tree_field_string(r, &tree_info.label_field))
            .unwrap_or_else(|| id.clone());
        let detail = tree_info
            .detail_field
            .as_deref()
            .and_then(|df| row.and_then(|r| read_tree_field_string(r, df)));
        let prevalence = tree_info.prevalence_field.as_deref().and_then(|pf| {
            let snap = prev_snap?;
            let val = row.and_then(|r| read_tree_field_string(r, pf))?;
            let lower_pf = pf.to_ascii_lowercase();
            let (kind, norm) = if lower_pf.contains("hash") {
                (PrevalenceEntityKind::FileHash, val.trim().to_ascii_lowercase())
            } else if lower_pf.contains("process.name") || lower_pf == "process_name" {
                (
                    PrevalenceEntityKind::ProcessName,
                    nano_spool::types::normalize_process_basename(&val)?,
                )
            } else if lower_pf.contains("src_endpoint.ip") || lower_pf.contains("src_ip") {
                (
                    PrevalenceEntityKind::SrcIp,
                    nano_spool::types::canonical_public_ip(&val)?.1,
                )
            } else if lower_pf.contains("ip") {
                (
                    PrevalenceEntityKind::DestIp,
                    nano_spool::types::canonical_public_ip(&val)?.1,
                )
            } else {
                (PrevalenceEntityKind::Domain, val.trim().trim_end_matches('.').to_ascii_lowercase())
            };
            let rec = snap
                .lookup_record_for_tenant(tenant_id, kind, &norm)
                .or_else(|| {
                    if kind == PrevalenceEntityKind::SrcIp {
                        snap.lookup_record_for_tenant(
                            tenant_id,
                            PrevalenceEntityKind::WebSrcIp,
                            &norm,
                        )
                    } else {
                        None
                    }
                })?;
            Some(json!({
                "host_count": rec.host_count,
                "is_rare": prevalence_is_rare(u64::from(rec.host_count), rarity_threshold),
            }))
        });

        let mut node = json!({
            "id": id,
            "label": label,
            "children": [],
        });
        if let Some(obj) = node.as_object_mut() {
            if let Some(d) = detail {
                obj.insert("detail".to_string(), Value::String(d));
            }
            if let Some(p) = prevalence {
                obj.insert("prevalence".to_string(), p);
            }
            if let Some(&cnt) = occurrence_counts.get(id) {
                obj.insert("occurrences".to_string(), json!(cnt));
            }
            if let Some(r) = row {
                obj.insert("_data".to_string(), r.clone());
            }
        }
        flat_nodes.insert(id.clone(), node);
    }

    fn assemble(
        id: &str,
        flat: &HashMap<String, Value>,
        children_of: &HashMap<String, BTreeSet<String>>,
        visited: &mut BTreeSet<String>,
        depth: usize,
        total: &mut usize,
    ) -> Value {
        *total += 1;
        if visited.contains(id) || depth > 15 || *total > 10_000 {
            return json!({ "id": id, "label": id, "children": [], "_truncated": true });
        }
        visited.insert(id.to_string());
        let mut node = flat
            .get(id)
            .cloned()
            .unwrap_or_else(|| json!({ "id": id, "label": id, "children": [] }));
        if let Some(kids) = children_of.get(id) {
            let built: Vec<Value> = kids
                .iter()
                .map(|cid| assemble(cid, flat, children_of, visited, depth + 1, total))
                .collect();
            if let Some(obj) = node.as_object_mut() {
                obj.insert("children".to_string(), Value::Array(built));
            }
        }
        visited.remove(id);
        node
    }

    let mut total_nodes = 0usize;
    let mut tree_nodes: Vec<Value> = root_ids
        .iter()
        .map(|rid| {
            let mut visited = BTreeSet::new();
            assemble(
                rid,
                &flat_nodes,
                &children_of,
                &mut visited,
                0,
                &mut total_nodes,
            )
        })
        .collect();

    if let Some(ref root_pat) = tree_info.root_filter {
        tree_nodes = filter_tree_subtrees(&tree_nodes, root_pat, &[]);
    }

    let note = if all_child_ids.is_empty() && !rows.is_empty() {
        Some(format!(
            "None of the {} matching events carry {}, so there is nothing to link ({} -> {})",
            rows.len(),
            tree_info.child_field,
            tree_info.parent_field,
            tree_info.child_field
        ))
    } else {
        None
    };

    json!({
        "_display_type": "tree",
        "_tree_config": {
            "parent_field": tree_info.parent_field,
            "child_field": tree_info.child_field,
            "label_field": tree_info.label_field,
            "detail_field": tree_info.detail_field,
            "prevalence_field": tree_info.prevalence_field,
            "root_filter": tree_info.root_filter,
        },
        "_tree_nodes": tree_nodes,
        "_tree_truncated": rows.len() >= 10_000,
        "_tree_note": note,
    })
}

fn filter_tree_subtrees(nodes: &[Value], pattern: &str, ancestors: &[Value]) -> Vec<Value> {
    // Hoist regex compilation ONCE per tree by batch-evaluating all unique labels in a single
    // `eval_condition_mask` pass instead of compiling `Regex::new` inside the per-node traversal!
    let precomputed_regex_matches: Option<std::collections::HashSet<String>> =
        if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() > 2 {
            let mut unique_labels: BTreeSet<String> = BTreeSet::new();
            collect_tree_node_labels(nodes, &mut unique_labels);
            let labels_vec: Vec<String> = unique_labels.into_iter().collect();
            let probe: Vec<Value> = labels_vec
                .iter()
                .map(|l| serde_json::json!({ "label": l }))
                .collect();
            let inner = &pattern[1..pattern.len() - 1];
            let cond = nanosiem_core::query::SearchExpr::FieldFilter {
                field: "label".to_string(),
                op: nanosiem_core::query::Comparator::Regex,
                value: nanosiem_core::query::Value::Regex(inner.to_string()),
            };
            let mask = super::pipes::eval_condition_mask(&probe, &cond).unwrap_or_default();
            let matched_set: std::collections::HashSet<String> = labels_vec
                .into_iter()
                .zip(mask)
                .filter_map(|(label, ok)| ok.then_some(label))
                .collect();
            Some(matched_set)
        } else {
            None
        };
    filter_tree_subtrees_inner(nodes, pattern, precomputed_regex_matches.as_ref(), ancestors)
}

fn collect_tree_node_labels(nodes: &[Value], out: &mut BTreeSet<String>) {
    for node in nodes {
        if let Some(label) = node.get("label").and_then(Value::as_str) {
            out.insert(label.to_string());
        }
        if let Some(children) = node.get("children").and_then(Value::as_array) {
            collect_tree_node_labels(children, out);
        }
    }
}

fn filter_tree_subtrees_inner(
    nodes: &[Value],
    pattern: &str,
    regex_matches: Option<&std::collections::HashSet<String>>,
    ancestors: &[Value],
) -> Vec<Value> {
    let mut out = Vec::new();
    for node in nodes {
        let label = node.get("label").and_then(Value::as_str).unwrap_or("");
        let is_match = match regex_matches {
            Some(set) => set.contains(label),
            None => tree_root_matches_glob(label, pattern),
        };
        if is_match {
            let mut matched = node.clone();
            if !ancestors.is_empty() {
                let anc: Vec<Value> = ancestors
                    .iter()
                    .map(|a| {
                        let mut c = a.clone();
                        if let Some(obj) = c.as_object_mut() {
                            obj.remove("children");
                        }
                        c
                    })
                    .collect();
                if let Some(obj) = matched.as_object_mut() {
                    obj.insert("_ancestors".to_string(), Value::Array(anc));
                }
            }
            out.push(matched);
        } else if let Some(children) = node.get("children").and_then(Value::as_array) {
            let mut next_anc = ancestors.to_vec();
            next_anc.push(node.clone());
            out.extend(filter_tree_subtrees_inner(
                children,
                pattern,
                regex_matches,
                &next_anc,
            ));
        }
    }
    out
}

fn tree_root_matches_glob(label: &str, pattern: &str) -> bool {
    let pat = pattern.to_ascii_lowercase();
    let text = label.to_ascii_lowercase();
    if pat.starts_with('*') && pat.ends_with('*') && pat.len() > 1 {
        text.contains(&pat[1..pat.len() - 1])
    } else if let Some(suf) = pat.strip_prefix('*') {
        text.ends_with(suf)
    } else if let Some(pre) = pat.strip_suffix('*') {
        text.starts_with(pre)
    } else {
        text == pat
    }
}

struct NanoLateralEdge {
    ts_ms: i64,
    timestamp: String,
    user: String,
    src_host: String,
    dest_host: String,
    src_ip: String,
    dest_ip: String,
    src_port: String,
    dest_port: String,
    method: String,
    method_detail: String,
    hop_number: u32,
    process_name: String,
    auth_type: String,
    auth_result: String,
    source_type: String,
}

fn normalize_short_host(host: &str) -> String {
    let lc = host.trim().to_ascii_lowercase();
    if lc.parse::<std::net::IpAddr>().is_ok() {
        return lc;
    }
    lc.split('.').next().unwrap_or(&lc).to_string()
}

fn detect_lateral_seed_from_ast(
    parsed: &nanosiem_core::Query,
    info: &nanosiem_core::search::query_processing::LateralCommandInfo,
) -> Option<(String, String)> {
    let (base, _) = unwind_parsed_query(parsed);
    fn walk(
        expr: &nanosiem_core::query::SearchExpr,
        want_field: Option<&str>,
    ) -> Option<(String, String)> {
        use nanosiem_core::query::{Comparator, SearchExpr, Value as CoreVal};
        match expr {
            SearchExpr::FieldFilter {
                field,
                op: Comparator::Eq,
                value,
            } => {
                let val_str = match value {
                    CoreVal::String(s) if !s.contains('*') && !s.contains('?') => s.clone(),
                    CoreVal::Ip(ip) => ip.to_string(),
                    _ => return None,
                };
                if let Some(wf) = want_field {
                    if field.eq_ignore_ascii_case(wf) {
                        return Some((field.clone(), val_str));
                    }
                    return None;
                }
                let canonical = match field.as_str() {
                    "user.name" | "actor.user.name" | "user" => Some("user"),
                    "device.hostname" | "src_endpoint.hostname" | "src_host" => Some("src_host"),
                    "dst_endpoint.hostname" | "dest_host" => Some("dest_host"),
                    "src_endpoint.ip" | "src_ip" => Some("src_ip"),
                    "dst_endpoint.ip" | "dest_ip" => Some("dest_ip"),
                    _ => None,
                }?;
                Some((canonical.to_string(), val_str))
            }
            SearchExpr::And(l, r) => walk(l, want_field).or_else(|| walk(r, want_field)),
            SearchExpr::Group(inner) => walk(inner, want_field),
            _ => None,
        }
    }
    walk(base, info.entity_field.as_deref())
}

fn detect_lateral_seed_from_rows(
    rows: &[BTreeMap<String, Value>],
    info: &nanosiem_core::search::query_processing::LateralCommandInfo,
) -> Option<(String, String)> {
    use nanosiem_core::query::LateralSeedType;
    if let Some(ref field) = info.entity_field {
        for r in rows {
            if let Some(v) = row_non_empty_str(r, &[field.as_str()]) {
                return Some((field.clone(), v.to_string()));
            }
        }
        return None;
    }
    let candidates: &[(&str, &[&str])] = match info.seed_type {
        LateralSeedType::User => &[("user", &["user.name", "actor.user.name"])],
        LateralSeedType::Host => &[
            ("src_host", &["device.hostname", "src_endpoint.hostname"]),
            ("src_ip", &["src_endpoint.ip"]),
            ("dest_host", &["dst_endpoint.hostname"]),
        ],
        LateralSeedType::Auto => &[
            ("src_host", &["device.hostname", "src_endpoint.hostname"]),
            ("src_ip", &["src_endpoint.ip"]),
            ("user", &["user.name", "actor.user.name"]),
        ],
    };
    for r in rows {
        for &(canonical, cols) in candidates {
            if let Some(v) = row_non_empty_str(r, cols) {
                return Some((canonical.to_string(), v.to_string()));
            }
        }
    }
    None
}

fn extract_nano_lateral_edge(
    row: &BTreeMap<String, Value>,
    hop: u32,
    want_auth: bool,
    want_net: bool,
    want_proc: bool,
) -> Option<NanoLateralEdge> {
    const LATERAL_PORTS: &[&str] = &["22", "135", "139", "445", "3389", "5985", "5986"];
    const REMOTE_EXEC_PROCS: &[&str] = &[
        "psexec",
        "wmic",
        "winrs",
        "wsmprovhost",
        "powershell",
        "ssh",
        "mstsc",
        "sc.exe",
        "schtasks",
    ];

    let cls = row.get("class_uid").and_then(json_to_i64).unwrap_or(0);
    let ts_ms = row.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
    let user = row_non_empty_str(row, &["user.name", "actor.user.name"])
        .unwrap_or("")
        .to_string();
    let src_ip = row_non_empty_str(row, &["src_endpoint.ip"])
        .unwrap_or("")
        .to_string();
    let dest_ip = row_non_empty_str(row, &["dst_endpoint.ip"])
        .unwrap_or("")
        .to_string();
    let mut src_host = row_non_empty_str(row, &["src_endpoint.hostname"])
        .unwrap_or("")
        .to_string();
    let mut dest_host = row_non_empty_str(row, &["dst_endpoint.hostname"])
        .unwrap_or("")
        .to_string();
    let device_host = row_non_empty_str(row, &["device.hostname"])
        .unwrap_or("")
        .to_string();

    if cls == 3002 {
        // On auth events, `device.hostname` is typically the target host being logged into.
        if dest_host.is_empty() {
            dest_host = device_host.clone();
        }
        if src_host.is_empty() && !src_ip.is_empty() {
            src_host = src_ip.clone();
        }
    } else {
        if src_host.is_empty() {
            src_host = device_host.clone();
        }
        if dest_host.is_empty() && !dest_ip.is_empty() {
            dest_host = dest_ip.clone();
        }
    }

    if (src_host.is_empty() && src_ip.is_empty()) || (dest_host.is_empty() && dest_ip.is_empty()) {
        return None;
    }
    if !src_host.is_empty()
        && !dest_host.is_empty()
        && normalize_short_host(&src_host) == normalize_short_host(&dest_host)
    {
        return None;
    }

    let src_port = row
        .get("src_endpoint.port")
        .map(super::pipes::json_to_raw_string)
        .unwrap_or_default();
    let dest_port = row
        .get("dst_endpoint.port")
        .map(super::pipes::json_to_raw_string)
        .unwrap_or_default();
    let proc_name = row_non_empty_str(row, &["process.name"])
        .unwrap_or("")
        .to_string();
    let auth_type = row_non_empty_str(row, &["logon_type"])
        .map(str::to_string)
        .or_else(|| {
            row.get("logon_type_id")
                .and_then(json_to_i64)
                .map(|id| match id {
                    2 => "Interactive".to_string(),
                    3 => "Network".to_string(),
                    10 => "RemoteInteractive".to_string(),
                    other => other.to_string(),
                })
        })
        .unwrap_or_default();
    let auth_result = row_non_empty_str(row, &["status"])
        .unwrap_or("")
        .to_string();
    let source_type = row_non_empty_str(row, &["source_type", "_source_type"])
        .unwrap_or("")
        .to_string();

    let (method, method_detail) = match cls {
        3002 if want_auth => {
            let detail = match auth_type.to_ascii_lowercase().as_str() {
                s if s.contains("remote") || s.contains("rdp") || dest_port == "3389" => "rdp",
                s if s.contains("network") || dest_port == "445" => "smb",
                s if s.contains("ssh") || dest_port == "22" => "ssh",
                _ => "kerberos",
            };
            ("auth".to_string(), detail.to_string())
        }
        4001 if want_net => {
            let detail = match dest_port.as_str() {
                "3389" => "rdp",
                "445" | "139" => "smb",
                "22" => "ssh",
                "5985" | "5986" => "winrm",
                "135" => "rpc",
                _ if LATERAL_PORTS.contains(&dest_port.as_str()) => "other",
                _ => "network",
            };
            ("network".to_string(), detail.to_string())
        }
        1007 if want_proc => {
            let plc = proc_name.to_ascii_lowercase();
            let matched_tool = REMOTE_EXEC_PROCS.iter().find(|&&t| plc.contains(t));
            let Some(&tool) = matched_tool else {
                return None;
            };
            ("process".to_string(), tool.to_string())
        }
        _ => return None,
    };

    Some(NanoLateralEdge {
        ts_ms,
        timestamp: format_epoch_ms_rfc3339(ts_ms),
        user,
        src_host,
        dest_host,
        src_ip,
        dest_ip,
        src_port,
        dest_port,
        method,
        method_detail,
        hop_number: hop,
        process_name: proc_name,
        auth_type,
        auth_result,
        source_type,
    })
}

fn build_nano_lateral_output(
    edges: &[NanoLateralEdge],
    seed_field: &str,
    seed_value: &str,
    lateral_info: &nanosiem_core::search::query_processing::LateralCommandInfo,
    elapsed_ms: u128,
) -> (Value, Vec<Value>) {
    use serde_json::json;

    let seed_kind = if seed_field.contains("user") {
        "user"
    } else {
        "host"
    };
    let seed_norm = normalize_short_host(seed_value);
    let mut nodes_map: BTreeMap<String, (String, &'static str, u32, u64, String)> = BTreeMap::new();
    let mut agg_edges: BTreeMap<(String, String, String), (u64, String, String)> = BTreeMap::new();
    let mut unique_hosts: BTreeSet<String> = BTreeSet::new();
    let mut evidence: BTreeMap<String, Value> = BTreeMap::new();

    nodes_map.insert(
        seed_norm.clone(),
        (seed_value.to_string(), seed_kind, 0, 0, "00:00".to_string()),
    );

    for e in edges {
        let src_label = if !e.src_host.is_empty() {
            e.src_host.clone()
        } else {
            e.src_ip.clone()
        };
        let dst_label = if !e.dest_host.is_empty() {
            e.dest_host.clone()
        } else {
            e.dest_ip.clone()
        };
        if !src_label.is_empty() {
            unique_hosts.insert(normalize_short_host(&src_label));
        }
        if !dst_label.is_empty() {
            unique_hosts.insert(normalize_short_host(&dst_label));
        }
        let hhmm = e
            .timestamp
            .get(11..16)
            .unwrap_or("00:00")
            .to_string();

        let src_key = normalize_short_host(&src_label);
        let dst_key = normalize_short_host(&dst_label);

        let se = nodes_map.entry(src_key.clone()).or_insert_with(|| {
            (src_label.clone(), "host", e.hop_number, 0, hhmm.clone())
        });
        se.2 = se.2.min(e.hop_number);
        se.3 += 1;

        let de = nodes_map.entry(dst_key.clone()).or_insert_with(|| {
            (dst_label.clone(), "host", e.hop_number + 1, 0, hhmm.clone())
        });
        de.2 = de.2.min(e.hop_number + 1);
        de.3 += 1;

        let m_full = format!("{}-{}", e.method, e.method_detail);
        let detail = if !e.user.is_empty() {
            format!("{} · {}", e.method_detail, e.user)
        } else {
            e.method_detail.clone()
        };
        let ae = agg_edges
            .entry((src_label.clone(), dst_label.clone(), m_full))
            .or_insert_with(|| (0, hhmm.clone(), detail));
        ae.0 += 1;

        let ev_entry = evidence.entry(dst_label.clone()).or_insert_with(|| {
            json!({ "auth": [], "network": [], "process": [] })
        });
        let tab = match e.method.as_str() {
            "auth" => "auth",
            "process" => "process",
            _ => "network",
        };
        if let Some(arr) = ev_entry.get_mut(tab).and_then(Value::as_array_mut) {
            if arr.len() < 12 {
                arr.push(json!({
                    "at": hhmm,
                    "user": e.user,
                    "source": src_label,
                    "peer": dst_label,
                    "port": e.dest_port,
                    "result": e.auth_result,
                    "name": e.process_name,
                }));
            }
        }
    }

    let mut nodes: Vec<Value> = nodes_map
        .iter()
        .map(|(k, (label, kind, hop, count, first_seen))| {
            let role = if k == &seed_norm { "seed" } else { "pivot" };
            let band = if *hop >= 2 { "high" } else { "medium" };
            json!({
                "id": label,
                "type": kind,
                "hop": hop,
                "label": label,
                "sub": kind,
                "band": band,
                "role": role,
                "firstSeen": first_seen,
                "events": count,
            })
        })
        .collect();
    nodes.sort_by_key(|n| n["hop"].as_u64().unwrap_or(0));

    let graph_edges: Vec<Value> = agg_edges
        .into_iter()
        .map(|((from, to, method), (count, first_seen, detail))| {
            json!({
                "from": from,
                "to": to,
                "method": method,
                "detail": detail,
                "count": count,
                "firstSeen": first_seen,
                "band": "medium",
            })
        })
        .collect();

    let max_hop = nodes
        .iter()
        .filter_map(|n| n["hop"].as_u64())
        .max()
        .unwrap_or(0);
    let method_names: Vec<&str> = lateral_info.methods.iter().map(|m| m.as_str()).collect();
    let critical_path: Vec<String> = nodes
        .iter()
        .filter_map(|n| n["id"].as_str().map(str::to_string))
        .collect();

    let meta_row = json!({
        "_display_type": "lateral",
        "_lateral_config": {
            "seed_field": seed_field,
            "seed_value": seed_value,
            "max_hops": lateral_info.max_hops,
            "methods": method_names,
            "total_edges": edges.len(),
            "unique_hosts": unique_hosts.len(),
            "elapsed_ms": elapsed_ms,
        },
        "_lateral_graph": {
            "nodes": nodes,
            "edges": graph_edges,
            "critical_path": critical_path,
            "critical_edges": [],
            "evidence": evidence,
            "summary": {
                "seed": { "kind": seed_kind, "id": seed_value },
                "method": "auto",
                "maxHops": max_hop,
                "windowLabel": "",
                "windowStart": edges.first().map(|e| e.timestamp.clone()).unwrap_or_default(),
                "windowEnd": edges.last().map(|e| e.timestamp.clone()).unwrap_or_default(),
                "hops": max_hop,
                "nodes": nodes_map.len(),
                "edges": edges.len(),
                "reachCritical": 0,
                "reachCrown": 0,
                "deadEnds": 0,
                "truncated": false,
                "originalNodes": nodes_map.len(),
            }
        }
    });

    let edge_rows: Vec<Value> = edges
        .iter()
        .map(|e| {
            json!({
                "timestamp": e.timestamp,
                "user": e.user,
                "src_host": e.src_host,
                "dest_host": e.dest_host,
                "src_ip": e.src_ip,
                "dest_ip": e.dest_ip,
                "src_port": e.src_port,
                "dest_port": e.dest_port,
                "method": e.method,
                "method_detail": e.method_detail,
                "hop_number": e.hop_number,
                "process_name": e.process_name,
                "auth_type": e.auth_type,
                "auth_result": e.auth_result,
                "source_type": e.source_type,
            })
        })
        .collect();

    (meta_row, edge_rows)
}

fn build_ocsf_cloud_view_envelope(
    rows: &[BTreeMap<String, Value>],
    cloud_info: &nanosiem_core::search::query_processing::CloudCommandInfo,
    raw_query: &str,
) -> Value {
    use nanosiem_core::search::CloudUserActivity;
    use serde_json::json;

    let mut providers: BTreeMap<String, u64> = BTreeMap::new();
    let mut services: BTreeMap<String, u64> = BTreeMap::new();
    let mut regions: BTreeMap<String, u64> = BTreeMap::new();
    let mut accounts: BTreeMap<String, u64> = BTreeMap::new();
    let mut resource_types: BTreeMap<String, u64> = BTreeMap::new();
    let mut change_types: BTreeMap<String, u64> = BTreeMap::new();

    // resource_id -> (name, type, count, first_ms, last_ms, change_types)
    let mut resources: BTreeMap<String, (String, String, u64, i64, i64, BTreeSet<String>)> =
        BTreeMap::new();
    // user -> (events, services, regions, ips, fails, perm_changes, deletes, mfa_yes, mfa_no)
    #[allow(clippy::type_complexity)]
    let mut users: BTreeMap<
        String,
        (u64, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, u64, u64, u64, u64, u64),
    > = BTreeMap::new();

    let mut events_out: Vec<Value> = Vec::with_capacity(rows.len().min(200));

    for row in rows {
        let ts_ms = row.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
        let provider = row_non_empty_str(row, &["cloud.provider"])
            .unwrap_or("")
            .to_string();
        let service = row_non_empty_str(row, &["api.service.name", "metadata.product.name"])
            .unwrap_or("")
            .to_string();
        let region = row_non_empty_str(row, &["cloud.region"])
            .unwrap_or("")
            .to_string();
        let account = row_non_empty_str(row, &["cloud.account.uid", "cloud.account.name"])
            .unwrap_or("")
            .to_string();
        let user = row_non_empty_str(row, &["actor.user.name", "user.name", "actor.user.uid"])
            .unwrap_or("")
            .to_string();
        let src_ip = row_non_empty_str(row, &["src_endpoint.ip"])
            .unwrap_or("")
            .to_string();
        let operation = row_non_empty_str(row, &["api.operation", "activity_name"])
            .unwrap_or("")
            .to_string();
        let status = row_non_empty_str(row, &["status"]).unwrap_or("").to_string();
        let act_id = row.get("activity_id").and_then(json_to_i64).unwrap_or(0);
        let change_type = match act_id {
            1 => "create",
            2 => "read",
            3 => "update",
            4 => "delete",
            _ => "",
        };
        let res_id = row_non_empty_str(row, &["resources.uid", "resource.uid", "dst_endpoint.uid"])
            .unwrap_or("")
            .to_string();
        let res_name = row_non_empty_str(row, &["resources.name", "resource.name"])
            .unwrap_or(&res_id)
            .to_string();
        let res_type = row_non_empty_str(row, &["resources.type", "resource.type"])
            .unwrap_or("")
            .to_string();
        let mfa_used = row.get("actor.session.is_mfa").and_then(Value::as_bool);

        if !provider.is_empty() {
            *providers.entry(provider.clone()).or_insert(0) += 1;
        }
        if !service.is_empty() {
            *services.entry(service.clone()).or_insert(0) += 1;
        }
        if !region.is_empty() {
            *regions.entry(region.clone()).or_insert(0) += 1;
        }
        if !account.is_empty() {
            *accounts.entry(account.clone()).or_insert(0) += 1;
        }
        if !res_type.is_empty() {
            *resource_types.entry(res_type.clone()).or_insert(0) += 1;
        }
        if !change_type.is_empty() {
            *change_types.entry(change_type.to_string()).or_insert(0) += 1;
        }

        if !res_id.is_empty() {
            let r = resources.entry(res_id.clone()).or_insert_with(|| {
                (
                    res_name.clone(),
                    res_type.clone(),
                    0,
                    ts_ms,
                    ts_ms,
                    BTreeSet::new(),
                )
            });
            r.2 += 1;
            r.3 = r.3.min(ts_ms);
            r.4 = r.4.max(ts_ms);
            if !change_type.is_empty() {
                r.5.insert(change_type.to_string());
            }
        }

        if !user.is_empty() {
            let u = users.entry(user.clone()).or_insert_with(|| {
                (0, BTreeSet::new(), BTreeSet::new(), BTreeSet::new(), 0, 0, 0, 0, 0)
            });
            u.0 += 1;
            if !service.is_empty() {
                u.1.insert(service.clone());
            }
            if !region.is_empty() {
                u.2.insert(region.clone());
            }
            if !src_ip.is_empty() {
                u.3.insert(src_ip.clone());
            }
            let status_lc = status.to_ascii_lowercase();
            if status_lc.contains("fail") || status_lc.contains("error") || status_lc.contains("denied") {
                u.4 += 1;
            }
            let op_lc = operation.to_ascii_lowercase();
            if op_lc.contains("policy") || op_lc.contains("role") || op_lc.contains("iam") {
                u.5 += 1;
            }
            if change_type == "delete" || op_lc.starts_with("delete") {
                u.6 += 1;
            }
            match mfa_used {
                Some(true) => u.7 += 1,
                Some(false) => u.8 += 1,
                None => {}
            }
        }

        if events_out.len() < 200 {
            let mut ev = format_ocsf_row_for_ui(row, true);
            ensure_uuid_id(row, &mut ev);
            if let Some(obj) = ev.as_object_mut() {
                obj.insert("cloud_provider".to_string(), Value::String(provider));
                obj.insert("cloud_service".to_string(), Value::String(service));
                obj.insert("cloud_region".to_string(), Value::String(region));
                obj.insert("cloud_account_id".to_string(), Value::String(account));
                obj.insert("user".to_string(), Value::String(user));
                obj.insert("src_ip".to_string(), Value::String(src_ip));
                obj.insert("event_type".to_string(), Value::String(operation));
                obj.insert("change_type".to_string(), Value::String(change_type.to_string()));
                if let Some(mfa) = mfa_used {
                    obj.insert("mfa_used".to_string(), json!(mfa));
                }
            }
            events_out.push(ev);
        }
    }

    let to_facet_list = |m: BTreeMap<String, u64>| -> Vec<Value> {
        let mut pairs: Vec<(String, u64)> = m.into_iter().collect();
        pairs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        pairs.truncate(20);
        pairs
            .into_iter()
            .map(|(v, c)| json!({ "value": v, "count": c }))
            .collect()
    };

    let summary = json!({
        "cloud_provider": to_facet_list(providers),
        "cloud_service": to_facet_list(services),
        "cloud_region": to_facet_list(regions),
        "cloud_account_id": to_facet_list(accounts),
        "resource_type": to_facet_list(resource_types),
        "change_type": to_facet_list(change_types),
    });

    let mut resource_rows: Vec<Value> = resources
        .into_iter()
        .map(|(rid, (name, rtype, cnt, first_ms, last_ms, cts))| {
            json!({
                "resource_id": rid,
                "resource_name": name,
                "resource_type": rtype,
                "event_count": cnt,
                "first_seen": format_epoch_ms_rfc3339(first_ms),
                "last_seen": format_epoch_ms_rfc3339(last_ms),
                "change_types": cts.into_iter().collect::<Vec<_>>(),
            })
        })
        .collect();
    resource_rows.sort_by(|a, b| {
        b["event_count"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["event_count"].as_u64().unwrap_or(0))
    });
    resource_rows.truncate(100);

    let mut user_activity: Vec<CloudUserActivity> = Vec::with_capacity(users.len());
    let mut mfa_users: Vec<Value> = Vec::new();
    for (u_name, (cnt, svcs, regs, ips, fails, perms, dels, mfa_y, mfa_n)) in users {
        let mut risk_indicators = Vec::new();
        if cnt > 0 && (fails as f64 / cnt as f64) > 0.3 {
            risk_indicators.push("high_fail_rate".to_string());
        }
        if perms > 0 && fails > 0 {
            risk_indicators.push("privilege_escalation".to_string());
        }
        if regs.len() > 2 {
            risk_indicators.push("multi_region".to_string());
        }
        if mfa_n > 0 {
            risk_indicators.push("no_mfa".to_string());
            mfa_users.push(json!({
                "user": u_name,
                "services": svcs.iter().cloned().collect::<Vec<_>>(),
                "mfa_count": mfa_y,
                "no_mfa_count": mfa_n,
            }));
        }
        if dels > 5 {
            risk_indicators.push("high_delete".to_string());
        }
        user_activity.push(CloudUserActivity {
            user: u_name,
            event_count: cnt,
            distinct_services: svcs.len() as u64,
            distinct_regions: regs.len() as u64,
            distinct_ips: ips.len() as u64,
            fail_count: fails,
            permission_change_count: perms,
            delete_count: dels,
            mfa_count: mfa_y,
            no_mfa_count: mfa_n,
            risk_indicators,
        });
    }
    user_activity.sort_by(|a, b| b.event_count.cmp(&a.event_count));

    let total_count = rows.len() as u64;
    let mut cloud_view = json!({
        "_display_type": "cloud",
        "_cloud_group_by": cloud_info.group_by.as_str(),
        "_cloud_principal": cloud_info.principal,
        "_cloud_account": cloud_info.account,
        "_cloud_summary": summary,
        "_cloud_events": events_out,
        "_cloud_pagination": {
            "total_count": total_count,
            "offset": 0,
            "limit": 200,
            "has_more": total_count > 200,
        },
        "_cloud_resources": resource_rows,
        "_cloud_query": raw_query,
    });
    if cloud_info.show_mfa {
        cloud_view["_cloud_mfa"] = json!({ "users": mfa_users });
    }
    if !user_activity.is_empty() {
        cloud_view["_cloud_user_activity"] = json!(user_activity);
    }
    cloud_view
}

fn extract_retro_spec(
    parsed: &nanosiem_core::Query,
) -> (
    nanosiem_core::query::RetroAxis,
    Vec<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    use nanosiem_core::query::{Command, Comparator, RetroAxis, SearchExpr, Value as CoreVal};

    let (base, cmds) = unwind_parsed_query(parsed);
    let axis = cmds
        .iter()
        .rev()
        .find_map(|c| match c {
            Command::Retro { axis } => Some(*axis),
            _ => None,
        })
        .unwrap_or(RetroAxis::Indicator);

    fn find_ioc(
        expr: &SearchExpr,
    ) -> Option<(Vec<String>, Option<String>, Option<String>, Option<String>)> {
        match expr {
            SearchExpr::IocMatch {
                values,
                feed,
                lookup,
            } => {
                let vals = values
                    .iter()
                    .map(|v| match v {
                        CoreVal::String(s) => s.clone(),
                        other => other.to_string(),
                    })
                    .collect();
                Some((
                    vals,
                    feed.as_ref().map(|f| f.name.clone()),
                    feed.as_ref().map(|f| f.arg.clone()),
                    lookup.as_ref().map(|l| l.table.clone()),
                ))
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => find_ioc(l).or_else(|| find_ioc(r)),
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => find_ioc(inner),
            _ => None,
        }
    }

    if let Some((vals, fnm, farg, lkp)) = find_ioc(base) {
        return (axis, vals, fnm, farg, lkp);
    }

    // Graceful fallback if an analyst writes `dst_endpoint.ip="1.2.3.4" | retro`.
    let fallback_val = match base {
        SearchExpr::FieldFilter {
            op: Comparator::Eq,
            value,
            ..
        } => match value {
            CoreVal::String(s) => Some(s.clone()),
            CoreVal::Ip(ip) => Some(ip.to_string()),
            _ => None,
        },
        _ => None,
    };
    (
        axis,
        fallback_val.into_iter().collect(),
        None,
        None,
        None,
    )
}

fn normalize_baseline_dim_label(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "process.name" | "actor.process.name" | "process_name" => "process_name".to_string(),
        "dst_endpoint.ip" | "dest_ip" => "dest_ip".to_string(),
        "dst_endpoint.port" | "dest_port" => "dest_port".to_string(),
        "query.hostname" | "http_request.url.hostname" | "dst_endpoint.hostname" | "domain" => {
            "domain".to_string()
        }
        "actor.user.name" | "user.name" | "user" => "user".to_string(),
        "device.hostname" | "src_endpoint.hostname" | "src_host" | "host" => "host".to_string(),
        "api.operation" | "api_operation" => "api_operation".to_string(),
        other => other.to_string(),
    }
}

/// Map an OCSF observable / resource type label (or a legacy stamped risk type) onto the Risk
/// store's canonical `entity_type` vocabulary — the SAME values the ClickHouse `dataset=risk`
/// source and `/api/risk` emit (`email`, `cloud_account`, `hash`, `ip`, `hostname`, `user`;
/// `ENTITY_TYPE_PRECEDENCE`). `RiskNotableConfig` per-type overrides are keyed by these values,
/// so `hostname` must stay `hostname` (never `host`) and `email` must stay `email` (never `user`).
/// Unrecognized labels are returned lowercased and resolved by [`canonical_risk_entity_type`].
fn normalize_ocsf_entity_type_label(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hostname" | "host" | "host name" | "device" | "device hostname" => "hostname".to_string(),
        "ip" | "ip address" | "ip_address" | "ipaddress" => "ip".to_string(),
        "user" | "user name" | "username" | "user_name" | "account" => "user".to_string(),
        "email" | "email address" | "email_address" | "email_addr" => "email".to_string(),
        "hash" | "file hash" | "file_hash" | "hashes" | "fingerprint" => "hash".to_string(),
        "cloud_account" | "cloud account" | "resource uid" => {
            nanosiem_core::risk::clickhouse_sql::CLOUD_ACCOUNT_ENTITY_TYPE.to_string()
        }
        other => other.to_string(),
    }
}

/// Resolve one finding row's canonical entity type exactly like the ClickHouse risk source's
/// `row_entity_type` `multiIf` and `/api/risk` (`resolve_finding_row_entity_type`): an `@` makes
/// it an `email`; otherwise a stamped type in the canonical set wins; otherwise the value decides
/// (`ip`, then dotted → `hostname`, else `user`).
fn canonical_risk_entity_type(entity: &str, stamped: Option<&str>) -> &'static str {
    use nanosiem_core::risk::clickhouse_sql::CLOUD_ACCOUNT_ENTITY_TYPE;
    if entity.contains('@') {
        return "email";
    }
    if let Some(stamped) = stamped {
        match normalize_ocsf_entity_type_label(stamped).as_str() {
            "ip" => return "ip",
            "hostname" => return "hostname",
            "user" => return "user",
            "hash" => return "hash",
            t if t == CLOUD_ACCOUNT_ENTITY_TYPE => return CLOUD_ACCOUNT_ENTITY_TYPE,
            _ => {}
        }
    }
    if entity.parse::<std::net::IpAddr>().is_ok() {
        return "ip";
    }
    if entity.contains('.') {
        return "hostname";
    }
    "user"
}

/// Precedence rank of a canonical entity type (lower = more specific), as the ClickHouse risk
/// source's `argMin(row_entity_type, indexOf(ENTITY_TYPE_PRECEDENCE, …))` resolves ONE type per
/// entity value (NAN-5659).
fn risk_entity_type_rank(entity_type: &str) -> usize {
    use nanosiem_core::risk::clickhouse_sql::ENTITY_TYPE_PRECEDENCE;
    ENTITY_TYPE_PRECEDENCE
        .iter()
        .position(|t| *t == entity_type)
        .unwrap_or(ENTITY_TYPE_PRECEDENCE.len())
}

fn first_str_from_json_val(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_string())
        }
        Value::Array(arr) => arr.iter().find_map(first_str_from_json_val),
        _ => None,
    }
}

/// Pushed-down scan filter excluding `RuleMode::Live` bake-in findings (`class_uid=2004`) BEFORE
/// top-K row capping so noisy bake-in rules can never crowd real Alerting findings out of
/// `dataset=risk`, `| risk`, or `/api/risk`.
pub(crate) fn not_live_bakein_finding_filter() -> FilterExpr {
    FilterExpr::Not(Box::new(FilterExpr::Or(vec![
        FilterExpr::Compare {
            field: "finding_info.analytic.state_id".to_string(),
            op: CmpOp::Eq,
            value: "3".to_string(),
        },
        FilterExpr::Compare {
            field: "finding_info.analytic.state".to_string(),
            op: CmpOp::Eq,
            value: "experimental".to_string(),
        },
        FilterExpr::Compare {
            field: "finding_info.types".to_string(),
            op: CmpOp::Eq,
            value: "detection_match".to_string(),
        },
        // Audit P1-2: the finding-rate breaker's summary finding names no entity; it must not
        // become a phantom `unknown` entity in `dataset=risk` / `/api/risk`.
        FilterExpr::Compare {
            field: "finding_info.types".to_string(),
            op: CmpOp::Eq,
            value: super::finding_breaker::FINDING_RATE_CAP_TYPE.to_string(),
        },
        FilterExpr::Compare {
            field: "unmapped.rule_mode".to_string(),
            op: CmpOp::Eq,
            value: "live".to_string(),
        },
        FilterExpr::Compare {
            field: "rule_mode".to_string(),
            op: CmpOp::Eq,
            value: "live".to_string(),
        },
        FilterExpr::Compare {
            field: "unmapped.signal_type".to_string(),
            op: CmpOp::Eq,
            value: "detection_match".to_string(),
        },
        FilterExpr::Compare {
            field: "signal_type".to_string(),
            op: CmpOp::Eq,
            value: "detection_match".to_string(),
        },
    ])))
}

/// Exact column projection for `dataset=risk` `class_uid=2004` scans.
///
/// Covers every canonical OCSF `1.10.0` field, legacy `unmapped.*` / `unmapped_tail` fallback,
/// and RBAC origin-provenance column read by `finding_origin_visible_row`,
/// `normalize_signal_row_from_ocsf_2004`, `first_canonical_2004_entity_and_type`,
/// `rollup_entity_risk_rows`, and `extract_risk_row_mitre_tactics` while excluding wide
/// `raw_data` and full `evidences` payloads (projecting only the narrow
/// `evidences.data.source_type` leaf when `include_evidence_origins` is true).
fn risk_dataset_2004_projection_columns(include_evidence_origins: bool) -> Vec<String> {
    let mut cols: Vec<String> = [
        "_id",
        "event_time_ms",
        "class_uid",
        "source_type",
        "metadata.uid",
        "metadata.log_source",
        "metadata.correlation_uid",
        "metadata.labels",
        "finding_info.uid",
        "finding_info.title",
        "finding_info.types",
        "finding_info.data_sources",
        "finding_info.analytic.uid",
        "finding_info.analytic.name",
        "finding_info.analytic.state_id",
        "finding_info.analytic.state",
        "finding_info.analytic.algorithm",
        "observables",
        "observables.value",
        "observables.type",
        "resources",
        "resources.uid",
        "resources.name",
        "resources.type",
        "attacks",
        "attacks[].tactics",
        "attacks.tactics",
        "attacks.tactics.uid",
        "attacks.tactics.name",
        "attacks.tactic.uid",
        "attacks.tactic.name",
        "severity",
        "risk_score",
        "risk_level_id",
        "risk_details",
        "rule_id",
        "rule_name",
        "rule_mode",
        "signal_type",
        "risk_entity",
        "entity_type",
        "message",
        "actor.user.name",
        "user.name",
        "device.hostname",
        "src_endpoint.ip",
        "unmapped",
        "unmapped.origin_source_types",
        "unmapped.origin_source_types_csv",
        "unmapped.rule_id",
        "unmapped.rule_name",
        "unmapped.rule_mode",
        "unmapped.signal_type",
        "unmapped.severity",
        "unmapped.risk_score",
        "unmapped.risk_entity",
        "unmapped.risk_entity_type",
        "unmapped.mitre_tactics",
        "unmapped.mitre_tactic",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    if include_evidence_origins {
        cols.push("evidences.data.source_type".to_string());
    }
    cols
}

/// Narrow 2004 projection for `dataset=signals` queries whose base filter is `*` and whose first
/// pipe stage is a simple `stats`/`chart` aggregation without complex eval expressions and without
/// referencing `raw_data` or full `evidences`.
///
/// Returns `None` (falling back to full-width scan) whenever any field could touch `raw_data`,
/// `evidences`, a wildcard, or a conditional/expression aggregation, guaranteeing 100% soundness.
fn signals_simple_stats_projection_columns(
    cmds: &[&nanosiem_core::query::Command],
    include_evidence_origins: bool,
) -> Option<Vec<String>> {
    use nanosiem_core::query::Command;

    let (aggregations, group_by) = match cmds.first()? {
        Command::Stats {
            aggregations,
            group_by,
        }
        | Command::Chart {
            aggregations,
            group_by,
        } => (aggregations, group_by),
        _ => return None,
    };

    let mut extra_fields: Vec<String> = Vec::new();
    let is_wide_or_ambiguous = |name: &str| -> bool {
        let lc = name.to_ascii_lowercase();
        lc.is_empty()
            || lc.contains('*')
            || lc == "raw_data"
            || lc.starts_with("raw_data.")
            || lc == "raw"
            || lc == "_raw"
            || lc == "evidences"
            || lc.starts_with("evidences.")
            || lc == "evidences[]"
            || lc.starts_with("evidences[].")
    };

    let mut collect_field = |raw: &str| -> bool {
        let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
        if is_wide_or_ambiguous(trimmed) {
            return false;
        }
        let mapped = super::fields::map_udm_to_ocsf_field(trimmed);
        if is_wide_or_ambiguous(mapped.as_ref()) {
            return false;
        }
        for candidate in [trimmed, mapped.as_ref()] {
            extra_fields.push(candidate.to_string());
            if let Some((root, _)) = candidate.split_once('.') {
                let root = root.trim_end_matches("[]");
                if !root.is_empty() {
                    extra_fields.push(root.to_string());
                }
            }
            if candidate.eq_ignore_ascii_case("domain") {
                extra_fields.push("http_request.url.hostname".to_string());
            }
        }
        true
    };

    for agg in aggregations {
        if agg.condition.is_some() || agg.field_expr.is_some() {
            return None;
        }
        if let Some(ref f) = agg.field {
            if !collect_field(f) {
                return None;
            }
        }
    }
    if let Some(groups) = group_by {
        for g in groups {
            if !collect_field(g) {
                return None;
            }
        }
    }

    let mut cols: BTreeSet<String> =
        risk_dataset_2004_projection_columns(include_evidence_origins)
            .into_iter()
            .collect();
    for base_col in [
        "id",
        "time",
        "severity_id",
        "matched_log_id",
        "evidences.uid",
        "unmapped.matched_log_id",
        "detection_path",
        "unmapped.detection_path",
    ] {
        cols.insert(base_col.to_string());
    }
    cols.extend(extra_fields);
    Some(cols.into_iter().collect())
}

fn first_canonical_2004_entity_and_type(row: &Value) -> (Option<String>, Option<String>) {
    // Canonical OCSF 1.10.0 `observables[]` first (nested array OR JSON string OR flattened Dremel leaf),
    // then `resources[0]` (nested array OR JSON string OR flattened Dremel leaf).
    let parse_arr = |v: &Value| -> Option<Vec<Value>> {
        match v {
            Value::Array(arr) => Some(arr.clone()),
            Value::String(s) if s.trim().starts_with('[') => {
                serde_json::from_str::<Vec<Value>>(s.trim()).ok()
            }
            _ => None,
        }
    };
    if let Some(arr) = row.get("observables").and_then(parse_arr) {
        for obs in &arr {
            if let Some(val) = obs
                .get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let et = obs
                    .get("type")
                    .and_then(Value::as_str)
                    .map(normalize_ocsf_entity_type_label)
                    .filter(|s| !s.is_empty() && s != "other");
                return (Some(val.to_string()), et);
            }
        }
    }
    if let Some(val) = super::pipes::get_row_field(row, "observables.value")
        .and_then(first_str_from_json_val)
    {
        let et = super::pipes::get_row_field(row, "observables.type")
            .and_then(first_str_from_json_val)
            .map(|s| normalize_ocsf_entity_type_label(&s))
            .filter(|s| !s.is_empty() && s != "other");
        return (Some(val), et);
    }
    if let Some(arr) = row.get("resources").and_then(parse_arr) {
        if let Some(res0) = arr.first() {
            let entity = res0
                .get("uid")
                .or_else(|| res0.get("name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let et = res0
                .get("type")
                .and_then(Value::as_str)
                .map(normalize_ocsf_entity_type_label)
                .filter(|s| !s.is_empty() && s != "other");
            if entity.is_some() {
                return (entity, et);
            }
        }
    }
    if let Some(val) = super::pipes::get_row_field(row, "resources.uid")
        .or_else(|| super::pipes::get_row_field(row, "resources.name"))
        .and_then(first_str_from_json_val)
    {
        let et = super::pipes::get_row_field(row, "resources.type")
            .and_then(first_str_from_json_val)
            .map(|s| normalize_ocsf_entity_type_label(&s))
            .filter(|s| !s.is_empty() && s != "other");
        return (Some(val), et);
    }
    (None, None)
}

fn base_non_empty_str<'a>(base: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(s) = super::pipes::get_row_field(base, k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s);
        }
    }
    None
}

fn normalize_signal_row_from_ocsf_2004(row: &BTreeMap<String, Value>) -> Value {
    let mut base = super::pipes::prepare_row_for_post_pipeline(row, true);
    let (canonical_entity, canonical_entity_type) = first_canonical_2004_entity_and_type(&base);
    let canonical_signal_type = super::pipes::get_row_field(&base, "finding_info.types")
        .and_then(|v| match v {
            Value::Array(arr) => arr.first().and_then(Value::as_str),
            Value::String(s) => Some(s.as_str()),
            _ => None,
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let canonical_analytic_uid = super::pipes::get_row_field(&base, "finding_info.analytic.uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let canonical_analytic_name = super::pipes::get_row_field(&base, "finding_info.analytic.name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let canonical_analytic_algo =
        super::pipes::get_row_field(&base, "finding_info.analytic.algorithm")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    let canonical_corr_uid = super::pipes::get_row_field(&base, "metadata.correlation_uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let canonical_risk_details = super::pipes::get_row_field(&base, "risk_details")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // Read all fallback fields from `base` (which already unpacked `unmapped_tail`!).
    let rule_id = canonical_analytic_uid
        .or_else(|| {
            base_non_empty_str(
                &base,
                &[
                    "finding_info.analytic.uid",
                    "rule_id",
                    "finding_info.uid",
                    "unmapped.rule_id",
                    "metadata.uid",
                ],
            )
            .map(str::to_string)
        })
        .unwrap_or_default();
    let rule_name = canonical_analytic_name
        .or_else(|| {
            base_non_empty_str(
                &base,
                &[
                    "finding_info.analytic.name",
                    "rule_name",
                    "finding_info.title",
                    "unmapped.rule_name",
                    "message",
                ],
            )
            .map(str::to_string)
        })
        .unwrap_or_default();
    let severity = base_non_empty_str(&base, &["severity", "unmapped.severity"])
        .unwrap_or("medium")
        .to_string();
    let risk_score = super::pipes::get_row_field(&base, "risk_score")
        .or_else(|| super::pipes::get_row_field(&base, "unmapped.risk_score"))
        .or_else(|| super::pipes::get_row_field(&base, "risk_level_id"))
        .and_then(super::pipes::json_to_f64)
        .unwrap_or_else(|| severity_default_risk_score(&severity));
    let risk_entity = canonical_entity
        .or_else(|| {
            base_non_empty_str(
                &base,
                &[
                    "risk_entity",
                    "unmapped.risk_entity",
                    "actor.user.name",
                    "user.name",
                    "device.hostname",
                    "src_endpoint.ip",
                ],
            )
            .map(str::to_string)
        })
        .unwrap_or_else(|| "unknown".to_string());
    let matched_log_id = base_non_empty_str(
        &base,
        &["matched_log_id", "evidences.uid", "unmapped.matched_log_id"],
    )
    .unwrap_or("")
    .to_string();
    let detection_path = canonical_analytic_algo
        .or_else(|| {
            base_non_empty_str(
                &base,
                &[
                    "finding_info.analytic.algorithm",
                    "detection_path",
                    "unmapped.detection_path",
                ],
            )
            .map(str::to_string)
        })
        .unwrap_or_else(|| "scheduled".to_string());

    if let Some(obj) = base.as_object_mut() {
        obj.entry("rule_id".to_string())
            .or_insert_with(|| Value::String(rule_id));
        obj.entry("rule_name".to_string())
            .or_insert_with(|| Value::String(rule_name));
        obj.entry("severity".to_string())
            .or_insert_with(|| Value::String(severity));
        obj.entry("risk_score".to_string())
            .or_insert_with(|| serde_json::json!(risk_score));
        obj.entry("risk_entity".to_string())
            .or_insert_with(|| Value::String(risk_entity));
        if let Some(et) = canonical_entity_type {
            obj.entry("entity_type".to_string())
                .or_insert_with(|| Value::String(et));
        }
        obj.entry("matched_log_id".to_string())
            .or_insert_with(|| Value::String(matched_log_id));
        obj.entry("detection_path".to_string())
            .or_insert_with(|| Value::String(detection_path));
        if let Some(st) = canonical_signal_type {
            obj.entry("signal_type".to_string())
                .or_insert_with(|| Value::String(st));
        }
        if let Some(corr) = canonical_corr_uid {
            obj.entry("dedup_hash".to_string())
                .or_insert_with(|| Value::String(corr));
        }
        if let Some(details) = canonical_risk_details {
            obj.entry("risk_details".to_string())
                .or_insert_with(|| Value::String(details));
        }
    }
    base
}

fn severity_default_risk_score(severity: &str) -> f64 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "fatal" => 80.0,
        "high" => 60.0,
        "medium" => 40.0,
        "low" => 20.0,
        _ => 10.0,
    }
}

/// `true` for the finding-rate breaker's summary `2004` finding (audit P1-2), on a raw or
/// normalized row (`finding_info.types`, the normalized `signal_type`, or the `unmapped` marker).
fn is_finding_rate_cap_summary_value(row: &Value) -> bool {
    use super::finding_breaker::{FINDING_RATE_CAP_MARKER, FINDING_RATE_CAP_TYPE};
    let is_cap = |v: &Value| match v {
        Value::Array(arr) => arr.iter().any(|item| {
            item.as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(FINDING_RATE_CAP_TYPE))
        }),
        Value::String(s) => s
            .split(',')
            .any(|p| p.trim_matches(|c: char| c.is_whitespace() || "[]\"".contains(c))
                .eq_ignore_ascii_case(FINDING_RATE_CAP_TYPE)),
        _ => false,
    };
    super::pipes::get_row_field(row, "finding_info.types").is_some_and(is_cap)
        || super::pipes::get_row_field(row, "unmapped.signal_type")
            .or_else(|| super::pipes::get_row_field(row, "signal_type"))
            .is_some_and(is_cap)
        || super::pipes::get_row_field(row, &format!("unmapped.{FINDING_RATE_CAP_MARKER}"))
            .is_some_and(|v| !v.is_null())
}

/// Per-row `dataset=risk` contribution of a normalized `2004` signal row (`None` for `RuleMode::Live`
/// bake-in findings). `ts_ms` is `None` when the row carries no timestamp.
fn risk_dataset_row_contribution(
    row: &Value,
) -> Option<(super::risk_aggregate::RiskContribution, bool)> {
    // P2-7 / NAN-6085: Exclude RuleMode::Live bake-in findings from entity risk rollups.
    // Read canonical OCSF 1.10.0 (`finding_info.analytic.state_id == 3`, `state == "experimental"`,
    // `finding_info.types`) FIRST, with legacy `unmapped.*` fallback for existing segments.
    let is_live_bakein = super::pipes::get_row_field(row, "finding_info.analytic.state_id")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
        })
        .is_some_and(|id| id == 3)
        || super::pipes::get_row_field(row, "finding_info.analytic.state")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("experimental"))
        || super::pipes::get_row_field(row, "finding_info.types")
            .is_some_and(|v| match v {
                Value::Array(arr) => arr.iter().any(|item| {
                    item.as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case("detection_match"))
                }),
                Value::String(s) => s.eq_ignore_ascii_case("detection_match"),
                _ => false,
            })
        || super::pipes::get_row_field(row, "unmapped.rule_mode")
            .or_else(|| super::pipes::get_row_field(row, "rule_mode"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("live"))
        || super::pipes::get_row_field(row, "unmapped.signal_type")
            .or_else(|| super::pipes::get_row_field(row, "signal_type"))
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("detection_match"));
    if is_live_bakein || is_finding_rate_cap_summary_value(row) {
        return None;
    }
    let (canonical_entity, canonical_entity_type) = first_canonical_2004_entity_and_type(row);
    // A finding that names no entity (or the legacy `"unknown"` placeholder) contributes to no
    // entity: the ClickHouse risk source filters `risk_entity != '' AND risk_entity != 'unknown'`
    // and `/api/risk` drops it too, so it must never become a phantom `unknown` entity here.
    let entity = canonical_entity.or_else(|| {
        super::pipes::get_row_field(row, "risk_entity")
            .or_else(|| super::pipes::get_row_field(row, "unmapped.risk_entity"))
            .or_else(|| super::pipes::get_row_field(row, "actor.user.name"))
            .or_else(|| super::pipes::get_row_field(row, "user.name"))
            .or_else(|| super::pipes::get_row_field(row, "device.hostname"))
            .or_else(|| super::pipes::get_row_field(row, "src_endpoint.ip"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })?;
    if is_placeholder_risk_entity(&entity) {
        return None;
    }

    let stamped_type = canonical_entity_type.or_else(|| {
        super::pipes::get_row_field(row, "entity_type")
            .or_else(|| super::pipes::get_row_field(row, "unmapped.risk_entity_type"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    });
    let entity_type = canonical_risk_entity_type(&entity, stamped_type.as_deref()).to_string();

    let ts = super::pipes::extract_row_timestamp_ms(row);
    let severity = super::pipes::get_row_field(row, "severity")
        .and_then(Value::as_str)
        .unwrap_or("medium")
        .to_string();
    let raw_score = super::pipes::get_row_field(row, "risk_score")
        .and_then(super::pipes::json_to_f64)
        .unwrap_or_else(|| severity_default_risk_score(&severity));
    let rule_id = super::pipes::get_row_field(row, "rule_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let rule_name = super::pipes::get_row_field(row, "rule_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let type_rank = risk_entity_type_rank(&entity_type);
    Some((
        super::risk_aggregate::RiskContribution {
            entity,
            entity_type,
            type_rank,
            ts_ms: ts.unwrap_or(0),
            score: raw_score,
            rule_id,
            rule_name,
            severity,
            tactics: extract_risk_row_mitre_tactics(row),
        },
        ts.is_some(),
    ))
}

const RISK_DATASET_DAY_MS: i64 = 86_400_000;
const RISK_DATASET_WEEK_MS: i64 = 7 * RISK_DATASET_DAY_MS;

/// `true` for the legacy placeholder entity a finding carries when it names nobody.
fn is_placeholder_risk_entity(entity: &str) -> bool {
    let t = entity.trim();
    t.is_empty() || t.eq_ignore_ascii_case("unknown")
}

/// The tenant's read-time risk inputs: the 4-tier TTL decay curve
/// (`system_settings.decay_*`), Postgres `risk_clears` boundaries and the watchlist
/// `EntityScoreWeights`. The SAME three inputs `/api/risk` (`risk_rollups_with_meta_sync_at`)
/// and the ClickHouse `dataset=risk` source (`RiskQueryConfig`) bind, so the nano `dataset=risk`
/// scores equal the Risk page / leaderboard and `RiskNotableConfig` thresholds see them.
#[derive(Debug, Clone, Default)]
pub(crate) struct RiskDatasetInputs {
    pub decay: nanosiem_core::risk::RiskDecayConfig,
    pub cleared: HashMap<String, DateTime<Utc>>,
    pub weights: nanosiem_core::risk::score_weights::EntityScoreWeights,
}

impl RiskDatasetInputs {
    /// Convert a resolved ClickHouse-path [`RiskQueryConfig`] (decay + cleared boundaries +
    /// weights) into the per-entity map form used by the nano rollups.
    fn from_query_config(cfg: nanosiem_core::risk::clickhouse_sql::RiskQueryConfig) -> Self {
        let cleared = cfg
            .cleared
            .entities()
            .iter()
            .zip(cfg.cleared.boundaries_micros())
            .filter(|(entity, _)| !entity.is_empty())
            .filter_map(|(entity, us)| {
                DateTime::<Utc>::from_timestamp_micros(*us).map(|at| (entity.clone(), at))
            })
            .collect();
        Self {
            weights: cfg.cleared.score_weights().clone(),
            decay: cfg.decay,
            cleared,
        }
    }

    fn decay_factors(&self) -> [f64; 4] {
        [
            self.decay.decay_0_24h,
            self.decay.decay_1_3d,
            self.decay.decay_3_5d,
            self.decay.decay_5_7d,
        ]
    }

    /// `true` when the finding at `ts_ms` is at or before the entity's latest clear (the
    /// ClickHouse source keeps strictly post-clear findings: `ts > boundary`).
    fn is_cleared(&self, entity: &str, ts_ms: i64) -> bool {
        // NAN-6140: clears are folded to `risk_entity_key` (ASCII-lowercased), so the
        // lookup must be case-insensitive or `JSmith` keeps its pre-clear findings.
        nanosiem_core::risk::clickhouse_sql::cleared_at_for(&self.cleared, entity)
            .is_some_and(|at| ts_ms.saturating_mul(1_000) <= at.timestamp_micros())
    }
}

/// How long a resolved [`RiskDatasetInputs`] snapshot is served before re-reading Postgres
/// (mirrors `RISK_CONFIG_CACHE_TTL`: clears / decay edits are rare).
const RISK_DATASET_INPUTS_TTL: std::time::Duration = std::time::Duration::from_secs(60);
/// Upper bound on one Postgres resolution from the (blocking) search worker.
const RISK_DATASET_INPUTS_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Snapshots keyed by `tenant_cache_key(watch_tenant)` (Fable rc15 R2-1): the watchlist
/// weights are tenant-scoped, so one tenant never serves another's (or the dedicated) inputs.
type RiskDatasetInputsMap = HashMap<String, (Instant, Arc<RiskDatasetInputs>)>;
type CachedRiskDatasetInputs = Mutex<RiskDatasetInputsMap>;
static RISK_DATASET_INPUTS_CACHE: OnceLock<CachedRiskDatasetInputs> = OnceLock::new();

/// Store `inputs` for `key`, keeping the map bounded: expired entries go first, and if it
/// is still at [`nanosiem_core::risk::config_provider::MAX_CACHED_TENANTS`] the map is
/// cleared (every entry is re-read within one TTL anyway).
fn store_risk_dataset_inputs(
    map: &mut RiskDatasetInputsMap,
    key: String,
    inputs: Arc<RiskDatasetInputs>,
    now: Instant,
) {
    use nanosiem_core::risk::config_provider::MAX_CACHED_TENANTS;
    if map.len() >= MAX_CACHED_TENANTS && !map.contains_key(&key) {
        map.retain(|_, (at, _)| now.saturating_duration_since(*at) < RISK_DATASET_INPUTS_TTL);
        if map.len() >= MAX_CACHED_TENANTS {
            map.clear();
        }
    }
    map.insert(key, (now, inputs));
}
static RISK_DATASET_CONFIG_PROVIDER: OnceLock<
    Arc<nanosiem_core::risk::config_provider::RiskQueryConfigProvider>,
> = OnceLock::new();

/// Decay-band cut-offs (ms) anchored at the `dataset=risk` evaluation instant.
#[derive(Debug, Clone, Copy)]
struct RiskDatasetCutoffs {
    cutoff_24h_ms: i64,
    cutoff_3d_ms: i64,
    cutoff_5d_ms: i64,
    cutoff_7d_ms: i64,
}

impl RiskDatasetCutoffs {
    fn at(anchor_ms: i64) -> Self {
        Self {
            cutoff_24h_ms: anchor_ms.saturating_sub(RISK_DATASET_DAY_MS),
            cutoff_3d_ms: anchor_ms.saturating_sub(3 * RISK_DATASET_DAY_MS),
            cutoff_5d_ms: anchor_ms.saturating_sub(5 * RISK_DATASET_DAY_MS),
            cutoff_7d_ms: anchor_ms.saturating_sub(RISK_DATASET_WEEK_MS),
        }
    }

    /// Decay band of `ts_ms`: 0 = last 24h (and anything newer), 1 = 1-3d, 2 = 3-5d,
    /// 3 = 5-7d, `None` = older than 7 days (excluded) — the ClickHouse `DECAY_FACTOR_EXPR`.
    fn band(&self, ts_ms: i64) -> Option<usize> {
        if ts_ms >= self.cutoff_24h_ms {
            Some(0)
        } else if ts_ms >= self.cutoff_3d_ms {
            Some(1)
        } else if ts_ms >= self.cutoff_5d_ms {
            Some(2)
        } else if ts_ms >= self.cutoff_7d_ms {
            Some(3)
        } else {
            None
        }
    }

    fn instants(&self) -> [i64; 4] {
        [
            self.cutoff_24h_ms,
            self.cutoff_3d_ms,
            self.cutoff_5d_ms,
            self.cutoff_7d_ms,
        ]
    }
}

struct DatasetEntityRiskAcc {
    entity_type: String,
    entity_type_rank: usize,
    /// Undecayed score sums per decay band (0 = 24h, 1 = 1-3d, 2 = 3-5d, 3 = 5-7d).
    band_scores: [f64; 4],
    findings_24h: u64,
    findings_7d: u64,
    rules_24h: BTreeSet<String>,
    rules_7d: BTreeSet<String>,
    tactics_24h: BTreeSet<String>,
    tactics_7d: BTreeSet<String>,
    last_ts_ms: i64,
    last_rule_name: String,
    last_severity: String,
}

impl DatasetEntityRiskAcc {
    fn new(entity_type: String, rank: usize) -> Self {
        Self {
            entity_type,
            entity_type_rank: rank,
            band_scores: [0.0; 4],
            findings_24h: 0,
            findings_7d: 0,
            rules_24h: BTreeSet::new(),
            rules_7d: BTreeSet::new(),
            tactics_24h: BTreeSet::new(),
            tactics_7d: BTreeSet::new(),
            last_ts_ms: i64::MIN,
            last_rule_name: String::new(),
            last_severity: String::new(),
        }
    }

    /// ONE type per entity value, by precedence (NAN-5659) — not "newest finding wins".
    fn observe_type(&mut self, entity_type: &str, rank: usize) {
        if rank < self.entity_type_rank {
            self.entity_type = entity_type.to_string();
            self.entity_type_rank = rank;
        }
    }

    fn observe_last(&mut self, ts_ms: i64, rule_name: &str, severity: &str) {
        if ts_ms >= self.last_ts_ms {
            self.last_ts_ms = ts_ms;
            self.last_rule_name = rule_name.to_string();
            self.last_severity = severity.to_string();
        }
    }
}

/// Fold one normalized `2004` row into `by_entity` (the per-row `dataset=risk` logic).
fn accumulate_risk_dataset_row(
    by_entity: &mut BTreeMap<String, DatasetEntityRiskAcc>,
    row: &Value,
    end_anchor_ms: i64,
    cutoffs: &RiskDatasetCutoffs,
    inputs: &RiskDatasetInputs,
) {
    let Some((c, has_ts)) = risk_dataset_row_contribution(row) else {
        return;
    };
    let ts_ms = if has_ts { c.ts_ms } else { end_anchor_ms };
    let Some(band) = cutoffs.band(ts_ms) else {
        return;
    };
    if inputs.is_cleared(&c.entity, ts_ms) {
        return;
    }
    let acc = by_entity
        .entry(c.entity)
        .or_insert_with(|| DatasetEntityRiskAcc::new(c.entity_type.clone(), c.type_rank));
    acc.observe_type(&c.entity_type, c.type_rank);
    acc.band_scores[band] += c.score;
    acc.findings_7d += 1;
    if !c.rule_id.is_empty() {
        acc.rules_7d.insert(c.rule_id.clone());
    }
    acc.tactics_7d.extend(c.tactics.iter().cloned());
    if band == 0 {
        acc.findings_24h += 1;
        if !c.rule_id.is_empty() {
            acc.rules_24h.insert(c.rule_id);
        }
        acc.tactics_24h.extend(c.tactics);
    }
    acc.observe_last(ts_ms, &c.rule_name, &c.severity);
}

/// Fold one pre-summed hourly bucket. The caller guarantees the bucket's hour lies wholly
/// inside one decay band, wholly on one side of the entity's clear, and before the anchor hour.
fn accumulate_risk_dataset_bucket(
    by_entity: &mut BTreeMap<String, DatasetEntityRiskAcc>,
    entity: &str,
    entity_type: &str,
    b: &super::risk_aggregate::HourBucket,
    cutoffs: &RiskDatasetCutoffs,
    inputs: &RiskDatasetInputs,
) {
    let Some(band) = cutoffs.band(b.min_ts_ms) else {
        return;
    };
    if inputs.is_cleared(entity, b.min_ts_ms) {
        return;
    }
    let acc = by_entity
        .entry(entity.to_string())
        .or_insert_with(|| DatasetEntityRiskAcc::new(entity_type.to_string(), b.type_rank));
    acc.observe_type(entity_type, b.type_rank);
    acc.band_scores[band] += b.sum_score;
    acc.findings_7d += b.count;
    acc.rules_7d.extend(b.rules.iter().cloned());
    acc.tactics_7d.extend(b.tactics.iter().cloned());
    if band == 0 {
        acc.findings_24h += b.count;
        acc.rules_24h.extend(b.rules.iter().cloned());
        acc.tactics_24h.extend(b.tactics.iter().cloned());
    }
    acc.observe_last(b.last_ts_ms, &b.last_rule_name, &b.last_severity);
}

/// Entity risk rows from normalized `2004` rows with the built-in defaults (shipped decay
/// curve, nothing cleared, no watchlist weights).
#[cfg(test)]
pub(crate) fn rollup_entity_risk_rows(signal_rows: &[Value], end_anchor_ms: i64) -> Vec<Value> {
    rollup_entity_risk_rows_with_inputs(signal_rows, end_anchor_ms, &RiskDatasetInputs::default())
}

/// Entity risk rows from normalized `2004` rows with the tenant's decay / clears / weights.
pub(crate) fn rollup_entity_risk_rows_with_inputs(
    signal_rows: &[Value],
    end_anchor_ms: i64,
    inputs: &RiskDatasetInputs,
) -> Vec<Value> {
    let cutoffs = RiskDatasetCutoffs::at(end_anchor_ms);
    let mut by_entity: BTreeMap<String, DatasetEntityRiskAcc> = BTreeMap::new();
    for row in signal_rows {
        accumulate_risk_dataset_row(&mut by_entity, row, end_anchor_ms, &cutoffs, inputs);
    }
    finish_risk_dataset_rows(by_entity, inputs)
}

/// Final rows: per-band sums times the tenant's band factor, rounded (`round()` like the
/// ClickHouse source), then the watchlist weight `round(base * (1 + w))`.
fn finish_risk_dataset_rows(
    by_entity: BTreeMap<String, DatasetEntityRiskAcc>,
    inputs: &RiskDatasetInputs,
) -> Vec<Value> {
    use nanosiem_core::risk::score_weights::weighted_score;
    use serde_json::json;
    let factors = inputs.decay_factors();
    let mut rows: Vec<(i64, i64, String, Value)> = by_entity
        .into_iter()
        .map(|(entity, acc)| {
            let decayed_24h = acc.band_scores[0] * factors[0];
            let decayed_7d: f64 = acc
                .band_scores
                .iter()
                .zip(factors)
                .map(|(s, f)| s * f)
                .sum();
            let base_24h = decayed_24h.round_ties_even() as i64;
            let base_7d = decayed_7d.round_ties_even() as i64;
            let w = inputs.weights.weight(&entity);
            let s24 = weighted_score(base_24h, w);
            let s7 = weighted_score(base_7d, w);
            let r24 = acc.band_scores[0].round_ties_even() as i64;
            let r7 = acc.band_scores.iter().sum::<f64>().round_ties_even() as i64;
            let row = json!({
                "entity": entity,
                "risk_entity": entity,
                "entity_type": acc.entity_type,
                "risk_score": s24.max(s7),
                "score_24h": s24,
                "score_7d": s7,
                "raw_score_24h": r24,
                "raw_score_7d": r7,
                "findings_24h": acc.findings_24h,
                "findings_7d": acc.findings_7d,
                "distinct_rules_24h": acc.rules_24h.len(),
                "distinct_rules_7d": acc.rules_7d.len(),
                "distinct_tactics_24h": acc.tactics_24h.len(),
                "distinct_tactics_7d": acc.tactics_7d.len(),
                "last_finding_at": format_epoch_ms_rfc3339(acc.last_ts_ms),
                "last_rule_name": acc.last_rule_name,
                "last_severity": acc.last_severity,
            });
            (s24, s7, entity, row)
        })
        .collect();

    rows.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    rows.into_iter().map(|(_, _, _, r)| r).collect()
}

fn push_unique_tactic(out: &mut Vec<String>, s: &str) {
    let trimmed = s.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

fn extract_tactic_obj(out: &mut Vec<String>, obj: &serde_json::Map<String, Value>) {
    // Canonical OCSF 1.10.0 `attacks[].tactics[]` (plural array of tactic objects).
    if let Some(tactics_arr) = obj.get("tactics").and_then(Value::as_array) {
        for t in tactics_arr {
            extract_tactic_val(out, t);
        }
        return;
    }
    // Single `tactic` object or direct tactic `{ uid, name }`.
    let tactic_obj = obj
        .get("tactic")
        .and_then(Value::as_object)
        .unwrap_or(obj);
    if let Some(uid) = tactic_obj
        .get("uid")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        push_unique_tactic(out, uid);
    } else if let Some(name) = tactic_obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        push_unique_tactic(out, name);
    }
}

fn extract_tactic_val(out: &mut Vec<String>, val: &Value) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                extract_tactic_val(out, item);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    extract_tactic_val(out, &parsed);
                    return;
                }
            }
            for part in trimmed.split(',') {
                push_unique_tactic(out, part);
            }
        }
        Value::Object(obj) => extract_tactic_obj(out, obj),
        _ => {}
    }
}

/// Extract distinct MITRE ATT&CK tactic identifiers from a `2004` detection finding.
/// Reads canonical OCSF `1.10.0` `attacks[].tactics[].uid` / `attacks[].tactic.{uid,name}`
/// FIRST, falling back to legacy `unmapped.mitre_tactics` / `unmapped.mitre_tactic`
/// for older segments.
fn extract_risk_row_mitre_tactics(row: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // 1. Canonical OCSF 1.10.0 `attacks[]` / Dremel 2-level `attacks[].tactics` (`uid` / `name`).
    for key in [
        "attacks[].tactics",
        "attacks.tactics",
        "attacks.tactics.uid",
        "attacks",
    ] {
        if let Some(v) = row.get(key) {
            extract_tactic_val(&mut out, v);
        }
    }
    if out.is_empty() {
        if let Some(v) = super::pipes::get_row_field(row, "attacks.tactics.uid") {
            extract_tactic_val(&mut out, v);
        }
    }
    if out.is_empty() {
        if let Some(v) = super::pipes::get_row_field(row, "attacks.tactics.name") {
            extract_tactic_val(&mut out, v);
        }
    }
    if out.is_empty() {
        if let Some(v) = super::pipes::get_row_field(row, "attacks.tactic.uid") {
            extract_tactic_val(&mut out, v);
        }
    }
    if out.is_empty() {
        if let Some(v) = super::pipes::get_row_field(row, "attacks.tactic.name") {
            extract_tactic_val(&mut out, v);
        }
    }
    // 2. Backwards-compatible legacy `unmapped.mitre_tactics` / `unmapped["mitre_tactics"]`.
    if let Some(v) = super::pipes::get_row_field(row, "unmapped.mitre_tactics") {
        extract_tactic_val(&mut out, v);
    }
    if let Some(v) = super::pipes::get_row_field(row, "unmapped.mitre_tactic") {
        extract_tactic_val(&mut out, v);
    }
    if let Some(unmapped) = row.get("unmapped") {
        match unmapped {
            Value::Object(map) => {
                if let Some(v) = map.get("mitre_tactics") {
                    extract_tactic_val(&mut out, v);
                }
                if let Some(v) = map.get("mitre_tactic") {
                    extract_tactic_val(&mut out, v);
                }
            }
            Value::String(s) => {
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(s.trim()) {
                    if let Some(v) = map.get("mitre_tactics") {
                        extract_tactic_val(&mut out, v);
                    }
                    if let Some(v) = map.get("mitre_tactic") {
                        extract_tactic_val(&mut out, v);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn seed_asset_identity_json(identifier_field: &str, identifier_value: &str) -> Value {
    let f = identifier_field.to_ascii_lowercase();
    let (ip, hostname, user) = if f.contains("ip") {
        (Some(identifier_value), None, None)
    } else if f.contains("user") {
        (None, None, Some(identifier_value))
    } else {
        (None, Some(identifier_value), None)
    };
    serde_json::json!({
        "ip": ip,
        "hostname": hostname,
        "mac": Value::Null,
        "user": user,
        "valid_from": Value::Null,
        "valid_until": Value::Null,
        "observation_count": 0,
    })
}

fn build_identities_from_events(
    events: &[Value],
    identifier_field: &str,
    identifier_value: &str,
) -> Vec<Value> {
    let mut grouped: BTreeMap<(String, String, String), (String, String, u64)> = BTreeMap::new();
    for ev in events {
        let Some(obj) = ev.as_object() else {
            continue;
        };
        let host = obj
            .get("device.hostname")
            .or_else(|| obj.get("src_endpoint.hostname"))
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let first_non_empty = |keys: &[&str]| -> String {
            keys.iter()
                .filter_map(|k| obj.get(*k).and_then(Value::as_str).map(str::trim))
                .find(|s| !s.is_empty())
                .unwrap_or("")
                .to_string()
        };
        let ip = first_non_empty(&["src_endpoint.ip", "device.ip"]);
        // Account name first; the account uid / email address identify the same principal when
        // the producer carries no name (they never describe a host).
        let user = first_non_empty(&[
            "actor.user.name",
            "user.name",
            "actor.user.uid",
            "user.uid",
            "actor.user.email_addr",
            "user.email_addr",
        ]);
        if host.is_empty() && ip.is_empty() && user.is_empty() {
            continue;
        }
        let ts = obj
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let entry = grouped
            .entry((ip, host, user))
            .or_insert_with(|| (ts.clone(), ts.clone(), 0));
        if !ts.is_empty() {
            if entry.0.is_empty() || ts < entry.0 {
                entry.0 = ts.clone();
            }
            if entry.1.is_empty() || ts > entry.1 {
                entry.1 = ts;
            }
        }
        entry.2 += 1;
    }

    if grouped.is_empty() {
        return vec![seed_asset_identity_json(identifier_field, identifier_value)];
    }

    let mut rows: Vec<_> = grouped.into_iter().collect();
    rows.sort_by(|a, b| b.1 .2.cmp(&a.1 .2));
    rows.into_iter()
        .take(50)
        .map(|((ip, host, user), (first_ts, last_ts, count))| {
            serde_json::json!({
                "ip": if ip.is_empty() { Value::Null } else { Value::String(ip) },
                "hostname": if host.is_empty() { Value::Null } else { Value::String(host) },
                "mac": Value::Null,
                "user": if user.is_empty() { Value::Null } else { Value::String(user) },
                "valid_from": first_ts,
                "valid_until": last_ts,
                "observation_count": count,
            })
        })
        .collect()
}

fn build_asset_event_summary(event: &Value, event_kind: &str) -> String {
    let get = |k: &str| {
        event
            .get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let activity = get("activity_name")
        .or_else(|| get("class_name"))
        .unwrap_or(event_kind);
    match event_kind {
        "process" => {
            let proc_name = get("process.name")
                .or_else(|| get("actor.process.name"))
                .unwrap_or("process");
            let cmd = get("process.cmd_line").unwrap_or("");
            if cmd.is_empty() {
                format!("{activity}: {proc_name}")
            } else {
                format!("{activity}: {proc_name} — {cmd}")
            }
        }
        "network" | "dns" => {
            let dst = get("http_request.url.hostname")
                .or_else(|| get("query.hostname"))
                .or_else(|| get("dst_endpoint.hostname"))
                .or_else(|| get("dst_endpoint.ip"))
                .unwrap_or("unknown");
            format!("{activity}: {dst}")
        }
        "file" => {
            let path = get("file.path").or_else(|| get("file.name")).unwrap_or("file");
            format!("{activity}: {path}")
        }
        "auth" => {
            let user = get("actor.user.name")
                .or_else(|| get("user.name"))
                .unwrap_or("user");
            let status = get("status").unwrap_or("");
            if status.is_empty() {
                format!("{activity}: {user}")
            } else {
                format!("{activity}: {user} ({status})")
            }
        }
        _ => get("message")
            .map(str::to_string)
            .unwrap_or_else(|| format!("{activity}")),
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

fn collect_asset_identifiers(
    identities: &[Value],
    identifier_field: &str,
    identifier_value: &str,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut ips: Vec<String> = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
    let mut users: Vec<String> = Vec::new();

    for ident in identities {
        if let Some(ip) = ident
            .get("ip")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm = ip.to_ascii_lowercase();
            if !ips.contains(&norm) {
                ips.push(norm);
            }
        }
        if let Some(host) = ident
            .get("hostname")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm = host.to_ascii_lowercase();
            if !hostnames.contains(&norm) {
                hostnames.push(norm);
            }
        }
        if let Some(user) = ident
            .get("user")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm = user.to_ascii_lowercase();
            if !users.contains(&norm) {
                users.push(norm);
            }
        }
    }

    let val_trimmed = identifier_value.trim();
    if !val_trimmed.is_empty() {
        let field_lower = identifier_field.trim().to_ascii_lowercase();
        let val_lower = val_trimmed.to_ascii_lowercase();
        match field_lower.as_str() {
            "src_ip"
            | "dest_ip"
            | "dst_ip"
            | "ip"
            | "src_endpoint.ip"
            | "dst_endpoint.ip"
            | "device.ip" => {
                if !ips.contains(&val_lower) {
                    ips.push(val_lower);
                }
            }
            "src_host"
            | "dest_host"
            | "dst_host"
            | "host"
            | "hostname"
            | "device.hostname"
            | "src_endpoint.hostname"
            | "dst_endpoint.hostname" => {
                if !hostnames.contains(&val_lower) {
                    hostnames.push(val_lower);
                }
            }
            "user"
            | "username"
            | "user.name"
            | "actor.user.name"
            | "target.user.name"
            | "user.uid"
            | "actor.user.uid"
            | "target.user.uid"
            | "user.email_addr"
            | "actor.user.email_addr"
            | "target.user.email_addr" => {
                if !users.contains(&val_lower) {
                    users.push(val_lower);
                }
            }
            _ => {
                // Fallback heuristic: an IP matches as IP, an email address as a user
                // identifier (`*.user.email_addr`), anything else as a hostname.
                if val_trimmed.parse::<std::net::IpAddr>().is_ok() {
                    if !ips.contains(&val_lower) {
                        ips.push(val_lower);
                    }
                } else if val_trimmed.contains('@') {
                    if !users.contains(&val_lower) {
                        users.push(val_lower);
                    }
                } else if !hostnames.contains(&val_lower) {
                    hostnames.push(val_lower);
                }
            }
        }
    }

    (ips, hostnames, users)
}

/// Columns a user identifier (account name, uid or email address) is matched against.
const ASSET_USER_IDENTITY_COLUMNS: [&str; 9] = [
    "actor.user.name",
    "user.name",
    "target.user.name",
    "actor.user.uid",
    "user.uid",
    "target.user.uid",
    "actor.user.email_addr",
    "user.email_addr",
    "target.user.email_addr",
];

fn build_asset_identity_filter(
    ips: &[String],
    hostnames: &[String],
    users: &[String],
) -> Option<FilterExpr> {
    let mut clauses: Vec<FilterExpr> = Vec::new();
    for ip in ips {
        for col in ["src_endpoint.ip", "dst_endpoint.ip", "device.ip"] {
            clauses.push(FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::Eq,
                value: ip.clone(),
            });
        }
    }
    for host in hostnames {
        let pat = format!(r"^{}(\..*)?$", regex_escape(host));
        for col in [
            "device.hostname",
            "src_endpoint.hostname",
            "dst_endpoint.hostname",
        ] {
            clauses.push(FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::RegexIgnoreCase,
                value: pat.clone(),
            });
        }
    }
    for user in users {
        let pat = format!(r"^{}$", regex_escape(user));
        for col in ASSET_USER_IDENTITY_COLUMNS {
            clauses.push(FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::RegexIgnoreCase,
                value: pat.clone(),
            });
        }
    }
    match clauses.len() {
        0 => None,
        1 => clauses.pop(),
        _ => Some(FilterExpr::Or(clauses)),
    }
}

fn regex_escape(lit: &str) -> String {
    let mut out = String::with_capacity(lit.len() + 8);
    for ch in lit.chars() {
        match ch {
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Per-segment row cap when folding a `2004` segment for `dataset=risk`.
const RISK_DATASET_AGG_FOLD_ROW_CAP: usize = 5_000_000;

impl NanoOcsfBackend {
    /// Normalized `2004` rows (`dataset=risk` projection) in `[from_ms, until)` over an explicit
    /// hot + cold set; `until` is exclusive via `until_excl_ms` or inclusive via `end_incl_ms`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_risk_dataset_rows(
        &self,
        hot: &[Arc<SegmentReader>],
        cold: &[nano_spool::storage::ColdSegmentRef],
        rbac: &RbacScope,
        from_ms: i64,
        until_excl_ms: Option<i64>,
        end_incl_ms: Option<i64>,
        cap: usize,
    ) -> Result<(Vec<Value>, bool), SearchError> {
        self.scan_risk_dataset_rows_with_cancel(
            hot,
            cold,
            rbac,
            from_ms,
            until_excl_ms,
            end_incl_ms,
            cap,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_risk_dataset_rows_with_cancel(
        &self,
        hot: &[Arc<SegmentReader>],
        cold: &[nano_spool::storage::ColdSegmentRef],
        rbac: &RbacScope,
        from_ms: i64,
        until_excl_ms: Option<i64>,
        end_incl_ms: Option<i64>,
        cap: usize,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<(Vec<Value>, bool), SearchError> {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        if hot.is_empty() && cold.is_empty() {
            return Ok((Vec::new(), false));
        }
        let mut filters = vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "2004".to_string(),
            },
            not_live_bakein_finding_filter(),
        ];
        if let Some(u) = until_excl_ms {
            filters.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Lt,
                value: u.to_string(),
            });
        }
        let search = with_time_bounds(FilterExpr::And(filters), Some(from_ms), end_incl_ms);
        let plan = optimize_plan(NplPlan {
            search,
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(cap.saturating_add(1)),
                PipeStage::Table(risk_dataset_2004_projection_columns(false)),
            ],
        });
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        let res = self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
            &plan, hot, cold, rbac, lane, cancel,
        )?;
        let mut rows = res.rows;
        let truncated = rows.len() > cap || res.truncated;
        rows.truncate(cap);
        Ok((
            rows.iter().map(normalize_signal_row_from_ocsf_2004).collect(),
            truncated,
        ))
    }

    /// Resolve the tenant's read-time risk inputs (decay curve, `risk_clears`, watchlist
    /// weights) for `dataset=risk` / `| risk`, from the attached Postgres pool through the SAME
    /// `RiskQueryConfigProvider` the ClickHouse `dataset=risk` source uses. Cached for
    /// [`RISK_DATASET_INPUTS_TTL`]; a missing pool / runtime or a failed read serves the last
    /// snapshot, else the built-in defaults (the open-core schema has no clears / weights).
    ///
    /// `watch_tenant` is the caller's `ScopeSet::watch_tenant()` (Fable rc15 R2-1): weights and
    /// the cache entry are per tenant, exactly like the Risk page and the ClickHouse source.
    pub(crate) fn risk_dataset_inputs(&self, watch_tenant: Option<&str>) -> Arc<RiskDatasetInputs> {
        let key = nanosiem_core::risk::config_provider::tenant_cache_key(watch_tenant);
        let cache = RISK_DATASET_INPUTS_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        let cached = cache
            .lock()
            .ok()
            .and_then(|g| g.get(&key).map(|(at, v)| (*at, Arc::clone(v))));
        if let Some((at, v)) = &cached {
            if at.elapsed() < RISK_DATASET_INPUTS_TTL {
                return Arc::clone(v);
            }
        }
        let stale_or_default =
            || cached.as_ref().map(|(_, v)| Arc::clone(v)).unwrap_or_default();
        let (Some(pool), Some(handle)) = (self.pg_pool(), self.runtime_handle()) else {
            return stale_or_default();
        };
        let provider = Arc::clone(RISK_DATASET_CONFIG_PROVIDER.get_or_init(|| {
            #[cfg(feature = "enterprise")]
            let weights: Arc<dyn nanosiem_core::extensions::RiskScoreWeightsSource> = Arc::new(
                nanosiem_enterprise::risk::score_weights_source::WatchlistScoreWeights::new(
                    pool.clone(),
                ),
            );
            #[cfg(not(feature = "enterprise"))]
            let weights: Arc<dyn nanosiem_core::extensions::RiskScoreWeightsSource> =
                Arc::new(nanosiem_core::extensions::NoopRiskScoreWeightsSource);
            Arc::new(
                nanosiem_core::risk::config_provider::RiskQueryConfigProvider::with_score_weights_source(
                    pool, weights,
                ),
            )
        }));
        let tenant = watch_tenant.map(str::to_string);
        let fetch = async move {
            tokio::time::timeout(
                RISK_DATASET_INPUTS_FETCH_TIMEOUT,
                provider.resolve_for_tenant(tenant.as_deref()),
            )
            .await
            .ok()
        };
        // Same blocking-bridge pattern as the IOC feed lookup: never `block_on` from inside a
        // current-thread runtime worker.
        let resolved = match tokio::runtime::Handle::try_current() {
            Err(_) => handle.block_on(fetch),
            Ok(cur) if cur.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fetch))
            }
            Ok(_) => None,
        };
        let Some(cfg) = resolved else {
            tracing::debug!("dataset=risk: risk config unavailable; serving last/default inputs");
            return stale_or_default();
        };
        let inputs = Arc::new(RiskDatasetInputs::from_query_config(cfg));
        if let Ok(mut g) = cache.lock() {
            store_risk_dataset_inputs(&mut g, key, Arc::clone(&inputs), Instant::now());
        }
        inputs
    }

    /// `dataset=risk` entity rows from the hourly aggregate with the built-in risk inputs.
    /// Hours containing a decay cut-off (`anchor-24h/3d/5d/7d`), a clear, and everything from
    /// `anchor`'s hour on are read raw; all other hours use the pre-summed buckets (each lies
    /// wholly in one decay band). Callers gate on `!scope.is_restricted()`.
    #[cfg(test)]
    pub(crate) fn risk_dataset_rows_via_aggregate(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        end_ms: Option<i64>,
        end_anchor_ms: i64,
    ) -> Result<Option<(Vec<Value>, bool)>, SearchError> {
        self.risk_dataset_rows_via_aggregate_with_hot(snap, rbac, end_ms, end_anchor_ms, None)
    }

    /// [`Self::risk_dataset_rows_via_aggregate`] reusing hot `2004` readers the caller already
    /// opened for `snap` / `rbac` (audit P2-4), with the built-in risk inputs.
    #[cfg(test)]
    pub(crate) fn risk_dataset_rows_via_aggregate_with_hot(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        end_ms: Option<i64>,
        end_anchor_ms: i64,
        prefetched_hot: Option<&[Arc<SegmentReader>]>,
    ) -> Result<Option<(Vec<Value>, bool)>, SearchError> {
        self.risk_dataset_rows_via_aggregate_with_inputs(
            snap,
            rbac,
            end_ms,
            end_anchor_ms,
            prefetched_hot,
            &RiskDatasetInputs::default(),
        )
    }

    /// [`Self::risk_dataset_rows_via_aggregate_with_hot`] with the tenant's decay curve,
    /// `risk_clears` boundaries and watchlist weights.
    #[allow(dead_code)]
    pub(crate) fn risk_dataset_rows_via_aggregate_with_inputs(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        end_ms: Option<i64>,
        end_anchor_ms: i64,
        prefetched_hot: Option<&[Arc<SegmentReader>]>,
        inputs: &RiskDatasetInputs,
    ) -> Result<Option<(Vec<Value>, bool)>, SearchError> {
        self.risk_dataset_rows_via_aggregate_with_inputs_and_cancel(
            snap,
            rbac,
            end_ms,
            end_anchor_ms,
            prefetched_hot,
            inputs,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn risk_dataset_rows_via_aggregate_with_inputs_and_cancel(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        end_ms: Option<i64>,
        end_anchor_ms: i64,
        prefetched_hot: Option<&[Arc<SegmentReader>]>,
        inputs: &RiskDatasetInputs,
        cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    ) -> Result<Option<(Vec<Value>, bool)>, SearchError> {
        use super::risk_aggregate::{hour_floor, residual_hours, HOUR_MS};
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let cutoffs = RiskDatasetCutoffs::at(end_anchor_ms);
        let from_hour = hour_floor(cutoffs.cutoff_7d_ms);
        let anchor_hour = hour_floor(end_anchor_ms);
        // Decay and clears change at instants, not hour edges: every hour holding one is read
        // raw so each folded bucket sits wholly inside one band and one side of a clear.
        let instants = cutoffs
            .instants()
            .into_iter()
            .chain(inputs.cleared.values().map(|at| at.timestamp_millis()));
        let Some(residual) = residual_hours(instants, from_hour, None) else {
            return Ok(None);
        };
        let (hot, cold) =
            self.risk_2004_segments_for_aggregate_with_hot(snap, rbac, from_hour, prefetched_hot);
        let ids = super::risk_audit::risk_fold_segment_ids(&hot, &cold);
        // A bounded (`end_ms`) query does not see segments that start after `end_ms`, so only
        // missing folds of segments ending by `end_ms` are known dead (compacted / GC'd).
        let merged = self.risk_aggregate().merged_with_cancel(
            "risk_dataset",
            rbac.tenant_id.as_deref(),
            &ids,
            from_hour,
            Some(end_ms.unwrap_or(i64::MAX)),
            |i, from| {
                if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                    return Err(SearchError::Cancelled);
                }
                let (h, c): (&[Arc<SegmentReader>], &[nano_spool::storage::ColdSegmentRef]) =
                    if i < hot.len() {
                        (std::slice::from_ref(&hot[i]), &[])
                    } else {
                        (&[], std::slice::from_ref(&cold[i - hot.len()]))
                    };
                let (rows, truncated) = self.scan_risk_dataset_rows_with_cancel(
                    h,
                    c,
                    rbac,
                    from,
                    None,
                    None,
                    RISK_DATASET_AGG_FOLD_ROW_CAP,
                    cancel,
                )?;
                let mut untimed_rows = 0u64;
                let contribs: Vec<_> = rows
                    .iter()
                    .filter_map(risk_dataset_row_contribution)
                    .filter_map(|(c, has_ts)| {
                        if !has_ts {
                            untimed_rows += 1;
                        }
                        has_ts.then_some(c)
                    })
                    .collect();
                Ok::<_, SearchError>(super::risk_aggregate::SegmentFold {
                    from_hour_ms: from,
                    buckets: super::risk_aggregate::fold_contributions(contribs),
                    truncated,
                    untimed_rows,
                })
            },
            || {
                if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                    Err(SearchError::Cancelled)
                } else {
                    Ok(())
                }
            },
        )?;
        // Audit P2-4: the raw rollup anchors a row without a timestamp at `end_anchor_ms`, which
        // a cached hourly fold cannot express; such data falls back to the raw scan.
        if merged.untimed_rows > 0 {
            return Ok(None);
        }
        let mut by_entity: BTreeMap<String, DatasetEntityRiskAcc> = BTreeMap::new();
        for ((entity, etype, hour), b) in &merged.buckets {
            if residual.contains(hour) || *hour >= anchor_hour {
                continue;
            }
            accumulate_risk_dataset_bucket(&mut by_entity, entity, etype, b, &cutoffs, inputs);
        }
        let mut truncated = merged.truncated;
        let cap = effective_signals_risk_scan_cap();
        let mut windows: Vec<(i64, Option<i64>, Option<i64>)> = residual
            .iter()
            .filter(|h| **h < anchor_hour)
            .map(|h| (*h, Some(h + HOUR_MS), None))
            .collect();
        windows.push((anchor_hour, None, end_ms));
        for (from, until_excl, end_incl) in windows {
            if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            let (rows, t) = self.scan_risk_dataset_rows_with_cancel(
                &hot, &cold, rbac, from, until_excl, end_incl, cap, cancel,
            )?;
            truncated |= t;
            for row in &rows {
                accumulate_risk_dataset_row(&mut by_entity, row, end_anchor_ms, &cutoffs, inputs);
            }
        }
        metrics::counter!("nanosiem_risk_aggregate_segment_folds_total")
            .increment(merged.folded_now as u64);
        Ok(Some((finish_risk_dataset_rows(by_entity, inputs), truncated)))
    }
}

fn with_time_bounds(
    base: FilterExpr,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> FilterExpr {
    let mut conjuncts = Vec::new();
    if !matches!(base, FilterExpr::True) {
        conjuncts.push(base);
    }
    if let Some(s) = start_ms {
        conjuncts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: s.to_string(),
        });
    }
    if let Some(e) = end_ms {
        conjuncts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: e.to_string(),
        });
    }
    match conjuncts.len() {
        0 => FilterExpr::True,
        1 => conjuncts.pop().unwrap(),
        _ => FilterExpr::And(conjuncts),
    }
}

/// Open only the snapshot handles that pass the same RBAC and time pruning as
/// [`filter_segments`] (A-1: metadata first, readers through the bounded cache).
fn open_filtered_segments(
    segments: &[Arc<LiveSegment>],
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> Vec<Arc<SegmentReader>> {
    nano_spool::storage::open_matching_live_segments(segments, |meta| {
        rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
            && start_ms.is_none_or(|s| meta.max_event_time_ms >= s)
            && end_ms.is_none_or(|e| meta.min_event_time_ms <= e)
    })
    .readers
}

fn clamp_asset_time_range(tr: &TimeRangeInput) -> TimeRangeInput {
    let max_span = Duration::hours(MAX_ASSET_VIEW_HOURS);
    if tr.end - tr.start > max_span {
        TimeRangeInput::new(tr.end - max_span, tr.end)
    } else {
        tr.clone()
    }
}

/// Authentication verdict of one dossier row, strictly per the OCSF concept predicates
/// (`nanosiem_core::schema::ocsf_predicates`): success / failure are `AUTH_SUCCESS` /
/// `AUTH_FAILURE` (class 3002, not a Logoff); interactive / network are `INTERACTIVE_LOGON` /
/// `NETWORK_LOGON` (class 3002 Logon with `logon_type_id` 2|10|11|12 / 3|8).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct DossierAuthVerdict {
    success: bool,
    failure: bool,
    interactive: bool,
    network: bool,
}

fn classify_dossier_auth(
    class_uid: u64,
    activity_id: u64,
    status_id: u64,
    logon_type_id: u64,
) -> DossierAuthVerdict {
    use nanosiem_core::schema::ocsf_predicates::{auth_activity, class, logon_type, status};
    if class_uid != u64::from(class::AUTHENTICATION) {
        return DossierAuthVerdict::default();
    }
    let as_i = |v: u64| i64::try_from(v).unwrap_or(-1);
    let (activity, status_id, logon) = (as_i(activity_id), as_i(status_id), as_i(logon_type_id));
    let attempt = activity != i64::from(auth_activity::LOGOFF);
    let logon_event = activity == i64::from(auth_activity::LOGON);
    let interactive_types = [
        logon_type::INTERACTIVE,
        logon_type::REMOTE_INTERACTIVE,
        logon_type::CACHED_INTERACTIVE,
        logon_type::CACHED_REMOTE_INTERACTIVE,
    ];
    let network_types = [logon_type::NETWORK, logon_type::NETWORK_CLEARTEXT];
    DossierAuthVerdict {
        success: attempt && status_id == i64::from(status::SUCCESS),
        failure: attempt && status_id == i64::from(status::FAILURE),
        interactive: logon_event && interactive_types.iter().any(|t| i64::from(*t) == logon),
        network: logon_event && network_types.iter().any(|t| i64::from(*t) == logon),
    }
}

/// Full RFC 3339 (UTC, ms) timestamp for the dossier's recent auth / file rows — a bare
/// `HH:MM:SS` loses the date on multi-day ranges.
fn dossier_recent_ts(ts_ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ts_ms)
        .map(|dt| dt.to_rfc3339_opts(SecondsFormat::Millis, true))
        .unwrap_or_default()
}

fn asset_dossier_columns() -> Vec<String> {
    [
        "event_time_ms",
        "class_uid",
        "category_uid",
        "activity_id",
        "activity_name",
        "status_id",
        "status",
        "source_type",
        "device.hostname",
        "device.ip",
        "device.mac",
        "src_endpoint.ip",
        "src_endpoint.hostname",
        "src_endpoint.mac",
        "dst_endpoint.ip",
        "dst_endpoint.hostname",
        "dst_endpoint.domain",
        "dst_endpoint.location.country",
        "actor.user.name",
        "user.name",
        "actor.user.uid",
        "user.uid",
        "actor.user.email_addr",
        "user.email_addr",
        "logon_type_id",
        "auth_protocol",
        "metadata.product.name",
        "metadata.product.vendor_name",
        "process.name",
        "process.cmd_line",
        "process.file.name",
        "process.file.path",
        "process.file.hashes.sha256",
        "process.file.hashes.value",
        "process.parent_process.name",
        "process.parent_process.file.name",
        "actor.process.name",
        "traffic.bytes_in",
        "traffic.bytes_out",
        "file.path",
        "file.name",
        "file.size",
        "query.hostname",
        "answers.rdata",
        "rcode",
        "rcode_id",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn estimate_fleet_size(
    prev_snap: Option<&nano_spool::types::PrevalenceSnapshot>,
    rows: &[BTreeMap<String, Value>],
    tenant_id: &str,
) -> f32 {
    if let Some(snap) = prev_snap {
        // Carbon-64 P0: strictly scope fleet-size estimation to the caller's tenant so
        // another tenant's host count never leaks into rarity percentages.
        let eff_tenant = tenant_id.trim();
        let tenant_max = snap
            .tenant_entries
            .iter()
            .filter(|((t, _, _), _)| t == eff_tenant)
            .map(|(_, r)| r.host_count)
            .max()
            .unwrap_or(0);
        let max_hosts = if tenant_max > 0 {
            tenant_max
        } else if eff_tenant.is_empty() || eff_tenant == "default" {
            snap.entries.values().map(|r| r.host_count).max().unwrap_or(0)
        } else {
            0
        };
        if max_hosts > 0 {
            return max_hosts as f32;
        }
    }
    let mut hosts = BTreeSet::new();
    for row in rows {
        if let Some(h) = row_non_empty_str(row, &["device.hostname", "src_endpoint.hostname"]) {
            hosts.insert(h.to_ascii_lowercase());
        }
    }
    (hosts.len().max(1)) as f32
}

fn build_asset_dossier_from_rows(
    rows: &[BTreeMap<String, Value>],
    time_range: &TimeRangeInput,
    self_hosts: &[String],
    fleet_size: f32,
    prev_snap: Option<&nano_spool::types::PrevalenceSnapshot>,
    tenant_id: &str,
) -> AssetDossier {
    let mut identity = AssetIdentity::default();
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;
    // source_type -> (count, max_ts_ms)
    let mut log_sources_map: BTreeMap<String, (u64, i64)> = BTreeMap::new();

    // Timeline: (bucket, lane) -> count
    let start_secs = time_range.start.timestamp();
    let span_secs = (time_range.end - time_range.start).num_seconds().max(1);
    let bucket_secs = (span_secs / TIMELINE_BUCKETS as i64).max(1);
    let mut timeline_counts: BTreeMap<(u32, u32), u64> = BTreeMap::new();

    // Processes
    struct ProcAgg {
        count: u64,
        hash: Option<String>,
        cmd: Option<String>,
        prev_sum: f64,
        prev_n: u64,
    }
    let mut procs: BTreeMap<String, ProcAgg> = BTreeMap::new();
    let mut proc_from_office: u64 = 0;

    // Network
    struct NetDstAgg {
        ip: Option<String>,
        country: Option<String>,
        bytes: u64,
        conns: u64,
        min_prev: u64,
    }
    let mut net_total_conns: u64 = 0;
    let mut net_bytes_in: u64 = 0;
    let mut net_bytes_out: u64 = 0;
    let mut net_unique_dsts: BTreeSet<String> = BTreeSet::new();
    let mut net_new_domains: BTreeSet<String> = BTreeSet::new();
    let mut net_dsts: BTreeMap<String, NetDstAgg> = BTreeMap::new();
    let mut net_rare_countries: BTreeMap<String, u64> = BTreeMap::new();

    // Auth
    let mut auth = AssetAuthSummary::default();

    // Files
    let mut files = AssetFilesSummary::default();

    // DNS
    let mut dns_queries: u64 = 0;
    let mut dns_nx: u64 = 0;
    let mut dns_unique: BTreeSet<String> = BTreeSet::new();
    let mut dns_rare_tlds: BTreeSet<String> = BTreeSet::new();
    // domain -> (count, nx)
    let mut dns_domains: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    // Rows are ordered descending by event_time_ms, so first non-empty seen = latest!
    for row in rows {
        let ts_ms = row.get("event_time_ms").and_then(json_to_i64).unwrap_or(0);
        if ts_ms > 0 {
            first_ms = min_opt(first_ms, ts_ms);
            last_ms = max_opt(last_ms, ts_ms);
        }

        if identity.hostname.is_none() {
            identity.hostname =
                row_non_empty_str(row, &["device.hostname", "src_endpoint.hostname"])
                    .map(String::from);
        }
        if identity.ip.is_none() {
            identity.ip =
                row_non_empty_str(row, &["src_endpoint.ip", "device.ip"]).map(String::from);
        }
        if identity.mac.is_none() {
            identity.mac =
                row_non_empty_str(row, &["device.mac", "src_endpoint.mac"]).map(String::from);
        }
        if identity.user.is_none() {
            identity.user =
                row_non_empty_str(row, &["actor.user.name", "user.name"]).map(String::from);
        }
        if identity.vendor_product.is_none() {
            identity.vendor_product = row_non_empty_str(
                row,
                &["metadata.product.name", "metadata.product.vendor_name"],
            )
            .map(String::from);
        }

        if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
            let entry = log_sources_map.entry(st.to_string()).or_insert((0, ts_ms));
            entry.0 += 1;
            if ts_ms > entry.1 {
                entry.1 = ts_ms;
            }
        }

        // Timeline bucket & lane
        if let Some(lane) = classify_ocsf_lane(row) {
            let ev_secs = ts_ms / 1_000;
            if ev_secs >= start_secs {
                let bucket = ((ev_secs - start_secs) / bucket_secs) as u32;
                if bucket < TIMELINE_BUCKETS {
                    *timeline_counts.entry((bucket, lane)).or_insert(0) += 1;
                }
            }
        }

        let class_uid = row.get("class_uid").and_then(json_to_u64).unwrap_or(0) as u32;
        let category_uid = row
            .get("category_uid")
            .and_then(json_to_u64)
            .unwrap_or_else(|| (class_uid / 1000) as u64) as u32;

        // Processes card
        if let Some(pname) = row_non_empty_str(row, &["process.name"]) {
            let parent_opt = row_non_empty_str(
                row,
                &[
                    "process.parent_process.name",
                    "process.parent_process.file.name",
                    "process.parent_process.file.path",
                    "actor.process.name",
                    "actor.process.file.name",
                    "actor.process.file.path",
                ],
            );
            if let Some(parent) = row_non_empty_str(row, &["process.parent_process.name"]) {
                let p_low = parent.to_ascii_lowercase();
                if OFFICE_PARENTS.contains(&p_low.as_str()) {
                    proc_from_office += 1;
                }
            }
            let phash = row_non_empty_str(
                row,
                &["process.file.hashes.sha256", "process.file.hashes.value"],
            )
            .map(|s| s.trim().to_ascii_lowercase());
            let pcmd = row_non_empty_str(row, &["process.cmd_line"]).map(String::from);
            let prev_pct = prev_snap.and_then(|s| {
                let rec = phash
                    .as_deref()
                    .and_then(|h| {
                        s.lookup_record_for_tenant(tenant_id, PrevalenceEntityKind::FileHash, h)
                    })
                    .or_else(|| {
                        parent_opt
                            .and_then(|parent| format_parent_child_process(parent, pname))
                            .and_then(|pair| {
                                s.lookup_record_for_tenant(
                                    tenant_id,
                                    PrevalenceEntityKind::ParentChildProcess,
                                    &pair,
                                )
                            })
                    })
                    .or_else(|| {
                        normalize_process_basename(pname).and_then(|base| {
                            s.lookup_record_for_tenant(
                                tenant_id,
                                PrevalenceEntityKind::ProcessName,
                                &base,
                            )
                        })
                    })?;
                Some(((rec.host_count as f32).min(fleet_size) / fleet_size) * 100.0)
            });

            let entry = procs.entry(pname.to_string()).or_insert_with(|| ProcAgg {
                count: 0,
                hash: phash.clone(),
                cmd: pcmd.clone(),
                prev_sum: 0.0,
                prev_n: 0,
            });
            entry.count += 1;
            if entry.hash.is_none() {
                entry.hash = phash;
            }
            if entry.cmd.is_none() {
                entry.cmd = pcmd;
            }
            if let Some(pct) = prev_pct {
                entry.prev_sum += pct as f64;
                entry.prev_n += 1;
            }
        }

        // Network card
        let dst_ip = row_non_empty_str(row, &["dst_endpoint.ip"]);
        let dst_host = row_non_empty_str(row, &["dst_endpoint.hostname", "dst_endpoint.domain"])
            .filter(|&h| h != "-");
        let b_in = row.get("traffic.bytes_in").and_then(json_to_u64).unwrap_or(0);
        let b_out = row
            .get("traffic.bytes_out")
            .and_then(json_to_u64)
            .unwrap_or(0);
        net_bytes_in = net_bytes_in.saturating_add(b_in);
        net_bytes_out = net_bytes_out.saturating_add(b_out);
        if dst_ip.is_some() || dst_host.is_some() {
            net_total_conns += 1;
        }
        if let Some(ip) = dst_ip {
            net_unique_dsts.insert(ip.to_string());
        }
        let dst_country = row_non_empty_str(row, &["dst_endpoint.location.country"]);
        if let Some(c) = dst_country {
            let upper = c.to_ascii_uppercase();
            if !COMMON_COUNTRIES.contains(&upper.as_str()) {
                *net_rare_countries.entry(upper).or_insert(0) += 1;
            }
        }
        if let Some(host) = dst_host {
            let norm_host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            let host_prev_count = prev_snap
                .and_then(|s| s.lookup_record_for_tenant(tenant_id, PrevalenceEntityKind::Domain, &norm_host))
                .map(|r| r.host_count as u64)
                .unwrap_or(9999);
            if host_prev_count < 5 {
                net_new_domains.insert(norm_host.clone());
            }
            if !self_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                let entry = net_dsts.entry(host.to_string()).or_insert_with(|| NetDstAgg {
                    ip: dst_ip.map(String::from),
                    country: dst_country.map(String::from),
                    bytes: 0,
                    conns: 0,
                    min_prev: host_prev_count,
                });
                entry.bytes = entry.bytes.saturating_add(b_in).saturating_add(b_out);
                entry.conns += 1;
                entry.min_prev = entry.min_prev.min(host_prev_count);
                if entry.ip.is_none() {
                    entry.ip = dst_ip.map(String::from);
                }
                if entry.country.is_none() {
                    entry.country = dst_country.map(String::from);
                }
            }
        }

        // Auth card (OCSF IAM category 3)
        if category_uid == 3 {
            let verdict = classify_dossier_auth(
                u64::from(class_uid),
                row.get("activity_id").and_then(json_to_u64).unwrap_or(0),
                row.get("status_id").and_then(json_to_u64).unwrap_or(0),
                row.get("logon_type_id").and_then(json_to_u64).unwrap_or(0),
            );
            let is_failure = verdict.failure;
            auth.success += u64::from(verdict.success);
            auth.failure += u64::from(verdict.failure);
            auth.interactive += u64::from(verdict.interactive);
            auth.network += u64::from(verdict.network);
            if auth.recent.len() < RECENT_LIMIT {
                auth.recent.push(AuthRecent {
                    ts: dossier_recent_ts(ts_ms),
                    auth_type: row_non_empty_str(row, &["auth_protocol"])
                        .unwrap_or("other")
                        .to_string(),
                    user: row_non_empty_str(row, &["user.name", "actor.user.name"])
                        .map(String::from),
                    src: row_non_empty_str(row, &["src_endpoint.hostname", "src_endpoint.ip"])
                        .map(String::from),
                    result: if is_failure {
                        "failure".to_string()
                    } else {
                        "success".to_string()
                    },
                    reason: row_non_empty_str(row, &["activity_name"]).map(String::from),
                });
            }
        }

        // Files card (OCSF class 1001)
        if class_uid == 1001 {
            files.writes += 1;
            let fpath = row_non_empty_str(row, &["file.path"]);
            let fname = row_non_empty_str(row, &["file.name"]);
            if let Some(p) = fpath {
                let lower = p.to_ascii_lowercase();
                if lower.contains("\\documents\\")
                    || lower.contains("\\desktop\\")
                    || lower.contains("payroll")
                    || lower.contains("secret")
                {
                    files.sensitive += 1;
                }
                if files.recent.len() < RECENT_LIMIT {
                    let ts_hms = dossier_recent_ts(ts_ms);
                    let action = row_non_empty_str(row, &["activity_name"])
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_else(|| match row.get("activity_id").and_then(json_to_u64) {
                            Some(1) => "create".to_string(),
                            Some(3) => "modify".to_string(),
                            Some(4) => "delete".to_string(),
                            Some(2) => "read".to_string(),
                            _ => String::new(),
                        });
                    files.recent.push(FileRecent {
                        ts: ts_hms,
                        path: p.to_string(),
                        size_bytes: row.get("file.size").and_then(json_to_u64).unwrap_or(0),
                        action,
                        proc: row_non_empty_str(row, &["process.name"]).map(String::from),
                    });
                }
            }
            if let Some(n) = fname {
                let lower = n.to_ascii_lowercase();
                if lower.ends_with(".exe")
                    || lower.ends_with(".dll")
                    || lower.ends_with(".ps1")
                    || lower.ends_with(".bat")
                {
                    files.exec += 1;
                }
            }
        }

        // DNS card
        if let Some(qhost) = row_non_empty_str(row, &["query.hostname"]) {
            dns_queries += 1;
            dns_unique.insert(qhost.to_string());
            let qlow = qhost.to_ascii_lowercase();
            if qlow.contains('.') && RARE_TLDS.iter().any(|tld| qlow.ends_with(tld)) {
                dns_rare_tlds.insert(qlow);
            }
            let is_nx = is_dns_nx(row);
            if is_nx {
                dns_nx += 1;
            }
            let entry = dns_domains.entry(qhost.to_string()).or_insert((0, 0));
            entry.0 += 1;
            if is_nx {
                entry.1 += 1;
            }
        }
    }

    // Finalize identity
    identity.first_seen_in_range = first_ms.map(format_epoch_ms_rfc3339);
    identity.last_seen_in_range = last_ms.map(format_epoch_ms_rfc3339);
    if let Some(ref host) = identity.hostname {
        if host.parse::<std::net::IpAddr>().is_err() {
            if let Some(idx) = host.find('.') {
                identity.domain = Some(host[idx + 1..].to_string());
            }
        }
    }
    let mut log_sources: Vec<AssetLogSource> = log_sources_map
        .into_iter()
        .map(|(name, (event_count, ts))| AssetLogSource {
            name,
            event_count,
            last_event: format_epoch_ms_rfc3339(ts),
        })
        .collect();
    log_sources.sort_by(|a, b| {
        b.event_count
            .cmp(&a.event_count)
            .then_with(|| a.name.cmp(&b.name))
    });
    log_sources.truncate(16);
    identity.log_sources = log_sources;

    // Finalize timeline
    let mut per_lane_max: BTreeMap<u32, u64> = BTreeMap::new();
    for (&(_, lane), &cnt) in &timeline_counts {
        per_lane_max
            .entry(lane)
            .and_modify(|m| *m = (*m).max(cnt))
            .or_insert(cnt);
    }
    let points: Vec<[u32; 3]> = timeline_counts
        .into_iter()
        .filter_map(|((bucket, lane), cnt)| {
            if cnt == 0 {
                return None;
            }
            let max = (*per_lane_max.get(&lane).unwrap_or(&1)).max(1);
            let ratio = cnt as f64 / max as f64;
            let weight = if ratio >= 0.66 {
                3
            } else if ratio >= 0.33 {
                2
            } else {
                1
            };
            Some([bucket, lane, weight])
        })
        .collect();
    let timeline = AssetActivityTimeline {
        buckets: TIMELINE_BUCKETS,
        lanes: vec![
            "auth".into(),
            "proc".into(),
            "net".into(),
            "file".into(),
            "alert".into(),
        ],
        points,
    };

    // Finalize processes
    let proc_unique = procs.len() as u64;
    let mut proc_tops: Vec<ProcessTop> = Vec::with_capacity(procs.len());
    let mut proc_rares: Vec<ProcessRare> = Vec::new();
    let mut proc_rare_count: u64 = 0;

    for (name, agg) in procs {
        let prev = if agg.prev_n > 0 {
            (agg.prev_sum / agg.prev_n as f64) as f32
        } else {
            100.0
        };
        proc_tops.push(ProcessTop {
            name: name.clone(),
            count: agg.count,
            prev,
        });
        if prev < RARE_PROCESS_THRESHOLD_PCT {
            proc_rare_count += agg.count;
            let mut flags = Vec::new();
            let low = name.to_ascii_lowercase();
            if low == "rundll32.exe" || low == "certutil.exe" {
                flags.push("lolbin".to_string());
            }
            if prev < 5.0 {
                flags.push("rare".to_string());
            }
            proc_rares.push(ProcessRare {
                name,
                hash: agg.hash,
                prev,
                cmd: agg.cmd,
                flags,
            });
        }
    }
    proc_tops.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    proc_tops.truncate(TOP_LIMIT);
    proc_rares.sort_by(|a, b| a.prev.total_cmp(&b.prev).then_with(|| a.name.cmp(&b.name)));
    proc_rares.truncate(5);

    let processes = AssetProcessesSummary {
        unique: proc_unique,
        rare: proc_rare_count,
        unsigned: 0,
        from_office: proc_from_office,
        top: proc_tops,
        rare_list: proc_rares,
    };

    // Finalize network
    let mut top_dsts: Vec<NetworkDest> = net_dsts
        .into_iter()
        .map(|(host, agg)| {
            let rep = if agg.min_prev < 5 {
                "new-domain"
            } else if agg.min_prev < 50 {
                "unknown"
            } else {
                "known-good"
            };
            NetworkDest {
                host,
                ip: agg.ip,
                country: agg.country,
                bytes: agg.bytes,
                conns: agg.conns,
                rep: rep.to_string(),
            }
        })
        .collect();
    top_dsts.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.conns.cmp(&a.conns))
            .then_with(|| a.host.cmp(&b.host))
    });
    top_dsts.truncate(TOP_LIMIT);

    let mut rare_countries: Vec<NetworkRareCountry> = net_rare_countries
        .into_iter()
        .map(|(country, conns)| NetworkRareCountry { country, conns })
        .collect();
    rare_countries.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.country.cmp(&b.country)));
    rare_countries.truncate(5);

    let network = AssetNetworkSummary {
        total_conns: net_total_conns,
        bytes_in: net_bytes_in,
        bytes_out: net_bytes_out,
        unique_dsts: net_unique_dsts.len() as u64,
        new_domains: net_new_domains.len() as u64,
        top_dsts,
        rare_countries,
    };

    // Finalize DNS
    let mut dns_top: Vec<DnsTop> = dns_domains
        .into_iter()
        .map(|(domain, (count, nx))| DnsTop { domain, count, nx })
        .collect();
    dns_top.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.domain.cmp(&b.domain)));
    dns_top.truncate(TOP_LIMIT);
    let dns = AssetDnsSummary {
        queries: dns_queries,
        unique: dns_unique.len() as u64,
        nx: dns_nx,
        rare_tlds: dns_rare_tlds.len() as u64,
        top: dns_top,
    };

    AssetDossier {
        identity,
        timeline,
        processes,
        network,
        auth,
        files,
        dns,
    }
}

fn classify_ocsf_event_kind(row: &BTreeMap<String, Value>) -> &'static str {
    let class_uid = row.get("class_uid").and_then(json_to_u64).unwrap_or(0) as u32;
    let category_uid = row
        .get("category_uid")
        .and_then(json_to_u64)
        .unwrap_or_else(|| (class_uid / 1000) as u64) as u32;
    let status_id = row.get("status_id").and_then(json_to_u64).unwrap_or(0);

    if category_uid == 2 {
        "ALERT"
    } else if class_uid == 4004 {
        "DHCP"
    } else if class_uid == 4003 {
        "DNS"
    } else if category_uid == 3 {
        if status_id == 2 {
            "AUTH_FAILURE"
        } else {
            "AUTH_SUCCESS"
        }
    } else if class_uid == 1005 {
        "IMAGE_LOAD"
    } else if class_uid == 1007 {
        "PROCESS"
    } else if class_uid == 1001 {
        "FILE"
    } else if matches!(class_uid, 201001 | 201002) {
        "REGISTRY"
    } else if category_uid == 4 || row_non_empty_str(row, &["dst_endpoint.ip"]).is_some() {
        "NETWORK"
    } else {
        "EVENT"
    }
}

fn classify_ocsf_lane(row: &BTreeMap<String, Value>) -> Option<u32> {
    let class_uid = row.get("class_uid").and_then(json_to_u64).unwrap_or(0) as u32;
    let category_uid = row
        .get("category_uid")
        .and_then(json_to_u64)
        .unwrap_or_else(|| (class_uid / 1000) as u64) as u32;

    if category_uid == 2 {
        Some(4)
    } else if category_uid == 3 {
        Some(0)
    } else if matches!(class_uid, 1005 | 1007) {
        Some(1)
    } else if category_uid == 4 || row_non_empty_str(row, &["dst_endpoint.ip"]).is_some() {
        Some(2)
    } else if matches!(class_uid, 1001 | 201001 | 201002) {
        Some(3)
    } else {
        None
    }
}

fn is_dns_nx(row: &BTreeMap<String, Value>) -> bool {
    if row.get("rcode_id").and_then(json_to_u64) == Some(3) {
        return true;
    }
    if row_non_empty_str(row, &["rcode"]).is_some_and(|s| s.eq_ignore_ascii_case("nxdomain")) {
        return true;
    }
    match row.get("answers.rdata") {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => s.is_empty() || s.eq_ignore_ascii_case("nxdomain"),
        Some(Value::Array(arr)) => {
            arr.is_empty()
                || arr
                    .iter()
                    .any(|v| v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("nxdomain")))
        }
        _ => false,
    }
}

fn asset_filters_active(f: &AssetEventFilters) -> bool {
    f.source_types.as_ref().is_some_and(|v| !v.is_empty())
        || f.event_kinds.as_ref().is_some_and(|v| !v.is_empty())
        || f.users.as_ref().is_some_and(|v| !v.is_empty())
        || f.search_text.as_ref().is_some_and(|s| !s.is_empty())
}

fn row_matches_asset_filters(
    row: &BTreeMap<String, Value>,
    kind: &str,
    f: &AssetEventFilters,
) -> bool {
    if let Some(ref sts) = f.source_types {
        if !sts.is_empty() {
            let row_st = row_non_empty_str(row, &["source_type", "_source_type"]).unwrap_or("");
            if !sts.iter().any(|s| s.eq_ignore_ascii_case(row_st)) {
                return false;
            }
        }
    }
    if let Some(ref kinds) = f.event_kinds {
        if !kinds.is_empty() && !kinds.iter().any(|k| k.eq_ignore_ascii_case(kind)) {
            return false;
        }
    }
    if let Some(ref users) = f.users {
        if !users.is_empty() {
            let u1 = row_non_empty_str(row, &["actor.user.name"]).unwrap_or("");
            let u2 = row_non_empty_str(row, &["user.name"]).unwrap_or("");
            if !users
                .iter()
                .any(|u| u.eq_ignore_ascii_case(u1) || u.eq_ignore_ascii_case(u2))
            {
                return false;
            }
        }
    }
    if let Some(ref text) = f.search_text {
        if !text.is_empty() {
            let needle = text.to_ascii_lowercase();
            let hay_match = [
                "message",
                "process.cmd_line",
                "process.name",
                "file.path",
                "query.hostname",
                "dst_endpoint.hostname",
            ]
            .iter()
            .filter_map(|k| row.get(*k).and_then(Value::as_str))
            .any(|s| s.to_ascii_lowercase().contains(&needle));
            if !hay_match {
                return false;
            }
        }
    }
    true
}

fn build_artifact_bundle(
    events_by_artifact: HashMap<String, Vec<i64>>,
    kind: PrevalenceEntityKind,
    prev_snap: Option<&nano_spool::types::PrevalenceSnapshot>,
    tenant_id: &str,
    max_host_count: u64,
    rarity_threshold: u64,
) -> (Vec<ArtifactOccurrence>, Vec<ArtifactPrevalence>) {
    let mut ranked: Vec<(String, Vec<i64>, i64)> = events_by_artifact
        .into_iter()
        .map(|(art, mut ts_list)| {
            ts_list.sort_unstable();
            let last_ts = ts_list.last().copied().unwrap_or(0);
            (art, ts_list, last_ts)
        })
        .collect();
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    ranked.truncate(MAX_UNIQUE_ARTIFACTS_PER_KIND);

    let mut prevalence = Vec::with_capacity(ranked.len());
    let mut occurrences = Vec::new();

    for (artifact, ts_list, _) in ranked {
        let first_asset_ts = ts_list.first().copied().unwrap_or(0);
        let (host_count, total_occurrences, first_seen_ms) = prev_snap
            .and_then(|s| s.lookup_record_for_tenant(tenant_id, kind, &artifact))
            .map(|r| (r.host_count as u64, r.event_count, r.first_seen_ms))
            .unwrap_or((1, ts_list.len() as u64, first_asset_ts));

        let score = if host_count == 0 {
            0
        } else {
            host_count.min(100) as u8
        };
        prevalence.push(ArtifactPrevalence {
            artifact: artifact.clone(),
            host_count,
            // Match strict `<` rarity boundary used in handlers/assets.rs and prevalence repo.
            is_rare: prevalence_is_rare(host_count, rarity_threshold),
            prevalence_score: score,
            total_occurrences,
            first_seen: format_rfc3339_secs(first_seen_ms),
        });

        if host_count <= max_host_count {
            for ts_ms in ts_list.into_iter().take(MAX_OCCURRENCES_PER_ARTIFACT) {
                occurrences.push(ArtifactOccurrence {
                    artifact: artifact.clone(),
                    timestamp: format_rfc3339_secs(ts_ms),
                });
            }
        }
    }

    (occurrences, prevalence)
}

fn asset_json_strings(val: &Value) -> Vec<&str> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed]
            }
        }
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect(),
        _ => Vec::new(),
    }
}

fn scope_denies_source(scope: &ScopeSet, source_type: &str) -> bool {
    super::adapter::scope_denies_source_name(scope, source_type)
}

const MS_PER_HOUR_I64: i64 = 3_600_000;
const SEGMENT_HOURLY_ROLLUP_CACHE_CAPACITY: usize = 4_096;

#[inline]
fn hour_floor_ms(ts_ms: i64) -> i64 {
    ts_ms.div_euclid(MS_PER_HOUR_I64).saturating_mul(MS_PER_HOUR_I64)
}

/// Immutable content identity for a segment's cached hourly source-type rollup (`CP-11`).
///
/// Includes `segment_id`, object/file `path`, compressed byte length, row count, and
/// min/max event timestamps so reused segment IDs across tests or rewritten paths can
/// never collide.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SegmentHourlyRollupKey {
    segment_id: String,
    path: String,
    segment_file_bytes: u64,
    row_count: u64,
    min_event_time_ms: i64,
    max_event_time_ms: i64,
}

impl SegmentHourlyRollupKey {
    fn from_meta(meta: &nano_spool::types::SegmentMeta) -> Self {
        Self {
            segment_id: meta.segment_id.clone(),
            path: meta.path.clone(),
            segment_file_bytes: meta.segment_file_bytes,
            row_count: meta.row_count,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct HourlySourceStat {
    count: u64,
    min_ts_ms: i64,
    max_ts_ms: i64,
}

/// Immutable, RBAC-independent per-hour `(source_type_id -> count, min_ts_ms, max_ts_ms)`
/// rollup for one segment (`CP-11`). Callers always apply their own `RbacScope` and
/// `ScopeSet` deny filtering when reading, so entries are safely shared across all users.
#[derive(Debug, Clone)]
struct SegmentHourlyRollup {
    hours: BTreeMap<i64, Vec<(u16, HourlySourceStat)>>,
    used_any_stripe: bool,
    all_stripes_exact: bool,
    had_io_error: bool,
}

/// Short-TTL negative cache duration for rollups that encountered a stripe I/O error (`Opus M2`),
/// preventing repeated dashboard polls from re-reading every multi-hour stripe on a broken segment.
const SEGMENT_HOURLY_ROLLUP_ERROR_TTL: std::time::Duration = std::time::Duration::from_secs(30);

struct BoundedHourlyRollupCache {
    capacity: usize,
    tick: u64,
    entries: HashMap<
        SegmentHourlyRollupKey,
        (u64, Option<std::time::Instant>, Arc<SegmentHourlyRollup>),
    >,
    lru_order: BTreeMap<u64, SegmentHourlyRollupKey>,
}

impl BoundedHourlyRollupCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            tick: 0,
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
        }
    }

    fn get(&mut self, key: &SegmentHourlyRollupKey) -> Option<Arc<SegmentHourlyRollup>> {
        if let Some((_, Some(expires_at), _)) = self.entries.get(key) {
            if std::time::Instant::now() >= *expires_at {
                if let Some((old_tick, _, _)) = self.entries.remove(key) {
                    self.lru_order.remove(&old_tick);
                }
                return None;
            }
        }
        let (old_tick, _, val) = self.entries.get_mut(key)?;
        let prev = *old_tick;
        self.tick = self.tick.wrapping_add(1);
        *old_tick = self.tick;
        let out = Arc::clone(val);
        self.lru_order.remove(&prev);
        self.lru_order.insert(self.tick, key.clone());
        Some(out)
    }

    fn insert(
        &mut self,
        key: SegmentHourlyRollupKey,
        val: Arc<SegmentHourlyRollup>,
        expires_at: Option<std::time::Instant>,
    ) {
        if let Some((old_tick, _, _)) = self.entries.remove(&key) {
            self.lru_order.remove(&old_tick);
        }
        while self.entries.len() >= self.capacity {
            if let Some((&oldest_tick, _)) = self.lru_order.iter().next() {
                if let Some(evict_key) = self.lru_order.remove(&oldest_tick) {
                    self.entries.remove(&evict_key);
                }
            } else {
                break;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.lru_order.insert(self.tick, key.clone());
        self.entries.insert(key, (self.tick, expires_at, val));
    }
}

static SEGMENT_HOURLY_ROLLUP_CACHE: OnceLock<Mutex<BoundedHourlyRollupCache>> = OnceLock::new();
static SEGMENT_HOURLY_ROLLUP_HITS: AtomicU64 = AtomicU64::new(0);
static SEGMENT_HOURLY_ROLLUP_MISSES: AtomicU64 = AtomicU64::new(0);

fn segment_hourly_rollup_cache() -> &'static Mutex<BoundedHourlyRollupCache> {
    SEGMENT_HOURLY_ROLLUP_CACHE
        .get_or_init(|| Mutex::new(BoundedHourlyRollupCache::new(SEGMENT_HOURLY_ROLLUP_CACHE_CAPACITY)))
}

#[cfg(test)]
pub(crate) fn segment_hourly_rollup_cache_stats() -> (u64, u64) {
    (
        SEGMENT_HOURLY_ROLLUP_HITS.load(Ordering::Relaxed),
        SEGMENT_HOURLY_ROLLUP_MISSES.load(Ordering::Relaxed),
    )
}

fn compute_segment_hourly_rollup(seg: &SegmentReader) -> SegmentHourlyRollup {
    let mut hours_map: BTreeMap<i64, BTreeMap<u16, HourlySourceStat>> = BTreeMap::new();
    let mut used_any_stripe = false;
    let mut all_stripes_exact = true;
    let mut had_io_error = false;

    let mut add_stat = |hour_ms: i64, st_id: u16, count: u64, min_ts: i64, max_ts: i64| {
        if count == 0 {
            return;
        }
        let per_src = hours_map.entry(hour_ms).or_default();
        per_src
            .entry(st_id)
            .and_modify(|s| {
                s.count = s.count.saturating_add(count);
                s.min_ts_ms = s.min_ts_ms.min(min_ts);
                s.max_ts_ms = s.max_ts_ms.max(max_ts);
            })
            .or_insert(HourlySourceStat {
                count,
                min_ts_ms: min_ts,
                max_ts_ms: max_ts,
            });
    };

    for s_dir in &seg.footer().stripes {
        let min_h = hour_floor_ms(s_dir.min_event_time_ms);
        let max_h = hour_floor_ms(s_dir.max_event_time_ms);
        if min_h == max_h {
            if !s_dir.id_ranges.is_empty() {
                used_any_stripe = true;
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    let rows = end.saturating_sub(start) as u64;
                    add_stat(
                        min_h,
                        st_id,
                        rows,
                        s_dir.min_event_time_ms,
                        s_dir.max_event_time_ms,
                    );
                }
                continue;
            } else if s_dir.source_type_ids.len() == 1 {
                used_any_stripe = true;
                add_stat(
                    min_h,
                    s_dir.source_type_ids[0],
                    s_dir.row_count as u64,
                    s_dir.min_event_time_ms,
                    s_dir.max_event_time_ms,
                );
                continue;
            } else {
                all_stripes_exact = false;
                continue;
            }
        }

        if s_dir.id_ranges.is_empty() && s_dir.source_type_ids.len() != 1 {
            all_stripes_exact = false;
            continue;
        }

        match seg.read_stripe_columns(s_dir.stripe_idx, &["_event_time_ms"]) {
            Ok(batch) => {
                used_any_stripe = true;
                if !s_dir.id_ranges.is_empty() {
                    for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                        for r in start..end {
                            if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                                add_stat(hour_floor_ms(ts), st_id, 1, ts, ts);
                            }
                        }
                    }
                } else {
                    let st_id = s_dir.source_type_ids[0];
                    for r in 0..s_dir.row_count {
                        if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                            add_stat(hour_floor_ms(ts), st_id, 1, ts, ts);
                        }
                    }
                }
            }
            Err(_) => {
                had_io_error = true;
                all_stripes_exact = false;
            }
        }
    }

    let hours = hours_map
        .into_iter()
        .map(|(h, per_src)| (h, per_src.into_iter().collect()))
        .collect();

    SegmentHourlyRollup {
        hours,
        used_any_stripe,
        all_stripes_exact,
        had_io_error,
    }
}

fn get_or_compute_segment_hourly_rollup(
    seg: &SegmentReader,
    meta: &nano_spool::types::SegmentMeta,
) -> Arc<SegmentHourlyRollup> {
    let key = SegmentHourlyRollupKey::from_meta(meta);
    if let Some(cached) = segment_hourly_rollup_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
    {
        SEGMENT_HOURLY_ROLLUP_HITS.fetch_add(1, Ordering::Relaxed);
        return cached;
    }
    SEGMENT_HOURLY_ROLLUP_MISSES.fetch_add(1, Ordering::Relaxed);
    let rollup = Arc::new(compute_segment_hourly_rollup(seg));
    // Clean rollups are permanently cached (immutable segments). Error rollups get a short 30s
    // negative-cache TTL (`Opus M2`) so a persistently broken stripe doesn't force full re-reads
    // on every dashboard poll while transient errors recover cleanly after 30s.
    let expires_at = rollup
        .had_io_error
        .then(|| std::time::Instant::now() + SEGMENT_HOURLY_ROLLUP_ERROR_TTL);
    segment_hourly_rollup_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, Arc::clone(&rollup), expires_at);
    rollup
}

/// Direct per-stripe metadata + straddle fallback used when the hourly rollup encountered an
/// I/O error or non-exact stripe (`Opus M2`), ensuring stripes fully inside `[win_start..win_end]`
/// are ALWAYS counted accurately from stripe metadata with ZERO I/O.
fn exact_segment_window_source_counts_direct(
    seg: &SegmentReader,
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
    win_start: i64,
    win_end: i64,
) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let names = seg.source_type_names();
    let mut counted_any_stripe_metadata = false;

    for s_dir in &seg.footer().stripes {
        if s_dir.max_event_time_ms < win_start || s_dir.min_event_time_ms > win_end {
            counted_any_stripe_metadata = true;
            continue;
        }
        let stripe_fully_inside =
            s_dir.min_event_time_ms >= win_start && s_dir.max_event_time_ms <= win_end;
        if stripe_fully_inside {
            if !s_dir.id_ranges.is_empty() {
                counted_any_stripe_metadata = true;
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    if !rbac.allows(st_id) {
                        continue;
                    }
                    let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    else {
                        continue;
                    };
                    let rows = end.saturating_sub(start) as u64;
                    if rows > 0 {
                        *out.entry(name.to_string()).or_insert(0) += rows;
                    }
                }
                continue;
            } else if s_dir.source_type_ids.len() == 1 {
                counted_any_stripe_metadata = true;
                let st_id = s_dir.source_type_ids[0];
                if rbac.allows(st_id) {
                    if let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    {
                        *out.entry(name.to_string()).or_insert(0) += s_dir.row_count as u64;
                    }
                }
                continue;
            }
        }

        if let Ok(batch) = seg.read_stripe_columns(s_dir.stripe_idx, &["_event_time_ms"]) {
            let mut tally_range = |st_id: u16, start: u32, end: u32| {
                if !rbac.allows(st_id) {
                    return;
                }
                let Some(name) = names
                    .get(&st_id)
                    .map(|s| s.trim())
                    .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                else {
                    return;
                };
                let mut cnt = 0u64;
                for r in start..end {
                    if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                        if ts >= win_start && ts <= win_end {
                            cnt += 1;
                        }
                    }
                }
                if cnt > 0 {
                    *out.entry(name.to_string()).or_insert(0) += cnt;
                }
            };
            if !s_dir.id_ranges.is_empty() {
                counted_any_stripe_metadata = true;
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    tally_range(st_id, start, end);
                }
            } else if s_dir.source_type_ids.len() == 1 {
                counted_any_stripe_metadata = true;
                tally_range(s_dir.source_type_ids[0], 0, s_dir.row_count);
            }
        }
    }

    if !counted_any_stripe_metadata {
        let frac = segment_window_overlap_ratio(
            meta.min_event_time_ms,
            meta.max_event_time_ms,
            win_start,
            win_end,
        );
        for (name, cnt) in authorized_segment_source_counts(meta, rbac, scope) {
            let scaled = scale_count(cnt, frac);
            if scaled > 0 {
                *out.entry(name).or_insert(0) += scaled;
            }
        }
    }
    out
}

/// The three telemetry overview windows `(last_1h ⊂ last_24h, prior_24h)` ending at `now`.
#[derive(Debug, Clone, Copy)]
struct TelemetryWindows {
    cutoff_1h_ms: i64,
    cutoff_24h_ms: i64,
    cutoff_48h_ms: i64,
    now_ms: i64,
}

/// Where a whole segment `[min, max]` falls relative to [`TelemetryWindows`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TelemetryBucket {
    /// Entirely before `cutoff_48h` or after `now`: counts toward totals only.
    Outside,
    LastHour,
    Last24hOnly,
    Prior24h,
}

impl TelemetryWindows {
    /// `Some(bucket)` when the segment's time bounds sit wholly inside one bucket (so header
    /// counts are exact without opening it); `None` when it straddles a window boundary.
    fn classify(&self, min_ms: i64, max_ms: i64) -> Option<TelemetryBucket> {
        if max_ms < self.cutoff_48h_ms || min_ms > self.now_ms {
            Some(TelemetryBucket::Outside)
        } else if min_ms >= self.cutoff_1h_ms && max_ms <= self.now_ms {
            Some(TelemetryBucket::LastHour)
        } else if min_ms >= self.cutoff_24h_ms && max_ms < self.cutoff_1h_ms {
            Some(TelemetryBucket::Last24hOnly)
        } else if min_ms >= self.cutoff_48h_ms && max_ms < self.cutoff_24h_ms {
            Some(TelemetryBucket::Prior24h)
        } else {
            None
        }
    }
}

impl TelemetryBucket {
    fn counts_from_entries(
        self,
        entries: &[(String, u64)],
    ) -> (BTreeMap<String, u64>, BTreeMap<String, u64>, BTreeMap<String, u64>) {
        let mut c1h = BTreeMap::new();
        let mut c24h = BTreeMap::new();
        let mut cprior = BTreeMap::new();
        for (name, cnt) in entries {
            match self {
                TelemetryBucket::Outside => {}
                TelemetryBucket::LastHour => {
                    *c1h.entry(name.clone()).or_insert(0) += *cnt;
                    *c24h.entry(name.clone()).or_insert(0) += *cnt;
                }
                TelemetryBucket::Last24hOnly => {
                    *c24h.entry(name.clone()).or_insert(0) += *cnt;
                }
                TelemetryBucket::Prior24h => {
                    *cprior.entry(name.clone()).or_insert(0) += *cnt;
                }
            }
        }
        (c1h, c24h, cprior)
    }
}

/// Direct per-stripe metadata + straddle fallback across `(last_1h, last_24h, prior_24h)`
/// used when the hourly rollup encountered an I/O error or non-exact stripe (`Opus M2`).
#[allow(clippy::too_many_arguments)]
fn exact_segment_three_window_source_counts_direct(
    seg: &SegmentReader,
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
    cutoff_1h_ms: i64,
    cutoff_24h_ms: i64,
    cutoff_48h_ms: i64,
    now_ms: i64,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let mut c1h = BTreeMap::new();
    let mut c24h = BTreeMap::new();
    let mut cprior = BTreeMap::new();
    let names = seg.source_type_names();
    let mut used_stripes = false;

    for s_dir in &seg.footer().stripes {
        if s_dir.max_event_time_ms < cutoff_48h_ms || s_dir.min_event_time_ms > now_ms {
            used_stripes = true;
            continue;
        }
        let s_in_1h =
            s_dir.min_event_time_ms >= cutoff_1h_ms && s_dir.max_event_time_ms <= now_ms;
        let s_in_24h_only =
            s_dir.min_event_time_ms >= cutoff_24h_ms && s_dir.max_event_time_ms < cutoff_1h_ms;
        let s_in_prior =
            s_dir.min_event_time_ms >= cutoff_48h_ms && s_dir.max_event_time_ms < cutoff_24h_ms;

        if s_in_1h || s_in_24h_only || s_in_prior {
            if !s_dir.id_ranges.is_empty() {
                used_stripes = true;
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    if !rbac.allows(st_id) {
                        continue;
                    }
                    let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    else {
                        continue;
                    };
                    let cnt = end.saturating_sub(start) as u64;
                    if cnt == 0 {
                        continue;
                    }
                    if s_in_1h {
                        *c1h.entry(name.to_string()).or_insert(0) += cnt;
                        *c24h.entry(name.to_string()).or_insert(0) += cnt;
                    } else if s_in_24h_only {
                        *c24h.entry(name.to_string()).or_insert(0) += cnt;
                    } else {
                        *cprior.entry(name.to_string()).or_insert(0) += cnt;
                    }
                }
                continue;
            } else if s_dir.source_type_ids.len() == 1 {
                used_stripes = true;
                let st_id = s_dir.source_type_ids[0];
                if rbac.allows(st_id) {
                    if let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    {
                        let cnt = s_dir.row_count as u64;
                        if s_in_1h {
                            *c1h.entry(name.to_string()).or_insert(0) += cnt;
                            *c24h.entry(name.to_string()).or_insert(0) += cnt;
                        } else if s_in_24h_only {
                            *c24h.entry(name.to_string()).or_insert(0) += cnt;
                        } else {
                            *cprior.entry(name.to_string()).or_insert(0) += cnt;
                        }
                    }
                }
                continue;
            }
        }

        if let Ok(batch) = seg.read_stripe_columns(s_dir.stripe_idx, &["_event_time_ms"]) {
            let mut tally_range = |st_id: u16, start: u32, end: u32| {
                if !rbac.allows(st_id) {
                    return;
                }
                let Some(name) = names
                    .get(&st_id)
                    .map(|s| s.trim())
                    .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                else {
                    return;
                };
                let (mut n1, mut n24, mut npr) = (0u64, 0u64, 0u64);
                for r in start..end {
                    if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                        if ts <= now_ms {
                            if ts >= cutoff_1h_ms {
                                n1 += 1;
                                n24 += 1;
                            } else if ts >= cutoff_24h_ms {
                                n24 += 1;
                            } else if ts >= cutoff_48h_ms {
                                npr += 1;
                            }
                        }
                    }
                }
                if n1 > 0 {
                    *c1h.entry(name.to_string()).or_insert(0) += n1;
                }
                if n24 > 0 {
                    *c24h.entry(name.to_string()).or_insert(0) += n24;
                }
                if npr > 0 {
                    *cprior.entry(name.to_string()).or_insert(0) += npr;
                }
            };
            if !s_dir.id_ranges.is_empty() {
                used_stripes = true;
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    tally_range(st_id, start, end);
                }
            } else if s_dir.source_type_ids.len() == 1 {
                used_stripes = true;
                tally_range(s_dir.source_type_ids[0], 0, s_dir.row_count);
            }
        }
    }

    if !used_stripes {
        let f1 = segment_window_overlap_ratio(
            meta.min_event_time_ms,
            meta.max_event_time_ms,
            cutoff_1h_ms,
            now_ms,
        );
        let f24 = segment_window_overlap_ratio(
            meta.min_event_time_ms,
            meta.max_event_time_ms,
            cutoff_24h_ms,
            now_ms,
        );
        let fpr = segment_window_overlap_ratio(
            meta.min_event_time_ms,
            meta.max_event_time_ms,
            cutoff_48h_ms,
            cutoff_24h_ms,
        );
        for (name, cnt) in authorized_segment_source_counts(meta, rbac, scope) {
            let v1 = scale_count(cnt, f1);
            let v24 = scale_count(cnt, f24);
            let vpr = scale_count(cnt, fpr);
            if v1 > 0 {
                *c1h.entry(name.clone()).or_insert(0) += v1;
            }
            if v24 > 0 {
                *c24h.entry(name.clone()).or_insert(0) += v24;
            }
            if vpr > 0 {
                *cprior.entry(name).or_insert(0) += vpr;
            }
        }
    }
    (c1h, c24h, cprior)
}

#[inline]
fn stripe_overlaps_any_hour(min_ts: i64, max_ts: i64, hours: &BTreeSet<i64>) -> bool {
    hours
        .iter()
        .any(|&h| max_ts >= h && min_ts <= h.saturating_add(MS_PER_HOUR_I64 - 1))
}

/// Compute exact per-source event counts within `[win_start ..= win_end]` for a segment.
///
/// - Zero I/O when the segment is fully outside or fully inside the window.
/// - On straddling segments (e.g. a backfilled 30-day event + recent live events in the same
///   segment), reuses the immutable cached [`SegmentHourlyRollup`] (`CP-11`) for all non-boundary
///   hours and reads `_event_time_ms` ONLY for stripes straddling a sub-hour boundary!
fn exact_segment_window_source_counts(
    seg: &SegmentReader,
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
    win_start: i64,
    win_end: i64,
) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    if meta.max_event_time_ms < win_start || meta.min_event_time_ms > win_end {
        return out;
    }
    if meta.min_event_time_ms >= win_start && meta.max_event_time_ms <= win_end {
        for (name, cnt) in authorized_segment_source_counts(meta, rbac, scope) {
            *out.entry(name).or_insert(0) += cnt;
        }
        return out;
    }

    let rollup = get_or_compute_segment_hourly_rollup(seg, meta);
    if !rollup.used_any_stripe || !rollup.all_stripes_exact || rollup.had_io_error {
        return exact_segment_window_source_counts_direct(seg, meta, rbac, scope, win_start, win_end);
    }

    let names = seg.source_type_names();
    let mut straddling_hours: BTreeSet<i64> = BTreeSet::new();
    for (&h_ms, per_source) in &rollup.hours {
        let mut hour_straddles = false;
        for &(st_id, stat) in per_source {
            if !rbac.allows(st_id) {
                continue;
            }
            if stat.max_ts_ms < win_start || stat.min_ts_ms > win_end {
                continue;
            }
            if !(stat.min_ts_ms >= win_start && stat.max_ts_ms <= win_end) {
                hour_straddles = true;
                break;
            }
        }
        if hour_straddles {
            straddling_hours.insert(h_ms);
            continue;
        }
        for &(st_id, stat) in per_source {
            if !rbac.allows(st_id) || stat.count == 0 {
                continue;
            }
            if stat.min_ts_ms >= win_start && stat.max_ts_ms <= win_end {
                if let Some(name) = names
                    .get(&st_id)
                    .map(|s| s.trim())
                    .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                {
                    *out.entry(name.to_string()).or_insert(0) += stat.count;
                }
            }
        }
    }

    if !straddling_hours.is_empty() {
        for s_dir in &seg.footer().stripes {
            if !stripe_overlaps_any_hour(
                s_dir.min_event_time_ms,
                s_dir.max_event_time_ms,
                &straddling_hours,
            ) {
                continue;
            }
            if let Ok(batch) = seg.read_stripe_columns(s_dir.stripe_idx, &["_event_time_ms"]) {
                let mut tally_range = |st_id: u16, start: u32, end: u32| {
                    if !rbac.allows(st_id) {
                        return;
                    }
                    let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    else {
                        return;
                    };
                    let mut cnt = 0u64;
                    for r in start..end {
                        if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                            if ts >= win_start
                                && ts <= win_end
                                && straddling_hours.contains(&hour_floor_ms(ts))
                            {
                                cnt += 1;
                            }
                        }
                    }
                    if cnt > 0 {
                        *out.entry(name.to_string()).or_insert(0) += cnt;
                    }
                };
                if !s_dir.id_ranges.is_empty() {
                    for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                        tally_range(st_id, start, end);
                    }
                } else if s_dir.source_type_ids.len() == 1 {
                    tally_range(s_dir.source_type_ids[0], 0, s_dir.row_count);
                }
            }
        }
    }
    out
}

/// Compute exact per-source event counts across `(last_1h, last_24h, prior_24h)` using the
/// memoized immutable [`SegmentHourlyRollup`] cache (`CP-11`) — zero stripe reads on every
/// non-boundary hour and at most one `_event_time_ms` read per boundary-straddling stripe!
#[allow(clippy::too_many_arguments)]
fn exact_segment_three_window_source_counts(
    seg: &SegmentReader,
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
    cutoff_1h_ms: i64,
    cutoff_24h_ms: i64,
    cutoff_48h_ms: i64,
    now_ms: i64,
) -> (BTreeMap<String, u64>, BTreeMap<String, u64>, BTreeMap<String, u64>) {
    let mut c1h = BTreeMap::new();
    let mut c24h = BTreeMap::new();
    let mut cprior = BTreeMap::new();

    if meta.max_event_time_ms < cutoff_48h_ms || meta.min_event_time_ms > now_ms {
        return (c1h, c24h, cprior);
    }

    // Fast 0-I/O paths when segment falls cleanly inside a single bucket without straddling boundaries.
    let seg_all_in_1h =
        meta.min_event_time_ms >= cutoff_1h_ms && meta.max_event_time_ms <= now_ms;
    let seg_all_in_24h_only =
        meta.min_event_time_ms >= cutoff_24h_ms && meta.max_event_time_ms < cutoff_1h_ms;
    let seg_all_in_prior =
        meta.min_event_time_ms >= cutoff_48h_ms && meta.max_event_time_ms < cutoff_24h_ms;

    if seg_all_in_1h || seg_all_in_24h_only || seg_all_in_prior {
        for (name, cnt) in authorized_segment_source_counts(meta, rbac, scope) {
            if seg_all_in_1h {
                *c1h.entry(name.clone()).or_insert(0) += cnt;
                *c24h.entry(name).or_insert(0) += cnt;
            } else if seg_all_in_24h_only {
                *c24h.entry(name).or_insert(0) += cnt;
            } else {
                *cprior.entry(name).or_insert(0) += cnt;
            }
        }
        return (c1h, c24h, cprior);
    }

    let rollup = get_or_compute_segment_hourly_rollup(seg, meta);
    if !rollup.used_any_stripe || !rollup.all_stripes_exact || rollup.had_io_error {
        return exact_segment_three_window_source_counts_direct(
            seg,
            meta,
            rbac,
            scope,
            cutoff_1h_ms,
            cutoff_24h_ms,
            cutoff_48h_ms,
            now_ms,
        );
    }

    let names = seg.source_type_names();
    let mut straddling_hours: BTreeSet<i64> = BTreeSet::new();
    for (&h_ms, per_source) in &rollup.hours {
        let mut hour_straddles = false;
        for &(st_id, stat) in per_source {
            if !rbac.allows(st_id) {
                continue;
            }
            let outside = stat.max_ts_ms < cutoff_48h_ms || stat.min_ts_ms > now_ms;
            let in_1h = stat.min_ts_ms >= cutoff_1h_ms && stat.max_ts_ms <= now_ms;
            let in_24h_only = stat.min_ts_ms >= cutoff_24h_ms && stat.max_ts_ms < cutoff_1h_ms;
            let in_prior = stat.min_ts_ms >= cutoff_48h_ms && stat.max_ts_ms < cutoff_24h_ms;
            if !(outside || in_1h || in_24h_only || in_prior) {
                hour_straddles = true;
                break;
            }
        }
        if hour_straddles {
            straddling_hours.insert(h_ms);
            continue;
        }
        for &(st_id, stat) in per_source {
            if !rbac.allows(st_id) || stat.count == 0 {
                continue;
            }
            let in_1h = stat.min_ts_ms >= cutoff_1h_ms && stat.max_ts_ms <= now_ms;
            let in_24h_only = stat.min_ts_ms >= cutoff_24h_ms && stat.max_ts_ms < cutoff_1h_ms;
            let in_prior = stat.min_ts_ms >= cutoff_48h_ms && stat.max_ts_ms < cutoff_24h_ms;
            if !(in_1h || in_24h_only || in_prior) {
                continue;
            }
            let Some(name) = names
                .get(&st_id)
                .map(|s| s.trim())
                .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
            else {
                continue;
            };
            if in_1h {
                *c1h.entry(name.to_string()).or_insert(0) += stat.count;
                *c24h.entry(name.to_string()).or_insert(0) += stat.count;
            } else if in_24h_only {
                *c24h.entry(name.to_string()).or_insert(0) += stat.count;
            } else {
                *cprior.entry(name.to_string()).or_insert(0) += stat.count;
            }
        }
    }

    if !straddling_hours.is_empty() {
        for s_dir in &seg.footer().stripes {
            if !stripe_overlaps_any_hour(
                s_dir.min_event_time_ms,
                s_dir.max_event_time_ms,
                &straddling_hours,
            ) {
                continue;
            }
            if let Ok(batch) = seg.read_stripe_columns(s_dir.stripe_idx, &["_event_time_ms"]) {
                let mut tally_range = |st_id: u16, start: u32, end: u32| {
                    if !rbac.allows(st_id) {
                        return;
                    }
                    let Some(name) = names
                        .get(&st_id)
                        .map(|s| s.trim())
                        .filter(|s| {
                        !s.is_empty()
                            && !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                s,
                                meta.class_uid,
                            )
                    })
                    else {
                        return;
                    };
                    let (mut n1, mut n24, mut npr) = (0u64, 0u64, 0u64);
                    for r in start..end {
                        if let Some(ts) = batch.get_i64("_event_time_ms", r as usize) {
                            if !straddling_hours.contains(&hour_floor_ms(ts)) {
                                continue;
                            }
                            if ts <= now_ms {
                                if ts >= cutoff_1h_ms {
                                    n1 += 1;
                                    n24 += 1;
                                } else if ts >= cutoff_24h_ms {
                                    n24 += 1;
                                } else if ts >= cutoff_48h_ms {
                                    npr += 1;
                                }
                            }
                        }
                    }
                    if n1 > 0 {
                        *c1h.entry(name.to_string()).or_insert(0) += n1;
                    }
                    if n24 > 0 {
                        *c24h.entry(name.to_string()).or_insert(0) += n24;
                    }
                    if npr > 0 {
                        *cprior.entry(name.to_string()).or_insert(0) += npr;
                    }
                };
                if !s_dir.id_ranges.is_empty() {
                    for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                        tally_range(st_id, start, end);
                    }
                } else if s_dir.source_type_ids.len() == 1 {
                    tally_range(s_dir.source_type_ids[0], 0, s_dir.row_count);
                }
            }
        }
    }

    (c1h, c24h, cprior)
}

fn authorized_segment_source_counts(
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    if !meta.source_type_counts.is_empty() {
        for (&stid, &cnt) in &meta.source_type_counts {
            if cnt == 0 || !rbac.allows(stid) {
                continue;
            }
            let Some(name) = meta
                .source_type_names
                .get(&stid)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if super::adapter::scope_denies_source_name_for_class(scope, name, meta.class_uid) {
                continue;
            }
            out.push((name.to_string(), cnt));
        }
    } else if meta.source_type_ids.len() == 1 && meta.row_count > 0 {
        let stid = meta.source_type_ids[0];
        if rbac.allows(stid) {
            if let Some(name) = meta
                .source_type_names
                .get(&stid)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                if !super::adapter::scope_denies_source_name_for_class(scope, name, meta.class_uid)
                {
                    out.push((name.to_string(), meta.row_count));
                }
            }
        }
    }
    out
}

fn proportional_bytes(total_bytes: u64, part_rows: u64, total_rows: u64) -> u64 {
    if total_rows == 0 || part_rows == 0 {
        return 0;
    }
    ((total_bytes as u128 * part_rows as u128) / total_rows as u128) as u64
}

/// Fraction of segment `[seg_min, seg_max]` overlapping `[win_start, win_end]` in `[0.0, 1.0]`.
fn segment_window_overlap_ratio(
    seg_min: i64,
    seg_max: i64,
    win_start: i64,
    win_end: i64,
) -> f64 {
    if seg_max < win_start || seg_min > win_end || win_end < win_start {
        return 0.0;
    }
    if seg_min >= win_start && seg_max <= win_end {
        return 1.0;
    }
    let seg_span = (seg_max - seg_min).max(1) as f64;
    let ov_start = seg_min.max(win_start);
    let ov_end = seg_max.min(win_end);
    if ov_end < ov_start {
        return 0.0;
    }
    ((ov_end - ov_start) as f64 / seg_span).clamp(0.0, 1.0)
}

fn scale_count(count: u64, ratio: f64) -> u64 {
    if ratio <= 0.0 || count == 0 {
        0
    } else if ratio >= 1.0 {
        count
    } else {
        ((count as f64) * ratio).round() as u64
    }
}

fn detection_row_digest(row: &Value) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    if let Some(id) = row
        .get("id")
        .or_else(|| row.get("_id"))
        .or_else(|| row.get("metadata.uid"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        id.hash(&mut h);
    } else {
        row.to_string().hash(&mut h);
    }
    h.finish()
}

fn ensure_uuid_id(raw_row: &BTreeMap<String, Value>, ui_val: &mut Value) {
    let Some(obj) = ui_val.as_object_mut() else {
        return;
    };
    let existing_is_uuid = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| Uuid::parse_str(s).is_ok());
    if existing_is_uuid {
        return;
    }
    if let Some(raw_id) = raw_row
        .get("_id")
        .or_else(|| raw_row.get("id"))
        .and_then(Value::as_str)
    {
        if let Ok(u) = Uuid::parse_str(raw_id.trim()) {
            obj.insert("id".to_string(), Value::String(u.to_string()));
        }
    }
}

fn format_rfc3339_secs(ms: i64) -> String {
    DateTime::<Utc>::from_timestamp_millis(ms)
        .unwrap_or_else(|| DateTime::<Utc>::from_timestamp_millis(0).expect("unix epoch"))
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Non-empty string values of one cell: a scalar string, or each string element of an
/// array leaf (e.g. `file.hashes.value`).
fn row_cell_strs<'a>(row: &'a BTreeMap<String, Value>, key: &str) -> Vec<&'a str> {
    match row.get(key) {
        Some(Value::String(s)) if !s.is_empty() => vec![s.as_str()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

fn row_non_empty_str<'a>(row: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(Value::String(s)) = row.get(k) {
            if !s.is_empty() {
                return Some(s.as_str());
            }
        }
    }
    None
}

fn json_to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn json_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok()))
            .or_else(|| n.as_f64().map(|f| f.max(0.0) as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn sort_facets(map: BTreeMap<String, u64>, limit: usize) -> Vec<(String, u64)> {
    let mut v: Vec<(String, u64)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(limit);
    v
}

fn min_opt(cur: Option<i64>, val: i64) -> Option<i64> {
    Some(cur.map_or(val, |c| c.min(val)))
}

fn max_opt(cur: Option<i64>, val: i64) -> Option<i64> {
    Some(cur.map_or(val, |c| c.max(val)))
}

// ============================================================================
// Unit Tests (Zero ClickHouse — LiveOcsfStore in Temp Dir)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        save_prevalence_snapshot, write_segment_atomic_with_sidecar, ManifestCoordinator,
        ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{
        mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceRecord, PrevalenceSnapshot,
    };
    use serde_json::json;

    struct CutoverFixture {
        dir: std::path::PathBuf,
        backend: Arc<NanoOcsfBackend>,
        base_ms: i64,
        now: DateTime<Utc>,
    }

    impl Drop for CutoverFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn build_fixture() -> CutoverFixture {
        let dir = std::env::temp_dir().join(format!("nano_ocsf_cutover_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        // Anchor all test events inside the last 30 minutes so 1h/24h windows & 6h asset clamp match.
        let base_ms = (now - Duration::minutes(30)).timestamp_millis();
        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let dns_stid = deterministic_source_type_id("dns_logs");
        let auth_stid = deterministic_source_type_id("okta_auth");
        let secret_stid = deterministic_source_type_id("hr_payroll");

        let make_rec =
            |offset_ms: i64, class_uid: u32, st: &str, stid: u16, rand: u64, payload: Value| {
                let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
                OcsfRecord {
                    id: mint_uuidv8(base_ms + offset_ms, class_uid, 1, rand),
                    event_time_ms: base_ms + offset_ms,
                    ingest_time_ms: base_ms + offset_ms + 5,
                    class_uid,
                    ocsf_version: OcsfVersion::V1_9,
                    source_type_id: stid,
                    source_type: st.to_string(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            };

        let rare_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let common_hash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let secret_hash = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        let proc_recs = vec![
            make_rec(
                60_000,
                1007,
                "windows_sysmon",
                sysmon_stid,
                1,
                json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "device": { "hostname": "WIN-HR11.corp.local", "ip": "10.0.1.50" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "name": "rundll32.exe",
                        "cmd_line": "rundll32.exe evil.dll,Entry",
                        "file": { "hashes": { "sha256": rare_hash } },
                        "parent_process": { "name": "WINWORD.EXE" }
                    },
                    "message": "Suspicious office child process"
                }),
            ),
            make_rec(
                120_000,
                1007,
                "windows_sysmon",
                sysmon_stid,
                2,
                json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "device": { "hostname": "WIN-HR11.corp.local", "ip": "10.0.1.50" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "name": "svchost.exe",
                        "cmd_line": "svchost.exe -k netsvcs",
                        "file": { "hashes": { "sha256": common_hash } },
                        "parent_process": { "name": "services.exe" }
                    },
                    "message": "Normal service host"
                }),
            ),
        ];

        let net_recs = vec![make_rec(
            180_000,
            4001,
            "windows_sysmon",
            sysmon_stid,
            3,
            json!({
                "class_uid": 4001,
                "category_uid": 4,
                "device": { "hostname": "WIN-HR11.corp.local" },
                "src_endpoint": { "ip": "10.0.1.50", "hostname": "WIN-HR11.corp.local" },
                "dst_endpoint": {
                    "ip": "198.51.100.88",
                    "hostname": "c2.rare-evil.xyz",
                    "location": { "country": "RU" }
                },
                "traffic": { "bytes_in": 1024, "bytes_out": 8192 },
                "message": "Outbound C2 beacon"
            }),
        )];

        let dns_recs = vec![make_rec(
            240_000,
            4003,
            "dns_logs",
            dns_stid,
            4,
            json!({
                "class_uid": 4003,
                "category_uid": 4,
                "device": { "hostname": "WIN-HR11.corp.local" },
                "src_endpoint": { "ip": "10.0.1.50" },
                "query": { "hostname": "c2.rare-evil.xyz" },
                "rcode_id": 3,
                "rcode": "NXDOMAIN",
                "message": "DNS query NXDOMAIN"
            }),
        )];

        let file_recs = vec![make_rec(
            300_000,
            1001,
            "windows_sysmon",
            sysmon_stid,
            5,
            json!({
                "class_uid": 1001,
                "category_uid": 1,
                "activity_id": 1,
                "activity_name": "Create",
                "device": { "hostname": "WIN-HR11.corp.local" },
                "actor": { "user": { "name": "alice" } },
                "process": { "name": "rundll32.exe" },
                "file": {
                    "path": r"C:\Users\alice\Documents\payroll_dropper.exe",
                    "name": "payroll_dropper.exe",
                    "size": 4096,
                    "hashes": { "sha256": rare_hash }
                },
                "message": "File written to Documents"
            }),
        )];

        let auth_recs = vec![
            make_rec(
                360_000,
                3002,
                "okta_auth",
                auth_stid,
                6,
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "status_id": 2,
                    "activity_id": 1,
                    "logon_type_id": 10,
                    "auth_protocol": "Kerberos",
                    "activity_name": "Logon",
                    "device": { "hostname": "WIN-HR11.corp.local" },
                    "user": { "name": "alice" },
                    "src_endpoint": { "ip": "10.0.1.50" },
                    "message": "Failed interactive logon"
                }),
            ),
            make_rec(
                420_000,
                3002,
                "hr_payroll",
                secret_stid,
                7,
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "status_id": 1,
                    "device": { "hostname": "WIN-HR11.corp.local" },
                    "user": { "name": "cfo" },
                    "file": { "hashes": { "sha256": secret_hash } },
                    "query": { "hostname": "secret-payroll.internal" },
                    "message": "Restricted HR payroll event"
                }),
            ),
            make_rec(
                480_000,
                3002,
                "hr_payroll",
                secret_stid,
                8,
                json!({
                    "class_uid": 3002,
                    "category_uid": 3,
                    "status_id": 1,
                    "device": { "hostname": "PAYROLL-ONLY-01" },
                    "user": { "name": "cfo" },
                    "message": "Restricted-only host event"
                }),
            ),
        ];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        for (idx, (name, recs)) in [
            ("seg_proc", proc_recs),
            ("seg_net", net_recs),
            ("seg_dns", dns_recs),
            ("seg_file", file_recs),
            ("seg_auth", auth_recs),
        ]
        .into_iter()
        .enumerate()
        {
            let file_name = format!("{name}_{idx}.seg");
            let path = dir.join(&file_name);
            let (meta, _) = write_segment_atomic_with_sidecar(
                &path,
                recs,
                WriterConfig {
                    segment_id: name.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, "l0"), None)
                .unwrap();
        }

        // Write PrevalenceSnapshot with rare & common artifacts
        let mut tenant_entries = HashMap::new();
        tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::FileHash,
                rare_hash.to_string(),
            ),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: base_ms,
                last_seen_ms: base_ms + 300_000,
                event_count: 5,
            },
        );
        tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::FileHash,
                common_hash.to_string(),
            ),
            PrevalenceRecord {
                host_count: 500,
                is_exact: true,
                first_seen_ms: base_ms - 86_400_000,
                last_seen_ms: base_ms + 120_000,
                event_count: 10_000,
            },
        );
        tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::Domain,
                "c2.rare-evil.xyz".to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: base_ms + 180_000,
                last_seen_ms: base_ms + 240_000,
                event_count: 2,
            },
        );
        let prev = PrevalenceSnapshot {
            snapshot_sha256: "cutover-prev-sha".to_string(),
            revision: "rev-cutover".to_string(),
            built_at_ms: base_ms + 600_000,
            window_days: 30,
            entries: HashMap::new(),
            tenant_entries,
            ..Default::default()
        };
        let prev_path = save_prevalence_snapshot(&dir, &prev).unwrap();
        coord
            .commit_prevalence_file(prev_path.file_name().unwrap().to_string_lossy().into_owned())
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        CutoverFixture {
            dir,
            backend,
            base_ms,
            now,
        }
    }

    fn restricted_scope() -> ScopeSet {
        ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect())
    }

    #[tokio::test]
    async fn asset_dossier_events_true_range_and_artifacts_respect_rbac() {
        let fx = build_fixture();
        let tr = TimeRangeInput::new(fx.now - Duration::hours(1), fx.now + Duration::minutes(5));
        let restricted = restricted_scope();
        let unrestricted = ScopeSet::unrestricted();

        // 1. Asset Dossier with restricted scope (hr_payroll must be invisible!)
        let dossier = fx
            .backend
            .asset_dossier("device.hostname", "WIN-HR11", &[], &tr, &restricted)
            .await
            .unwrap();
        assert_eq!(
            dossier.identity.hostname.as_deref(),
            Some("WIN-HR11.corp.local")
        );
        assert_eq!(dossier.identity.domain.as_deref(), Some("corp.local"));
        assert!(
            !dossier
                .identity
                .log_sources
                .iter()
                .any(|s| s.name == "hr_payroll"),
            "denied hr_payroll source must not appear in dossier log_sources"
        );
        assert_eq!(dossier.processes.unique, 2);
        assert_eq!(dossier.processes.from_office, 1);
        assert!(dossier.processes.rare >= 1);
        assert!(dossier
            .processes
            .rare_list
            .iter()
            .any(|p| p.name == "rundll32.exe" && p.flags.contains(&"lolbin".to_string())));
        assert_eq!(dossier.network.bytes_in, 1024);
        assert_eq!(dossier.network.bytes_out, 8192);
        assert_eq!(dossier.network.new_domains, 1);
        assert_eq!(dossier.network.rare_countries.len(), 1);
        assert_eq!(dossier.network.rare_countries[0].country, "RU");
        assert_eq!(dossier.auth.failure, 1);
        assert_eq!(dossier.auth.interactive, 1);
        assert_eq!(dossier.auth.success, 0, "hr_payroll auth success must be hidden");
        assert_eq!(dossier.files.writes, 1);
        assert_eq!(dossier.files.sensitive, 1);
        assert_eq!(dossier.files.exec, 1);
        assert_eq!(dossier.dns.queries, 1);
        assert_eq!(dossier.dns.nx, 1);
        assert_eq!(dossier.dns.rare_tlds, 1);
        assert!(!dossier.timeline.points.is_empty());

        // 2. Asset events pagination + facets + filters
        let (events, total, facets) = fx
            .backend
            .asset_events_paginated("src_host", "win-hr11", &[], &tr, 0, 10, None, &restricted)
            .await
            .unwrap();
        assert_eq!(total, 6, "5 sysmon/dns/okta events excluding hr_payroll = 6");
        assert_eq!(events.len(), 6);
        assert!(!facets.source_type.iter().any(|(s, _)| s == "hr_payroll"));

        let filtered_req = AssetEventFilters {
            event_kinds: Some(vec!["PROCESS".to_string()]),
            search_text: Some("office".to_string()),
            ..Default::default()
        };
        let (filtered_events, filtered_total, _) = fx
            .backend
            .asset_events_paginated(
                "src_host",
                "win-hr11",
                &[],
                &tr,
                0,
                10,
                Some(&filtered_req),
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(filtered_total, 1);
        assert_eq!(filtered_events[0]["process.name"], "rundll32.exe");

        // 3. Asset true time range: fail-closed for restricted-only entity!
        let (first_secret, last_secret) = fx
            .backend
            .asset_true_time_range("device.hostname", "PAYROLL-ONLY-01", &[], &restricted)
            .await
            .unwrap();
        assert!(first_secret.is_none() && last_secret.is_none());
        let (first_admin, last_admin) = fx
            .backend
            .asset_true_time_range("device.hostname", "PAYROLL-ONLY-01", &[], &unrestricted)
            .await
            .unwrap();
        assert!(first_admin.is_some() && last_admin.is_some());

        // 4. Asset artifacts + PrevalenceSnapshot + max_host_count filtering + RBAC
        let arts = fx
            .backend
            .asset_artifacts("src_host", "WIN-HR11", &[], &tr, 100, 5, &restricted)
            .await
            .unwrap();
        // hash_prevalence has BOTH rare (host_count=2) and common (host_count=500) hashes,
        // NOT the secret_hash from hr_payroll!
        assert_eq!(arts.hash_prevalence.len(), 2);
        assert!(arts
            .hash_prevalence
            .iter()
            .all(|h| !h.artifact.starts_with("cccc")));
        // Filtered occurrences (max_host_count=100) only include the rare hash (2 occurrences: proc + file).
        assert_eq!(arts.hashes.len(), 2);
        assert!(arts.hashes.iter().all(|h| h.artifact.starts_with("aaaa")));
        assert_eq!(arts.domain_prevalence.len(), 1);
        assert_eq!(arts.domain_prevalence[0].artifact, "c2.rare-evil.xyz");
        assert!(arts.domain_prevalence[0].is_rare);
        assert_eq!(arts.domains.len(), 2);
    }

    #[tokio::test]
    async fn header_only_telemetry_overview_health_and_hourly_series_respect_rbac() {
        let fx = build_fixture();
        let restricted = restricted_scope();
        let unrestricted = ScopeSet::unrestricted();

        // Header-only O(segments) overview
        let ov_unrestricted = fx.backend.telemetry_overview(&unrestricted, fx.now);
        assert_eq!(ov_unrestricted.total_segments, 5);
        assert_eq!(ov_unrestricted.total_events, 8);
        assert!(ov_unrestricted.total_raw_wire_bytes > 0);
        assert!(ov_unrestricted
            .sources
            .iter()
            .any(|s| s.source_type == "hr_payroll" && s.total_events == 2));

        let ov_restricted = fx.backend.telemetry_overview(&restricted, fx.now);
        assert_eq!(ov_restricted.total_events, 6);
        assert!(
            !ov_restricted
                .sources
                .iter()
                .any(|s| s.source_type == "hr_payroll"),
            "denied hr_payroll must be pruned from header-only telemetry overview"
        );

        // Source-type counts in range
        let tr = TimeRangeInput::new(fx.now - Duration::hours(1), fx.now + Duration::minutes(5));
        let st_counts = fx
            .backend
            .source_type_counts(&tr, &restricted)
            .await
            .unwrap();
        let map: HashMap<String, i64> = st_counts.into_iter().collect();
        assert_eq!(map.get("windows_sysmon"), Some(&4));
        assert_eq!(map.get("dns_logs"), Some(&1));
        assert_eq!(map.get("okta_auth"), Some(&1));
        assert!(!map.contains_key("hr_payroll"));

        // Hourly counts feed health_series cleanly
        let (hourly, _data_start) = fx
            .backend
            .hourly_source_counts(None, 24, fx.now, &restricted)
            .await
            .unwrap();
        let sum_sysmon: i64 = hourly
            .iter()
            .filter(|h| h.route_key == "windows_sysmon")
            .map(|h| h.events)
            .sum();
        assert_eq!(sum_sysmon, 4);
        assert!(!hourly.iter().any(|h| h.route_key == "hr_payroll"));

        // Source activity for connect-status / unassigned
        let act = fx
            .backend
            .source_activity(None, 24, &restricted, fx.now);
        assert_eq!(act.len(), 3);
        assert!(!act.iter().any(|a| a.route_key == "hr_payroll"));
    }

    #[tokio::test]
    async fn detection_live_test_evaluates_stepped_windows_with_dedup_and_rbac() {
        let fx = build_fixture();
        let restricted = restricted_scope();
        let start = DateTime::<Utc>::from_timestamp_millis(fx.base_ms).unwrap();
        let end = start + Duration::minutes(15);
        let tr = TimeRangeInput::new(start, end);

        // Overlapping 10m lookback windows every 5m across [start, end]:
        let windows = vec![
            TimeRangeInput::new(start - Duration::minutes(5), start + Duration::minutes(5)),
            TimeRangeInput::new(start, start + Duration::minutes(10)),
            TimeRangeInput::new(start + Duration::minutes(5), end),
        ];

        // 1. Raw rule query matching rundll32.exe -> must deduplicate across overlapping windows!
        let res = fx
            .backend
            .live_test_detection_query(
                Uuid::nil(),
                "Office LOLBin".to_string(),
                r#"process.name="rundll32.exe""#,
                &tr,
                windows.clone(),
                300,
                100,
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(res.failed_windows, 0);
        // 2 events match (1007 proc + 1001 file), deduplicated across overlapping windows!
        assert_eq!(res.total_matches, 2);
        assert_eq!(res.sample_events.len(), 2);
        assert_eq!(res.matches_by_bucket.len(), 3);
        assert!(!res.matches_by_day.is_empty());

        // 2. Denied source rule must yield 0 matches under restricted scope!
        let denied_res = fx
            .backend
            .live_test_detection_query(
                Uuid::nil(),
                "HR Audit".to_string(),
                r#"user.name="cfo""#,
                &tr,
                windows.clone(),
                300,
                100,
                &restricted,
            )
            .await
            .unwrap();
        assert_eq!(denied_res.total_matches, 0);
        assert!(denied_res.sample_events.is_empty());

        // 3. Unrestricted scope sees both cfo events!
        let admin_res = fx
            .backend
            .live_test_detection_query(
                Uuid::nil(),
                "HR Audit".to_string(),
                r#"user.name="cfo""#,
                &tr,
                windows,
                300,
                100,
                &ScopeSet::unrestricted(),
            )
            .await
            .unwrap();
        assert_eq!(admin_res.total_matches, 2);
    }

    #[tokio::test]
    async fn tier_b_views_datasets_pipes_subsearches_and_rbac_isolation_e2e() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::search::DisplayType;
        use serde_json::json;

        let tmp = std::env::temp_dir().join(format!(
            "nano_ocsf_pipes_views_e2e_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let base_ms = now_ms - 30 * 60_000; // 30m ago
        let lookback_ms = now_ms - 3 * 86_400_000; // 3d ago (inside 7d baseline lookback)

        let sysmon_id = deterministic_source_type_id("windows_sysmon");
        let auth_id = deterministic_source_type_id("windows_security");
        let net_id = deterministic_source_type_id("firewall_net");
        let cloud_id = deterministic_source_type_id("aws_cloudtrail");
        let findings_id = deterministic_source_type_id("nano_detections");
        let hr_id = deterministic_source_type_id("hr_payroll");

        let make_rec = |ts_ms: i64, class_uid: u32, st: &str, stid: u16, seq: u64, payload: Value| {
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(ts_ms, class_uid, 1, seq),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 5,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: st.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        // 1. Process Activity (1007): ancestry chain explorer(100)->cmd(200)->powershell(300) + baseline lookback
        let proc_recs = vec![
            make_rec(
                lookback_ms,
                1007,
                "windows_sysmon",
                sysmon_id,
                1,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "pid": 100,
                        "name": "explorer.exe",
                        "cmd_line": "C:\\Windows\\explorer.exe",
                        "parent_process": { "pid": 4, "name": "System" }
                    }
                }),
            ),
            make_rec(
                base_ms + 1_000,
                1007,
                "windows_sysmon",
                sysmon_id,
                2,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "pid": 100,
                        "name": "explorer.exe",
                        "cmd_line": "C:\\Windows\\explorer.exe",
                        "parent_process": { "pid": 4, "name": "System" }
                    }
                }),
            ),
            make_rec(
                base_ms + 2_000,
                1007,
                "windows_sysmon",
                sysmon_id,
                3,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "pid": 200,
                        "name": "cmd.exe",
                        "cmd_line": "cmd.exe /c run.bat",
                        "parent_process": { "pid": 100, "name": "explorer.exe" }
                    }
                }),
            ),
            make_rec(
                base_ms + 3_000,
                1007,
                "windows_sysmon",
                sysmon_id,
                4,
                json!({
                    "class_uid": 1007,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "pid": 300,
                        "name": "powershell.exe",
                        "cmd_line": "powershell.exe -nop -enc SQBFAFgA",
                        "parent_process": { "pid": 200, "name": "cmd.exe" }
                    }
                }),
            ),
        ];

        // 2. Authentication (3002): lateral hops wkstn-01 -> srv-app01 -> dc-01
        let auth_recs = vec![
            make_rec(
                base_ms + 10_000,
                3002,
                "windows_security",
                auth_id,
                10,
                json!({
                    "class_uid": 3002,
                    "device": { "hostname": "srv-app01" },
                    "src_endpoint": { "hostname": "wkstn-01", "ip": "10.0.1.10" },
                    "dst_endpoint": { "hostname": "srv-app01", "ip": "10.0.2.20", "port": 3389 },
                    "user": { "name": "alice" },
                    "actor": { "user": { "name": "alice" } },
                    "activity_name": "Logon",
                    "status": "Success"
                }),
            ),
            make_rec(
                base_ms + 20_000,
                3002,
                "windows_security",
                auth_id,
                11,
                json!({
                    "class_uid": 3002,
                    "device": { "hostname": "dc-01" },
                    "src_endpoint": { "hostname": "srv-app01", "ip": "10.0.2.20" },
                    "dst_endpoint": { "hostname": "dc-01", "ip": "10.0.3.30", "port": 445 },
                    "user": { "name": "alice" },
                    "actor": { "user": { "name": "alice" } },
                    "activity_name": "Logon",
                    "status": "Success"
                }),
            ),
        ];

        // 3. Network Activity (4001): bytes_in/bytes_out, IOC hit, JSON message for spath, tags array for mvexpand
        let net_recs = vec![
            make_rec(
                base_ms + 30_000,
                4001,
                "firewall_net",
                net_id,
                20,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wkstn-01" },
                    "src_endpoint": { "ip": "10.0.1.10" },
                    "dst_endpoint": { "ip": "198.51.100.77", "port": 443 },
                    "actor": { "user": { "name": "alice" } },
                    "traffic": { "bytes_in": 100, "bytes_out": 5000 },
                    "message": r#"{"meta":{"env":"prod","tier":"edge"}}"#,
                    "unmapped": { "tags": ["c2", "exfil"] }
                }),
            ),
            make_rec(
                base_ms + 35_000,
                4001,
                "firewall_net",
                net_id,
                21,
                json!({
                    "class_uid": 4001,
                    "device": { "hostname": "wkstn-01" },
                    "src_endpoint": { "ip": "10.0.1.10" },
                    "dst_endpoint": { "ip": "198.51.100.77", "port": 443 },
                    "actor": { "user": { "name": "alice" } },
                    "traffic": { "bytes_in": 400, "bytes_out": 200 },
                    "message": r#"{"meta":{"env":"prod","tier":"web"}}"#,
                    "unmapped": { "tags": ["normal"] }
                }),
            ),
        ];

        // 4. Cloud API Activity (6003)
        let cloud_recs = vec![
            make_rec(
                base_ms + 40_000,
                6003,
                "aws_cloudtrail",
                cloud_id,
                30,
                json!({
                    "class_uid": 6003,
                    "cloud": { "provider": "AWS", "region": "us-east-1", "account": { "uid": "111122223333" } },
                    "actor": { "user": { "name": "alice", "type": "IAMUser" }, "session": { "is_mfa": false } },
                    "api": { "operation": "CreateAccessKey", "service": { "name": "iam" } },
                    "src_endpoint": { "ip": "198.51.100.77" },
                    "status": "Success"
                }),
            ),
        ];

        // 5. Detection Findings (2004): powers `dataset=signals`, `dataset=risk`, bare `| risk`
        let finding_recs = vec![
            make_rec(
                base_ms + 50_000,
                2004,
                "nano_detections",
                findings_id,
                40,
                json!({
                    "class_uid": 2004,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "severity": "high",
                    "risk_score": 65,
                    "finding_info": { "uid": "rule-ps-enc", "title": "Encoded PowerShell Execution" }
                }),
            ),
            make_rec(
                base_ms + 55_000,
                2004,
                "nano_detections",
                findings_id,
                41,
                json!({
                    "class_uid": 2004,
                    "device": { "hostname": "wkstn-01" },
                    "actor": { "user": { "name": "alice" } },
                    "severity": "critical",
                    "risk_score": 85,
                    "finding_info": { "uid": "rule-exfil", "title": "Suspicious Outbound Transfer" }
                }),
            ),
        ];

        // 6. Denied HR Payroll segments across classes (1007, 3002, 6003, 2004) to verify RBAC isolation!
        let hr_proc = vec![make_rec(
            base_ms + 4_000,
            1007,
            "hr_payroll",
            hr_id,
            90,
            json!({
                "class_uid": 1007,
                "device": { "hostname": "hr-secret-host" },
                "src_endpoint": { "ip": "10.99.99.99" },
                "actor": { "user": { "name": "cfo" } },
                "process": { "pid": 999, "name": "secret_payroll.exe", "parent_process": { "pid": 100 } }
            }),
        )];
        let hr_cloud = vec![make_rec(
            base_ms + 41_000,
            6003,
            "hr_payroll",
            hr_id,
            91,
            json!({
                "class_uid": 6003,
                "cloud": { "provider": "AWS", "account": { "uid": "999999999999" } },
                "actor": { "user": { "name": "cfo" } },
                "api": { "operation": "ReadPayrollBucket", "service": { "name": "s3" } },
                "src_endpoint": { "ip": "198.51.100.77" },
                "status": "Success"
            }),
        )];
        let hr_finding = vec![make_rec(
            base_ms + 56_000,
            2004,
            "hr_payroll",
            hr_id,
            92,
            json!({
                "class_uid": 2004,
                "device": { "hostname": "hr-secret-host" },
                "actor": { "user": { "name": "cfo" } },
                "severity": "critical",
                "risk_score": 99,
                "finding_info": { "uid": "rule-hr-secret", "title": "Payroll Export" }
            }),
        )];

        let coord = ManifestCoordinator::open(&tmp).unwrap();
        for (name, recs) in [
            ("seg_proc", proc_recs),
            ("seg_auth", auth_recs),
            ("seg_net", net_recs),
            ("seg_cloud", cloud_recs),
            ("seg_find", finding_recs),
            ("seg_hr_proc", hr_proc),
            ("seg_hr_cloud", hr_cloud),
            ("seg_hr_find", hr_finding),
        ] {
            let fname = format!("{name}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &tmp.join(&fname),
                recs,
                WriterConfig {
                    segment_id: name.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&tmp).unwrap());
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(base_ms - 60_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
        );
        let open = ScopeSet::unrestricted();
        let denied_hr = ScopeSet::from_denied(BTreeSet::from(["hr_payroll".to_string()]));

        let make_req = |q: &str, ds: Option<&str>| SearchRequest {
            query: q.to_string(),
            time_range: tr.clone(),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(true),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: ds.map(str::to_string),
        };

        // --- Tier-B Views ---
        // 1. `| tree` (process ancestry + RBAC)
        let tree_res = backend
            .execute_search(&make_req("class_uid=1007 | tree", None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(
            tree_res.display_type,
            Some(nanosiem_core::search::DisplayType::Tree)
        );
        assert_eq!(tree_res.results.len(), 1);
        assert_eq!(tree_res.results[0]["_display_type"], "tree");
        let tree_json = tree_res.results[0].to_string();
        assert!(tree_json.contains("powershell.exe"));
        assert!(tree_json.contains("cmd.exe"));
        assert!(!tree_json.contains("secret_payroll.exe"), "RBAC leak in | tree!");

        // 2. `| lateral` (multi-hop graph)
        let lat_res = backend
            .execute_search(&make_req(r#"device.hostname="wkstn-01" | lateral"#, None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(lat_res.display_type, Some(DisplayType::Lateral));
        assert_eq!(lat_res.results[0]["_display_type"], "lateral");
        let lat_graph = &lat_res.results[0]["_lateral_graph"];
        assert!(lat_graph["edges"].as_array().unwrap().len() >= 2);

        // 3. `| cloud` (account/principal dossier + RBAC)
        let cloud_res = backend
            .execute_search(&make_req("class_uid=6003 | cloud", None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(cloud_res.display_type, Some(DisplayType::Cloud));
        assert_eq!(cloud_res.results[0]["_display_type"], "cloud");
        assert_eq!(
            cloud_res.results[0]["_cloud_pagination"]["total_count"],
            json!(1)
        );
        assert_eq!(
            cloud_res.results[0]["_cloud_summary"]["cloud_provider"][0]["value"],
            json!("AWS")
        );
        assert!(
            !cloud_res.results[0].to_string().contains("ReadPayrollBucket"),
            "RBAC leak in | cloud!"
        );

        // 4. `| retro` (IOC hunt summary + RBAC)
        let retro_res = backend
            .execute_search(&make_req(r#"ioc="198.51.100.77" | retro"#, None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(retro_res.display_type, Some(DisplayType::Retro));
        assert_eq!(retro_res.results[0]["_display_type"], "retro");
        assert_eq!(retro_res.results[0]["_retro_summary"]["total_hits"], json!(3)); // 2 net + 1 cloud (HR excluded)
        let retro_admin = backend
            .execute_search(&make_req(r#"ioc="198.51.100.77" | retro"#, None), &open)
            .await
            .unwrap();
        assert_eq!(retro_admin.results[0]["_retro_summary"]["total_hits"], json!(4)); // includes HR cloud

        // 5. `| baseline` (new-to-entity comparison vs 7d lookback)
        let base_res = backend
            .execute_search(
                &make_req(r#"device.hostname="wkstn-01" | baseline window=7d"#, None),
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(base_res.display_type, Some(DisplayType::Baseline));
        assert!(
            base_res.results.iter().any(|r| r["value"] == "powershell.exe"),
            "expected powershell.exe to be flagged as new vs lookback: {:?}",
            base_res.results
        );

        // 6. `dataset=signals`, `dataset=risk`, and bare `| risk` (+ RBAC)
        let sig_res = backend
            .execute_search(&make_req("dataset=signals", None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(sig_res.results.len(), 2);
        assert!(
            !sig_res.results.iter().any(|r| r["rule_id"] == "rule-hr-secret"),
            "RBAC leak in dataset=signals!"
        );

        let risk_ds = backend
            .execute_search(&make_req("dataset=risk", None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(risk_ds.display_type, Some(DisplayType::Table));
        assert!(risk_ds.results.iter().any(|r| r["entity"] == "alice" && r["findings_24h"] == json!(2)));
        assert!(
            !risk_ds.results.iter().any(|r| r["entity"] == "cfo"),
            "RBAC leak in dataset=risk!"
        );

        let bare_risk = backend
            .execute_search(&make_req("class_uid=2004 | risk", None), &denied_hr)
            .await
            .unwrap();
        assert_eq!(bare_risk.display_type, Some(DisplayType::Table));
        assert!(bare_risk.results.iter().any(|r| r["entity"] == "alice"));

        // --- Subsearch RBAC Isolation (`IN [...]`, `join`, `append`) ---
        // Unrestricted sees hr_payroll host via IN [...], join, and append
        let in_admin = backend
            .execute_search(
                &make_req("device.hostname IN [source_type=hr_payroll | table device.hostname]", None),
                &open,
            )
            .await
            .unwrap();
        assert!(!in_admin.results.is_empty());

        let in_denied = backend
            .execute_search(
                &make_req("device.hostname IN [source_type=hr_payroll | table device.hostname]", None),
                &denied_hr,
            )
            .await
            .unwrap();
        assert!(
            in_denied.results.is_empty(),
            "RBAC leak in IN [...] subsearch: {:?}",
            in_denied.results
        );

        let join_denied = backend
            .execute_search(
                &make_req(
                    "class_uid=1007 | join type=inner device.hostname [source_type=hr_payroll | table device.hostname, actor.user.name]",
                    None,
                ),
                &denied_hr,
            )
            .await
            .unwrap();
        assert!(
            join_denied.results.is_empty(),
            "RBAC leak in | join subsearch: {:?}",
            join_denied.results
        );

        let append_denied = backend
            .execute_search(
                &make_req("class_uid=6003 | append [source_type=hr_payroll]", None),
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(append_denied.results.len(), 1);
        assert!(
            !append_denied.results.iter().any(|r| r["source_type"] == "hr_payroll"),
            "RBAC leak in | append subsearch!"
        );

        // --- Tier-A Pipes End-to-End through NanoOcsfBackend ---
        let computed_where = backend
            .execute_search(
                &make_req("class_uid=4001 | where traffic.bytes_out > traffic.bytes_in * 2", None),
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(computed_where.results.len(), 1);
        assert_eq!(computed_where.results[0]["traffic.bytes_out"], json!(5000));

        let rich_stats = backend
            .execute_search(
                &make_req(
                    r#"class_uid=4001 | stats values(dst_endpoint.ip) as ips, median(traffic.bytes_out) as med, perc95(traffic.bytes_out) as p95, count(eval(traffic.bytes_out > 1000)) as big_cnt by device.hostname"#,
                    None,
                ),
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(rich_stats.results.len(), 1);
        assert!(
            rich_stats.results[0]["ips"] == json!("198.51.100.77")
                || rich_stats.results[0]["ips"] == json!(["198.51.100.77"]),
            "expected ips to contain 198.51.100.77 (scalar or JSON array), got {}",
            rich_stats.results[0]["ips"]
        );
        assert_eq!(rich_stats.results[0]["med"], json!(2600));
        assert_eq!(rich_stats.results[0]["big_cnt"], json!(1));

        let spath_mv = backend
            .execute_search(
                &make_req(
                    r#"class_uid=4001 | spath input=message path=meta.tier output=tier | mvexpand unmapped.tags | where tier="edge""#,
                    None,
                ),
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(spath_mv.results.len(), 2);

        // Detection live-test with post-pipeline predicate
        let det = backend
            .live_test_detection_query(
                Uuid::nil(),
                "Exfil Ratio".to_string(),
                "class_uid=4001 | where traffic.bytes_out > traffic.bytes_in * 2",
                &tr,
                vec![tr.clone()],
                300,
                50,
                &denied_hr,
            )
            .await
            .unwrap();
        assert_eq!(det.failed_windows, 0);
        assert_eq!(det.total_matches, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn nan_6042_backfilled_wide_span_segment_reports_exact_events_last_hour_and_healthy() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig, TIER_L0,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::log_sources::{HealthStatus, LogSource};

        let tmp = std::env::temp_dir().join(format!(
            "nano_ocsf_nan_6042_events_1h_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let coord = ManifestCoordinator::open(&tmp).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let stid = deterministic_source_type_id("windows_sysmon");

        // Write ONE wide-span segment combining 1 backfilled 30-day-old event + 50 live events
        // from 10 minutes ago! Previously `segment_window_overlap_ratio` scaled 51 * (1h / 720h) = 0
        // and falsely triggered `HealthStatus::Stale`.
        let mut recs = Vec::with_capacity(51);
        let backfill_ms = (now - Duration::days(30)).timestamp_millis();
        recs.push(OcsfRecord {
            id: mint_uuidv8(backfill_ms, 1007, 1, 1),
            event_time_ms: backfill_ms,
            ingest_time_ms: now_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_sysmon".to_string(),
            payload: serde_json::json!({
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "device": { "hostname": "wkstn-bf" },
                "process": { "name": "cmd.exe" }
            }),
            wire_bytes: 140,
            matched_rule_ids: Vec::new(),
        });
        for i in 0..50u64 {
            let ts = (now - Duration::minutes(10)).timestamp_millis() + (i as i64) * 500;
            recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, 10 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "source_type": "windows_sysmon",
                    "device": { "hostname": "wkstn-live" },
                    "process": { "name": "powershell.exe" }
                }),
                wire_bytes: 150,
                matched_rule_ids: Vec::new(),
            });
        }
        let (meta, _) = write_segment_atomic_with_sidecar(
            tmp.join("seg_backfill_mix.seg"),
            recs,
            WriterConfig {
                segment_id: "seg_backfill_mix".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_backfill_mix.seg".into(), TIER_L0),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp).unwrap());
        let scope = ScopeSet::unrestricted();

        let overview = backend.telemetry_overview(&scope, now);
        assert_eq!(
            overview.events_last_hour, 50,
            "exact stripe counting must report all 50 live events despite 30d backfilled event"
        );
        assert_eq!(overview.events_last_24h, 50);
        assert_eq!(overview.total_events, 51);

        let activity = backend.source_activity(None, 1, &scope, now);
        assert_eq!(activity.len(), 1);
        assert_eq!(activity[0].events_24h, 50);

        let src = LogSource {
            id: Uuid::now_v7(),
            name: "Windows Sysmon".to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: "windows_sysmon".to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: String::new(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: None,
            validated: true,
            validation_error: None,
            deployed: true,
            deployed_at: Some(now),
            enabled: true,
            lifecycle_status: "active".to_string(),
            stale_alert_enabled: true,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
        };
        let health = backend.log_source_health(&src, &scope, now);
        assert_eq!(health.events_last_hour, 50);
        assert_eq!(
            health.health_status,
            HealthStatus::Healthy,
            "must NOT falsely trigger HealthStatus::Stale on wide-span segments"
        );

        // Verify hoisted regex tree filtering matches identically.
        let tree_nodes = vec![serde_json::json!({
            "label": "explorer.exe",
            "children": [
                { "label": "powershell.exe", "children": [] },
                { "label": "notepad.exe", "children": [] }
            ]
        })];
        let filtered = filter_tree_subtrees(&tree_nodes, "/^power.*\\.exe$/", &[]);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0]["label"], serde_json::json!("powershell.exe"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn wave_b_cloud_companion_retro_tree_web_hint_and_risk_tactics_e2e() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::live_store::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
        };
        use nano_spool::storage::writer::WriterConfig;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::search::{
            CloudDossierFacetFilters, CloudEventFilters, RetroRequest,
        };
        use serde_json::json;

        let dir = std::env::temp_dir().join(format!("nano_wave_b_cutover_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();

        let cloud_stid = deterministic_source_type_id("aws_cloudtrail");
        let http_stid = deterministic_source_type_id("zeek_http");
        let proc_stid = deterministic_source_type_id("edr_process");
        let sig_stid = deterministic_source_type_id("signals");
        let guardduty_stid = deterministic_source_type_id("aws_guardduty");

        let mk = |ts_ms: i64, cls: u32, stid: u16, st: &str, seq: u16, payload: Value| OcsfRecord {
            id: mint_uuidv8(ts_ms, cls, 1, seq.into()),
            event_time_ms: ts_ms,
            ingest_time_ms: now_ms,
            class_uid: cls,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: st.to_string(),
            payload,
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        };

        // Tenant A cloud events (6003 API + 3002 Auth + 3001 Account Change).
        let ta_cloud = vec![
            mk(
                now_ms - 60_000,
                6003,
                cloud_stid,
                "aws_cloudtrail",
                1,
                json!({
                    "class_uid": 6003,
                    "cloud": { "provider": "aws", "region": "us-east-1", "account": { "uid": "111122223333" } },
                    "actor": { "user": { "name": "alice-admin", "type": "IAMUser" }, "session": { "is_mfa": false } },
                    "api": { "operation": "CreateAccessKey", "service": { "name": "iam" } },
                    "src_endpoint": { "ip": "198.51.100.99" },
                    "resources": [{ "uid": "arn:aws:iam::111122223333:user/alice", "name": "alice", "type": "iam_user" }],
                    "status": "Success"
                }),
            ),
            mk(
                now_ms - 45_000,
                6003,
                cloud_stid,
                "aws_cloudtrail",
                2,
                json!({
                    "class_uid": 6003,
                    "cloud": { "provider": "aws", "region": "us-east-1", "account": { "uid": "111122223333" } },
                    "actor": { "user": { "name": "alice-admin", "type": "IAMUser" }, "session": { "is_mfa": false } },
                    "api": { "operation": "AssumeRole", "service": { "name": "sts" } },
                    "src_endpoint": { "ip": "198.51.100.99" },
                    "resources": [{ "uid": "arn:aws:iam::111122223333:role/AdminRole", "name": "AdminRole", "type": "iam_role" }],
                    "status": "Failure",
                    "status_code": "AccessDenied"
                }),
            ),
            mk(
                now_ms - 30_000,
                3002,
                cloud_stid,
                "aws_cloudtrail",
                3,
                json!({
                    "class_uid": 3002,
                    "cloud": { "provider": "aws", "region": "us-east-1", "account": { "uid": "111122223333" } },
                    "actor": { "user": { "name": "alice-admin" }, "session": { "is_mfa": false } },
                    "user": { "name": "alice-admin" },
                    "api": { "operation": "ConsoleLogin", "service": { "name": "signin" } },
                    "src_endpoint": { "ip": "198.51.100.99" },
                    "status": "Success"
                }),
            ),
        ];

        // Tenant B cloud event (must NEVER leak to tenant_a).
        let tb_cloud = vec![mk(
            now_ms - 50_000,
            6003,
            cloud_stid,
            "aws_cloudtrail",
            4,
            json!({
                "class_uid": 6003,
                "cloud": { "provider": "gcp", "region": "europe-west1", "account": { "uid": "proj-secret-b" } },
                "actor": { "user": { "name": "bob-secret" } },
                "api": { "operation": "SetIamPolicy", "service": { "name": "iam" } },
                "src_endpoint": { "ip": "198.51.100.99" },
                "status": "Success"
            }),
        )];

        // 300 non-HTTP noise events + 2 HTTP 4002 web events for `| tree web` hint test.
        let ta_noise: Vec<OcsfRecord> = (0..300u16)
            .map(|i| {
                mk(
                    now_ms - 2_000 - (i as i64),
                    1007,
                    proc_stid,
                    "edr_process",
                    100 + i,
                    json!({
                        "class_uid": 1007,
                        "device": { "hostname": "wkstn-a" },
                        "process": { "name": "svchost.exe" }
                    }),
                )
            })
            .collect();
        let ta_http = vec![
            mk(
                now_ms - 400_000,
                4002,
                http_stid,
                "zeek_http",
                500,
                json!({
                    "class_uid": 4002,
                    "device": { "hostname": "wkstn-a" },
                    "actor": { "user": { "name": "alice-admin" } },
                    "src_endpoint": { "ip": "10.1.0.5" },
                    "http_request": {
                        "referrer": "https://portal.corp.local/login",
                        "url": { "url_string": "https://evil.example/dropper.bin", "hostname": "evil.example" }
                    }
                }),
            ),
            mk(
                now_ms - 390_000,
                4002,
                http_stid,
                "zeek_http",
                501,
                json!({
                    "class_uid": 4002,
                    "device": { "hostname": "wkstn-a" },
                    "actor": { "user": { "name": "alice-admin" } },
                    "src_endpoint": { "ip": "10.1.0.5" },
                    "http_request": {
                        "referrer": "https://evil.example/dropper.bin",
                        "url": { "url_string": "https://evil.example/stage2", "hostname": "evil.example" }
                    }
                }),
            ),
        ];

        // Canonical OCSF 1.10.0 `2004` signal (ZERO `unmapped`!) + legacy `unmapped.mitre_tactics` signal + third-party GuardDuty 2004 log!
        let ta_sig_id = mint_uuidv8(now_ms - 20_000, 2004, 1, 601);
        let ta_gd_id = mint_uuidv8(now_ms - 18_000, 2004, 1, 602);
        let ta_signals = vec![
            OcsfRecord {
                id: ta_sig_id,
                event_time_ms: now_ms - 20_000,
                ingest_time_ms: now_ms,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sig_stid,
                source_type: "signals".to_string(),
                payload: json!({
                    "class_uid": 2004,
                    "severity": "high",
                    "risk_score": 75,
                    "finding_info": {
                        "uid": "f-canonical-1",
                        "title": "Credential Access Alert",
                        "types": ["risk_signal"],
                        "data_sources": ["aws_cloudtrail"],
                        "analytic": {
                            "uid": "rule-canon-1",
                            "name": "Canonical MITRE Rule",
                            "state": "Active",
                            "algorithm": "tier1"
                        }
                    },
                    "attacks": [
                        { "tactics": [{ "uid": "TA0006" }, { "uid": "TA0004" }], "technique": { "uid": "T1003" } }
                    ],
                    "observables": [{ "name": "actor.user.name", "value": "alice-admin", "type": "User Name" }],
                    "resources": [{ "uid": "alice-admin", "name": "alice-admin", "type": "User Name" }],
                    "metadata": { "log_source": "signals", "correlation_uid": "dedup-1" }
                }),
                wire_bytes: 320,
                matched_rule_ids: Vec::new(),
            },
            mk(
                now_ms - 19_000,
                2004,
                sig_stid,
                "signals",
                603,
                json!({
                    "class_uid": 2004,
                    "severity": "medium",
                    "risk_score": 45,
                    "finding_info": { "uid": "f-legacy-1", "title": "Legacy Rule" },
                    "unmapped": {
                        "rule_id": "rule-leg-1",
                        "rule_name": "Legacy Rule",
                        "risk_entity": "legacy-host",
                        "mitre_tactics": ["TA0002"],
                        "origin_source_types": ["edr_process"]
                    }
                }),
            ),
            OcsfRecord {
                id: ta_gd_id,
                event_time_ms: now_ms - 18_000,
                ingest_time_ms: now_ms,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: guardduty_stid,
                source_type: "aws_guardduty".to_string(),
                payload: json!({
                    "class_uid": 2004,
                    "severity": "high",
                    "finding_info": { "uid": "gd-1", "title": "GuardDuty UnauthorizedAccess" },
                    "device": { "hostname": "ec2-app-1" }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
        ];
        let tb_signals = vec![mk(
            now_ms - 15_000,
            2004,
            sig_stid,
            "signals",
            604,
            json!({
                "class_uid": 2004,
                "severity": "critical",
                "risk_score": 95,
                "finding_info": {
                    "uid": "f-b-1",
                    "title": "Tenant B Secret Alert",
                    "analytic": { "uid": "rule-b-1", "name": "Tenant B Rule", "state": "Active" }
                },
                "attacks": [{ "tactics": [{ "uid": "TA0010" }] }],
                "observables": [{ "name": "user", "value": "bob-secret", "type": "User Name" }]
            }),
        )];

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let commit_seg = |seg_id: &str, tenant: &str, recs: Vec<OcsfRecord>| {
            let mut by_class: BTreeMap<u32, Vec<OcsfRecord>> = BTreeMap::new();
            for rec in recs {
                by_class.entry(rec.class_uid).or_default().push(rec);
            }
            for (class_uid, class_recs) in by_class {
                let cid = format!("{seg_id}_{class_uid}");
                let fname = format!("{cid}.seg");
                let (meta, _) = write_segment_atomic_with_sidecar(
                    &dir.join(&fname),
                    class_recs,
                    WriterConfig {
                        segment_id: cid,
                        tenant_id: tenant.into(),
                        ..Default::default()
                    },
                )
                .unwrap();
                coord
                    .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                    .unwrap();
            }
        };
        commit_seg("ta_cloud", "tenant_a", ta_cloud);
        commit_seg("tb_cloud", "tenant_b", tb_cloud);
        commit_seg("ta_noise", "tenant_a", ta_noise);
        commit_seg("ta_http", "tenant_a", ta_http);
        commit_seg("ta_sig", "tenant_a", ta_signals);
        commit_seg("tb_sig", "tenant_b", tb_signals);

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let lookup_prov = Arc::new(crate::nano_ocsf::InMemoryLookupProvider::new());
        lookup_prov.insert_table(
            "threat_iocs",
            vec![json!({"ioc": "evil.example"}), json!({"ioc": "198.51.100.99"})],
        );
        backend.set_lookup_provider(lookup_prov);

        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));
        let open = ScopeSet::unrestricted();

        // 1. All 5 Cloud Companion endpoints + strict cross-tenant isolation.
        let ov_a = backend
            .cloud_overview_section_for_tenant(None, None, None, &tr, &open, Some("tenant_a"))
            .await
            .unwrap();
        assert_eq!(ov_a.header.events_total, 3);
        assert_eq!(ov_a.accounts.len(), 1);
        assert_eq!(ov_a.accounts[0].id, "111122223333");

        let ov_b = backend
            .cloud_overview_section_for_tenant(None, None, None, &tr, &open, Some("tenant_b"))
            .await
            .unwrap();
        assert_eq!(ov_b.header.events_total, 1);
        assert_eq!(ov_b.accounts[0].id, "proj-secret-b");

        let dossier_a = backend
            .cloud_dossier_for_tenant(
                "alice-admin",
                None,
                Some("aws"),
                &CloudDossierFacetFilters::default(),
                &tr,
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(dossier_a.identity.id, "alice-admin");
        assert!(dossier_a.stream.len() >= 3);
        assert!(dossier_a.auth_posture.without_mfa >= 1);

        let dossier_b_miss = backend
            .cloud_dossier_for_tenant(
                "alice-admin",
                None,
                None,
                &CloudDossierFacetFilters::default(),
                &tr,
                &open,
                Some("tenant_b"),
            )
            .await
            .unwrap();
        assert_eq!(dossier_b_miss.stream.len(), 0);

        let (cevents, ctotal, cfacets, _, _) = backend
            .cloud_events_paginated_for_tenant(
                "* | cloud",
                &tr,
                0,
                50,
                Some(&CloudEventFilters {
                    cloud_providers: Some(vec!["aws".to_string()]),
                    ..Default::default()
                }),
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(ctotal, 3);
        assert_eq!(cevents.len(), 3);
        assert!(!cfacets.cloud_service.is_empty());

        let (tl_events, tl_summary) = backend
            .cloud_user_timeline_for_tenant("* | cloud", &tr, "alice-admin", &open, Some("tenant_a"))
            .await
            .unwrap();
        assert_eq!(tl_events.len(), 3);
        assert_eq!(tl_summary.event_count, 3);
        assert!(tl_summary.fail_count >= 1);

        let (piv_events, piv_xrefs, piv_sum) = backend
            .cloud_entity_pivot_for_tenant(
                "* | cloud",
                &tr,
                "ip",
                "198.51.100.99",
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(piv_events.len(), 3);
        assert!(!piv_xrefs.is_empty());
        assert_eq!(piv_sum["event_count"], json!(3));

        // 2. Retro companion: literal `ioc=`, `ioc in lookup(...)`, `ioc in feed(...)`, pivot by asset/user, and cross-tenant isolation.
        let retro_sum = backend
            .retro_view_for_tenant(
                &RetroRequest {
                    query: r#"ioc="198.51.100.99" | retro"#.to_string(),
                    time_range: tr.clone(),
                    axis: "indicator".to_string(),
                    offset: None,
                    limit: Some(50),
                    sort: None,
                },
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(retro_sum.submode, "summary");
        let sum_ind = retro_sum.indicator.as_ref().expect("summary indicator");
        assert_eq!(sum_ind.value, "198.51.100.99");
        assert_eq!(sum_ind.hits, 3, "tenant_a must see only its 3 hits, not tenant_b");
        // NAN-6140: matched fields are reported as OCSF paths, never UDM names.
        assert!(!sum_ind.matched_fields.is_empty());
        for (field, _) in &sum_ind.matched_fields {
            assert!(
                RETRO_OBSERVABLE_COLUMNS.contains(&field.as_str()),
                "matched field {field} must be an OCSF observable column"
            );
        }
        assert!(retro_sum.total_hosts >= sum_ind.distinct_hosts);

        let retro_lookup = backend
            .retro_view_for_tenant(
                &RetroRequest {
                    query: r#"ioc in lookup("threat_iocs") | retro"#.to_string(),
                    time_range: tr.clone(),
                    axis: "indicator".to_string(),
                    offset: None,
                    limit: Some(50),
                    sort: None,
                },
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(retro_lookup.submode, "list");
        let list_rows = retro_lookup.rows.as_ref().expect("list rows");
        assert!(
            list_rows.len() >= 2,
            "lookup IOCs must resolve both IP and domain, got {list_rows:?}"
        );
        let list_total_hits: u64 = list_rows.iter().map(|r| r.hits).sum();
        assert!(list_total_hits >= 5);

        let retro_feed = backend
            .retro_view_for_tenant(
                &RetroRequest {
                    query: r#"ioc in feed("threatfox") | retro"#.to_string(),
                    time_range: tr.clone(),
                    axis: "indicator".to_string(),
                    offset: None,
                    limit: Some(50),
                    sort: None,
                },
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(retro_feed.submode, "list");

        let retro_pivot = backend
            .retro_view_for_tenant(
                &RetroRequest {
                    query: r#"ioc="198.51.100.99" | retro by user"#.to_string(),
                    time_range: tr.clone(),
                    axis: "user".to_string(),
                    offset: None,
                    limit: Some(50),
                    sort: None,
                },
                &open,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert_eq!(retro_pivot.submode, "pivot");
        assert_eq!(retro_pivot.axis, "user");
        let pivot_rows = retro_pivot.pivot_rows.as_ref().expect("pivot rows");
        assert!(pivot_rows.iter().any(|r| r.name == "alice-admin"));
        assert!(!pivot_rows.iter().any(|r| r.name == "bob-secret"));

        // 3. `* | tree web` uses class_uid=4002 segment hint so 300 non-HTTP events do NOT starve HTTP URLs,
        // and post-tree pipes (`| head 1`) are preserved.
        let tree_req = SearchRequest {
            query: "* | tree web".to_string(),
            time_range: tr.clone(),
            limit: Some(20),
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
        };
        let tree_res = backend
            .execute_search_for_tenant(&tree_req, &open, Some("tenant_a"))
            .await
            .unwrap();
        assert_eq!(
            tree_res.display_type,
            Some(nanosiem_core::search::DisplayType::Tree)
        );
        assert!(
            tree_res.total_count >= 2,
            "tree web must find HTTP 4002 events despite 300 newer 1007 events"
        );
        assert!(
            !tree_res.results[0]["_tree_nodes"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let mut tree_post_req = tree_req.clone();
        tree_post_req.query = "* | tree web | eval post_marker=\"kept\" | head 1".to_string();
        let tree_post = backend
            .execute_search_for_tenant(&tree_post_req, &open, Some("tenant_a"))
            .await
            .unwrap();
        assert_eq!(tree_post.results.len(), 1);
        let post_nodes = tree_post.results[0]["_tree_nodes"]
            .as_array()
            .expect("post-tree nodes array");
        assert_eq!(post_nodes.len(), 1);
        assert_eq!(post_nodes[0]["post_marker"], json!("kept"));

        // 4. `dataset=risk` computes non-zero `distinct_tactics_24h` / `distinct_tactics_7d` for BOTH
        // canonical OCSF 1.10.0 (`attacks[].tactics[].uid`, zero unmapped) AND legacy (`unmapped.mitre_tactics`),
        // and strictly isolates tenants!
        let risk_req = SearchRequest {
            query: "*".to_string(),
            time_range: tr.clone(),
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
            dataset: Some("risk".to_string()),
        };
        let risk_a = backend
            .execute_search_for_tenant(&risk_req, &open, Some("tenant_a"))
            .await
            .unwrap();
        let alice_risk = risk_a
            .results
            .iter()
            .find(|r| r["entity"] == "alice-admin")
            .expect("alice-admin canonical 2004 risk row");
        assert_eq!(alice_risk["distinct_tactics_24h"], json!(2));
        assert_eq!(alice_risk["distinct_tactics_7d"], json!(2));
        let legacy_risk = risk_a
            .results
            .iter()
            .find(|r| r["entity"] == "legacy-host")
            .expect("legacy-host unmapped 2004 risk row");
        assert_eq!(legacy_risk["distinct_tactics_24h"], json!(1));
        assert_eq!(legacy_risk["distinct_tactics_7d"], json!(1));
        assert!(
            !risk_a.results.iter().any(|r| r["entity"] == "bob-secret"),
            "tenant_a must not see tenant_b risk entities"
        );

        // 5. P0 RBAC (#298): without `detections:view` (`signals_denied`), internal `signals` 2004
        // event is hidden from `fetch_log_by_id`, while third-party `aws_guardduty` 2004 log stays readable!
        let no_det_scope = ScopeSet::unrestricted().with_signals_denied(true);
        let sig_hidden = backend
            .fetch_log_by_id_for_tenant(
                &uuid::Uuid::from_bytes(ta_sig_id).to_string(),
                &no_det_scope,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert!(
            sig_hidden.is_none(),
            "internal signals 2004 finding must be hidden when detections:view is missing"
        );
        let gd_visible = backend
            .fetch_log_by_id_for_tenant(
                &uuid::Uuid::from_bytes(ta_gd_id).to_string(),
                &no_det_scope,
                Some("tenant_a"),
            )
            .await
            .unwrap();
        assert!(
            gd_visible.is_some(),
            "third-party aws_guardduty 2004 log must remain visible without detections:view"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cp11_segment_hourly_rollup_cache_memoizes_across_telemetry_health_activity_and_hourly_with_rbac() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig, TIER_L0,
        };
        use nano_spool::types::{OcsfRecord, OcsfVersion};

        // 1. Verify bounded LRU eviction semantics directly.
        let mut lru = BoundedHourlyRollupCache::new(2);
        let mk_key = |id: &str| SegmentHourlyRollupKey {
            segment_id: id.to_string(),
            path: format!("{id}.seg"),
            segment_file_bytes: 100,
            row_count: 10,
            min_event_time_ms: 1,
            max_event_time_ms: 2,
        };
        let empty_rollup = Arc::new(SegmentHourlyRollup {
            hours: BTreeMap::new(),
            used_any_stripe: true,
            all_stripes_exact: true,
            had_io_error: false,
        });
        lru.insert(mk_key("s1"), Arc::clone(&empty_rollup), None);
        lru.insert(mk_key("s2"), Arc::clone(&empty_rollup), None);
        // Touch s1 so s2 becomes LRU.
        assert!(lru.get(&mk_key("s1")).is_some());
        lru.insert(mk_key("s3"), Arc::clone(&empty_rollup), None);
        assert!(lru.get(&mk_key("s1")).is_some(), "recently used s1 must stay");
        assert!(lru.get(&mk_key("s2")).is_none(), "LRU s2 must be evicted");
        assert!(lru.get(&mk_key("s3")).is_some(), "newly inserted s3 must stay");
        // Short-TTL error rollup expires cleanly on get (`Opus M2`).
        lru.insert(
            mk_key("s_err"),
            Arc::clone(&empty_rollup),
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1)),
        );
        assert!(lru.get(&mk_key("s_err")).is_none(), "expired error rollup must evict on read");

        // 2. End-to-end memoization + RBAC across a multi-hour straddling segment.
        let dir = std::env::temp_dir().join(format!(
            "nano_cp11_rollup_{}_{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();

        let now = chrono::DateTime::parse_from_rfc3339("2026-06-15T12:30:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let now_ms = now.timestamp_millis();
        let sysmon_id = deterministic_source_type_id("windows_sysmon");
        let restricted_id = deterministic_source_type_id("hr_confidential");

        let mut recs = Vec::new();
        // 3 events 30h ago (prior 24h window) + 4 events 3h ago (last 24h only) + 5 events 10m ago (last 1h)
        // plus 2 restricted-source events 10m ago.
        for i in 0..3u64 {
            let ts = now_ms - 30 * 3_600_000 + (i as i64) * 1_000;
            recs.push(OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 100 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sysmon_id,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
                wire_bytes: 100,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..4u64 {
            let ts = now_ms - 3 * 3_600_000 + (i as i64) * 1_000;
            recs.push(OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 200 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sysmon_id,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
                wire_bytes: 100,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..5u64 {
            let ts = now_ms - 10 * 60_000 + (i as i64) * 1_000;
            recs.push(OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 300 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sysmon_id,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
                wire_bytes: 100,
                matched_rule_ids: Vec::new(),
            });
        }
        for i in 0..2u64 {
            let ts = now_ms - 10 * 60_000 + (i as i64) * 1_000;
            recs.push(OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 400 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: restricted_id,
                source_type: "hr_confidential".to_string(),
                payload: serde_json::json!({"class_uid": 1007, "source_type": "hr_confidential"}),
                wire_bytes: 100,
                matched_rule_ids: Vec::new(),
            });
        }
        let seg_id = format!("seg_cp11_{}", Uuid::now_v7());
        let (meta, _) = write_segment_atomic_with_sidecar(
            dir.join(format!("{seg_id}.seg")),
            recs,
            WriterConfig {
                segment_id: seg_id.clone(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg").into(), TIER_L0),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let unrestricted = ScopeSet::unrestricted();
        let restricted =
            ScopeSet::from_denied(std::iter::once("hr_confidential".to_string()).collect());

        let (hits_before, misses_before) = segment_hourly_rollup_cache_stats();

        // 1st call populates cache (1 miss).
        let ov1 = backend.telemetry_overview(&unrestricted, now);
        assert_eq!(ov1.events_last_hour, 7);
        assert_eq!(ov1.events_last_24h, 11);
        assert_eq!(ov1.events_prior_24h, 3);

        // 2nd call with restricted scope shares cached rollup (hit!) while hiding hr_confidential!
        let ov2 = backend.telemetry_overview(&restricted, now);
        assert_eq!(ov2.events_last_hour, 5);
        assert_eq!(ov2.events_last_24h, 9);
        assert_eq!(ov2.events_prior_24h, 3);
        assert!(ov2.sources.iter().all(|s| s.source_type != "hr_confidential"));

        // 3rd call via source_activity hits cached rollup!
        let act = backend.source_activity(None, 24, &restricted, now);
        assert_eq!(act.len(), 1);
        assert_eq!(act[0].route_key, "windows_sysmon");
        assert_eq!(act[0].events_24h, 9);

        // 4th call via hourly_source_counts hits cached rollup!
        let (hourly, _) = backend
            .hourly_source_counts(None, 48, now, &restricted)
            .await
            .unwrap();
        let hourly_total: i64 = hourly.iter().map(|h| h.events).sum();
        assert_eq!(hourly_total, 12);

        let (hits_after, misses_after) = segment_hourly_rollup_cache_stats();
        assert!(
            misses_after >= misses_before + 1,
            "initial lookup must record a miss"
        );
        assert!(
            hits_after >= hits_before + 3,
            "repeat overview + activity + hourly calls must hit cached rollup (hits delta = {})",
            hits_after - hits_before
        );

        // 3. Opus M2: When a multi-hour stripe suffers a disk I/O error, `telemetry_overview`
        //    and `source_activity` MUST fall back to direct per-stripe metadata counting (so
        //    stripes fully inside the 1h/24h window are NOT undercounted!) AND short-TTL cache
        //    the error rollup so repeat polls do not re-read the broken segment on every call.
        let dir_err = std::env::temp_dir().join(format!(
            "nano_cp11_rollup_ioerr_{}_{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir_err).unwrap();
        let coord_err = ManifestCoordinator::open(&dir_err).unwrap();
        let mut recs_err = Vec::new();
        // Stripe 0 (multi-hour, older): spans 3h ago to 2h ago (will fail read after truncation).
        recs_err.push(OcsfRecord {
            id: nano_spool::types::mint_uuidv8(now_ms - 3 * 3_600_000, 1007, 1, 900),
            event_time_ms: now_ms - 3 * 3_600_000,
            ingest_time_ms: now_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sysmon_id,
            source_type: "windows_sysmon".to_string(),
            payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
            wire_bytes: 100,
            matched_rule_ids: Vec::new(),
        });
        recs_err.push(OcsfRecord {
            id: nano_spool::types::mint_uuidv8(now_ms - 2 * 3_600_000, 1007, 1, 901),
            event_time_ms: now_ms - 2 * 3_600_000,
            ingest_time_ms: now_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sysmon_id,
            source_type: "windows_sysmon".to_string(),
            payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
            wire_bytes: 100,
            matched_rule_ids: Vec::new(),
        });
        // Stripe 1 (fully inside last 1h): 2 recent events — metadata alone counts both!
        for i in 0..2u64 {
            let ts = now_ms - 10 * 60_000 + (i as i64) * 1_000;
            recs_err.push(OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 1007, 1, 910 + i),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sysmon_id,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({"class_uid": 1007, "source_type": "windows_sysmon"}),
                wire_bytes: 100,
                matched_rule_ids: Vec::new(),
            });
        }
        let seg_err_id = format!("seg_cp11_ioerr_{}", Uuid::now_v7());
        let seg_err_path = dir_err.join(format!("{seg_err_id}.seg"));
        let (meta_err, _) = write_segment_atomic_with_sidecar(
            &seg_err_path,
            recs_err,
            WriterConfig {
                segment_id: seg_err_id.clone(),
                stripe_rows: 2,
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord_err
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta_err,
                    format!("{seg_err_id}.seg").into(),
                    TIER_L0,
                ),
                None,
            )
            .unwrap();
        let backend_err = Arc::new(NanoOcsfBackend::open(&dir_err).unwrap());
        let _ = backend_err.refresh_metadata_snapshot();
        // Warm the reader cache once so its in-memory stripe directory metadata is resident
        // (Fix 3d keeps boot lazy until first query), then corrupt/truncate the segment file so
        // multi-hour stripe reads return I/O errors while in-memory Stripe 1 metadata remains intact.
        for seg in &backend_err.store().snapshot().segments {
            let _ = seg.open().unwrap();
        }
        std::fs::OpenOptions::new()
            .write(true)
            .open(&seg_err_path)
            .unwrap()
            .set_len(0)
            .unwrap();

        let (_eh0, em0) = segment_hourly_rollup_cache_stats();
        let ov_err1 = backend_err.telemetry_overview(&unrestricted, now);
        assert_eq!(
            ov_err1.events_last_hour, 2,
            "metadata-only fallback must still count in-window stripe when another stripe fails I/O"
        );
        // Stripe 0 (3h..2h ago) is also fully inside last 24h (`min >= cutoff_24h && max < cutoff_1h`),
        // so direct metadata fallback counts ALL 4 events in last 24h without undercounting!
        assert_eq!(
            ov_err1.events_last_24h, 4,
            "direct metadata fallback must count multi-hour stripe fully inside 24h even on I/O error"
        );
        let (eh1, em1) = segment_hourly_rollup_cache_stats();
        assert_eq!(em1, em0 + 1, "first error call computes rollup once");
        // Second call within 30s hits the short-TTL negative cache instead of re-reading!
        let ov_err2 = backend_err.telemetry_overview(&unrestricted, now);
        assert_eq!(ov_err2.events_last_hour, 2);
        assert_eq!(ov_err2.events_last_24h, 4);
        let (eh2, em2) = segment_hourly_rollup_cache_stats();
        assert_eq!(em2, em1, "repeat call within error TTL must NOT recompute failed rollup");
        assert!(eh2 >= eh1 + 1, "repeat call within error TTL must hit cached error rollup");

        let _ = std::fs::remove_dir_all(&dir_err);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod f040_investigation_finding_scope_tests {
    use super::*;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use serde_json::json;

    fn finding(ts: i64, rand: u64, origin: &str) -> OcsfRecord {
        let payload = json!({
            "class_uid": 2004,
            "severity": "critical",
            "finding_info": { "uid": format!("f-{rand}"), "title": "Payroll exfil" },
            "cloud": { "provider": "aws", "account": { "uid": "111122223333" } },
            "actor": { "user": { "name": "ceo" } },
            "unmapped": { "origin_source_types": [origin] }
        });
        OcsfRecord {
            id: mint_uuidv8(ts, 2004, 1, rand),
            event_time_ms: ts,
            ingest_time_ms: ts + 1,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn f040_investigation_scan_hides_findings_from_denied_origin_sources() {
        let dir = std::env::temp_dir().join(format!("nano_f040_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(5)).timestamp_millis();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("sig.seg"),
            vec![finding(ts, 1, "hr_payroll"), finding(ts + 1, 2, "aws_cloudtrail")],
            WriterConfig {
                segment_id: "sig".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "sig.seg".into(), "l0"), None)
            .unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(5));

        let uid = |rows: &[BTreeMap<String, Value>]| -> Vec<String> {
            let mut v: Vec<String> = rows
                .iter()
                .filter_map(|r| {
                    r.get("finding_info.uid")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            r.get("finding_info")
                                .and_then(|f| f.get("uid"))
                                .and_then(Value::as_str)
                                .map(str::to_string)
                        })
                })
                .collect();
            v.sort();
            v
        };

        // Unrestricted caller with detections:view sees both findings (no regression).
        let open = ScopeSet::unrestricted();
        let (rows, _) = backend
            .scan_cloud_rows_for_tenant_sync(Some("class_uid=2004"), &tr, None, None, None, &open, None, 100)
            .unwrap();
        assert_eq!(rows.len(), 2, "unrestricted investigation view keeps findings");

        // Source-restricted caller: the finding derived from the denied source is hidden.
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let (rows, _) = backend
            .scan_cloud_rows_for_tenant_sync(
                Some("class_uid=2004"),
                &tr,
                None,
                None,
                None,
                &restricted,
                None,
                100,
            )
            .unwrap();
        assert_eq!(rows.len(), 1, "denied-origin finding must not leak: {:?}", uid(&rows));
        assert!(!uid(&rows).contains(&"f-1".to_string()));

        // Caller without detections:view sees no findings at all.
        let no_detections = ScopeSet::unrestricted().with_signals_denied(true);
        let (rows, _) = backend
            .scan_cloud_rows_for_tenant_sync(
                Some("class_uid=2004"),
                &tr,
                None,
                None,
                None,
                &no_detections,
                None,
                100,
            )
            .unwrap();
        assert!(rows.is_empty(), "findings need detections:view");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f040_row_gate_is_fail_closed_for_unattributed_findings() {
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let mut row = BTreeMap::new();
        row.insert("class_uid".to_string(), json!(2004));
        row.insert("source_type".to_string(), json!("signals"));
        assert!(!investigation_row_visible(&row, &restricted), "no provenance → hidden");
        row.insert("unmapped.origin_source_types".to_string(), json!(["hr_payroll"]));
        assert!(!investigation_row_visible(&row, &restricted));
        // Non-finding rows are untouched by this gate.
        let mut cloud = BTreeMap::new();
        cloud.insert("class_uid".to_string(), json!(6003));
        assert!(investigation_row_visible(&cloud, &restricted));
    }
}

#[cfg(test)]
mod tuning_rollup_and_truncation_tests {
    use super::*;
    use crate::nano_ocsf::risk_audit::{build_ocsf_detection_finding_2004, DetectionFinding2004Input};
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry, WriterConfig,
    };
    use nano_spool::types::{OcsfRecord, OcsfVersion};
    use nanosiem_core::tuning::{
        StraddleOverrides, TuningRollupConfig, TuningRollupState, DEFAULT_BUCKET_MS,
        WINDOW_1H_MS, WINDOW_24H_MS, WINDOW_7D_MS,
    };
    use serde_json::json;

    struct ScanCapGuard(Option<usize>);

    impl ScanCapGuard {
        fn set(cap: usize) -> Self {
            let prev = TEST_SIGNALS_RISK_SCAN_CAP_OVERRIDE.with(|c| c.replace(Some(cap)));
            Self(prev)
        }
    }

    impl Drop for ScanCapGuard {
        fn drop(&mut self) {
            TEST_SIGNALS_RISK_SCAN_CAP_OVERRIDE.with(|c| c.set(self.0));
        }
    }

    fn record_from_payload(ts_ms: i64, id_seq: u128, payload: Value) -> OcsfRecord {
        OcsfRecord {
            id: id_seq.to_be_bytes(),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        }
    }

    fn canonical_finding_record(
        ts_ms: i64,
        id_seq: u128,
        rule_id: Uuid,
        severity: &str,
        entity: &str,
        entity_type: &str,
        origins: &[&str],
    ) -> OcsfRecord {
        let origin_vec: Vec<String> = origins.iter().map(|s| s.to_string()).collect();
        let finding_uid = Uuid::now_v7().to_string();
        let rule_id_str = rule_id.to_string();
        let payload = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: &finding_uid,
            rule_id: &rule_id_str,
            rule_name: "Test Rule",
            severity,
            risk_score: 50,
            risk_entity: entity,
            risk_entity_type: entity_type,
            risk_entity_field: None,
            detection_path: "nanostore_scheduled",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: false,
            dedup_hash: "",
            match_count: 1,
            event_time_ms: ts_ms,
            matched_rows: &[],
            origin_source_types: &origin_vec,
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });
        record_from_payload(ts_ms, id_seq, payload)
    }

    fn legacy_finding_record(
        ts_ms: i64,
        id_seq: u128,
        rule_id: Uuid,
        severity: &str,
        user: Option<&str>,
        host: Option<&str>,
        ip: Option<&str>,
        origins: &[&str],
    ) -> OcsfRecord {
        let mut payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": ts_ms,
            "severity": severity,
            "source_type": "signals",
            "unmapped": {
                "rule_id": rule_id.to_string(),
                "origin_source_types": origins,
            },
        });
        if let Some(u) = user {
            payload["actor"] = json!({ "user": { "name": u } });
        }
        if let Some(h) = host {
            payload["device"] = json!({ "hostname": h });
        }
        if let Some(i) = ip {
            payload["src_endpoint"] = json!({ "ip": i });
        }
        record_from_payload(ts_ms, id_seq, payload)
    }

    fn commit_records(dir: &std::path::Path, seg_id: &str, recs: Vec<OcsfRecord>) {
        let coord = ManifestCoordinator::open(dir).unwrap();
        let rel = format!("{seg_id}.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join(&rel),
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, rel, "l0"), None)
            .unwrap();
    }

    #[test]
    fn pushed_down_tuning_rollup_exact_counts_entities_and_provenance_for_canonical_and_legacy_2004() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_rollup_exact_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        // Pick a non-5m-aligned `now_ms` so ALL three cutoffs (1h, 24h, 7d) straddle 5m buckets!
        let aligned_base = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let now_ms = aligned_base + 180_000; // +3m into the bucket

        let rule_canonical = Uuid::now_v7();
        let rule_legacy = Uuid::now_v7();
        let rule_mixed_unattr = Uuid::now_v7();

        let mut seq = 1u128;
        let mut next_seq = || {
            let s = seq;
            seq += 1;
            s
        };

        let recs = vec![
            // --- rule_canonical (canonical OCSF 2004 with resources[] entities) ---
            // Inside 1h: -10m (critical=5, user=alice)
            canonical_finding_record(
                now_ms - 10 * 60_000,
                next_seq(),
                rule_canonical,
                "critical",
                "alice",
                "user",
                &["okta"],
            ),
            // Inside 1h on straddle edge: -(1h - 1s) (high=4, host=web-01)
            canonical_finding_record(
                now_ms - WINDOW_1H_MS + 1_000,
                next_seq(),
                rule_canonical,
                "high",
                "web-01",
                "hostname",
                &["okta", "aws_cloudtrail"],
            ),
            // JUST outside 1h on same straddle bucket: -(1h + 1s) (medium=3, ip=10.0.0.1)
            canonical_finding_record(
                now_ms - WINDOW_1H_MS - 1_000,
                next_seq(),
                rule_canonical,
                "medium",
                "10.0.0.1",
                "ip",
                &["aws_cloudtrail"],
            ),
            // Inside 24h on straddle edge: -(24h - 1s) (low=2, duplicate user=alice)
            canonical_finding_record(
                now_ms - WINDOW_24H_MS + 1_000,
                next_seq(),
                rule_canonical,
                "low",
                "alice",
                "user",
                &["aws_cloudtrail"],
            ),
            // JUST outside 24h on same straddle bucket: -(24h + 1s) (high=4, user=bob)
            canonical_finding_record(
                now_ms - WINDOW_24H_MS - 1_000,
                next_seq(),
                rule_canonical,
                "high",
                "bob",
                "user",
                &["sysmon"],
            ),
            // Inside 7d on straddle edge: -(7d - 1s) (info=1, ip=10.0.0.2)
            canonical_finding_record(
                now_ms - WINDOW_7D_MS + 1_000,
                next_seq(),
                rule_canonical,
                "informational",
                "10.0.0.2",
                "ip",
                &["sysmon"],
            ),
            // JUST outside 7d on same straddle bucket: -(7d + 1s) -> MUST NOT BE COUNTED!
            canonical_finding_record(
                now_ms - WINDOW_7D_MS - 1_000,
                next_seq(),
                rule_canonical,
                "critical",
                "expired_user",
                "user",
                &["expired_source"],
            ),
            // --- rule_legacy (top-level actor.user.name, device.hostname, src_endpoint.ip) ---
            legacy_finding_record(
                now_ms - 5 * 60_000,
                next_seq(),
                rule_legacy,
                "high",
                Some("charlie"),
                Some("srv-01"),
                Some("192.168.1.10"),
                &["windows_security"],
            ),
            legacy_finding_record(
                now_ms - 2 * WINDOW_1H_MS,
                next_seq(),
                rule_legacy,
                "medium",
                Some("charlie"),
                Some("srv-02"),
                Some("192.168.1.11"),
                &["windows_security"],
            ),
            // --- rule_mixed_unattr (1 attributed + 1 unattributed -> complete MUST be false!) ---
            canonical_finding_record(
                now_ms - 15 * 60_000,
                next_seq(),
                rule_mixed_unattr,
                "medium",
                "dave",
                "user",
                &["okta"],
            ),
            canonical_finding_record(
                now_ms - 12 * 60_000,
                next_seq(),
                rule_mixed_unattr,
                "medium",
                "dave",
                "user",
                &[], // missing origin provenance!
            ),
        ];

        commit_records(&dir, "seg_tuning_exact", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let plan = state.plan_tick(now_ms);
        let buckets = backend
            .aggregate_tuning_signal_buckets_sync(plan.start_ms(), plan.end_ms(), DEFAULT_BUCKET_MS)
            .unwrap();
        let apply = state.apply_buckets(&plan, buckets);

        let mut overrides = StraddleOverrides::new();
        for sq in state.straddle_queries(now_ms) {
            let rows = backend
                .aggregate_tuning_signal_window_totals_sync(sq.start_ms, sq.end_ms)
                .unwrap();
            overrides.insert_bucket(sq.bucket_start_ms, rows);
        }

        let ent_plan = state.plan_entity_refresh(now_ms, &apply);
        let ent_rows = match &ent_plan {
            nanosiem_core::tuning::EntityRefreshPlan::All { start_ms, end_ms } => backend
                .aggregate_tuning_signal_distinct_entities_sync(*start_ms, *end_ms, None)
                .unwrap(),
            other => panic!("expected All entity refresh on bootstrap, got {other:?}"),
        };
        state.apply_distinct_entities(now_ms, &ent_plan, ent_rows);

        // Verify exact rule_canonical counts, distinct entities, severity, and provenance!
        let mc = state.compute_rule_metrics(rule_canonical, now_ms, &overrides);
        assert_eq!(mc.alert_count_1h, 2, "only -10m and -(1h-1s) are in 1h");
        assert_eq!(mc.alert_count_24h, 4, "1h(2) + -(1h+1s) + -(24h-1s)");
        assert_eq!(mc.alert_count_7d, 6, "24h(4) + -(24h+1s) + -(7d-1s), excluding -(7d+1s)");
        assert_eq!(mc.unique_users, 2, "alice + bob (excluding expired_user)");
        assert_eq!(mc.unique_hosts, 1, "web-01");
        assert_eq!(mc.unique_ips, 2, "10.0.0.1 + 10.0.0.2");
        // Severity sum over 6 valid 7d rows: 5 + 4 + 3 + 2 + 4 + 1 = 19 -> 19/6
        assert!((mc.avg_severity - (19.0 / 6.0)).abs() < 1e-9);
        assert!(mc.provenance.is_complete());
        assert_eq!(
            mc.provenance.source_types(),
            &["aws_cloudtrail", "okta", "sysmon"]
        );

        // Verify legacy rule counts and distinct entities!
        let ml = state.compute_rule_metrics(rule_legacy, now_ms, &overrides);
        assert_eq!(ml.alert_count_1h, 1);
        assert_eq!(ml.alert_count_24h, 2);
        assert_eq!(ml.alert_count_7d, 2);
        assert_eq!(ml.unique_users, 1, "charlie deduplicated");
        assert_eq!(ml.unique_hosts, 2, "srv-01 + srv-02");
        assert_eq!(ml.unique_ips, 2, "192.168.1.10 + 192.168.1.11");
        assert!((ml.avg_severity - 3.5).abs() < 1e-9);
        assert!(ml.provenance.is_complete());
        assert_eq!(ml.provenance.source_types(), &["windows_security"]);

        // Verify mixed attributed + unattributed fails closed (`source_types_complete == false`)!
        let mm = state.compute_rule_metrics(rule_mixed_unattr, now_ms, &overrides);
        assert_eq!(mm.alert_count_7d, 2);
        assert_eq!(mm.provenance.source_types(), &["okta"]);
        assert!(
            !mm.provenance.is_complete(),
            "mixed attributed + unattributed rule must be incomplete"
        );

        // Verify dirty-rule subset pushdown filter returns ONLY the requested rule!
        let filtered_ents = backend
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_7D_MS,
                now_ms,
                Some(&[rule_legacy]),
            )
            .unwrap();
        assert_eq!(filtered_ents.len(), 1);
        assert_eq!(filtered_ents[0].rule_id, rule_legacy);
        assert_eq!(filtered_ents[0].unique_hosts, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pushed_down_tuning_rollup_exceeds_50k_cap_without_truncation_while_signals_dataset_warns() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_52k_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = (now.timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();
        const TOTAL_FINDINGS: usize = SIGNALS_RISK_SCAN_CAP + 2_000; // 52,000 > 50,000 cap!

        // Write 52,000 findings across 2 segments (26k each) spanning 2 hours.
        let mut seg1 = Vec::with_capacity(TOTAL_FINDINGS / 2);
        let mut seg2 = Vec::with_capacity(TOTAL_FINDINGS / 2);
        for i in 0..TOTAL_FINDINGS {
            let ts_ms = if i < TOTAL_FINDINGS / 2 {
                now_ms - 30 * 60_000 + (i as i64) // inside 1h
            } else {
                now_ms - 2 * WINDOW_1H_MS + ((i - TOTAL_FINDINGS / 2) as i64) // outside 1h, inside 24h
            };
            let user = format!("user_{}", i % 137);
            let host = format!("host_{}", i % 53);
            let ip = format!("10.1.{}.{}", (i / 250) % 4, i % 250);
            let rec = legacy_finding_record(
                ts_ms,
                (i as u128) + 1,
                rule_id,
                "high",
                Some(&user),
                Some(&host),
                Some(&ip),
                &["zeek_conn"],
            );
            if i < TOTAL_FINDINGS / 2 {
                seg1.push(rec);
            } else {
                seg2.push(rec);
            }
        }
        commit_records(&dir, "seg_52k_a", seg1);
        commit_records(&dir, "seg_52k_b", seg2);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        // 1. Pushed-down tuning rollup aggregates ALL 52,000 findings with ZERO truncation!
        let mut state = TuningRollupState::new(TuningRollupConfig::default());
        let plan = state.plan_tick(now_ms);
        let buckets = backend
            .aggregate_tuning_signal_buckets_sync(plan.start_ms(), plan.end_ms(), DEFAULT_BUCKET_MS)
            .unwrap();
        let apply = state.apply_buckets(&plan, buckets);
        let ent_plan = state.plan_entity_refresh(now_ms, &apply);
        let ent_rows = backend
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_7D_MS,
                now_ms,
                None,
            )
            .unwrap();
        state.apply_distinct_entities(now_ms, &ent_plan, ent_rows);

        let m = state.compute_rule_metrics(rule_id, now_ms, &StraddleOverrides::new());
        assert_eq!(m.alert_count_1h, (TOTAL_FINDINGS / 2) as i64);
        assert_eq!(m.alert_count_24h, TOTAL_FINDINGS as i64);
        assert_eq!(m.alert_count_7d, TOTAL_FINDINGS as i64);
        assert_eq!(m.unique_users, 137);
        assert_eq!(m.unique_hosts, 53);
        assert_eq!(m.unique_ips, 1000);
        assert!((m.avg_severity - 4.0).abs() < 1e-9);
        assert!(m.provenance.is_complete());
        assert_eq!(m.provenance.source_types(), &["zeek_conn"]);

        // 2. Meanwhile `dataset="signals"` hits the REAL 50,000 cap and surfaces structured warnings!
        let req = SearchRequest {
            query: "*".to_string(),
            time_range: TimeRangeInput::new(
                DateTime::<Utc>::from_timestamp_millis(now_ms - WINDOW_7D_MS).unwrap(),
                DateTime::<Utc>::from_timestamp_millis(now_ms).unwrap(),
            ),
            limit: Some(50_000),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("signals".to_string()),
        };
        let parsed = nanosiem_core::parse_query("*").unwrap();
        let resp = backend
            .execute_signals_or_risk_dataset_sync_for_tenant(
                &req,
                &parsed,
                "signals",
                &ScopeSet::unrestricted(),
                0,
                None,
            )
            .unwrap();
        assert_eq!(resp.total_count, SIGNALS_RISK_SCAN_CAP as u64);
        assert_eq!(resp.results.len(), SIGNALS_RISK_MAX_PAGE_LIMIT);
        let warnings = resp
            .warnings
            .as_ref()
            .expect("truncated signals query must emit warnings");
        assert!(
            warnings.iter().any(|w| w.code == "SIGNALS_SCAN_TRUNCATED"
                && w.message.contains("50000")
                && w.impact.as_deref().is_some_and(|i| i.contains("scan_cap=50000"))),
            "expected SIGNALS_SCAN_TRUNCATED with headroom metadata, got: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.code == "SIGNALS_RESULT_LIMIT_CLAMPED"),
            "expected SIGNALS_RESULT_LIMIT_CLAMPED when requesting limit=50000, got: {warnings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signals_risk_and_risk_rollup_emit_structured_truncation_warnings_and_preserve_rbac() {
        let dir = std::env::temp_dir().join(format!("nano_signals_warn_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let rule_id = Uuid::now_v7();
        let recs: Vec<OcsfRecord> = (0..14)
            .map(|i| {
                // 8 allowed (`okta`) + 6 denied (`hr_secret`) so BOTH unrestricted (14 > 5)
                // and restricted (8 > 5) scans exceed the 5-row test cap.
                let origin = if i < 8 { "okta" } else { "hr_secret" };
                canonical_finding_record(
                    now_ms - ((i as i64) + 1) * 1_000,
                    (i as u128) + 1,
                    rule_id,
                    "high",
                    &format!("user_{i}"),
                    "user",
                    &[origin],
                )
            })
            .collect();
        commit_records(&dir, "seg_warn", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        let _guard = ScanCapGuard::set(5);
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));

        for (dataset_kind, query_str, expected_code) in [
            ("signals", "* | stats count by severity", "SIGNALS_SCAN_TRUNCATED"),
            ("risk", "*", "RISK_SCAN_TRUNCATED"),
            ("risk_rollup", "*", "RISK_SCAN_TRUNCATED"),
        ] {
            let req = SearchRequest {
                query: query_str.to_string(),
                time_range: tr.clone(),
                limit: Some(100),
                offset: Some(0),
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: Some(dataset_kind.to_string()),
            };
            let parsed = nanosiem_core::parse_query(query_str).unwrap();
            let resp = backend
                .execute_signals_or_risk_dataset_sync_for_tenant(
                    &req,
                    &parsed,
                    dataset_kind,
                    &ScopeSet::unrestricted(),
                    0,
                    None,
                )
                .unwrap();
            let warnings = resp
                .warnings
                .as_ref()
                .expect("truncated scan must always emit SearchResponse.warnings");
            let w = warnings
                .iter()
                .find(|w| w.code == expected_code)
                .unwrap_or_else(|| {
                    panic!("expected {expected_code} for {dataset_kind}, got: {warnings:?}")
                });
            assert_eq!(w.severity, "warning");
            assert!(w.message.contains("5-row"));
            assert!(w.impact.as_deref().is_some_and(|i| i.contains("scan_cap=5")));
        }

        // Restricted scope must STILL warn without leaking raw pre-filter row counts.
        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());
        let req = SearchRequest {
            query: "*".to_string(),
            time_range: tr,
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("signals".to_string()),
        };
        let parsed = nanosiem_core::parse_query("*").unwrap();
        let resp = backend
            .execute_signals_or_risk_dataset_sync_for_tenant(
                &req,
                &parsed,
                "signals",
                &restricted,
                0,
                None,
            )
            .unwrap();
        let warnings = resp.warnings.as_ref().expect("restricted scan must warn");
        let w = warnings
            .iter()
            .find(|w| w.code == "SIGNALS_SCAN_TRUNCATED")
            .expect("SIGNALS_SCAN_TRUNCATED must be present");
        assert!(
            !w.impact.as_deref().unwrap_or("").contains("retained_rows="),
            "restricted scope must not expose retained row count metadata: {:?}",
            w.impact
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signals_and_risk_cancel_token_returns_cancelled_error() {
        let dir = std::env::temp_dir().join(format!("nano_signals_cancel_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let rule_id = Uuid::now_v7();
        let recs = vec![canonical_finding_record(
            now_ms - 1_000,
            1,
            rule_id,
            "high",
            "alice",
            "user",
            &["okta"],
        )];
        commit_records(&dir, "seg_cancel", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));

        let cancel = super::super::agentlane::AgentLaneCancelToken::new();
        cancel.cancel();

        for dataset_kind in ["signals", "risk", "risk_rollup"] {
            let req = SearchRequest {
                query: "*".to_string(),
                time_range: tr.clone(),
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
                dataset: Some(dataset_kind.to_string()),
            };
            let parsed = nanosiem_core::parse_query("*").unwrap();
            let err = backend
                .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                    &req,
                    &parsed,
                    dataset_kind,
                    &ScopeSet::unrestricted(),
                    0,
                    None,
                    Some(&cancel),
                )
                .expect_err("cancelled token must fail with SearchError::Cancelled");
            assert!(
                matches!(err, SearchError::Cancelled),
                "expected SearchError::Cancelled for {dataset_kind}, got {err:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signals_plain_listing_fast_path_pagination_rbac_masks_and_stats_projection() {
        let dir = std::env::temp_dir().join(format!("nano_signals_fastpath_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let rule_id = Uuid::now_v7();
        // 8 allowed (`okta`) + 6 denied (`hr_secret`) findings with strictly descending timestamps.
        let recs: Vec<OcsfRecord> = (0..14)
            .map(|i| {
                let origin = if i < 8 { "okta" } else { "hr_secret" };
                let sev = if i % 2 == 0 { "high" } else { "medium" };
                canonical_finding_record(
                    now_ms - ((i as i64) + 1) * 1_000,
                    (i as u128) + 1,
                    rule_id,
                    sev,
                    &format!("user_{i}"),
                    "user",
                    &[origin],
                )
            })
            .collect();
        commit_records(&dir, "seg_fastpath", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));
        let restricted = ScopeSet::from_denied(["hr_secret".to_string()].into_iter().collect());

        let mk_req = |query: &str, offset: usize, limit: usize, ds: &str| SearchRequest {
            query: query.to_string(),
            time_range: tr.clone(),
            limit: Some(limit),
            offset: Some(offset),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some(ds.to_string()),
        };
        let star_parsed = nanosiem_core::parse_query("*").unwrap();

        // 1. Verify zero-rewrite mask attachment directly: mixed 2004 segment gets a compact
        //    SegmentRowMask with visible_rows == 8 and preserves the original SegmentReader
        //    (no temp `.seg` rewrite).
        let snap = backend.current_snapshot();
        let mut mask_rbac = backend.rbac_for_scope_and_tenant(&restricted, &snap, None);
        let opened = backend
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &mask_rbac,
                Some(2004),
                None,
                None,
                None,
                None,
            )
            .unwrap()
            .segments;
        let masked_segs =
            filter_2004_segments_with_masks(&opened, &mut mask_rbac, &restricted, true, None, true)
                .unwrap();
        assert_eq!(masked_segs.len(), 1);
        assert!(
            Arc::ptr_eq(&opened[0], &masked_segs[0]),
            "zero-rewrite mask path must keep original SegmentReader without spilling a rewritten temp .seg"
        );
        let mask = mask_rbac
            .segment_row_mask(
                &masked_segs[0].meta().segment_id,
                masked_segs[0].file_len(),
                masked_segs[0].expected_sha256(),
            )
            .expect("restricted mixed 2004 segment must carry a SegmentRowMask");
        assert_eq!(mask.visible_rows, 8);

        // 2. Uncapped fast-path pagination under unrestricted & restricted scopes.
        let r_unres = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 2, 3, "signals"),
                &star_parsed,
                "signals",
                &ScopeSet::unrestricted(),
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_unres.total_count, 14);
        assert_eq!(r_unres.results.len(), 3);
        assert!(r_unres.warnings.is_none());

        let r_rest = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 2, 3, "signals"),
                &star_parsed,
                "signals",
                &restricted,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_rest.total_count, 8);
        assert_eq!(r_rest.results.len(), 3);
        assert!(r_rest.warnings.is_none());
        for row in &r_rest.results {
            let entity = row["risk_entity"].as_str().unwrap_or("");
            assert!(
                !matches!(entity, "user_8" | "user_9" | "user_10" | "user_11" | "user_12" | "user_13"),
                "denied hr_secret finding leaked into restricted signals fast path: {row:?}"
            );
        }

        // 3. Fast path skips row scan cleanly when offset >= total_count or limit == 0.
        let r_past = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 8, 5, "signals"),
                &star_parsed,
                "signals",
                &restricted,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_past.total_count, 8);
        assert!(r_past.results.is_empty());

        let r_zero = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 0, 0, "signals"),
                &star_parsed,
                "signals",
                &restricted,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_zero.total_count, 8);
        assert!(r_zero.results.is_empty());

        // 4. Capped fast path preserves exact total_count, tail pagination, and SIGNALS_SCAN_TRUNCATED.
        {
            let _guard = ScanCapGuard::set(6);
            let r_cap = backend
                .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                    &mk_req("*", 4, 5, "signals"),
                    &star_parsed,
                    "signals",
                    &ScopeSet::unrestricted(),
                    0,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(r_cap.total_count, 6);
            assert_eq!(r_cap.results.len(), 2);
            let w = r_cap
                .warnings
                .as_ref()
                .and_then(|ws| ws.iter().find(|w| w.code == "SIGNALS_SCAN_TRUNCATED"))
                .expect("capped fast path must emit SIGNALS_SCAN_TRUNCATED");
            assert!(w.impact.as_deref().unwrap_or("").contains("retained_rows=6"));

            let r_cap_rest = backend
                .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                    &mk_req("*", 0, 2, "signals"),
                    &star_parsed,
                    "signals",
                    &restricted,
                    0,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(r_cap_rest.total_count, 6);
            assert_eq!(r_cap_rest.results.len(), 2);
            let w_rest = r_cap_rest
                .warnings
                .as_ref()
                .and_then(|ws| ws.iter().find(|w| w.code == "SIGNALS_SCAN_TRUNCATED"))
                .expect("restricted capped fast path must emit SIGNALS_SCAN_TRUNCATED");
            assert!(
                !w_rest.impact.as_deref().unwrap_or("").contains("retained_rows="),
                "restricted SIGNALS_SCAN_TRUNCATED must not expose retained_rows"
            );
        }

        // 5. Simple stats projection (`* | stats count by severity`) excludes `raw_data`/`evidences`
        //    and produces exact RBAC-scoped counts, while a query referencing `raw_data` falls back.
        let stats_parsed = nanosiem_core::parse_query("* | stats count by severity").unwrap();
        let (_, stats_cmds) = unwind_parsed_query(&stats_parsed);
        let proj = signals_simple_stats_projection_columns(&stats_cmds, true)
            .expect("simple stats by severity must use narrow projection");
        assert!(!proj.iter().any(|c| c == "raw_data" || c == "evidences"));
        assert!(proj.iter().any(|c| c == "severity"));

        let raw_stats_parsed =
            nanosiem_core::parse_query("* | stats values(raw_data) by severity").unwrap();
        let (_, raw_cmds) = unwind_parsed_query(&raw_stats_parsed);
        assert!(
            signals_simple_stats_projection_columns(&raw_cmds, true).is_none(),
            "stats referencing raw_data must fall back to full-width scan"
        );

        let r_stats = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("* | stats count by severity", 0, 50, "signals"),
                &stats_parsed,
                "signals",
                &restricted,
                0,
                None,
                None,
            )
            .unwrap();
        let sum_counts: u64 = r_stats
            .results
            .iter()
            .filter_map(|r| r.get("count").and_then(|v| v.as_u64()))
            .sum();
        assert_eq!(sum_counts, 8);

        // 6. Restricted `dataset=risk` also excludes denied `hr_secret` entities cleanly.
        let r_risk = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 0, 50, "risk"),
                &star_parsed,
                "risk",
                &restricted,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(r_risk.total_count, 8);
        for row in &r_risk.results {
            let entity = row["entity"].as_str().unwrap_or("");
            assert!(
                !matches!(entity, "user_8" | "user_9" | "user_10" | "user_11" | "user_12" | "user_13"),
                "denied hr_secret entity leaked into restricted risk view: {row:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ws3_signals_fast_path_truncation_fallback_and_array_root_projection() {
        // 1. P3 #12: `enrichments[].value` in `signals_simple_stats_projection_columns` must strip
        //    trailing `[]` and project root column `"enrichments"`.
        let arr_cmd = nanosiem_core::query::Command::Stats {
            aggregations: vec![nanosiem_core::query::Aggregation {
                func: nanosiem_core::query::AggFunc::Count,
                field: None,
                alias: None,
                condition: None,
                field_expr: None,
            }],
            group_by: Some(vec!["enrichments[].value".to_string()]),
        };
        let arr_cmds = vec![&arr_cmd];
        let arr_proj = signals_simple_stats_projection_columns(&arr_cmds, false)
            .expect("stats by enrichments[].value must use narrow projection");
        assert!(
            arr_proj.iter().any(|c| c == "enrichments")
                && !arr_proj.iter().any(|c| c == "enrichments[]"),
            "array root column `enrichments` must be projected (trailing `[]` stripped): {arr_proj:?}"
        );

        // 2. P0 #2: `dataset=signals` plain-listing fast path with Gear-1 truncation (`limit = 5`
        //    over 12 findings):
        //    - `offset = 6, limit = 4` falls back to `execute_duckdb_deep_page_raw` (no double
        //      `.skip(offset)`!) and returns the exact 4 normalized findings [6..10].
        //    - `offset = 0, limit = 8` sets `signals_truncated = true` and emits
        //      `SIGNALS_SCAN_TRUNCATED` instead of returning a silent short page.
        let dir = std::env::temp_dir().join(format!("nano_ws3_sig_trunc_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let rule_id = Uuid::now_v7();
        let recs: Vec<OcsfRecord> = (0..12)
            .map(|i| {
                canonical_finding_record(
                    now_ms - ((i as i64) + 1) * 1_000,
                    (i as u128) + 1,
                    rule_id,
                    "high",
                    &format!("sig_user_{i}"),
                    "user",
                    &["okta"],
                )
            })
            .collect();
        commit_records(&dir, "seg_sig_trunc", recs);
        let backend = Arc::new(
            NanoOcsfBackend::open(&dir)
                .unwrap()
                .with_engine_result_limit_for_test(5),
        );
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));
        let mk_req = |query: &str, offset: usize, limit: usize| SearchRequest {
            query: query.to_string(),
            time_range: tr.clone(),
            limit: Some(limit),
            offset: Some(offset),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("signals".to_string()),
        };
        let star_parsed = nanosiem_core::parse_query("*").unwrap();
        let scope = ScopeSet::unrestricted();

        let deep_resp = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 6, 4),
                &star_parsed,
                "signals",
                &scope,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(deep_resp.total_count, 12);
        assert_eq!(
            deep_resp.results.len(),
            4,
            "signals fast path deep-page fallback must return all 4 rows without double-skipping"
        );
        let entities: Vec<&str> = deep_resp
            .results
            .iter()
            .map(|r| r["risk_entity"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            entities,
            vec!["sig_user_6", "sig_user_7", "sig_user_8", "sig_user_9"]
        );

        let page0_resp = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("*", 0, 8),
                &star_parsed,
                "signals",
                &scope,
                0,
                None,
                None,
            )
            .unwrap();
        assert_eq!(page0_resp.total_count, 12);
        assert_eq!(page0_resp.results.len(), 5);
        assert!(
            page0_resp
                .warnings
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|w| w.code == "SIGNALS_SCAN_TRUNCATED"),
            "truncated offset=0 signals fast path must emit SIGNALS_SCAN_TRUNCATED: {:?}",
            page0_resp.warnings
        );

        // 3. P1 #3 + Fable P2 #11: cancelled token aborts signals post-pipeline as Cancelled.
        let cancel_tok = crate::nano_ocsf::agentlane::AgentLaneCancelToken::new();
        cancel_tok.cancel();
        let stats_parsed = nanosiem_core::parse_query("* | stats count by severity").unwrap();
        let cancel_err = backend
            .execute_signals_or_risk_dataset_sync_for_tenant_with_cancel(
                &mk_req("* | stats count by severity", 0, 50),
                &stats_parsed,
                "signals",
                &scope,
                0,
                None,
                Some(&cancel_tok),
            )
            .unwrap_err();
        assert!(
            matches!(cancel_err, SearchError::Cancelled),
            "cancelled signals query must return SearchError::Cancelled, got: {cancel_err:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_day_pushed_down_bucket_aggregation_chunks_across_7d_boundary_cleanly() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_7d_chunk_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();
        let mut recs = Vec::new();
        let mut seq = 1u128;

        // Place findings across all 7 days including exact daily slice boundaries!
        for day in 0..7i64 {
            let day_anchor = now_ms - day * WINDOW_24H_MS;
            for offset_ms in [-1_000i64, -DEFAULT_BUCKET_MS, -DEFAULT_BUCKET_MS - 1] {
                let ts = day_anchor + offset_ms;
                if ts >= now_ms - WINDOW_7D_MS && ts <= now_ms {
                    recs.push(canonical_finding_record(
                        ts,
                        seq,
                        rule_id,
                        "medium",
                        &format!("u_{day}_{seq}"),
                        "user",
                        &["aws_cloudtrail"],
                    ));
                    seq += 1;
                }
            }
        }
        let expected_total = recs.len() as u64;
        commit_records(&dir, "seg_7d_chunk", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        let buckets = backend
            .aggregate_tuning_signal_buckets_sync(
                now_ms - WINDOW_7D_MS,
                now_ms,
                DEFAULT_BUCKET_MS,
            )
            .unwrap();
        let summed: u64 = buckets.iter().map(|b| b.finding_count).sum();
        assert_eq!(
            summed, expected_total,
            "daily chunking must preserve exact count across all 7 days with zero loss or double-counting"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_tuning_rollup_checkpoint_path_prefers_persistent_data_dir_then_scratch_and_scopes_tenant()
    {
        use std::path::{Path, PathBuf};

        let scratch = Path::new("/var/tmp/scratch");

        // 1. NANOSIEM_DATA_DIR takes priority over NANO_OCSF_SCRATCH_DIR and scratch_dir
        //    (so :ro /var/lib/nanostore is never written and checkpoints survive container restart).
        let p1 = super::resolve_tuning_rollup_checkpoint_path_from(
            |k| match k {
                "NANOSIEM_DATA_DIR" => Some(" /app/data ".to_string()),
                "NANO_OCSF_SCRATCH_DIR" => Some("/var/tmp/env-scratch".to_string()),
                _ => None,
            },
            scratch,
            None,
        );
        assert_eq!(p1, PathBuf::from("/app/data/tuning_rollup_checkpoint.zbin"));

        // 2. Empty/blank NANOSIEM_DATA_DIR falls through to NANO_OCSF_SCRATCH_DIR.
        let p2 = super::resolve_tuning_rollup_checkpoint_path_from(
            |k| match k {
                "NANOSIEM_DATA_DIR" => Some("   ".to_string()),
                "NANO_OCSF_SCRATCH_DIR" => Some("/var/tmp/env-scratch".to_string()),
                _ => None,
            },
            scratch,
            None,
        );
        assert_eq!(
            p2,
            PathBuf::from("/var/tmp/env-scratch/tuning_rollup_checkpoint.zbin")
        );

        // 3. When neither env var is set, falls back to writable backend scratch_dir.
        let p3 = super::resolve_tuning_rollup_checkpoint_path_from(|_| None, scratch, None);
        assert_eq!(
            p3,
            PathBuf::from("/var/tmp/scratch/tuning_rollup_checkpoint.zbin")
        );

        // 4. Tenant-scoped backend isolates checkpoint filename cleanly.
        let p4 = super::resolve_tuning_rollup_checkpoint_path_from(
            |_| None,
            scratch,
            Some("acme/prod"),
        );
        assert_eq!(
            p4,
            PathBuf::from("/var/tmp/scratch/tuning_rollup_checkpoint_acme_prod.zbin")
        );
    }

    #[test]
    fn external_vendor_2004_findings_and_finding_uid_are_excluded_from_tuning_rollups() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_ext_2004_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let internal_rule = Uuid::now_v7();
        let vendor_analytic_uid = Uuid::now_v7();
        let orphan_finding_uid = Uuid::now_v7();

        // 1. Legitimate internal detection finding (`source_type = "signals"`).
        let internal_rec = canonical_finding_record(
            now_ms - 5 * 60_000,
            1,
            internal_rule,
            "high",
            "alice",
            "user",
            &["okta"],
        );

        // 2. External vendor OCSF 2004 EDR finding (`source_type = "crowdstrike_edr"`),
        //    carrying both a valid UUID `finding_info.analytic.uid` and `finding_info.uid`.
        let vendor_payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": now_ms - 5 * 60_000,
            "severity": "critical",
            "source_type": "crowdstrike_edr",
            "actor": { "user": { "name": "vendor_user" } },
            "finding_info": {
                "uid": Uuid::now_v7().to_string(),
                "analytic": { "uid": vendor_analytic_uid.to_string(), "name": "CS Sensor" },
                "data_sources": ["crowdstrike_edr"],
            }
        });
        let vendor_rec = OcsfRecord {
            id: 2u128.to_be_bytes(),
            event_time_ms: now_ms - 5 * 60_000,
            ingest_time_ms: now_ms - 5 * 60_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("crowdstrike_edr"),
            source_type: "crowdstrike_edr".to_string(),
            wire_bytes: serde_json::to_vec(&vendor_payload).unwrap().len(),
            payload: vendor_payload,
            matched_rule_ids: Vec::new(),
        };

        // 3. Internal `signals` row with ONLY per-event `finding_info.uid` (no rule ID):
        //    must NEVER be misattributed as a rule ID via `finding_info.uid` fallback.
        let orphan_payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": now_ms - 5 * 60_000,
            "severity": "medium",
            "source_type": "signals",
            "actor": { "user": { "name": "orphan_user" } },
            "finding_info": {
                "uid": orphan_finding_uid.to_string(),
                "data_sources": ["okta"],
            }
        });
        let orphan_rec = OcsfRecord {
            id: 3u128.to_be_bytes(),
            event_time_ms: now_ms - 5 * 60_000,
            ingest_time_ms: now_ms - 5 * 60_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            wire_bytes: serde_json::to_vec(&orphan_payload).unwrap().len(),
            payload: orphan_payload,
            matched_rule_ids: Vec::new(),
        };

        // 4. Migrated ClickHouse -> nano/spool finding (`source_type = "findings"`):
        //    `"findings"` is a reserved internal source type and MUST be counted!
        let migrated_payload = json!({
            "class_uid": 2004,
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": now_ms - 5 * 60_000,
            "severity": "medium",
            "source_type": "findings",
            "actor": { "user": { "name": "migrated_bob" } },
            "finding_info": {
                "uid": Uuid::now_v7().to_string(),
                "analytic": { "uid": internal_rule.to_string(), "name": "Migrated Rule" },
                "data_sources": ["okta"],
            }
        });
        let migrated_rec = OcsfRecord {
            id: 4u128.to_be_bytes(),
            event_time_ms: now_ms - 5 * 60_000,
            ingest_time_ms: now_ms - 5 * 60_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("findings"),
            source_type: "findings".to_string(),
            wire_bytes: serde_json::to_vec(&migrated_payload).unwrap().len(),
            payload: migrated_payload,
            matched_rule_ids: Vec::new(),
        };

        commit_records(&dir, "seg_internal", vec![internal_rec, orphan_rec]);
        commit_records(&dir, "seg_migrated_findings", vec![migrated_rec]);
        commit_records(&dir, "seg_vendor_edr", vec![vendor_rec]);
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        let buckets = backend
            .aggregate_tuning_signal_buckets_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                DEFAULT_BUCKET_MS,
            )
            .unwrap();
        assert_eq!(
            buckets.len(),
            1,
            "only the internal rule (signals + migrated findings) may appear; vendor EDR and finding_info.uid-only rows must be ignored: {buckets:?}"
        );
        assert_eq!(buckets[0].rule_id, internal_rule);
        assert_eq!(buckets[0].finding_count, 2);

        let totals = backend
            .aggregate_tuning_signal_window_totals_sync(now_ms - WINDOW_1H_MS, now_ms)
            .unwrap();
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].rule_id, internal_rule);
        assert_eq!(totals[0].finding_count, 2);

        let ents = backend
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                None,
            )
            .unwrap();
        assert_eq!(ents.len(), 1);
        assert_eq!(ents[0].rule_id, internal_rule);
        assert_eq!(ents[0].unique_users, 2, "alice + migrated_bob");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_unreadable_2004_segment_fails_closed_instead_of_partial_tuning_rollup() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_corrupt_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        commit_records(
            &dir,
            "seg_good",
            vec![canonical_finding_record(
                now_ms - 10 * 60_000,
                1,
                rule_id,
                "high",
                "alice",
                "user",
                &["okta"],
            )],
        );
        commit_records(
            &dir,
            "seg_corrupt",
            vec![canonical_finding_record(
                now_ms - 5 * 60_000,
                2,
                rule_id,
                "critical",
                "bob",
                "user",
                &["okta"],
            )],
        );
        // 1. A corrupt unrelated non-2004 segment (`class_uid = 3002`) must NOT stall tuning rollups.
        let auth_payload = json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "time": now_ms - 5 * 60_000,
            "source_type": "okta",
        });
        commit_records(
            &dir,
            "seg_unrelated_3002_corrupt",
            vec![OcsfRecord {
                id: 99u128.to_be_bytes(),
                event_time_ms: now_ms - 5 * 60_000,
                ingest_time_ms: now_ms - 5 * 60_000,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id("okta"),
                source_type: "okta".to_string(),
                wire_bytes: serde_json::to_vec(&auth_payload).unwrap().len(),
                payload: auth_payload,
                matched_rule_ids: Vec::new(),
            }],
        );
        std::fs::write(
            dir.join("seg_unrelated_3002_corrupt.seg"),
            b"corrupt-non-2004-segment",
        )
        .unwrap();

        let backend_healthy_2004 = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let ok_buckets = backend_healthy_2004
            .aggregate_tuning_signal_buckets_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                DEFAULT_BUCKET_MS,
            )
            .expect("corrupt unrelated class_uid=3002 segment must not block tuning rollup");
        assert_eq!(ok_buckets.iter().map(|b| b.finding_count).sum::<u64>(), 2);

        // 2. Corrupt `seg_corrupt.seg` (`class_uid = 2004`) on disk while it remains live in the manifest.
        std::fs::write(dir.join("seg_corrupt.seg"), b"corrupt-segment-header").unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let bucket_err = backend
            .aggregate_tuning_signal_buckets_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                DEFAULT_BUCKET_MS,
            )
            .expect_err("corrupt 2004 segment must fail closed on bucket rollup");
        assert!(
            bucket_err.to_string().contains("unreadable/corrupt"),
            "unexpected error: {bucket_err}"
        );

        let totals_err = backend
            .aggregate_tuning_signal_window_totals_sync(now_ms - WINDOW_1H_MS, now_ms)
            .expect_err("corrupt 2004 segment must fail closed on window totals");
        assert!(
            totals_err.to_string().contains("unreadable/corrupt"),
            "unexpected error: {totals_err}"
        );

        let ents_err = backend
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                None,
            )
            .expect_err("corrupt 2004 segment must fail closed on distinct entities");
        assert!(
            ents_err.to_string().contains("unreadable/corrupt"),
            "unexpected error: {ents_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn batched_distinct_entities_preserves_rule_filter_above_batch_size() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_batch_ent_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let requested: Vec<Uuid> = (0..160).map(|_| Uuid::now_v7()).collect();
        let excluded: Vec<Uuid> = (0..20).map(|_| Uuid::now_v7()).collect();

        let mut recs = Vec::with_capacity(requested.len() * 2 + excluded.len());
        let mut seq = 1u128;
        for (i, &rid) in requested.iter().enumerate() {
            recs.push(legacy_finding_record(
                now_ms - 10 * 60_000,
                seq,
                rid,
                "medium",
                Some(&format!("req_u_{i}_a")),
                Some(&format!("req_h_{i}")),
                Some("10.0.0.1"),
                &["okta"],
            ));
            seq += 1;
            recs.push(legacy_finding_record(
                now_ms - 5 * 60_000,
                seq,
                rid,
                "medium",
                Some(&format!("req_u_{i}_b")),
                Some(&format!("req_h_{i}")),
                Some("10.0.0.2"),
                &["okta"],
            ));
            seq += 1;
        }
        for (i, &rid) in excluded.iter().enumerate() {
            recs.push(legacy_finding_record(
                now_ms - 5 * 60_000,
                seq,
                rid,
                "high",
                Some(&format!("excl_u_{i}")),
                Some(&format!("excl_h_{i}")),
                Some("192.168.1.1"),
                &["sysmon"],
            ));
            seq += 1;
        }
        commit_records(&dir, "seg_180_rules", recs);

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let ents = backend
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                Some(&requested),
            )
            .unwrap();
        assert_eq!(
            ents.len(),
            requested.len(),
            "batched >128 rule distinct-entities query must return all 160 requested rules and none of the 20 excluded rules"
        );
        let returned_ids: std::collections::HashSet<Uuid> = ents.iter().map(|e| e.rule_id).collect();
        for rid in &requested {
            assert!(returned_ids.contains(rid));
        }
        for rid in &excluded {
            assert!(!returned_ids.contains(rid));
        }
        for e in &ents {
            assert_eq!(e.unique_users, 2);
            assert_eq!(e.unique_hosts, 1);
            assert_eq!(e.unique_ips, 2);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tuning_rollup_respects_backend_tenant_filter() {
        let dir = std::env::temp_dir().join(format!("nano_tuning_tenant_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = (Utc::now().timestamp_millis() / DEFAULT_BUCKET_MS) * DEFAULT_BUCKET_MS;
        let rule_id = Uuid::now_v7();

        let commit_for_tenant = |seg_id: &str, tenant_id: &str, recs: Vec<OcsfRecord>| {
            let coord = ManifestCoordinator::open(&dir).unwrap();
            let rel = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&rel),
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, rel, "l0"), None)
                .unwrap();
        };

        commit_for_tenant(
            "seg_tenant_a",
            "tenant_a",
            vec![canonical_finding_record(
                now_ms - 5 * 60_000,
                1,
                rule_id,
                "high",
                "alice_a",
                "user",
                &["okta"],
            )],
        );
        commit_for_tenant(
            "seg_tenant_b",
            "tenant_b",
            vec![
                canonical_finding_record(
                    now_ms - 5 * 60_000,
                    2,
                    rule_id,
                    "critical",
                    "bob_b",
                    "user",
                    &["sysmon"],
                ),
                canonical_finding_record(
                    now_ms - 4 * 60_000,
                    3,
                    rule_id,
                    "critical",
                    "carol_b",
                    "user",
                    &["sysmon"],
                ),
            ],
        );

        let root_backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tenant_a = root_backend.for_tenant(Some("tenant_a".to_string()));

        let buckets_a = tenant_a
            .aggregate_tuning_signal_buckets_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                DEFAULT_BUCKET_MS,
            )
            .unwrap();
        assert_eq!(buckets_a.len(), 1);
        assert_eq!(buckets_a[0].finding_count, 1);

        let ents_a = tenant_a
            .aggregate_tuning_signal_distinct_entities_sync(
                now_ms - WINDOW_1H_MS,
                now_ms,
                None,
            )
            .unwrap();
        assert_eq!(ents_a.len(), 1);
        assert_eq!(ents_a[0].unique_users, 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_parquet_tuning_pruning_keeps_internal_and_migrated_findings_and_fails_closed_without_cold_store()
    {
        use nano_spool::storage::{ColdSegmentRef, ColdTierConfig, ColdTierProvider};
        use nano_spool::types::RbacScope;
        use std::collections::BTreeMap;

        let now_ms = 1_780_000_000_000i64;
        let start_ms = now_ms - WINDOW_7D_MS;
        let source_hints: Vec<String> = super::INTERNAL_TUNING_SIGNAL_SOURCE_TYPES
            .iter()
            .map(|s| (*s).to_string())
            .collect();

        let make_cold = |seg_id: &str,
                         class_uid: u32,
                         source_name: Option<&str>,
                         tenant: &str,
                         ts_ms: i64| {
            let mut names = BTreeMap::new();
            let mut ids = Vec::new();
            if let Some(name) = source_name {
                let stid = deterministic_source_type_id(name);
                names.insert(stid, name.to_string());
                ids.push(stid);
            }
            ColdSegmentRef {
                segment_id: seg_id.to_string(),
                object_key: format!("cold/{seg_id}.parquet"),
                object_uri: format!("s3://bucket/cold/{seg_id}.parquet"),
                provider: ColdTierProvider::S3,
                class_uid,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: ts_ms - 60_000,
                max_event_time_ms: ts_ms,
                row_count: 100,
                raw_wire_bytes: 10_000,
                bytes: 4_096,
                source_type_ids: ids,
                source_type_names: names,
                source_type_counts: BTreeMap::new(),
                tenant_ids: vec![tenant.to_string()],
                sha256: "0".repeat(64),
                tiered_at_ms: now_ms,
                trailer_sha256: None,
            }
        };

        let cold_segments = vec![
            make_cold("internal_signals", 2004, Some("signals"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("internal_det_finding", 2004, Some("detection_finding"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("internal_nanosiem_det", 2004, Some("nanosiem_detection"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("migrated_ch_findings", 2004, Some("findings"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("legacy_empty_names", 2004, None, "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("external_crowdstrike_edr", 2004, Some("crowdstrike_edr"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("external_custom_edr_findings", 2004, Some("custom_edr_findings"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("other_tenant_signals", 2004, Some("signals"), "tenant_b", now_ms - WINDOW_24H_MS),
            make_cold("non_2004_auth", 3002, Some("signals"), "tenant_a", now_ms - WINDOW_24H_MS),
            make_cold("expired_old_signals", 2004, Some("signals"), "tenant_a", start_ms - 60_000),
        ];

        let mut rbac = RbacScope::unrestricted();
        rbac.tenant_id = Some("tenant_a".to_string());

        let kept = super::matching_internal_tuning_cold_segments(
            &cold_segments,
            start_ms,
            now_ms,
            &rbac,
            &source_hints,
        );
        let kept_ids: Vec<&str> = kept.iter().map(|c| c.segment_id.as_str()).collect();
        assert_eq!(
            kept_ids,
            vec![
                "internal_signals",
                "internal_det_finding",
                "internal_nanosiem_det",
                "migrated_ch_findings",
                "legacy_empty_names",
            ],
            "internal + ClickHouse-migrated `findings` cold segments must survive while external vendor 2004, wrong tenant, wrong class, and expired cold objects are pruned before download"
        );

        // Also verify fail-closed when matching cold 2004 segments exist in the manifest
        // on a node with NO configured cold object store (must NOT silently skip cold data!).
        let dir = std::env::temp_dir().join(format!("nano_tuning_cold_nostore_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let rule_id = Uuid::now_v7();
        commit_records(
            &dir,
            "seg_to_offload",
            vec![canonical_finding_record(
                now_ms - WINDOW_24H_MS,
                1,
                rule_id,
                "high",
                "alice",
                "user",
                &["okta"],
            )],
        );
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let cold_ref = make_cold(
            "cold_internal_findings",
            2004,
            Some("findings"),
            "default",
            now_ms - WINDOW_24H_MS,
        );
        coord
            .commit_cold_offload(
                "seg_to_offload",
                cold_ref,
                &ColdTierConfig::default(),
                0,
                now_ms,
            )
            .unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let err = backend
            .aggregate_tuning_signal_buckets_sync(start_ms, now_ms, DEFAULT_BUCKET_MS)
            .expect_err("overlapping cold 2004 segment without a cold store must fail closed");
        assert!(
            err.to_string().contains("no cold object store is configured"),
            "unexpected error: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn dataset_risk_projection_excludes_raw_data_preserves_tactics_live_exclusion_and_rbac_provenance()
    {
        let open_cols = super::risk_dataset_2004_projection_columns(false);
        assert!(
            !open_cols.iter().any(|c| c == "raw_data"),
            "dataset=risk projection must exclude wide raw_data"
        );
        assert!(
            !open_cols.iter().any(|c| c == "evidences" || c == "evidences.data.source_type"),
            "unrestricted dataset=risk projection must exclude evidences"
        );
        let restricted_cols = super::risk_dataset_2004_projection_columns(true);
        assert!(!restricted_cols.iter().any(|c| c == "raw_data"));
        assert!(
            !restricted_cols.iter().any(|c| c == "evidences"),
            "restricted dataset=risk projection should project only narrow evidences.data.source_type leaf"
        );
        assert!(
            restricted_cols.iter().any(|c| c == "evidences.data.source_type"),
            "restricted dataset=risk projection must retain evidences.data.source_type for defense-in-depth RBAC"
        );

        let dir = std::env::temp_dir().join(format!("nano_dataset_risk_proj_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms = Utc::now().timestamp_millis();

        // 1. Canonical OCSF 1.10.0 alerting finding with large raw_data + attacks[].tactics[].uid.
        let mut canonical_alert = canonical_finding_record(
            now_ms - 60_000,
            1,
            Uuid::now_v7(),
            "high",
            "alice@corp.local",
            "user",
            &["okta"],
        );
        if let Some(obj) = canonical_alert.payload.as_object_mut() {
            obj.insert("raw_data".to_string(), json!("R".repeat(8192)));
            obj.insert(
                "attacks".to_string(),
                json!([{"tactics": [{"uid": "TA0006", "name": "Credential Access"}]}]),
            );
            obj.insert("risk_score".to_string(), json!(60.0));
        }

        // 2. Live bake-in finding (`finding_info.analytic.state = "experimental"`) — must be excluded!
        let mut live_bakein = canonical_finding_record(
            now_ms - 30_000,
            2,
            Uuid::now_v7(),
            "critical",
            "alice@corp.local",
            "user",
            &["okta"],
        );
        if let Some(obj) = live_bakein.payload.as_object_mut() {
            obj["finding_info"]["analytic"]["state"] = json!("experimental");
            obj.insert("risk_score".to_string(), json!(90.0));
        }

        // 3. Denied-origin finding (`crowdstrike_secret`) — visible to unrestricted, hidden to restricted.
        let mut denied_origin = canonical_finding_record(
            now_ms - 45_000,
            3,
            Uuid::now_v7(),
            "critical",
            "secret-host-01",
            "host",
            &["crowdstrike_secret"],
        );
        if let Some(obj) = denied_origin.payload.as_object_mut() {
            obj.insert("risk_score".to_string(), json!(80.0));
        }

        // 4. Legacy `unmapped.*` finding for bob.
        let legacy_finding = OcsfRecord {
            id: [4u8; 16],
            event_time_ms: now_ms - 2 * 3_600_000,
            ingest_time_ms: now_ms - 2 * 3_600_000,
            class_uid: 2004,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            ocsf_version: OcsfVersion::V1_10,
            payload: json!({
                "class_uid": 2004,
                "severity": "medium",
                "raw_data": "L".repeat(4096),
                "unmapped": {
                    "rule_id": "legacy-rule-1",
                    "rule_name": "Legacy Suspicious Login",
                    "risk_entity": "bob@corp.local",
                    "risk_entity_type": "user",
                    "risk_score": 40.0,
                    "mitre_tactics": "TA0001,TA0008",
                    "origin_source_types": ["okta"],
                }
            }),
            wire_bytes: 4500,
            matched_rule_ids: Vec::new(),
        };

        // 5. Defense-in-depth RBAC check: finding lists allowed `finding_info.data_sources = ["okta"]`
        //    but embeds denied evidence `evidences[].data.source_type = "crowdstrike_secret"`!
        let mut sneak_evidence = canonical_finding_record(
            now_ms - 40_000,
            5,
            Uuid::now_v7(),
            "critical",
            "sneak-ev-host",
            "host",
            &["okta"],
        );
        if let Some(obj) = sneak_evidence.payload.as_object_mut() {
            obj.insert("risk_score".to_string(), json!(85.0));
            obj.insert(
                "evidences".to_string(),
                json!([{"data": {"source_type": "crowdstrike_secret", "raw": "S".repeat(1024)}}]),
            );
        }

        commit_records(
            &dir,
            "seg_risk_proj_test",
            vec![
                canonical_alert,
                live_bakein,
                denied_origin,
                legacy_finding,
                sneak_evidence,
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let now_dt = Utc::now();
        let req = SearchRequest {
            query: "*".to_string(),
            time_range: TimeRangeInput {
                start: now_dt - chrono::Duration::hours(24),
                end: now_dt + chrono::Duration::minutes(1),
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
            dataset: Some("risk".to_string()),
        };

        let open_scope = ScopeSet::unrestricted();
        let open_res = backend
            .execute_search_for_tenant(&req, &open_scope, Some("default"))
            .await
            .unwrap();
        let alice = open_res
            .results
            .iter()
            .find(|r| r["entity"] == "alice@corp.local")
            .expect("alice must appear in unrestricted risk rollup");
        assert_eq!(
            alice["findings_24h"].as_u64(),
            Some(1),
            "live bake-in finding must be excluded from alice's rollup"
        );
        assert_eq!(alice["distinct_tactics_24h"].as_u64(), Some(1));
        assert!(alice["score_24h"].as_f64().unwrap() > 50.0);

        let bob = open_res
            .results
            .iter()
            .find(|r| r["entity"] == "bob@corp.local")
            .expect("legacy unmapped.* finding must still roll up for bob");
        assert_eq!(bob["distinct_tactics_24h"].as_u64(), Some(2));
        assert_eq!(bob["last_rule_name"].as_str(), Some("Legacy Suspicious Login"));

        assert!(
            open_res
                .results
                .iter()
                .any(|r| r["entity"] == "secret-host-01"),
            "unrestricted scope must see secret-host-01"
        );

        // Restricted scope denying `crowdstrike_secret` MUST exclude secret-host-01 while keeping alice & bob.
        let mut denied = std::collections::BTreeSet::new();
        denied.insert("crowdstrike_secret".to_string());
        let restricted_scope = ScopeSet::from_denied(denied);
        let restricted_res = backend
            .execute_search_for_tenant(&req, &restricted_scope, Some("default"))
            .await
            .unwrap();
        assert!(
            !restricted_res
                .results
                .iter()
                .any(|r| r["entity"] == "secret-host-01"),
            "restricted scope must filter out denied-origin finding"
        );
        assert!(
            !restricted_res
                .results
                .iter()
                .any(|r| r["entity"] == "sneak-ev-host"),
            "restricted scope must filter out finding carrying denied evidences.data.source_type"
        );
        assert!(restricted_res
            .results
            .iter()
            .any(|r| r["entity"] == "alice@corp.local"));
        assert!(restricted_res
            .results
            .iter()
            .any(|r| r["entity"] == "bob@corp.local"));

        // Direct unit assertions for P0-2: `finding_origin_visible_row` must fail closed on
        // cold-Parquet unwrapped single object, JSON-stringified array, and narrow leaf!
        for row in [
            BTreeMap::from([
                ("finding_info.data_sources".to_string(), json!(["okta"])),
                ("evidences.data.source_type".to_string(), json!("crowdstrike_secret")),
            ]),
            BTreeMap::from([
                ("finding_info.data_sources".to_string(), json!(["okta"])),
                ("evidences".to_string(), json!({"data": {"source_type": "crowdstrike_secret"}})),
            ]),
            BTreeMap::from([
                ("finding_info.data_sources".to_string(), json!(["okta"])),
                ("evidences".to_string(), json!(r#"[{"data":{"source_type":"crowdstrike_secret"}}]"#)),
            ]),
        ] {
            assert!(
                !super::finding_origin_visible_row(&row, &restricted_scope),
                "finding_origin_visible_row must deny embedded evidence source_type in all encodings: {row:?}"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rc9_restricted_risk_and_risk_rollup_use_aggregate_only_when_unmasked_and_fail_closed_otherwise() {
        let dir = std::env::temp_dir().join(format!("nano_rc9_risk_agg_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let rule_a = Uuid::now_v7();
        let rule_b = Uuid::now_v7();

        // Segment 1: only non-denied `okta` findings (recent 2h ago) + an old finding 20 days ago
        // (must be ignored by the 7-day risk window!).
        let seg_okta = vec![
            legacy_finding_record(
                now_ms - 2 * 3_600_000,
                1,
                rule_a,
                "high",
                Some("alice"),
                None,
                None,
                &["okta"],
            ),
            legacy_finding_record(
                now_ms - 20 * 86_400_000,
                2,
                rule_a,
                "critical",
                Some("ancient_user"),
                None,
                None,
                &["okta"],
            ),
        ];
        commit_records(&dir, "seg_okta", seg_okta);

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr_30d = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(1));
        let restricted_no_audit =
            ScopeSet::from_denied(["audit".to_string()].into_iter().collect());
        let unrestricted = ScopeSet::unrestricted();

        let make_req = |dataset_kind: &str, query_str: &str| SearchRequest {
            query: query_str.to_string(),
            time_range: tr_30d.clone(),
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
            dataset: (dataset_kind == "risk").then(|| "risk".to_string()),
        };

        // 1. With ZERO denied (`audit`) findings in the 7d window, restricted `dataset=risk` and
        //    `* | risk` (`risk_rollup`) match unrestricted results identically and ignore the
        //    20-day-old finding (`ancient_user` absent, only `alice` present).
        for (dataset_kind, query_str) in [("risk", "*"), ("risk_rollup", "*")] {
            let req = make_req(dataset_kind, query_str);
            let parsed = nanosiem_core::parse_query(query_str).unwrap();
            let r_unrest = backend
                .execute_signals_or_risk_dataset_sync_for_tenant(
                    &req,
                    &parsed,
                    dataset_kind,
                    &unrestricted,
                    0,
                    None,
                )
                .unwrap();
            let r_rest = backend
                .execute_signals_or_risk_dataset_sync_for_tenant(
                    &req,
                    &parsed,
                    dataset_kind,
                    &restricted_no_audit,
                    0,
                    None,
                )
                .unwrap();
            assert_eq!(r_unrest.results.len(), 1, "{dataset_kind}");
            assert_eq!(r_rest.results.len(), 1, "{dataset_kind}");
            assert_eq!(r_rest.results[0]["entity"], json!("alice"), "{dataset_kind}");
            assert_eq!(
                r_rest.results[0]["score_7d"],
                r_unrest.results[0]["score_7d"],
                "{dataset_kind}"
            );
        }

        // 2. Now commit a segment with an `audit`-originated finding (`bob`).
        //    - Restricted caller (`deny = {"audit"}`) MUST fail closed and NEVER see `bob` on
        //      either `dataset=risk` or `* | risk`!
        //    - Unrestricted caller MUST still see BOTH `alice` and `bob` (zero cache poisoning)!
        let seg_audit = vec![legacy_finding_record(
            now_ms - 3_600_000,
            3,
            rule_b,
            "critical",
            Some("bob"),
            None,
            None,
            &["audit"],
        )];
        commit_records(&dir, "seg_audit", seg_audit);
        let backend2 = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        for (dataset_kind, query_str) in [("risk", "*"), ("risk_rollup", "*")] {
            let req = make_req(dataset_kind, query_str);
            let parsed = nanosiem_core::parse_query(query_str).unwrap();
            // Run restricted FIRST to prove it does NOT pollute the shared tenant aggregate cache.
            let r_rest = backend2
                .execute_signals_or_risk_dataset_sync_for_tenant(
                    &req,
                    &parsed,
                    dataset_kind,
                    &restricted_no_audit,
                    0,
                    None,
                )
                .unwrap();
            let rest_entities: Vec<&str> = r_rest
                .results
                .iter()
                .filter_map(|r| r.get("entity").and_then(|v| v.as_str()))
                .collect();
            assert_eq!(
                rest_entities,
                vec!["alice"],
                "{dataset_kind}: restricted caller must not see audit-originated bob"
            );

            let r_unrest = backend2
                .execute_signals_or_risk_dataset_sync_for_tenant(
                    &req,
                    &parsed,
                    dataset_kind,
                    &unrestricted,
                    0,
                    None,
                )
                .unwrap();
            let mut unrest_entities: Vec<&str> = r_unrest
                .results
                .iter()
                .filter_map(|r| r.get("entity").and_then(|v| v.as_str()))
                .collect();
            unrest_entities.sort();
            assert_eq!(
                unrest_entities,
                vec!["alice", "bob"],
                "{dataset_kind}: unrestricted caller must see both alice and bob"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// NAN-6140 (lane A): `dataset=risk` parity with the Risk store, Retro OCSF columns, Asset
/// Dossier identifiers / auth predicates / timestamps, and strict rarity.
#[cfg(test)]
mod nan6140_cutover_tests {
    use super::*;
    use serde_json::json;

    const HOUR: i64 = 3_600_000;

    fn finding(entity: Option<&str>, stamped: Option<&str>, ts_ms: i64, score: f64, rule: &str) -> Value {
        let mut row = json!({
            "event_time_ms": ts_ms,
            "risk_score": score,
            "rule_id": rule,
            "rule_name": format!("rule {rule}"),
            "severity": "high",
        });
        if let Some(e) = entity {
            row["risk_entity"] = json!(e);
        }
        if let Some(t) = stamped {
            row["entity_type"] = json!(t);
        }
        row
    }

    #[test]
    fn retro_reads_array_hash_cells() {
        let hash_row: BTreeMap<String, Value> =
            [("file.hashes.value".to_string(), json!(["", "IOC0", "other"]))].into_iter().collect();
        assert_eq!(row_cell_strs(&hash_row, "file.hashes.value"), vec!["IOC0", "other"]);
    }

    /// Fable rc15 P2-3: thousands of indicators are ONE filter (one `InSet` per observable
    /// column over a shared value list), so the hunt is one hot + cold pass.
    #[test]
    fn retro_indicator_filter_is_one_inset_per_column_for_many_indicators() {
        let mut inds: Vec<String> = (0..RETRO_MAX_INDICATORS).map(|i| format!("IOC{i}")).collect();
        inds.push(" ioc0 ".to_string()); // duplicate after folding
        let Some(FilterExpr::Or(branches)) = retro_indicator_filter(&inds) else {
            panic!("expected an OR of InSets");
        };
        assert_eq!(branches.len(), RETRO_OBSERVABLE_COLUMNS.len());
        let mut shared: Option<Arc<Vec<String>>> = None;
        for (b, col) in branches.iter().zip(RETRO_OBSERVABLE_COLUMNS) {
            let FilterExpr::InSet { field, values } = b else {
                panic!("expected InSet");
            };
            assert_eq!(field, col);
            assert_eq!(values.len(), RETRO_MAX_INDICATORS, "deduplicated, nothing dropped");
            assert_eq!(values[0], "ioc0", "lowercased");
            if let Some(prev) = &shared {
                assert!(Arc::ptr_eq(prev, values), "one value list shared by every column");
            }
            shared = Some(Arc::clone(values));
        }
    }

    /// Fable rc15 R2-1: the nano `dataset=risk` inputs cache is per watchlist tenant (case
    /// folded like the weight lookup) and stays bounded.
    #[test]
    fn risk_dataset_inputs_cache_is_per_tenant_and_bounded() {
        use nanosiem_core::risk::config_provider::{tenant_cache_key, MAX_CACHED_TENANTS};
        assert_eq!(tenant_cache_key(Some("Acme")), tenant_cache_key(Some(" acme ")));
        assert_ne!(tenant_cache_key(Some("acme")), tenant_cache_key(None));
        assert_ne!(tenant_cache_key(Some("acme")), tenant_cache_key(Some("globex")));

        let now = Instant::now();
        let mut map = RiskDatasetInputsMap::new();
        let dedicated = Arc::new(RiskDatasetInputs::default());
        let acme = Arc::new(RiskDatasetInputs::default());
        store_risk_dataset_inputs(&mut map, tenant_cache_key(None), Arc::clone(&dedicated), now);
        store_risk_dataset_inputs(&mut map, tenant_cache_key(Some("Acme")), Arc::clone(&acme), now);
        assert!(Arc::ptr_eq(&map[&tenant_cache_key(Some("acme"))].1, &acme));
        assert!(Arc::ptr_eq(&map[&tenant_cache_key(None)].1, &dedicated), "tenants never collide");

        for i in 0..(MAX_CACHED_TENANTS * 2) {
            store_risk_dataset_inputs(
                &mut map,
                tenant_cache_key(Some(&format!("t{i}"))),
                Arc::new(RiskDatasetInputs::default()),
                now,
            );
            assert!(map.len() <= MAX_CACHED_TENANTS, "bounded at {}", map.len());
        }
        // Expired entries are evicted before a full clear.
        let mut map = RiskDatasetInputsMap::new();
        let old = now - RISK_DATASET_INPUTS_TTL - std::time::Duration::from_secs(1);
        for i in 0..MAX_CACHED_TENANTS {
            let at = if i == 0 { now } else { old };
            store_risk_dataset_inputs(&mut map, format!("t{i}"), Arc::new(RiskDatasetInputs::default()), at);
        }
        store_risk_dataset_inputs(&mut map, "fresh".into(), Arc::new(RiskDatasetInputs::default()), now);
        assert!(map.contains_key("t0") && map.contains_key("fresh"));
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn risk_dataset_clears_match_entities_case_insensitively() {
        let at = DateTime::<Utc>::from_timestamp_millis(10 * HOUR).unwrap();
        let inputs = RiskDatasetInputs {
            // Stored folded, exactly as `ClearedBoundaries::from_map` now emits it.
            cleared: HashMap::from([("jsmith".to_string(), at)]),
            ..Default::default()
        };
        assert!(inputs.is_cleared("JSmith", 10 * HOUR), "finding AT the clear is dropped");
        assert!(inputs.is_cleared("JSMITH", 9 * HOUR));
        assert!(!inputs.is_cleared("JSmith", 10 * HOUR + 1), "post-clear finding is kept");
        assert!(!inputs.is_cleared("someone-else", 9 * HOUR));
    }

    #[test]
    fn entity_type_labels_use_risk_store_vocabulary() {
        for (raw, want) in [
            ("Hostname", "hostname"),
            ("host", "hostname"),
            ("device", "hostname"),
            ("IP Address", "ip"),
            ("User Name", "user"),
            ("Email Address", "email"),
            ("email", "email"),
            ("Hash", "hash"),
            ("Resource UID", "cloud_account"),
            ("cloud_account", "cloud_account"),
        ] {
            assert_eq!(normalize_ocsf_entity_type_label(raw), want, "{raw}");
        }
        // Never the legacy `host` / email→`user` collapse RiskNotableConfig overrides can't match.
        assert_ne!(normalize_ocsf_entity_type_label("hostname"), "host");
        assert_ne!(normalize_ocsf_entity_type_label("email"), "user");

        assert_eq!(canonical_risk_entity_type("jdoe@corp.local", Some("user")), "email");
        assert_eq!(canonical_risk_entity_type("10.1.2.3", None), "ip");
        assert_eq!(canonical_risk_entity_type("fe80::1", None), "ip");
        assert_eq!(canonical_risk_entity_type("srv01.corp.local", None), "hostname");
        assert_eq!(canonical_risk_entity_type("srv01", Some("Hostname")), "hostname");
        assert_eq!(canonical_risk_entity_type("jdoe", None), "user");
        assert_eq!(canonical_risk_entity_type("123456789012", Some("cloud_account")), "cloud_account");
        // An unrecognised stamp falls back to the value.
        assert_eq!(canonical_risk_entity_type("srv01.corp", Some("domain")), "hostname");
    }

    #[test]
    fn findings_without_an_entity_create_no_unknown_entity() {
        let now = 1_800_000_000_000;
        let rows = vec![
            finding(None, None, now - HOUR, 50.0, "r1"),
            finding(Some("unknown"), None, now - HOUR, 50.0, "r2"),
            finding(Some("UNKNOWN"), Some("user"), now - HOUR, 50.0, "r3"),
            finding(Some("srv01.corp.local"), None, now - HOUR, 10.0, "r4"),
        ];
        let out = rollup_entity_risk_rows(&rows, now);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0]["entity"], json!("srv01.corp.local"));
        assert_eq!(out[0]["entity_type"], json!("hostname"));
        assert!(rollup_entity_risk_rows(&rows[..3], now).is_empty());
    }

    #[test]
    fn entity_type_resolves_by_precedence_not_recency() {
        let now = 1_800_000_000_000;
        // Older finding stamped `hostname`, newer stamped `user`: precedence keeps `hostname`.
        let rows = vec![
            finding(Some("web01"), Some("user"), now - HOUR, 5.0, "r1"),
            finding(Some("web01"), Some("hostname"), now - 2 * HOUR, 5.0, "r2"),
        ];
        let out = rollup_entity_risk_rows(&rows, now);
        assert_eq!(out[0]["entity_type"], json!("hostname"));
    }

    #[test]
    fn risk_dataset_applies_tenant_decay_clears_and_weights() {
        let now = 1_800_000_000_000;
        let rows = vec![
            finding(Some("alice@corp.local"), None, now - 2 * HOUR, 10.0, "r1"),
            finding(Some("alice@corp.local"), None, now - 50 * HOUR, 10.0, "r2"),
            finding(Some("alice@corp.local"), None, now - 100 * HOUR, 10.0, "r3"),
            finding(Some("alice@corp.local"), None, now - 140 * HOUR, 10.0, "r4"),
            finding(Some("alice@corp.local"), None, now - 200 * HOUR, 10.0, "r5"),
        ];
        // Default 4-tier curve: 10*1.0 + 10*0.7 + 10*0.4 + 10*0.2 = 23; > 7d excluded.
        let d = rollup_entity_risk_rows(&rows, now);
        assert_eq!(d[0]["entity_type"], json!("email"));
        assert_eq!(d[0]["score_24h"], json!(10));
        assert_eq!(d[0]["score_7d"], json!(23));
        assert_eq!(d[0]["raw_score_7d"], json!(40));
        assert_eq!(d[0]["findings_24h"], json!(1));
        assert_eq!(d[0]["findings_7d"], json!(4));

        let mut inputs = RiskDatasetInputs {
            decay: nanosiem_core::risk::RiskDecayConfig {
                decay_0_24h: 0.5,
                decay_1_3d: 0.5,
                decay_3_5d: 0.0,
                decay_5_7d: 0.0,
            },
            ..RiskDatasetInputs::default()
        };
        let c = rollup_entity_risk_rows_with_inputs(&rows, now, &inputs);
        assert_eq!(c[0]["score_24h"], json!(5));
        assert_eq!(c[0]["score_7d"], json!(10));

        // A clear 1 day ago drops every finding at or before it.
        inputs.decay = nanosiem_core::risk::RiskDecayConfig::default();
        inputs.cleared.insert(
            "alice@corp.local".to_string(),
            DateTime::<Utc>::from_timestamp_millis(now - 24 * HOUR).unwrap(),
        );
        let cl = rollup_entity_risk_rows_with_inputs(&rows, now, &inputs);
        assert_eq!(cl[0]["findings_7d"], json!(1));
        assert_eq!(cl[0]["score_7d"], json!(10));

        // Watchlist weight 0.5: effective = round(base * 1.5).
        inputs.cleared.clear();
        inputs.weights = nanosiem_core::risk::score_weights::EntityScoreWeights::from_rows([(
            "Alice@corp.local".to_string(),
            50u8,
        )]);
        let w = rollup_entity_risk_rows_with_inputs(&rows, now, &inputs);
        assert_eq!(w[0]["score_24h"], json!(15));
        // round_ties_even(23 * 1.5 = 34.5) = 34, as `weighted_score` / the Risk store compute it.
        assert_eq!(w[0]["score_7d"], json!(34));
    }

    #[test]
    fn dossier_auth_matches_ocsf_predicates() {
        // Logoff with status Success is NOT a successful logon.
        assert_eq!(classify_dossier_auth(3002, 2, 1, 2), DossierAuthVerdict::default());
        let v = classify_dossier_auth(3002, 1, 1, 10);
        assert!(v.success && v.interactive && !v.failure && !v.network);
        for lt in [2, 10, 11, 12] {
            assert!(classify_dossier_auth(3002, 1, 1, lt).interactive, "logon_type {lt}");
        }
        for lt in [3, 8] {
            let v = classify_dossier_auth(3002, 1, 2, lt);
            assert!(v.network && v.failure && !v.success, "logon_type {lt}");
        }
        // Unlock / service logons are neither interactive nor network.
        let v = classify_dossier_auth(3002, 1, 1, 7);
        assert!(v.success && !v.interactive && !v.network);
        // Other IAM classes never count as authentication.
        assert_eq!(classify_dossier_auth(3001, 1, 1, 2), DossierAuthVerdict::default());
        assert_eq!(classify_dossier_auth(3003, 1, 2, 3), DossierAuthVerdict::default());
    }

    #[test]
    fn dossier_recent_timestamps_are_full_rfc3339() {
        assert_eq!(dossier_recent_ts(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        let parsed = DateTime::parse_from_rfc3339(&dossier_recent_ts(1_700_000_000_000)).unwrap();
        assert_eq!(parsed.timestamp_millis(), 1_700_000_000_000);
    }

    #[test]
    fn rarity_is_strictly_below_threshold() {
        assert!(prevalence_is_rare(2, 3));
        assert!(!prevalence_is_rare(3, 3));
        assert!(!prevalence_is_rare(4, 3));
        let mut by_art = HashMap::new();
        by_art.insert("deadbeef".repeat(8), vec![1_000, 2_000]);
        // No prevalence snapshot: host_count defaults to 1.
        let (_, at_threshold) =
            build_artifact_bundle(by_art.clone(), PrevalenceEntityKind::FileHash, None, "t", 100, 1);
        assert!(!at_threshold[0].is_rare, "host_count == threshold is not rare");
        let (_, below) =
            build_artifact_bundle(by_art, PrevalenceEntityKind::FileHash, None, "t", 100, 2);
        assert!(below[0].is_rare);
    }

    #[test]
    fn retro_matches_ocsf_columns_with_trimmed_indicators() {
        for udm in ["src_ip", "dest_ip", "file_hash", "process_hash", "user", "domain", "url"] {
            assert!(!RETRO_OBSERVABLE_COLUMNS.contains(&udm), "{udm} is a UDM name");
        }
        for col in [
            "device.ip",
            "dst_endpoint.hostname",
            "user.uid",
            "actor.user.uid",
            "user.email_addr",
            "actor.user.email_addr",
            "file.hashes.md5",
            "file.hashes.sha1",
            "process.file.hashes.md5",
            "process.file.hashes.sha1",
        ] {
            assert!(RETRO_OBSERVABLE_COLUMNS.contains(&col), "{col} missing");
        }
        let Some(FilterExpr::Or(branches)) =
            retro_indicator_filter(&["  198.51.100.7 ".to_string(), "   ".to_string()])
        else {
            panic!("expected an OR filter");
        };
        assert_eq!(branches.len(), RETRO_OBSERVABLE_COLUMNS.len());
        for b in &branches {
            let FilterExpr::InSet { values, .. } = b else {
                panic!("expected InSet");
            };
            assert_eq!(values.as_slice(), ["198.51.100.7".to_string()]);
        }
        assert!(retro_indicator_filter(&[" ".to_string()]).is_none());
    }

    #[test]
    fn asset_identifiers_route_uid_and_email_to_users() {
        let identities = vec![json!({
            "ip": "10.0.0.5",
            "hostname": "WS01",
            "user": "S-1-5-21-1000",
        })];
        for field in ["user.uid", "actor.user.uid", "user.email_addr", "actor.user.email_addr"] {
            let (ips, hosts, users) =
                collect_asset_identifiers(&identities, field, "JDoe@Corp.Local");
            assert!(users.contains(&"jdoe@corp.local".to_string()), "{field}");
            assert!(!hosts.contains(&"jdoe@corp.local".to_string()), "{field}");
            assert_eq!(ips, vec!["10.0.0.5".to_string()]);
        }
        let (ips, _, _) = collect_asset_identifiers(&[], "device.ip", "10.9.9.9");
        assert_eq!(ips, vec!["10.9.9.9".to_string()]);
        // An unknown field with an email value is a user, not a hostname.
        let (_, hosts, users) = collect_asset_identifiers(&[], "entity", "a@b.example");
        assert!(hosts.is_empty() && users == vec!["a@b.example".to_string()]);

        let filter = build_asset_identity_filter(&[], &[], &["jdoe".to_string()]).unwrap();
        let FilterExpr::Or(branches) = filter else {
            panic!("expected OR");
        };
        let fields: Vec<&str> = branches
            .iter()
            .filter_map(|b| match b {
                FilterExpr::Compare { field, .. } => Some(field.as_str()),
                _ => None,
            })
            .collect();
        for col in ["user.uid", "actor.user.uid", "user.email_addr", "actor.user.email_addr"] {
            assert!(fields.contains(&col), "{col}");
        }

        let events = vec![json!({
            "device.hostname": "ws01",
            "device.ip": "10.0.0.9",
            "user.uid": "S-1-5-21-42",
            "timestamp": "2026-12-05T00:00:00Z",
        })];
        let ids = build_identities_from_events(&events, "device.hostname", "ws01");
        assert_eq!(ids[0]["ip"], json!("10.0.0.9"));
        assert_eq!(ids[0]["user"], json!("S-1-5-21-42"));
        assert_eq!(ids[0]["hostname"], json!("ws01"));

        for col in ["device.ip", "user.uid", "actor.user.uid", "user.email_addr", "actor.user.email_addr"] {
            assert!(asset_dossier_columns().iter().any(|c| c == col), "{col}");
        }
    }

    #[tokio::test]
    async fn carbon_480_product_view_propagates_view_memory_into_spawn_blocking() {
        use nanosiem_core::search::view_memory::{
            scope as vm_scope, ViewMemoryBudget, ViewMemoryConfig,
        };

        let dir = std::env::temp_dir().join(format!(
            "c480_cutover_vm_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        // Tiny per-request budget (64 bytes): charging a 2 KiB row inside `spawn_blocking`
        // MUST propagate the task-local ViewMemoryLedger and reject with `SearchError::ViewTooLarge`!
        let tiny_budget = Arc::new(ViewMemoryBudget::new(ViewMemoryConfig {
            global_bytes: 1024 * 1024,
            request_bytes: 64,
            wait: std::time::Duration::from_millis(50),
        }));
        let err = vm_scope(tiny_budget.ledger("test_asset_dossier"), async {
            backend
                .run_gated_product_view_blocking("test_view", |_this, _cancel, vm_ctx| {
                    let ctx = vm_ctx.expect("ViewMemoryBlockingCtx must be captured in scope");
                    let mut row = BTreeMap::new();
                    row.insert("message".to_string(), Value::String("X".repeat(2048)));
                    ctx.charge_rows(&[row])?;
                    Ok(())
                })
                .await
        })
        .await
        .expect_err("over-budget row charge inside spawn_blocking must return ViewTooLarge");
        assert!(
            matches!(err, SearchError::ViewTooLarge(_)),
            "expected ViewTooLarge, got {err:?}"
        );

        // Generous budget succeeds and records charged bytes cleanly.
        let big_budget = Arc::new(ViewMemoryBudget::new(ViewMemoryConfig {
            global_bytes: 16 * 1024 * 1024,
            request_bytes: 16 * 1024 * 1024,
            wait: std::time::Duration::from_millis(50),
        }));
        let res = vm_scope(big_budget.ledger("test_asset_dossier_ok"), async {
            backend
                .run_gated_product_view_blocking("test_view_ok", |_this, _cancel, vm_ctx| {
                    let ctx = vm_ctx.expect("ViewMemoryBlockingCtx must be captured in scope");
                    let mut row = BTreeMap::new();
                    row.insert("host".to_string(), Value::String("wkstn-1".to_string()));
                    ctx.charge_rows(&[row])?;
                    Ok(42usize)
                })
                .await
        })
        .await
        .unwrap();
        assert_eq!(res, 42);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn v261_asset_artifacts_returns_all_eight_prevalence_kinds_and_dossier_process_fallback() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            save_prevalence_snapshot, write_segment_atomic_with_sidecar, ManifestCoordinator,
            ManifestSegmentEntry, WriterConfig,
        };
        use nano_spool::types::{
            mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceRecord, PrevalenceSnapshot,
        };

        const SHA_ASSET: &str =
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

        let dir = std::env::temp_dir().join(format!("v261_asset_8kinds_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(&dir).unwrap();

        let sysmon_stid = deterministic_source_type_id("windows_sysmon");
        let dns_stid = deterministic_source_type_id("zeek_dns");
        let waf_stid = deterministic_source_type_id("cloudflare_waf");

        let make_rec =
            |ts_ms: i64, class_uid: u32, st: &str, stid: u16, seq: u64, payload: Value| {
                let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
                OcsfRecord {
                    id: mint_uuidv8(ts_ms, class_uid, 1, seq),
                    event_time_ms: ts_ms,
                    ingest_time_ms: ts_ms + 5,
                    class_uid,
                    ocsf_version: OcsfVersion::V1_9,
                    source_type_id: stid,
                    source_type: st.to_string(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            };

        let proc_recs = vec![make_rec(
            now_ms - 120_000,
            1007,
            "windows_sysmon",
            sysmon_stid,
            1,
            json!({
                "class_uid": 1007,
                "time": now_ms - 120_000,
                "device": { "hostname": "wks-v261-01" },
                "process": {
                    "name": "powershell.exe",
                    "cmd_line": "powershell.exe -enc AAAA",
                    "file": {
                        "hashes": { "sha256": SHA_ASSET }
                    },
                    "parent_process": { "name": "winword.exe" }
                }
            }),
        )];
        let (pm, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_asset_proc.seg"),
            proc_recs,
            WriterConfig {
                segment_id: "seg-asset-proc".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &pm,
                    "l0_asset_proc.seg".to_string(),
                    nano_spool::storage::TIER_L0,
                ),
                None,
            )
            .unwrap();

        let net_recs = vec![make_rec(
            now_ms - 90_000,
            4003,
            "zeek_dns",
            dns_stid,
            2,
            json!({
                "class_uid": 4003,
                "time": now_ms - 90_000,
                "device": { "hostname": "wks-v261-01" },
                "src_endpoint": { "ip": "198.51.100.31" },
                "dst_endpoint": {
                    "hostname": "sub.c2-asset.io",
                    "ip": "203.0.113.32"
                }
            }),
        )];
        let (nm, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_asset_net.seg"),
            net_recs,
            WriterConfig {
                segment_id: "seg-asset-net".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &nm,
                    "l0_asset_net.seg".to_string(),
                    nano_spool::storage::TIER_L0,
                ),
                None,
            )
            .unwrap();

        let web_recs = vec![make_rec(
            now_ms - 60_000,
            4002,
            "cloudflare_waf",
            waf_stid,
            3,
            json!({
                "class_uid": 4002,
                "time": now_ms - 60_000,
                "device": { "hostname": "wks-v261-01" },
                "src_endpoint": { "ip": "10.0.0.10" },
                "http_request": {
                    "http_method": "GET",
                    "url": { "hostname": "app.c2-asset.io" },
                    "x_forwarded_for": "192.0.2.33, 10.0.0.10"
                }
            }),
        )];
        let (wm, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_asset_web.seg"),
            web_recs,
            WriterConfig {
                segment_id: "seg-asset-web".to_string(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &wm,
                    "l0_asset_web.seg".to_string(),
                    nano_spool::storage::TIER_L0,
                ),
                None,
            )
            .unwrap();

        let mut tenant_entries = HashMap::new();
        let rec = |hosts: u32| PrevalenceRecord {
            host_count: hosts,
            is_exact: true,
            first_seen_ms: now_ms - 120_000,
            last_seen_ms: now_ms - 60_000,
            event_count: 2,
        };
        for (kind, val, hosts) in [
            (PrevalenceEntityKind::FileHash, SHA_ASSET, 1),
            (PrevalenceEntityKind::Domain, "sub.c2-asset.io", 2),
            (PrevalenceEntityKind::RegisteredDomain, "c2-asset.io", 2),
            (PrevalenceEntityKind::DestIp, "203.0.113.32", 1),
            (PrevalenceEntityKind::SrcIp, "198.51.100.31", 1),
            (PrevalenceEntityKind::WebSrcIp, "192.0.2.33", 1),
            (PrevalenceEntityKind::ProcessName, "powershell.exe", 4),
            (
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->powershell.exe",
                1,
            ),
        ] {
            tenant_entries.insert(
                ("default".to_string(), kind, val.to_string()),
                rec(hosts),
            );
        }
        let prev_snap = PrevalenceSnapshot {
            snapshot_sha256: "v261-asset-sha".to_string(),
            revision: "rev-asset".to_string(),
            built_at_ms: now_ms,
            window_days: 30,
            entries: HashMap::new(),
            tenant_entries,
            ..Default::default()
        };
        let prev_path = save_prevalence_snapshot(&dir, &prev_snap).unwrap();
        coord
            .commit_prevalence_file(
                prev_path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(now - Duration::hours(1), now + Duration::minutes(1));
        let resp = backend
            .asset_artifacts_for_tenant(
                "device.hostname",
                "wks-v261-01",
                &[],
                &tr,
                100,
                3,
                &ScopeSet::unrestricted(),
                None,
            )
            .await
            .unwrap();

        assert!(resp.hash_prevalence.iter().any(|p| p.artifact == SHA_ASSET && p.host_count == 1));
        assert!(resp.domain_prevalence.iter().any(|p| p.artifact == "sub.c2-asset.io" && p.host_count == 2));
        assert!(resp.registered_domain_prevalence.iter().any(|p| p.artifact == "c2-asset.io" && p.host_count == 2));
        assert!(resp.ip_prevalence.iter().any(|p| p.artifact == "203.0.113.32" && p.host_count == 1));
        assert!(resp.src_ip_prevalence.iter().any(|p| p.artifact == "198.51.100.31" && p.host_count == 1));
        assert!(resp.web_src_ip_prevalence.iter().any(|p| p.artifact == "192.0.2.33" && p.host_count == 1));
        assert!(resp.process_prevalence.iter().any(|p| p.artifact == "powershell.exe" && p.host_count == 4));
        assert!(resp
            .parent_child_prevalence
            .iter()
            .any(|p| p.artifact == "winword.exe->powershell.exe" && p.host_count == 1 && p.is_rare));
        assert!(!resp.hashes.is_empty());
        assert!(!resp.domains.is_empty());
        assert!(!resp.ips.is_empty());
        assert!(!resp.registered_domains.is_empty());
        assert!(!resp.src_ips.is_empty());
        assert!(!resp.web_src_ips.is_empty());
        assert!(!resp.processes.is_empty());
        assert!(!resp.parent_child_processes.is_empty());

        // Verify `build_asset_dossier_from_rows` falls back to ParentChildProcess when `phash` is absent!
        let mut row = BTreeMap::new();
        row.insert("event_time_ms".to_string(), json!(now_ms - 30_000));
        row.insert("class_uid".to_string(), json!(1007));
        row.insert("process.name".to_string(), json!("powershell.exe"));
        row.insert("process.parent_process.name".to_string(), json!("winword.exe"));
        let dossier = build_asset_dossier_from_rows(
            &[row],
            &tr,
            &["wks-v261-01".to_string()],
            100.0,
            Some(&prev_snap),
            "default",
        );
        assert_eq!(dossier.processes.rare, 1);
        assert_eq!(dossier.processes.rare_list.len(), 1);
        assert_eq!(dossier.processes.rare_list[0].name, "powershell.exe");
        assert!((dossier.processes.rare_list[0].prev - 1.0).abs() < 0.01);

        // P0 #3 (Mythos f041): restricted-scope callers MUST NOT receive global fleet `host_count`
        // from `snap.prevalence` in either `asset_artifacts_for_tenant` or `asset_dossier_for_tenant`!
        let denied_scope =
            ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let no_signals_scope = ScopeSet::unrestricted().with_signals_denied(true);
        for restricted in [&denied_scope, &no_signals_scope] {
            let restricted_artifacts = backend
                .asset_artifacts_for_tenant(
                    "device.hostname",
                    "wks-v261-01",
                    &[],
                    &tr,
                    100,
                    3,
                    restricted,
                    None,
                )
                .await
                .unwrap();
            // Unrestricted received fleet host_count=4 for `powershell.exe` and host_count=2 for
            // `sub.c2-asset.io` / `c2-asset.io` from `snap.prevalence`. Restricted callers must
            // only see the asset's own count (host_count == 1), never global fleet counts!
            let ps_prev = restricted_artifacts
                .process_prevalence
                .iter()
                .find(|p| p.artifact == "powershell.exe")
                .expect("powershell.exe observed on authorized asset");
            assert_eq!(
                ps_prev.host_count, 1,
                "restricted scope must not leak global fleet host_count=4 from snap.prevalence"
            );
            let dom_prev = restricted_artifacts
                .domain_prevalence
                .iter()
                .find(|p| p.artifact == "sub.c2-asset.io")
                .expect("domain observed on authorized asset");
            assert_eq!(
                dom_prev.host_count, 1,
                "restricted scope must not leak global fleet host_count=2 from snap.prevalence"
            );

            // `asset_dossier_for_tenant` must also withhold `snap.prevalence` from restricted scopes
            // (so `processes.rare` is 0 because no global prevalence percentages are computed).
            let restricted_dossier = backend
                .asset_dossier_for_tenant(
                    "device.hostname",
                    "wks-v261-01",
                    &[],
                    &tr,
                    restricted,
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                restricted_dossier.processes.rare, 0,
                "restricted scope asset dossier must not read global snap.prevalence"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
