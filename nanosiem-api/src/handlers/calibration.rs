// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-stratum shadow quantile calibration REST API (`NAN-6167`, `v2.7.4`).
//!
//! Exposes tenant-scoped, RBAC-enforced shadow calibration readiness and
//! promotion guidance for `live` bake-in detection rules and custom/shadow
//! continuous baselines:
//! 1. `GET /api/baselines/{id}/calibration` (`prevalence:view`, nano/spool)
//! 2. `GET /api/rules/{id}/calibration`     (`detections:view`)
//! 3. `GET /api/calibration/summary`        (`detections:view` or `prevalence:view`)

use std::collections::{BTreeSet, HashMap, HashSet};

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};
use uuid::Uuid;

use nanosiem_core::auth::{
    deny_bind_values, permissions, rule_tenant_scope_from_tags, INVALID_TENANT_SENTINEL,
};
use nanosiem_behavior::{
    calibration_measurement_for_mode, calibration_unit_for_mode, is_source_denied_or_unresolved,
    BaselineDefinitionMode, BaselineDefinitionOrigin, BaselineDefinitionRecord,
    BaselineDefinitionRepository, BaselineMeasurementRecord, CadenceBand, CalibrationConfig,
    CalibrationQuantiles, CalibrationReadiness, CalibrationTargetKind, CalibrationUnit, EntityTier,
    StratumCalibrator, StratumFallbackLevel, StratumKey, WILDCARD_STRATUM,
};
use nanosiem_rules::detection::match_scope::{
    DetectionMatchRepository, DispositionStats, MatchScope,
};
use nanosiem_core::models::detection_rule::RuleMode;
use nanosiem_core::nanostore_control_plane::{is_undefined_column_error, is_undefined_table_error};
use nanosiem_core::typeid::TypeIdParam;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::baselines::{
    caller_tenant, ensure_deviations_supported, episode_visible_to_scope, BaselinesApiError,
};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Shared canonical per-baseline episode sample cap used IDENTICALLY by BOTH
/// `GET /api/baselines/{id}/calibration` (detail) and `GET /api/calibration/summary`
/// so summary and detail always evaluate the exact same population (`Fable P1-19`).
const CALIBRATION_BASELINE_EPISODE_SAMPLE_CAP: i64 = 256;

/// Shared canonical per-rule match sample cap used IDENTICALLY by BOTH
/// `GET /api/rules/{id}/calibration` (detail) and `GET /api/calibration/summary`
/// so summary and detail can never disagree on promotion readiness (`Fable P1-19`).
const CALIBRATION_RULE_MATCH_SAMPLE_CAP: i64 = 512;

/// Maximum per-stratum breakdown entries returned per detail response.
const MAX_RETURNED_STRATA: usize = 16;

fn state_supports_deviations(state: &AppState) -> bool {
    state.nano_ocsf.is_some() || state.event_search_service().supports_deviations_dataset()
}

fn effective_match_scope(auth: &AuthContext) -> MatchScope {
    MatchScope::from_denied(&auth.effective_source_deny_set())
}

// =============================================================================
// Request Query & Response Wire DTOs
// =============================================================================

/// Optional stratum selector query parameters for per-target calibration detail.
#[derive(Debug, Deserialize, Default, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CalibrationStratumQuery {
    /// Optional OCSF log source filter (defaults to `*` wildcard; accepts legacy alias `source_type`).
    #[serde(alias = "source_type")]
    pub log_source: Option<String>,
    /// Optional OCSF `class_uid` filter (defaults to `0` wildcard).
    pub class_uid: Option<u32>,
    /// Optional cadence band (`low`, `medium`, `high`, `burst`, `all`).
    pub cadence_band: Option<CadenceBand>,
    /// Optional entity tier (`tier0`, `tier1`, `standard`, `service`, `all`).
    pub entity_tier: Option<EntityTier>,
    /// Rolling lookback window in days (default 30, valid range 1..=90).
    pub window_days: Option<i64>,
    /// Optional candidate threshold for evaluating untrimmed empirical exceedance.
    pub current_threshold: Option<f64>,
}

/// Optional query parameters for `GET /api/calibration/summary`.
#[derive(Debug, Deserialize, Default, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CalibrationSummaryQuery {
    /// Rolling lookback window in days (default 30, valid range 1..=90).
    pub window_days: Option<i64>,
    /// Maximum items per target category (default 50, valid range 1..=100).
    pub limit: Option<usize>,
}

/// Calibration readiness detail for a custom, channel, or built-in baseline definition.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineCalibrationResponse {
    pub baseline_id: String,
    pub slug: String,
    pub name: String,
    pub origin: BaselineDefinitionOrigin,
    pub mode: BaselineDefinitionMode,
    /// Canonical measurement unit aligned with `mode` (`surprise_bits`, `distinct_objects`,
    /// `events_per_window`, or `volume_units`).
    pub measurement_unit: String,
    pub shadow: bool,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_threshold: Option<f64>,
    pub window_days: i64,
    pub readiness: CalibrationReadiness,
    pub strata: Vec<CalibrationReadiness>,
}

/// Calibration readiness and promotion guidance for a detection rule.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct RuleCalibrationResponse {
    pub rule_id: String,
    pub rule_name: String,
    pub rule_mode: String,
    pub severity: String,
    /// Rule-wide bake-in match count. Omitted for source-restricted callers so
    /// denied-source activity cannot be inferred from a global counter.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_match_count: Option<i64>,
    /// Exact count of matches inside `windowDays` visible under the caller's source scope.
    pub scoped_window_match_count: i64,
    pub window_days: i64,
    pub disposition_total: i64,
    pub disposition_true_positive: i64,
    pub disposition_false_positive: i64,
    pub disposition_benign: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition_fp_rate: Option<f64>,
    /// True when analyst disposition statistics could not be queried (promotion fails closed).
    pub disposition_unavailable: bool,
    /// One of `ready`, `calibrating`, `tune_threshold`, `unavailable`, `not_live`.
    pub promotion_guidance: String,
    pub readiness: CalibrationReadiness,
    pub strata: Vec<CalibrationReadiness>,
}

/// Compact calibration summary entry for either a `live` rule or a custom baseline.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationSummaryItem {
    pub target_kind: CalibrationTargetKind,
    pub target_id: String,
    pub name: String,
    pub mode_or_origin: String,
    pub ready_for_promotion: bool,
    pub promotion_guidance: String,
    pub sample_count: u64,
    pub effective_sample_weight: f64,
    pub min_samples_required: u64,
    pub fallback_level: StratumFallbackLevel,
    pub recommended_threshold: f64,
    /// Unlabeled conservative exceedance projection (`max(empiricalExceedanceRate, heldOutExceedanceRate)`);
    /// distinct from analyst-labeled `dispositionFpRate`.
    pub projected_fp_rate: f64,
    /// Full-window untrimmed unlabeled empirical threshold exceedance rate.
    pub empirical_exceedance_rate: f64,
    /// Independent chronological held-out validation exceedance on the most recent 30%
    /// of observations, when timestamp range and sample weight permit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_out_exceedance_rate: Option<f64>,
    /// Analyst-labeled false-positive/benign disposition rate (strictly separate from unlabeled exceedance).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition_fp_rate: Option<f64>,
    pub disposition_unavailable: bool,
    pub warning_notes: Vec<String>,
}

/// Tenant-scoped overview of calibrating `live` rules and custom/shadow baselines.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CalibrationSummaryResponse {
    pub tenant_id: String,
    pub window_days: i64,
    pub total_calibrating_rules: usize,
    pub ready_rules: usize,
    pub total_calibrating_baselines: usize,
    pub ready_baselines: usize,
    pub live_rules: Vec<CalibrationSummaryItem>,
    pub custom_baselines: Vec<CalibrationSummaryItem>,
}

// =============================================================================
// Query Validation, Canonical Rule Tenant Ownership & Demo Isolation (P0-1 / #4)
// =============================================================================

fn validate_window_days(raw: Option<i64>) -> Result<i64, String> {
    match raw {
        None => Ok(30),
        Some(d) if (1..=90).contains(&d) => Ok(d),
        Some(d) => Err(format!("window_days must be between 1 and 90 (got {d})")),
    }
}

fn validate_summary_limit(raw: Option<usize>) -> Result<usize, String> {
    match raw {
        None => Ok(50),
        Some(n) if (1..=100).contains(&n) => Ok(n),
        Some(n) => Err(format!("limit must be between 1 and 100 (got {n})")),
    }
}

fn validate_optional_threshold(raw: Option<f64>) -> Result<Option<f64>, String> {
    match raw {
        None => Ok(None),
        Some(v) if v.is_finite() => Ok(Some(v)),
        Some(_) => Err("current_threshold must be a finite number".to_string()),
    }
}

/// Canonical fail-closed tenant authorization for detection-rule calibration reads
/// (detail, summary, match hydration, and disposition queries).
///
/// Returns the rule's authoritative calibration tenant identifier when authorized:
/// - Malformed/conflicting caller tenant (`INVALID_TENANT_SENTINEL`) -> `403 Forbidden`.
/// - Malformed/conflicting rule tenant tags (`INVALID_TENANT_SENTINEL`) -> `404 NotFound` (fail closed).
/// - Tenant-scoped caller (`Some(caller_tid)`): allowed ONLY when rule is pinned to
///   `Some(caller_tid)`. Rejects foreign-pinned AND unpinned rules with `404 NotFound`.
///   The operator of a single-customer enclave also owns its unpinned rules.
/// - Unscoped caller WITHOUT `settings:system`: allowed ONLY on unpinned rules (`None`).
///   Rejects any tenant-pinned rule with `404 NotFound`.
/// - Unscoped `settings:system` admin: allowed on valid pinned (`Some(tid)`, returning `tid`)
///   or unpinned (`None`, returning deployment default tenant).
fn authorize_rule_for_calibration(
    auth: &AuthContext,
    rule_tags: &[String],
) -> Result<String, ApiError> {
    let caller_explicit = auth.explicit_tenant_id();
    if caller_explicit.as_deref() == Some(INVALID_TENANT_SENTINEL) {
        return Err(ApiError::Forbidden(
            "Invalid or conflicting tenant scope claim in authentication token".to_string(),
        ));
    }
    let rule_scope = rule_tenant_scope_from_tags(rule_tags);
    if rule_scope.as_deref() == Some(INVALID_TENANT_SENTINEL) {
        return Err(ApiError::NotFound("Detection rule not found".to_string()));
    }

    match caller_explicit {
        Some(caller_tid) => {
            if auth.rule_read_scope().allows(rule_tags) {
                Ok(caller_tid)
            } else {
                Err(ApiError::NotFound("Detection rule not found".to_string()))
            }
        }
        None => {
            let is_platform_admin = auth.has_permission(permissions::SETTINGS_SYSTEM);
            match rule_scope {
                Some(rule_tid) if is_platform_admin => Ok(rule_tid),
                Some(_) => Err(ApiError::NotFound("Detection rule not found".to_string())),
                None => Ok(caller_tenant(auth)),
            }
        }
    }
}

/// Fail-closed demo isolation check for detection rules (#4).
fn verify_demo_rule_visibility(
    is_demo_analyst: bool,
    rule_id: Uuid,
    demo_lookup: Result<HashSet<Uuid>, String>,
) -> Result<(), ApiError> {
    if !is_demo_analyst {
        return Ok(());
    }
    let exclude = demo_lookup.map_err(|e| {
        tracing::error!(error = %e, rule_id = %rule_id, "demo ownership lookup failed; denying rule calibration access");
        ApiError::InternalError("Failed to verify demo resource ownership".to_string())
    })?;
    if exclude.contains(&rule_id) {
        return Err(ApiError::NotFound("Detection rule not found".to_string()));
    }
    Ok(())
}

// =============================================================================
// Shared Disposition & Promotion Decision Logic (#19)
// =============================================================================

#[derive(Debug, Clone)]
enum DispositionEvidence {
    Available(DispositionStats),
    Unavailable(String),
}

impl DispositionEvidence {
    fn fp_rate(&self) -> Option<f64> {
        let Self::Available(stats) = self else {
            return None;
        };
        let reviewed = stats
            .true_positive
            .saturating_add(stats.false_positive)
            .saturating_add(stats.benign);
        (reviewed > 0).then(|| {
            let fp = stats.false_positive.saturating_add(stats.benign);
            ((fp as f64) / (reviewed as f64)).clamp(0.0, 1.0)
        })
    }

    fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable(_))
    }

    fn stats_or_zero(&self) -> DispositionStats {
        match self {
            Self::Available(s) => *s,
            Self::Unavailable(_) => DispositionStats::default(),
        }
    }
}

/// Single authoritative promotion decision function shared identically by
/// `GET /api/rules/{id}/calibration` (detail) and `GET /api/calibration/summary`.
///
/// Mutates `readiness.ready_for_promotion` and `readiness.warning_notes` consistently
/// for analyst disposition FP rates and unavailable disposition lookups.
fn apply_rule_promotion_decision(
    rule_mode: RuleMode,
    readiness: &mut CalibrationReadiness,
    disp: &DispositionEvidence,
    max_fp_rate: f64,
) -> String {
    if rule_mode != RuleMode::Live {
        readiness.ready_for_promotion = false;
        return "not_live".to_string();
    }
    match disp {
        DispositionEvidence::Unavailable(reason) => {
            readiness.ready_for_promotion = false;
            readiness.warning_notes.push(format!(
                "Analyst disposition statistics unavailable ({reason}); promotion blocked until verified."
            ));
            return "unavailable".to_string();
        }
        DispositionEvidence::Available(_) => {
            if let Some(fp_rate) = disp.fp_rate() {
                if fp_rate > max_fp_rate {
                    readiness.ready_for_promotion = false;
                    readiness.warning_notes.push(format!(
                        "Analyst disposition false-positive/benign rate ({:.1}%) exceeds promotion ceiling ({:.1}%).",
                        fp_rate * 100.0,
                        max_fp_rate * 100.0
                    ));
                    return "tune_threshold".to_string();
                }
            }
        }
    }
    if readiness.ready_for_promotion {
        "ready".to_string()
    } else if readiness.sample_count >= readiness.min_samples_required
        && readiness.projected_fp_rate > max_fp_rate
    {
        "tune_threshold".to_string()
    } else {
        "calibrating".to_string()
    }
}

fn determine_baseline_promotion_guidance(
    readiness: &CalibrationReadiness,
    max_fp_rate: f64,
) -> String {
    if readiness.ready_for_promotion {
        "ready".to_string()
    } else if readiness.sample_count >= readiness.min_samples_required
        && readiness.projected_fp_rate > max_fp_rate
    {
        "tune_threshold".to_string()
    } else {
        "calibrating".to_string()
    }
}

// =============================================================================
// Internal Hydration & Tenant-Scoped Calibrator Merging
// =============================================================================

fn default_threshold_for_definition(def: &BaselineDefinitionRecord) -> Option<f64> {
    let spec = def.spec.as_ref()?;
    match def.mode {
        BaselineDefinitionMode::Categorical => Some(spec.thresholds.surprise_floor_bits),
        BaselineDefinitionMode::Cardinality => Some(f64::from(spec.thresholds.fanout_threshold)),
        BaselineDefinitionMode::RateBurst | BaselineDefinitionMode::Volume => {
            Some(spec.thresholds.burst_floor)
        }
        // Ratio baselines score observed ratios against an adaptive baseline multiplier rather
        // than a single static observed-ratio floor; let calibration derive the empirical quantile
        // threshold directly in `ratio` units unless the caller supplies an explicit override.
        BaselineDefinitionMode::Ratio => None,
    }
}

/// Build the fail-closed SQL deny array for `baseline_episodes.origin_source_types`
/// matching `baselines::episode_visible_to_scope` (rejects empty, `"unknown"`,
/// `UNRESOLVED_SOURCE_SENTINEL`, and caller-denied sources).
fn episode_denied_sql_values(denied_sources: &BTreeSet<String>) -> Vec<String> {
    if denied_sources.is_empty() {
        return Vec::new();
    }
    let mut vals = deny_bind_values(denied_sources);
    if !vals.iter().any(|v| v.is_empty()) {
        vals.push(String::new());
    }
    if !vals.iter().any(|v| v == "unknown") {
        vals.push("unknown".to_string());
    }
    vals
}

async fn resolve_baseline_definition(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    id_or_slug: &str,
) -> Result<Option<BaselineDefinitionRecord>, BaselinesApiError> {
    let repo = BaselineDefinitionRepository::new(pool.clone());
    let _ = repo.ensure_builtins_seeded(tenant_id).await;
    let list = repo
        .list_for_tenant(tenant_id, &Default::default())
        .await
        .map_err(|e| {
            tracing::error!(error = %e, tenant = %tenant_id, "failed listing baseline definitions for calibration");
            BaselinesApiError::internal_error("Failed to look up baseline definition")
        })?;

    let needle = id_or_slug.trim();
    let parsed_uuid = Uuid::parse_str(needle).ok();
    let needle_lower = needle.to_ascii_lowercase();
    let stripped_custom = needle_lower.strip_prefix("custom.");

    Ok(list.items.into_iter().find(|item| {
        parsed_uuid.is_some_and(|u| item.id == u)
            || item.slug.eq_ignore_ascii_case(needle)
            || stripped_custom.is_some_and(|s| item.slug.eq_ignore_ascii_case(s))
    }))
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct EpisodeCalibrationRow {
    matched_slug: String,
    measurements_json: serde_json::Value,
    asset_tier: Option<String>,
    origin_source_types: Vec<String>,
    total_rel_episodes: i64,
}

/// Pure shared episode-row ingestion helper used IDENTICALLY by single-baseline
/// detail (`hydrate_baseline_observations`) and summary batch (`hydrate_baselines_batch`).
///
/// Enforces:
/// - `Fable P1-5`: canonical `episode_visible_to_scope` + fail-closed measurement source check.
/// - `Fable P1-14`: unit-consistent [`CalibrationUnit::from_baseline_mode`] on every `StratumKey`.
/// - `Fable P1-20`: true occurrence-rate cadence from independent uncapped scoped episode count
///   divided by `window_days * 24` hours (NEVER `m.observed.max(1.0)`!).
/// - `Fable P1-27`: records ONLY measurements belonging to each row's `matched_slug` so
///   multi-relation episodes NEVER duplicate evidence across targets!
fn ingest_baseline_episode_rows(
    cal: &mut StratumCalibrator,
    tenant_id: &str,
    rows: Vec<EpisodeCalibrationRow>,
    slug_modes: &HashMap<String, (String, BaselineDefinitionMode)>,
    window_days: i64,
    now_ms: i64,
    denied_sources: &BTreeSet<String>,
) {
    let window_hours = ((window_days * 24).max(1)) as f64;
    for row in rows {
        if !episode_visible_to_scope(&row.origin_source_types, denied_sources) {
            continue;
        }
        let matched_lower = row.matched_slug.trim().to_ascii_lowercase();
        let Some((canonical_slug, mode)) = slug_modes.get(&matched_lower) else {
            continue;
        };
        let expected_custom = format!("custom.{matched_lower}");
        let tier = row
            .asset_tier
            .as_deref()
            .and_then(EntityTier::parse)
            .unwrap_or(EntityTier::Standard);
        let cadence =
            CadenceBand::from_hourly_rate((row.total_rel_episodes.max(1) as f64) / window_hours);
        let unit = CalibrationUnit::from_baseline_mode(*mode);
        let measurements: Vec<BaselineMeasurementRecord> =
            serde_json::from_value(row.measurements_json).unwrap_or_default();
        for m in measurements {
            let rel_lower = m.relation.trim().to_ascii_lowercase();
            // P1-27: ONLY record measurements matching THIS row's `matched_slug`!
            if rel_lower != matched_lower && rel_lower != expected_custom {
                continue;
            }
            if is_source_denied_or_unresolved(&m.origin_source_type, denied_sources) {
                continue;
            }
            let Some(score) = calibration_measurement_for_mode(*mode, m.surprise_bits, m.observed)
            else {
                continue;
            };
            let key = StratumKey::new_with_unit(
                tenant_id,
                CalibrationTargetKind::CustomBaseline,
                unit,
                canonical_slug,
                &m.origin_source_type,
                0,
                cadence,
                tier,
            );
            // P1-15: Enforce future-skew guard against reference `now_ms`.
            cal.record_observation_at(&key, score, m.event_time.timestamp_millis(), now_ms);
        }
    }
}

/// P1-19: Isolate each baseline target into its own fresh [`StratumCalibrator`]
/// during batch summary hydration so target B can NEVER evict target A's strata
/// or populate `TenantGlobal` fallback differently from single-target detail!
fn ingest_baseline_episode_rows_isolated(
    tenant_id: &str,
    rows: Vec<EpisodeCalibrationRow>,
    slug_modes: &HashMap<String, (String, BaselineDefinitionMode)>,
    window_days: i64,
    now_ms: i64,
    denied_sources: &BTreeSet<String>,
) -> HashMap<String, StratumCalibrator> {
    let mut grouped: HashMap<String, Vec<EpisodeCalibrationRow>> = HashMap::new();
    for row in rows {
        let matched_lower = row.matched_slug.trim().to_ascii_lowercase();
        grouped.entry(matched_lower).or_default().push(row);
    }
    let mut out = HashMap::with_capacity(grouped.len());
    for (slug_lower, slug_rows) in grouped {
        let mut cal = StratumCalibrator::default();
        ingest_baseline_episode_rows(
            &mut cal,
            tenant_id,
            slug_rows,
            slug_modes,
            window_days,
            now_ms,
            denied_sources,
        );
        out.insert(slug_lower, cal);
    }
    out
}

/// Hydrate historical observations for a baseline slug from `baseline_episodes`
/// for this tenant, strictly applying canonical episode visibility (#5),
/// Build the canonical ranked PostgreSQL calibration query shared by BOTH baseline
/// detail (`get_baseline_calibration`) and summary (`get_calibration_summary`)
/// (`Fable P2-36`), parameterized over `asset_tier_expr` (`be.asset_tier` vs `NULL::text`
/// for N-1 schema compatibility).
fn build_baseline_episode_calibration_sql(asset_tier_expr: &str, restricted: bool) -> String {
    let vis_sql = if restricted {
        "AND cardinality(be.origin_source_types) > 0 AND NOT (be.origin_source_types && $5::text[])"
    } else {
        "AND ($5::text[] = '{}' OR NOT (be.origin_source_types && $5::text[]))"
    };
    format!(
        "WITH targets(slug, custom_rel) AS (SELECT * FROM UNNEST($3::text[], $4::text[])), \
              ranked AS ( \
                  SELECT t.slug AS matched_slug, \
                         be.last_seen, be.id, \
                         be.measurements_json, {asset_tier_expr} AS asset_tier, \
                         COALESCE(be.origin_source_types, ARRAY[]::text[]) AS origin_source_types, \
                         COUNT(*) OVER (PARTITION BY t.slug)::bigint AS total_rel_episodes, \
                         ROW_NUMBER() OVER (PARTITION BY t.slug ORDER BY be.last_seen DESC, be.id DESC) AS rn \
                    FROM targets t \
                    JOIN baseline_episodes be \
                      ON be.tenant_id = $1 \
                     AND be.last_seen >= $2 \
                     AND be.last_seen <= $7 \
                     AND (be.relations && ARRAY[t.slug, t.custom_rel]) \
                     {vis_sql} \
              ) \
         SELECT matched_slug, measurements_json, asset_tier, origin_source_types, total_rel_episodes \
           FROM ranked \
          WHERE rn <= $6 \
          ORDER BY matched_slug ASC, last_seen DESC, id DESC"
    )
}

/// Shared authoritative PostgreSQL query helper for BOTH baseline detail and summary
/// calibration endpoints (`Fable P2-36`), including identical `asset_tier` missing-column
/// compatibility fallback and error handling.
#[allow(clippy::too_many_arguments)]
async fn fetch_baseline_episode_calibration_rows(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    plain_slugs: &[String],
    custom_rels: &[String],
    cutoff: chrono::DateTime<Utc>,
    window_end: chrono::DateTime<Utc>,
    denied_sources: &BTreeSet<String>,
) -> Vec<EpisodeCalibrationRow> {
    if plain_slugs.is_empty() {
        return Vec::new();
    }
    let denied_sql = episode_denied_sql_values(denied_sources);
    let restricted = !denied_sources.is_empty();
    let primary_sql = build_baseline_episode_calibration_sql("be.asset_tier", restricted);
    let rows_res =
        sqlx::query_as::<_, EpisodeCalibrationRow>(sqlx::AssertSqlSafe(primary_sql.as_str()))
            .bind(tenant_id)
            .bind(cutoff)
            .bind(plain_slugs)
            .bind(custom_rels)
            .bind(&denied_sql)
            .bind(CALIBRATION_BASELINE_EPISODE_SAMPLE_CAP)
            .bind(window_end)
            .fetch_all(pool)
            .await;

    match rows_res {
        Ok(r) => r,
        Err(err) if is_undefined_column_error(&err) => {
            // N-1 schema compatibility fallback when `asset_tier` column has not landed yet;
            // shared identically by BOTH detail and summary (`Fable P2-36`)!
            let legacy_sql = build_baseline_episode_calibration_sql("NULL::text", restricted);
            match sqlx::query_as::<_, EpisodeCalibrationRow>(sqlx::AssertSqlSafe(
                legacy_sql.as_str(),
            ))
            .bind(tenant_id)
            .bind(cutoff)
            .bind(plain_slugs)
            .bind(custom_rels)
            .bind(&denied_sql)
            .bind(CALIBRATION_BASELINE_EPISODE_SAMPLE_CAP)
            .bind(window_end)
            .fetch_all(pool)
            .await
            {
                Ok(r) => r,
                Err(fallback_err) => {
                    tracing::debug!(
                        error = %fallback_err,
                        tenant = %tenant_id,
                        "skipping baseline calibration hydration after legacy asset_tier fallback"
                    );
                    Vec::new()
                }
            }
        }
        Err(err) if is_undefined_table_error(&err) => Vec::new(),
        Err(err) => {
            tracing::debug!(
                error = %err,
                tenant = %tenant_id,
                "skipping baseline calibration episode hydration"
            );
            Vec::new()
        }
    }
}

/// Authoritatively hydrate a single baseline's observations from canonical PostgreSQL
/// `baseline_episodes` using the shared query & N-1 schema fallback helper (`Fable P2-36`),
/// enforcing canonical episode visibility (#5), mode-consistent measurement units (#14),
/// shared sample cap + deterministic `id DESC` tie-breaker (#19), and true uncapped scoped
/// occurrence-rate cadence (#20).
#[allow(clippy::too_many_arguments)]
async fn hydrate_baseline_observations(
    pool: &sqlx::PgPool,
    cal: &mut StratumCalibrator,
    tenant_id: &str,
    slug: &str,
    mode: BaselineDefinitionMode,
    window_days: i64,
    window_end: chrono::DateTime<Utc>,
    denied_sources: &BTreeSet<String>,
) {
    let cutoff = window_end - Duration::days(window_days);
    let now_ms = window_end.timestamp_millis();
    let slug_lower = slug.trim().to_ascii_lowercase();
    let plain_slugs = [slug_lower.clone()];
    let custom_rels = [format!("custom.{slug_lower}")];
    let rows = fetch_baseline_episode_calibration_rows(
        pool,
        tenant_id,
        &plain_slugs,
        &custom_rels,
        cutoff,
        window_end,
        denied_sources,
    )
    .await;

    let mut slug_modes = HashMap::with_capacity(1);
    slug_modes.insert(slug_lower, (slug.to_string(), mode));
    ingest_baseline_episode_rows(
        cal,
        tenant_id,
        rows,
        &slug_modes,
        window_days,
        now_ms,
        denied_sources,
    );
}

#[derive(sqlx::FromRow)]
struct RuleMatchCalibrationRow {
    detected_at: chrono::DateTime<Utc>,
    event_count: i32,
    source_types: Vec<String>,
    first_class_uid: Option<i64>,
}

/// Hydrate shadow match distribution for a detection rule from `detection_matches`
/// under the caller's exact `MatchScope`, computing true hourly cadence from an
/// independent uncapped scoped `COUNT(*)` (#6, #20).
///
/// Returns the exact scoped match count inside `window_days`.
async fn hydrate_rule_match_observations(
    pool: &sqlx::PgPool,
    cal: &mut StratumCalibrator,
    tenant_id: &str,
    rule_id: Uuid,
    window_days: i64,
    window_end: chrono::DateTime<Utc>,
    scope: &MatchScope,
) -> i64 {
    let cutoff = window_end - Duration::days(window_days);
    let now_ms = window_end.timestamp_millis();
    let scope_pred_count = if scope.is_unrestricted() {
        String::new()
    } else {
        MatchScope::sql_predicate("source_types", 4)
    };
    let count_sql = format!(
        "SELECT COUNT(*)::bigint \
           FROM detection_matches \
          WHERE rule_id = $1 \
            AND detected_at >= $2 \
            AND detected_at <= $3 \
            {scope_pred_count}"
    );
    let mut cq = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()))
        .bind(rule_id)
        .bind(cutoff)
        .bind(window_end);
    if !scope.is_unrestricted() {
        cq = cq.bind(scope.deny_bind_values());
    }
    let scoped_total = match cq.fetch_one(pool).await {
        Ok(c) => c.max(0),
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => return 0,
        Err(err) => {
            tracing::debug!(error = %err, rule_id = %rule_id, "failed scoped rule match count for calibration");
            0
        }
    };

    let scope_pred = if scope.is_unrestricted() {
        String::new()
    } else {
        MatchScope::sql_predicate("source_types", 5)
    };
    let sql = format!(
        "SELECT detected_at, event_count, COALESCE(source_types, ARRAY[]::text[]) AS source_types, \
                CASE \
                    WHEN jsonb_typeof(matched_events) = 'array' \
                     AND (matched_events->0->>'class_uid') ~ '^[0-9]+$' \
                    THEN (matched_events->0->>'class_uid')::bigint \
                    ELSE NULL \
                END AS first_class_uid \
           FROM detection_matches \
          WHERE rule_id = $1 \
            AND detected_at >= $2 \
            AND detected_at <= $3 \
            {scope_pred} \
          ORDER BY detected_at DESC, id DESC \
          LIMIT $4"
    );

    let mut q = sqlx::query_as::<_, RuleMatchCalibrationRow>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(rule_id)
        .bind(cutoff)
        .bind(window_end)
        .bind(CALIBRATION_RULE_MATCH_SAMPLE_CAP);
    if !scope.is_unrestricted() {
        q = q.bind(scope.deny_bind_values());
    }

    let rows = match q.fetch_all(pool).await {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return scoped_total;
        }
        Err(err) => {
            tracing::debug!(error = %err, rule_id = %rule_id, "skipping detection_matches calibration hydration");
            return scoped_total;
        }
    };

    let target_id = rule_id.to_string();
    let effective_count = scoped_total.max(rows.len() as i64);
    let match_rate_per_hour = (effective_count as f64) / ((window_days * 24).max(1) as f64);
    let cadence = CadenceBand::from_hourly_rate(match_rate_per_hour);
    for row in rows {
        let src = row
            .source_types
            .first()
            .map(String::as_str)
            .unwrap_or(WILDCARD_STRATUM);
        let class_uid = row
            .first_class_uid
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let key = StratumKey::new(
            tenant_id,
            CalibrationTargetKind::LiveRule,
            &target_id,
            src,
            class_uid,
            cadence,
            EntityTier::Standard,
        );
        let obs_val = f64::from(row.event_count.max(1));
        cal.record_observation_at(&key, obs_val, row.detected_at.timestamp_millis(), now_ms);
    }
    effective_count
}

#[derive(sqlx::FromRow)]
struct BatchRuleMatchCalibrationRow {
    rule_id: Uuid,
    detected_at: chrono::DateTime<Utc>,
    event_count: i32,
    source_types: Vec<String>,
    first_class_uid: Option<i64>,
    total_rule_matches: i64,
}

/// Pure isolated per-rule ingestion helper (`Fable P1-19`): builds an independent
/// [`StratumCalibrator`] per `rule_id` so summary NEVER lets rule B evict rule A's
/// strata or pollute rule A's `TenantGlobal` fallback!
fn ingest_rule_match_rows_isolated(
    rows: Vec<BatchRuleMatchCalibrationRow>,
    rule_tenants: &HashMap<Uuid, String>,
    window_days: i64,
    now_ms: i64,
) -> HashMap<Uuid, StratumCalibrator> {
    let hours = ((window_days * 24).max(1)) as f64;
    let mut cals: HashMap<Uuid, StratumCalibrator> = HashMap::new();
    for row in rows {
        let Some(rule_tenant) = rule_tenants.get(&row.rule_id) else {
            continue;
        };
        let cadence = CadenceBand::from_hourly_rate((row.total_rule_matches.max(1) as f64) / hours);
        let src = row
            .source_types
            .first()
            .map(String::as_str)
            .unwrap_or(WILDCARD_STRATUM);
        let class_uid = row
            .first_class_uid
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let key = StratumKey::new(
            rule_tenant,
            CalibrationTargetKind::LiveRule,
            &row.rule_id.to_string(),
            src,
            class_uid,
            cadence,
            EntityTier::Standard,
        );
        cals.entry(row.rule_id).or_default().record_observation_at(
            &key,
            f64::from(row.event_count.max(1)),
            row.detected_at.timestamp_millis(),
            now_ms,
        );
    }
    cals
}

/// Batch-hydrate shadow match observations for multiple authorized `live` rules
/// using per-rule bounded sampling (`ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY detected_at DESC, id DESC)`)
/// and per-rule isolated [`StratumCalibrator`]s so summary and detail ALWAYS evaluate
/// mathematically identical populations (`Fable P1-19`, `#20`).
async fn hydrate_rule_matches_batch_isolated(
    pool: &sqlx::PgPool,
    rule_tenants: &HashMap<Uuid, String>,
    rule_ids: &[Uuid],
    window_days: i64,
    window_end: chrono::DateTime<Utc>,
    scope: &MatchScope,
) -> HashMap<Uuid, StratumCalibrator> {
    if rule_ids.is_empty() {
        return HashMap::new();
    }
    let cutoff = window_end - Duration::days(window_days);
    let now_ms = window_end.timestamp_millis();
    let scope_pred = if scope.is_unrestricted() {
        String::new()
    } else {
        MatchScope::sql_predicate("source_types", 5)
    };
    let sql = format!(
        "WITH ranked AS ( \
            SELECT id, rule_id, detected_at, event_count, \
                   COALESCE(source_types, ARRAY[]::text[]) AS source_types, \
                   CASE \
                       WHEN jsonb_typeof(matched_events) = 'array' \
                        AND (matched_events->0->>'class_uid') ~ '^[0-9]+$' \
                       THEN (matched_events->0->>'class_uid')::bigint \
                       ELSE NULL \
                   END AS first_class_uid, \
                   COUNT(*) OVER (PARTITION BY rule_id)::bigint AS total_rule_matches, \
                   ROW_NUMBER() OVER (PARTITION BY rule_id ORDER BY detected_at DESC, id DESC) AS rn \
              FROM detection_matches \
             WHERE rule_id = ANY($1) \
               AND detected_at >= $2 \
               AND detected_at <= $3 \
               {scope_pred} \
        ) \
        SELECT rule_id, detected_at, event_count, source_types, first_class_uid, total_rule_matches \
          FROM ranked \
         WHERE rn <= $4 \
         ORDER BY rule_id ASC, detected_at DESC, id DESC"
    );
    let mut q = sqlx::query_as::<_, BatchRuleMatchCalibrationRow>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(rule_ids)
        .bind(cutoff)
        .bind(window_end)
        .bind(CALIBRATION_RULE_MATCH_SAMPLE_CAP);
    if !scope.is_unrestricted() {
        q = q.bind(scope.deny_bind_values());
    }
    let rows = match q.fetch_all(pool).await {
        Ok(r) => r,
        Err(err) if is_undefined_table_error(&err) || is_undefined_column_error(&err) => {
            return HashMap::new();
        }
        Err(err) => {
            tracing::debug!(error = %err, "skipping batch detection_matches calibration hydration");
            return HashMap::new();
        }
    };
    ingest_rule_match_rows_isolated(rows, rule_tenants, window_days, now_ms)
}

/// Batch-query scoped disposition stats across multiple authorized rules in ONE
/// `GROUP BY rule_id` query so summary and detail share identical promotion logic (#19).
async fn batch_disposition_stats(
    pool: &sqlx::PgPool,
    rule_ids: &[Uuid],
    start: chrono::DateTime<Utc>,
    end: chrono::DateTime<Utc>,
    scope: &MatchScope,
) -> Result<HashMap<Uuid, DispositionStats>, sqlx::Error> {
    if rule_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut sql = String::from(
        "SELECT rule_id, \
                COUNT(*)::bigint AS total, \
                COUNT(*) FILTER (WHERE disposition = 'unclassified')::bigint AS unclassified, \
                COUNT(*) FILTER (WHERE disposition = 'true_positive')::bigint AS true_positive, \
                COUNT(*) FILTER (WHERE disposition = 'false_positive')::bigint AS false_positive, \
                COUNT(*) FILTER (WHERE disposition = 'benign')::bigint AS benign \
           FROM detection_matches \
          WHERE rule_id = ANY($1) \
            AND detected_at >= $2 \
            AND detected_at <= $3",
    );
    if !scope.is_unrestricted() {
        sql.push_str(&MatchScope::sql_predicate("source_types", 4));
    }
    sql.push_str(" GROUP BY rule_id");

    let mut q = sqlx::query_as::<_, (Uuid, i64, i64, i64, i64, i64)>(sqlx::AssertSqlSafe(
        sql.as_str(),
    ))
    .bind(rule_ids)
    .bind(start)
    .bind(end);
    if !scope.is_unrestricted() {
        q = q.bind(scope.deny_bind_values());
    }

    let rows = q.fetch_all(pool).await?;
    let mut map = HashMap::with_capacity(rows.len());
    for (rid, total, unclassified, tp, fp, benign) in rows {
        map.insert(
            rid,
            DispositionStats {
                total,
                unclassified,
                true_positive: tp,
                false_positive: fp,
                benign,
            },
        );
    }
    Ok(map)
}

/// Batch-hydrate observations for multiple baseline slugs in ONE windowed SQL query
/// matching single-baseline detail 1:1 (`PARTITION BY t.slug`, deterministic `be.last_seen DESC, be.id DESC`,
/// shared sample cap `256`, independent uncapped `COUNT(*) OVER (PARTITION BY t.slug)` cadence,
/// explicit `matched_slug` filtering, and isolated per-slug [`StratumCalibrator`]s so target B
/// can NEVER evict target A's strata or alter target A's `TenantGlobal` fallback;
/// `Fable P1-5, P1-14, P1-19, P1-20, P1-27`).
async fn hydrate_baselines_batch_isolated(
    pool: &sqlx::PgPool,
    tenant_id: &str,
    slug_modes: &[(String, BaselineDefinitionMode)],
    window_days: i64,
    window_end: chrono::DateTime<Utc>,
    denied_sources: &BTreeSet<String>,
) -> HashMap<String, StratumCalibrator> {
    if slug_modes.is_empty() {
        return HashMap::new();
    }
    let cutoff = window_end - Duration::days(window_days);
    let now_ms = window_end.timestamp_millis();
    let mut plain_slugs: Vec<String> = Vec::with_capacity(slug_modes.len());
    let mut custom_rels: Vec<String> = Vec::with_capacity(slug_modes.len());
    let mut slug_lookup: HashMap<String, (String, BaselineDefinitionMode)> =
        HashMap::with_capacity(slug_modes.len());
    for (slug, mode) in slug_modes {
        let lower = slug.trim().to_ascii_lowercase();
        if slug_lookup.contains_key(&lower) {
            continue;
        }
        plain_slugs.push(lower.clone());
        custom_rels.push(format!("custom.{lower}"));
        slug_lookup.insert(lower, (slug.clone(), *mode));
    }

    let rows = fetch_baseline_episode_calibration_rows(
        pool,
        tenant_id,
        &plain_slugs,
        &custom_rels,
        cutoff,
        window_end,
        denied_sources,
    )
    .await;

    ingest_baseline_episode_rows_isolated(
        tenant_id,
        rows,
        &slug_lookup,
        window_days,
        now_ms,
        denied_sources,
    )
}

// =============================================================================
// 1. GET /api/baselines/{id}/calibration
// =============================================================================

/// Get per-stratum shadow quantile calibration readiness for a continuous baseline.
///
/// Evaluates trimmed quantiles and untrimmed empirical threshold exceedance strictly
/// within the requested rolling `window_days` window (1..=90) and caller source RBAC.
#[utoipa::path(
    get,
    path = "/api/baselines/{id}/calibration",
    tag = "calibration",
    params(
        ("id" = String, Path, description = "Baseline definition UUID or canonical slug"),
        CalibrationStratumQuery,
    ),
    responses(
        (status = 200, description = "Per-stratum calibration readiness and recommended threshold for the baseline", body = BaselineCalibrationResponse),
        (status = 400, description = "Invalid calibration query parameters", body = ErrorResponse),
        (status = 403, description = "Missing permission: prevalence:view", body = ErrorResponse),
        (status = 404, description = "Baseline definition not found for this tenant", body = ErrorResponse),
        (status = 500, description = "Internal calibration error", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_baseline_calibration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<String>,
    Query(query): Query<CalibrationStratumQuery>,
) -> Result<Json<BaselineCalibrationResponse>, BaselinesApiError> {
    ensure_permission(&auth, permissions::PREVALENCE_VIEW)
        .map_err(|_| BaselinesApiError::forbidden_error("Missing permission: prevalence:view"))?;
    ensure_deviations_supported(state_supports_deviations(&state))?;

    let window_days =
        validate_window_days(query.window_days).map_err(BaselinesApiError::bad_request_error)?;
    let supplied_threshold = validate_optional_threshold(query.current_threshold)
        .map_err(BaselinesApiError::bad_request_error)?;

    let tenant = caller_tenant(&auth);
    let viewer_scope = auth.effective_viewer_scope();
    let denied_sources = viewer_scope.artifact_deny_set();

    let Some(def) = resolve_baseline_definition(&state.pool, &tenant, &id).await? else {
        return Err(BaselinesApiError::not_found_error(format!(
            "Baseline definition not found: {id}"
        )));
    };

    let current_threshold = supplied_threshold.or_else(|| default_threshold_for_definition(&def));
    let requested_source = query
        .log_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(WILDCARD_STRATUM);
    let requested_class = query.class_uid.unwrap_or(0);
    let requested_cadence = query.cadence_band.unwrap_or(CadenceBand::All);
    let requested_tier = query.entity_tier.unwrap_or(EntityTier::All);

    let unit = CalibrationUnit::from_baseline_mode(def.mode);
    let requested_key = StratumKey::new_with_unit(
        &tenant,
        CalibrationTargetKind::CustomBaseline,
        unit,
        &def.slug,
        requested_source,
        requested_class,
        requested_cadence,
        requested_tier,
    );

    let window_end = Utc::now();
    let now_ms = window_end.timestamp_millis();
    let window_ms = Some(window_days.saturating_mul(86_400_000));
    let (readiness, strata) = if is_source_denied_or_unresolved(requested_source, denied_sources)
        && requested_source != WILDCARD_STRATUM
    {
        let empty = StratumCalibrator::new(CalibrationConfig::default());
        (
            empty.evaluate_readiness_in_window(&requested_key, now_ms, window_ms, current_threshold),
            Vec::new(),
        )
    } else {
        // P1-5 / P1-15 / P1-19 / P1-20: Hydrate 100% authoritatively from canonical Postgres
        // into a fresh isolated calibrator using exact `[cutoff, window_end]` SQL bounds,
        // `episode_visible_to_scope`, and authoritative persisted-episode cadence so detail
        // and summary ALWAYS evaluate mathematically identical populations across restarts!
        let mut db_cal = StratumCalibrator::default();
        hydrate_baseline_observations(
            &state.pool,
            &mut db_cal,
            &tenant,
            &def.slug,
            def.mode,
            window_days,
            window_end,
            denied_sources,
        )
        .await;
        let readiness = db_cal.evaluate_readiness_in_window(
            &requested_key,
            now_ms,
            window_ms,
            current_threshold,
        );
        let strata = db_cal.list_strata_for_target_in_window(
            &tenant,
            CalibrationTargetKind::CustomBaseline,
            &def.slug,
            now_ms,
            window_ms,
            current_threshold,
            MAX_RETURNED_STRATA,
        );
        (readiness, strata)
    };

    Ok(Json(BaselineCalibrationResponse {
        baseline_id: def.id.to_string(),
        slug: def.slug,
        name: def.name,
        origin: def.origin,
        mode: def.mode,
        measurement_unit: calibration_unit_for_mode(def.mode).to_string(),
        shadow: def.shadow,
        enabled: def.enabled,
        current_threshold,
        window_days,
        readiness,
        strata,
    }))
}

// =============================================================================
// 2. GET /api/rules/{id}/calibration
// =============================================================================

/// Get per-stratum shadow calibration readiness and promotion guidance for a detection rule.
///
/// Enforces canonical rule tenant ownership, demo isolation, caller source RBAC,
/// rolling `window_days` bounds (1..=90), and analyst disposition FP verification.
#[utoipa::path(
    get,
    path = "/api/rules/{id}/calibration",
    tag = "calibration",
    params(
        ("id" = String, Path, description = "Detection rule ID (TypeID or UUID)"),
        CalibrationStratumQuery,
    ),
    responses(
        (status = 200, description = "Per-stratum shadow calibration readiness and promotion guidance for the rule", body = RuleCalibrationResponse),
        (status = 400, description = "Invalid calibration query parameters", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:view or invalid tenant claim", body = ErrorResponse),
        (status = 404, description = "Detection rule not found, archived, or outside caller tenant scope", body = ErrorResponse),
        (status = 500, description = "Internal error verifying demo ownership or rule calibration", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_rule_calibration(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Query(query): Query<CalibrationStratumQuery>,
) -> Result<Json<RuleCalibrationResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_VIEW)?;

    let window_days =
        validate_window_days(query.window_days).map_err(ApiError::ValidationError)?;
    let current_threshold = validate_optional_threshold(query.current_threshold)
        .map_err(ApiError::ValidationError)?;

    let rule = state.detection_service.get_active_rule(*id).await?;

    // P0-1: Enforce canonical rule tenant ownership BEFORE querying matches,
    // dispositions, or returning any rule metadata!
    let rule_tenant = authorize_rule_for_calibration(&auth, &rule.tags)?;

    // #4: Fail-closed demo isolation.
    let is_demo = auth.claims.roles.iter().any(|r| r == "demo_analyst");
    let demo_res = if is_demo {
        state
            .try_get_demo_exclude_ids(auth.user_id(), nanosiem_core::demo::DemoResourceType::Rule)
            .await
    } else {
        Ok(HashSet::new())
    };
    verify_demo_rule_visibility(is_demo, rule.id, demo_res)?;

    let window_end = Utc::now();
    let window_start = window_end - Duration::days(window_days);
    let window_ms = Some(window_days.saturating_mul(86_400_000));
    let scope = effective_match_scope(&auth);
    let denied_sources = auth.effective_source_deny_set();

    // #19: Surface disposition query failures explicitly (NEVER `.unwrap_or_default()`).
    let disp_evidence = match DetectionMatchRepository::new(state.pool.clone())
        .disposition_stats(*id, window_start, window_end, &scope)
        .await
    {
        Ok(stats) => DispositionEvidence::Available(stats),
        Err(err) => {
            tracing::warn!(rule_id = %rule.id, error = %err, "disposition_stats unavailable during rule calibration");
            DispositionEvidence::Unavailable("disposition repository error".to_string())
        }
    };

    let requested_source = query
        .log_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(WILDCARD_STRATUM);
    let requested_key = StratumKey::new(
        &rule_tenant,
        CalibrationTargetKind::LiveRule,
        &rule.id.to_string(),
        requested_source,
        query.class_uid.unwrap_or(0),
        query.cadence_band.unwrap_or(CadenceBand::All),
        query.entity_tier.unwrap_or(EntityTier::All),
    );

    let max_fp_rate = CalibrationConfig::default().max_projected_fp_rate_for_promotion;

    let now_ms = window_end.timestamp_millis();
    let (mut readiness, strata, scoped_window_match_count) =
        if is_source_denied_or_unresolved(requested_source, &denied_sources)
            && requested_source != WILDCARD_STRATUM
        {
            let empty = StratumCalibrator::new(CalibrationConfig::default());
            (
                empty.evaluate_readiness_in_window(
                    &requested_key,
                    now_ms,
                    window_ms,
                    current_threshold,
                ),
                Vec::new(),
                0i64,
            )
        } else {
            // P1-15 / P1-19 / P1-20: Hydrate 100% authoritatively from canonical Postgres
            // into a fresh isolated calibrator matching `get_calibration_summary` 1:1!
            let mut db_cal = StratumCalibrator::default();
            let scoped_count = hydrate_rule_match_observations(
                &state.pool,
                &mut db_cal,
                &rule_tenant,
                rule.id,
                window_days,
                window_end,
                &scope,
            )
            .await;
            let readiness = db_cal.evaluate_readiness_in_window(
                &requested_key,
                now_ms,
                window_ms,
                current_threshold,
            );
            let strata = db_cal.list_strata_for_target_in_window(
                &rule_tenant,
                CalibrationTargetKind::LiveRule,
                &rule.id.to_string(),
                now_ms,
                window_ms,
                current_threshold,
                MAX_RETURNED_STRATA,
            );
            (readiness, strata, scoped_count)
        };

    // #19: Shared promotion decision function matching summary 1:1!
    let promotion_guidance =
        apply_rule_promotion_decision(rule.mode, &mut readiness, &disp_evidence, max_fp_rate);
    let disp_stats = disp_evidence.stats_or_zero();

    // #6: Omit global `live_match_count` when caller is source-restricted.
    let live_match_count = scope.is_unrestricted().then_some(rule.live_match_count);

    Ok(Json(RuleCalibrationResponse {
        rule_id: nanosiem_core::typeid::encode("rule", &rule.id),
        rule_name: rule.name,
        rule_mode: rule.mode.to_string(),
        severity: format!("{:?}", rule.severity).to_ascii_lowercase(),
        live_match_count,
        scoped_window_match_count,
        window_days,
        disposition_total: disp_stats.total,
        disposition_true_positive: disp_stats.true_positive,
        disposition_false_positive: disp_stats.false_positive,
        disposition_benign: disp_stats.benign,
        disposition_fp_rate: disp_evidence.fp_rate(),
        disposition_unavailable: disp_evidence.is_unavailable(),
        promotion_guidance,
        readiness,
        strata,
    }))
}

// =============================================================================
// 3. GET /api/calibration/summary
// =============================================================================

/// Get a tenant-scoped summary of calibrating live rules and custom baselines.
///
/// Applies canonical rule tenant ownership, fail-closed demo isolation, caller source
/// RBAC, bounded per-target sampling, and shared analyst-disposition promotion gating.
#[utoipa::path(
    get,
    path = "/api/calibration/summary",
    tag = "calibration",
    params(CalibrationSummaryQuery),
    responses(
        (status = 200, description = "Compact calibration readiness overview for live rules and custom baselines", body = CalibrationSummaryResponse),
        (status = 400, description = "Invalid calibration summary query parameters", body = ErrorResponse),
        (status = 403, description = "Missing permission: requires detections:view or prevalence:view", body = ErrorResponse),
        (status = 500, description = "Internal error verifying demo ownership or loading calibration summary", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_calibration_summary(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<CalibrationSummaryQuery>,
) -> Result<Json<CalibrationSummaryResponse>, ApiError> {
    let can_view_rules = ensure_permission(&auth, permissions::DETECTIONS_VIEW).is_ok();
    let can_view_baselines = ensure_permission(&auth, permissions::PREVALENCE_VIEW).is_ok();
    if !can_view_rules && !can_view_baselines {
        return Err(ApiError::Forbidden(
            "Missing permission: detections:view or prevalence:view".to_string(),
        ));
    }

    if auth.explicit_tenant_id().as_deref() == Some(INVALID_TENANT_SENTINEL) {
        return Err(ApiError::Forbidden(
            "Invalid or conflicting tenant scope claim in authentication token".to_string(),
        ));
    }

    let window_days =
        validate_window_days(query.window_days).map_err(ApiError::ValidationError)?;
    let limit = validate_summary_limit(query.limit).map_err(ApiError::ValidationError)?;

    let tenant = caller_tenant(&auth);
    let window_end = Utc::now();
    let window_start = window_end - Duration::days(window_days);
    let now_ms = window_end.timestamp_millis();
    let window_ms = Some(window_days.saturating_mul(86_400_000));

    let mut live_rules = Vec::new();
    if can_view_rules {
        let scope = effective_match_scope(&auth);
        let is_demo = auth.claims.roles.iter().any(|r| r == "demo_analyst");
        // #4: Fail closed if demo ownership cannot be verified.
        let demo_exclude = if is_demo {
            state
                .try_get_demo_exclude_ids(
                    auth.user_id(),
                    nanosiem_core::demo::DemoResourceType::Rule,
                )
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "demo ownership lookup failed in calibration summary");
                    ApiError::InternalError("Failed to verify demo resource ownership".to_string())
                })?
        } else {
            HashSet::new()
        };

        if let Ok(rules) = state.detection_service.list_rules().await {
            // P0-1: Apply IDENTICAL canonical tenant authorization before querying matches!
            let mut selected_rules = Vec::new();
            let mut rule_tenants: HashMap<Uuid, String> = HashMap::new();
            for rule in rules {
                if rule.mode != RuleMode::Live || demo_exclude.contains(&rule.id) {
                    continue;
                }
                let Ok(rule_tid) = authorize_rule_for_calibration(&auth, &rule.tags) else {
                    continue;
                };
                rule_tenants.insert(rule.id, rule_tid);
                selected_rules.push(rule);
                if selected_rules.len() >= limit {
                    break;
                }
            }
            let rule_ids: Vec<Uuid> = selected_rules.iter().map(|r| r.id).collect();

            // P1-19 / #20: Per-rule bounded sampling + isolated per-rule StratumCalibrator
            // so summary and detail ALWAYS evaluate mathematically identical populations
            // (zero cross-rule stratum eviction or TenantGlobal leakage!).
            let db_rule_cals = hydrate_rule_matches_batch_isolated(
                &state.pool,
                &rule_tenants,
                &rule_ids,
                window_days,
                window_end,
                &scope,
            )
            .await;

            // #19: Batch scoped disposition stats so summary matches detail 1:1!
            let batch_disp =
                batch_disposition_stats(&state.pool, &rule_ids, window_start, window_end, &scope)
                    .await;

            let max_fp_rate = CalibrationConfig::default().max_projected_fp_rate_for_promotion;

            for rule in selected_rules {
                let target_id = rule.id.to_string();
                let rule_tid = rule_tenants
                    .get(&rule.id)
                    .map(String::as_str)
                    .unwrap_or(&tenant);
                let key = StratumKey::for_target_with_unit(
                    rule_tid,
                    CalibrationTargetKind::LiveRule,
                    CalibrationUnit::MatchEvents,
                    &target_id,
                );
                let mut r = db_rule_cals
                    .get(&rule.id)
                    .map(|c| c.evaluate_readiness_in_window(&key, now_ms, window_ms, None))
                    .unwrap_or_else(|| {
                        StratumCalibrator::default()
                            .evaluate_readiness_in_window(&key, now_ms, window_ms, None)
                    });

                let disp_ev = match &batch_disp {
                    Ok(map) => {
                        DispositionEvidence::Available(map.get(&rule.id).copied().unwrap_or_default())
                    }
                    Err(_) => {
                        DispositionEvidence::Unavailable("disposition repository error".to_string())
                    }
                };
                let guidance =
                    apply_rule_promotion_decision(rule.mode, &mut r, &disp_ev, max_fp_rate);

                live_rules.push(CalibrationSummaryItem {
                    target_kind: CalibrationTargetKind::LiveRule,
                    target_id: nanosiem_core::typeid::encode("rule", &rule.id),
                    name: rule.name,
                    mode_or_origin: rule.mode.to_string(),
                    ready_for_promotion: r.ready_for_promotion,
                    promotion_guidance: guidance,
                    sample_count: r.sample_count,
                    effective_sample_weight: r.effective_sample_weight,
                    min_samples_required: r.min_samples_required,
                    fallback_level: r.fallback_level,
                    recommended_threshold: r.recommended_threshold,
                    projected_fp_rate: r.projected_fp_rate,
                    empirical_exceedance_rate: r.empirical_exceedance_rate,
                    held_out_exceedance_rate: r.held_out_exceedance_rate,
                    disposition_fp_rate: disp_ev.fp_rate(),
                    disposition_unavailable: disp_ev.is_unavailable(),
                    warning_notes: r.warning_notes,
                });
            }
        }
    }

    let mut custom_baselines = Vec::new();
    if can_view_baselines && state_supports_deviations(&state) {
        let viewer_scope = auth.effective_viewer_scope();
        let denied_sources = viewer_scope.artifact_deny_set();
        let repo = BaselineDefinitionRepository::new(state.pool.clone());
        if let Ok(list) = repo.list_for_tenant(&tenant, &Default::default()).await {
            let selected_defs: Vec<_> = list
                .items
                .into_iter()
                .filter(|d| {
                    d.enabled
                        && (d.shadow
                            || matches!(
                                d.origin,
                                BaselineDefinitionOrigin::Custom
                                    | BaselineDefinitionOrigin::Channel
                            ))
                })
                .take(limit)
                .collect();

            // P1-5 / P1-15 / P1-19 / P1-20: Hydrate ALL selected baselines authoritatively
            // from canonical Postgres into fresh isolated per-target calibrators (identical
            // population, ordering, bounds, and cadence to `get_baseline_calibration`!).
            let max_fp_rate = CalibrationConfig::default().max_projected_fp_rate_for_promotion;
            let slug_modes: Vec<(String, BaselineDefinitionMode)> = selected_defs
                .iter()
                .map(|d| (d.slug.clone(), d.mode))
                .collect();

            let db_baseline_cals = hydrate_baselines_batch_isolated(
                &state.pool,
                &tenant,
                &slug_modes,
                window_days,
                window_end,
                denied_sources,
            )
            .await;

            for def in selected_defs {
                let thresh = default_threshold_for_definition(&def);
                let unit = CalibrationUnit::from_baseline_mode(def.mode);
                let key = StratumKey::for_target_with_unit(
                    &tenant,
                    CalibrationTargetKind::CustomBaseline,
                    unit,
                    &def.slug,
                );
                let slug_lower = def.slug.trim().to_ascii_lowercase();
                let r = db_baseline_cals
                    .get(&slug_lower)
                    .map(|c| c.evaluate_readiness_in_window(&key, now_ms, window_ms, thresh))
                    .unwrap_or_else(|| {
                        StratumCalibrator::default()
                            .evaluate_readiness_in_window(&key, now_ms, window_ms, thresh)
                    });
                let guidance = determine_baseline_promotion_guidance(&r, max_fp_rate);
                custom_baselines.push(CalibrationSummaryItem {
                    target_kind: CalibrationTargetKind::CustomBaseline,
                    target_id: def.slug.clone(),
                    name: def.name,
                    mode_or_origin: def.origin.as_str().to_string(),
                    ready_for_promotion: r.ready_for_promotion,
                    promotion_guidance: guidance,
                    sample_count: r.sample_count,
                    effective_sample_weight: r.effective_sample_weight,
                    min_samples_required: r.min_samples_required,
                    fallback_level: r.fallback_level,
                    recommended_threshold: r.recommended_threshold,
                    projected_fp_rate: r.projected_fp_rate,
                    empirical_exceedance_rate: r.empirical_exceedance_rate,
                    held_out_exceedance_rate: r.held_out_exceedance_rate,
                    disposition_fp_rate: None,
                    disposition_unavailable: false,
                    warning_notes: r.warning_notes,
                });
            }
        }
    }

    let total_calibrating_rules = live_rules.len();
    let ready_rules = live_rules.iter().filter(|i| i.ready_for_promotion).count();
    let total_calibrating_baselines = custom_baselines.len();
    let ready_baselines = custom_baselines
        .iter()
        .filter(|i| i.ready_for_promotion)
        .count();

    Ok(Json(CalibrationSummaryResponse {
        tenant_id: tenant,
        window_days,
        total_calibrating_rules,
        ready_rules,
        total_calibrating_baselines,
        ready_baselines,
        live_rules,
        custom_baselines,
    }))
}

// =============================================================================
// OpenAPI Sub-Doc
// =============================================================================

#[derive(OpenApi)]
#[openapi(
    paths(
        get_baseline_calibration,
        get_rule_calibration,
        get_calibration_summary,
    ),
    components(schemas(
        CalibrationTargetKind,
        CalibrationUnit,
        CadenceBand,
        EntityTier,
        StratumFallbackLevel,
        StratumKey,
        CalibrationQuantiles,
        CalibrationReadiness,
        BaselineCalibrationResponse,
        RuleCalibrationResponse,
        CalibrationSummaryItem,
        CalibrationSummaryResponse,
    ))
)]
pub struct CalibrationApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::{TokenClaims, DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

    fn test_auth(roles: &[&str], perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            permissions: perms.iter().map(|p| (*p).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn tags(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn fable_r1_p0_1_cross_tenant_rule_calibration_authorization_fails_closed() {
        let tenant_a = test_auth(&["tenant:alpha"], &[permissions::DETECTIONS_VIEW]);
        let tenant_b = test_auth(&["tenant:beta"], &[permissions::DETECTIONS_VIEW]);
        let unscoped_viewer = test_auth(&["analyst"], &[permissions::DETECTIONS_VIEW]);
        let platform_admin = test_auth(
            &["admin"],
            &[permissions::DETECTIONS_VIEW, permissions::SETTINGS_SYSTEM],
        );
        let conflicting_caller = test_auth(
            &["tenant:alpha", "tenant:beta"],
            &[permissions::DETECTIONS_VIEW],
        );

        let alpha_rule = tags(&["mitre:T1098", "tenant:alpha"]);
        let unpinned_rule = tags(&["mitre:T1098"]);
        let malformed_rule = tags(&["tenant:"]);
        let conflicting_rule = tags(&["tenant:alpha", "tenant:beta"]);

        // Tenant A CAN view Tenant A's rule under Tenant A's authoritative tenant.
        assert_eq!(
            authorize_rule_for_calibration(&tenant_a, &alpha_rule).unwrap(),
            "alpha"
        );
        // Tenant B MUST NOT view Tenant A's rule, unpinned rules, malformed, or conflicting rules!
        assert!(authorize_rule_for_calibration(&tenant_b, &alpha_rule).is_err());
        assert!(authorize_rule_for_calibration(&tenant_b, &unpinned_rule).is_err());
        assert!(authorize_rule_for_calibration(&tenant_b, &malformed_rule).is_err());
        assert!(authorize_rule_for_calibration(&tenant_b, &conflicting_rule).is_err());

        // Unscoped non-admin viewer MUST NOT view Tenant A's pinned rule, malformed, or conflicting!
        assert!(authorize_rule_for_calibration(&unscoped_viewer, &alpha_rule).is_err());
        assert!(authorize_rule_for_calibration(&unscoped_viewer, &malformed_rule).is_err());
        assert!(authorize_rule_for_calibration(&unscoped_viewer, &conflicting_rule).is_err());
        assert!(authorize_rule_for_calibration(&unscoped_viewer, &unpinned_rule).is_ok());

        // Platform admin views Tenant A's rule under Tenant A's tenant (NOT caller's "default"!),
        // and STILL fails closed on malformed or conflicting rule tenant tags!
        assert_eq!(
            authorize_rule_for_calibration(&platform_admin, &alpha_rule).unwrap(),
            "alpha"
        );
        assert!(authorize_rule_for_calibration(&platform_admin, &malformed_rule).is_err());
        assert!(authorize_rule_for_calibration(&platform_admin, &conflicting_rule).is_err());

        // Conflicting caller tenant claims ALWAYS fail closed (403 Forbidden).
        assert!(matches!(
            authorize_rule_for_calibration(&conflicting_caller, &alpha_rule),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn fable_r1_4_demo_isolation_fails_closed_on_lookup_error() {
        let rid = Uuid::now_v7();
        assert!(verify_demo_rule_visibility(false, rid, Err("db down".into())).is_ok());
        assert!(matches!(
            verify_demo_rule_visibility(true, rid, Err("db down".into())),
            Err(ApiError::InternalError(_))
        ));
        let mut hidden = HashSet::new();
        hidden.insert(rid);
        assert!(matches!(
            verify_demo_rule_visibility(true, rid, Ok(hidden)),
            Err(ApiError::NotFound(_))
        ));
        assert!(verify_demo_rule_visibility(true, rid, Ok(HashSet::new())).is_ok());
    }

    #[test]
    fn fable_r1_5_episode_denied_sql_includes_empty_unknown_and_sentinel() {
        let denied: BTreeSet<String> = ["hr_restricted".to_string()].into_iter().collect();
        let vals = episode_denied_sql_values(&denied);
        assert!(vals.contains(&"hr_restricted".to_string()));
        assert!(vals.contains(&String::new()));
        assert!(vals.contains(&"unknown".to_string()));
        assert!(vals.contains(&nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL.to_string()));
        assert!(!episode_visible_to_scope(&[], &denied));
        assert!(!episode_visible_to_scope(&["unknown".to_string()], &denied));
        assert!(episode_visible_to_scope(&["aws_cloudtrail".to_string()], &denied));
    }

    #[test]
    fn scoped_calibrator_excludes_denied_sources_and_other_tenants() {
        let mut shared = StratumCalibrator::default();
        let ts = 1_760_000_000_000i64;
        let allowed_key = StratumKey::new(
            "tenant-a",
            CalibrationTargetKind::CustomBaseline,
            "custom_iam",
            "aws_cloudtrail",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        let denied_key = StratumKey::new(
            "tenant-a",
            CalibrationTargetKind::CustomBaseline,
            "custom_iam",
            "hr_restricted",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        let other_tenant_key = StratumKey::new(
            "tenant-b",
            CalibrationTargetKind::CustomBaseline,
            "custom_iam",
            "aws_cloudtrail",
            6003,
            CadenceBand::Medium,
            EntityTier::Standard,
        );
        for i in 0..40 {
            shared.record_observation(&allowed_key, 3.0 + (i % 3) as f64, ts + i * 1_000);
            shared.record_observation(&denied_key, 50.0, ts + i * 1_000);
            shared.record_observation(&other_tenant_key, 99.0, ts + i * 1_000);
        }

        let denied: BTreeSet<String> = ["hr_restricted".to_string()].into_iter().collect();
        let snap = shared.clone_tenant_only("tenant-a");
        let scoped = snap.scoped_clone_for_target(
            "tenant-a",
            CalibrationTargetKind::CustomBaseline,
            "custom_iam",
            &denied,
        );

        let r = scoped.evaluate_readiness(
            &StratumKey::for_target("tenant-a", CalibrationTargetKind::CustomBaseline, "custom_iam"),
            ts + 50_000,
            None,
        );
        assert!(r.quantiles.p99 < 10.0, "denied/cross-tenant scores leaked: {:?}", r.quantiles);
        assert_eq!(scoped.stratum_count_for_tenant("tenant-b"), 0);
    }

    #[test]
    fn fable_r1_19_and_25_shared_promotion_decision_and_query_validation() {
        let base_ready = CalibrationReadiness {
            stratum_requested: StratumKey::for_target("t1", CalibrationTargetKind::LiveRule, "r1"),
            stratum_used: StratumKey::for_target("t1", CalibrationTargetKind::LiveRule, "r1"),
            fallback_level: StratumFallbackLevel::Target,
            sample_count: 50,
            effective_sample_weight: 45.0,
            min_samples_required: 30,
            ready_for_promotion: true,
            recommended_threshold: 4.5,
            projected_fp_rate: 0.01,
            empirical_exceedance_rate: 0.01,
            held_out_exceedance_rate: Some(0.01),
            quantiles: CalibrationQuantiles::default(),
            trimmed_fraction: 0.02,
            warning_notes: Vec::new(),
        };

        // Low FP disposition -> ready.
        let mut r_ok = base_ready.clone();
        let disp_ok = DispositionEvidence::Available(DispositionStats {
            total: 50,
            unclassified: 0,
            true_positive: 49,
            false_positive: 1,
            benign: 0,
        });
        assert_eq!(
            apply_rule_promotion_decision(RuleMode::Live, &mut r_ok, &disp_ok, 0.05),
            "ready"
        );
        assert!(r_ok.ready_for_promotion);

        // High FP disposition -> tune_threshold AND ready_for_promotion = false (both summary & detail!).
        let mut r_fp = base_ready.clone();
        let disp_fp = DispositionEvidence::Available(DispositionStats {
            total: 20,
            unclassified: 0,
            true_positive: 10,
            false_positive: 8,
            benign: 2,
        });
        assert_eq!(
            apply_rule_promotion_decision(RuleMode::Live, &mut r_fp, &disp_fp, 0.05),
            "tune_threshold"
        );
        assert!(!r_fp.ready_for_promotion);

        // Unavailable dispositions -> fails promotion CLOSED ("unavailable").
        let mut r_unavail = base_ready.clone();
        let disp_err = DispositionEvidence::Unavailable("db timeout".into());
        assert_eq!(
            apply_rule_promotion_decision(RuleMode::Live, &mut r_unavail, &disp_err, 0.05),
            "unavailable"
        );
        assert!(!r_unavail.ready_for_promotion);

        // Staging rule -> not_live & not ready.
        let mut r_stage = base_ready;
        assert_eq!(
            apply_rule_promotion_decision(RuleMode::Staging, &mut r_stage, &disp_ok, 0.05),
            "not_live"
        );
        assert!(!r_stage.ready_for_promotion);

        // #25: Query validation rejects out-of-range window_days / limit / non-finite threshold.
        assert!(validate_window_days(Some(0)).is_err());
        assert!(validate_window_days(Some(91)).is_err());
        assert_eq!(validate_window_days(Some(14)).unwrap(), 14);
        assert!(validate_summary_limit(Some(0)).is_err());
        assert!(validate_summary_limit(Some(101)).is_err());
        assert!(validate_optional_threshold(Some(f64::NAN)).is_err());
        assert!(validate_optional_threshold(Some(f64::INFINITY)).is_err());
    }

    #[test]
    fn fable_r2_20_and_27_batch_vs_detail_multi_relation_no_duplication_and_real_cadence() {
        // P1-27 + P1-20 + P1-14: A multi-relation episode carrying BOTH `custom.rel_a`
        // (Categorical) AND `custom.rel_b` (Volume with observed = 500_000_000.0 bytes)
        // joins once for `rel_a` and once for `rel_b` in the batch query.
        // Assert:
        // 1. Batch ingestion records EXACTLY 1 observation per target (ZERO duplication!).
        // 2. Detail ingestion for `rel_a` and `rel_b` individually produces IDENTICAL counts
        //    and quantiles as batch ingestion!
        // 3. `rel_b` (10 episodes over 30 days = 0.014/hr -> CadenceBand::Low) is NOT
        //    misclassified as `CadenceBand::Burst` despite `observed = 500_000_000.0`!
        let base_ts = chrono::DateTime::from_timestamp_millis(1_760_000_000_000).unwrap();
        let make_ep_json = |i: i64| {
            serde_json::to_value(vec![
                BaselineMeasurementRecord {
                    deviation_uid: format!("dev-a-{i}"),
                    relation: "custom.rel_a".to_string(),
                    family: "iam".to_string(),
                    subject: "alice".to_string(),
                    object: "role-x".to_string(),
                    observed: 1.0,
                    expected: 0.05,
                    peer_expected: 0.02,
                    surprise_bits: 6.0 + (i % 3) as f64,
                    active_days: 14,
                    coverage: "established".to_string(),
                    baseline_version: 2,
                    shadow: false,
                    privileged: true,
                    origin_source_type: "aws_cloudtrail".to_string(),
                    parser_quarantined: false,
                    fast_lane_ewma: 0.0,
                    lexical_perplexity_bits: 0.0,
                    privileged_budget_30d: 1,
                    event_time: base_ts + Duration::minutes(i),
                    exemplar_event_uids: Vec::new(),
                },
                BaselineMeasurementRecord {
                    deviation_uid: format!("dev-b-{i}"),
                    relation: "custom.rel_b".to_string(),
                    family: "cloud".to_string(),
                    subject: "alice".to_string(),
                    object: "s3-bucket".to_string(),
                    observed: 500_000_000.0 + (i as f64) * 1000.0,
                    expected: 1_000_000.0,
                    peer_expected: 1_000_000.0,
                    surprise_bits: 11.0,
                    active_days: 14,
                    coverage: "established".to_string(),
                    baseline_version: 2,
                    shadow: false,
                    privileged: false,
                    origin_source_type: "aws_cloudtrail".to_string(),
                    parser_quarantined: false,
                    fast_lane_ewma: 0.0,
                    lexical_perplexity_bits: 0.0,
                    privileged_budget_30d: 0,
                    event_time: base_ts + Duration::minutes(i),
                    exemplar_event_uids: Vec::new(),
                },
            ])
            .unwrap()
        };

        let mut batch_rows = Vec::new();
        let mut detail_a_rows = Vec::new();
        let mut detail_b_rows = Vec::new();
        for i in 0..10i64 {
            let mj = make_ep_json(i);
            let row_a = EpisodeCalibrationRow {
                matched_slug: "rel_a".to_string(),
                measurements_json: mj.clone(),
                asset_tier: Some("standard".to_string()),
                origin_source_types: vec!["aws_cloudtrail".to_string()],
                total_rel_episodes: 10,
            };
            let row_b = EpisodeCalibrationRow {
                matched_slug: "rel_b".to_string(),
                measurements_json: mj,
                asset_tier: Some("standard".to_string()),
                origin_source_types: vec!["aws_cloudtrail".to_string()],
                total_rel_episodes: 10,
            };
            batch_rows.push(row_a.clone());
            batch_rows.push(row_b.clone());
            detail_a_rows.push(row_a);
            detail_b_rows.push(row_b);
        }

        let mut slug_modes = HashMap::new();
        slug_modes.insert(
            "rel_a".to_string(),
            ("rel_a".to_string(), BaselineDefinitionMode::Categorical),
        );
        slug_modes.insert(
            "rel_b".to_string(),
            ("rel_b".to_string(), BaselineDefinitionMode::Volume),
        );

        let denied = BTreeSet::new();
        let eval_ms = (base_ts + Duration::hours(1)).timestamp_millis();
        let batch_cals = ingest_baseline_episode_rows_isolated(
            "acme",
            batch_rows,
            &slug_modes,
            30,
            eval_ms,
            &denied,
        );

        let mut detail_a_cal = StratumCalibrator::default();
        ingest_baseline_episode_rows(
            &mut detail_a_cal,
            "acme",
            detail_a_rows,
            &slug_modes,
            30,
            eval_ms,
            &denied,
        );
        let mut detail_b_cal = StratumCalibrator::default();
        ingest_baseline_episode_rows(
            &mut detail_b_cal,
            "acme",
            detail_b_rows,
            &slug_modes,
            30,
            eval_ms,
            &denied,
        );

        let key_a = StratumKey::for_target_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::SurpriseBits,
            "rel_a",
        );
        let key_b = StratumKey::for_target_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::VolumeUnits,
            "rel_b",
        );
        let r_batch_a = batch_cals["rel_a"].evaluate_readiness(&key_a, eval_ms, None);
        let r_detail_a = detail_a_cal.evaluate_readiness(&key_a, eval_ms, None);
        assert_eq!(r_batch_a.sample_count, 10, "batch MUST NOT duplicate rel_a measurements!");
        assert_eq!(r_batch_a.sample_count, r_detail_a.sample_count);
        assert_eq!(r_batch_a.recommended_threshold, r_detail_a.recommended_threshold);

        let r_batch_b = batch_cals["rel_b"].evaluate_readiness(&key_b, eval_ms, None);
        let r_detail_b = detail_b_cal.evaluate_readiness(&key_b, eval_ms, None);
        assert_eq!(r_batch_b.sample_count, 10, "batch MUST NOT duplicate rel_b measurements!");
        assert_eq!(r_batch_b.sample_count, r_detail_b.sample_count);
        assert_eq!(r_batch_b.recommended_threshold, r_detail_b.recommended_threshold);

        // Verify real occurrence cadence (10 eps / 720h -> Low, NEVER Burst from 500M bytes!).
        let strata_b = detail_b_cal.list_strata_for_target(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            "rel_b",
            eval_ms,
            None,
            16,
        );
        assert!(
            strata_b
                .iter()
                .any(|s| s.stratum_used.cadence_band == CadenceBand::Low),
            "expected CadenceBand::Low from real occurrence count, got: {:?}",
            strata_b.iter().map(|s| s.stratum_used.cadence_band).collect::<Vec<_>>()
        );
        assert!(
            !strata_b
                .iter()
                .any(|s| s.stratum_used.cadence_band == CadenceBand::Burst),
            "500M volume bytes must NOT misclassify cadence as Burst!"
        );
    }

    #[test]
    fn fable_r3_19_isolated_summary_never_pollutes_or_evicts_across_targets() {
        // P1-19 + P1-15: Put 1 sparse rule (5 samples), 1 ready rule (60 samples across 10 days),
        // AND 600 unrelated noisy rules (exceeding `DEFAULT_MAX_STRATA_PER_TENANT = 512`)
        // into ONE summary batch, plus 1 future-skewed row (`now + 2h`).
        // Assert:
        // 1. Sparse rule is NOT polluted by the 600 noisy rules via `TenantGlobal` fallback!
        // 2. Ready rule is NOT evicted by the 600 noisy rules and matches single-rule detail 1:1!
        // 3. Future-skewed row (`now + 2h`) is rejected by `record_observation_at`!
        let now = chrono::DateTime::from_timestamp_millis(1_760_000_000_000).unwrap();
        let now_ms = now.timestamp_millis();
        let sparse_id = Uuid::now_v7();
        let ready_id = Uuid::now_v7();

        let mut rule_tenants = HashMap::new();
        rule_tenants.insert(sparse_id, "acme".to_string());
        rule_tenants.insert(ready_id, "acme".to_string());

        let mut rows = Vec::new();
        let mut ready_detail_cal = StratumCalibrator::default();
        for i in 0..5i64 {
            rows.push(BatchRuleMatchCalibrationRow {
                rule_id: sparse_id,
                detected_at: now - Duration::hours(i + 1),
                event_count: 2,
                source_types: vec!["aws_cloudtrail".to_string()],
                first_class_uid: Some(6003),
                total_rule_matches: 5,
            });
        }
        // Future-skewed match row on sparse rule MUST be rejected!
        rows.push(BatchRuleMatchCalibrationRow {
            rule_id: sparse_id,
            detected_at: now + Duration::hours(2),
            event_count: 999,
            source_types: vec!["aws_cloudtrail".to_string()],
            first_class_uid: Some(6003),
            total_rule_matches: 5,
        });
        for i in 0..60i64 {
            let dt = now - Duration::days(10) + Duration::hours(i * 4);
            let ev_cnt = if i % 15 == 0 { 4 } else { 2 };
            rows.push(BatchRuleMatchCalibrationRow {
                rule_id: ready_id,
                detected_at: dt,
                event_count: ev_cnt,
                source_types: vec!["aws_cloudtrail".to_string()],
                first_class_uid: Some(6003),
                total_rule_matches: 60,
            });
            let k = StratumKey::new(
                "acme",
                CalibrationTargetKind::LiveRule,
                &ready_id.to_string(),
                "aws_cloudtrail",
                6003,
                CadenceBand::from_hourly_rate(60.0 / 720.0),
                EntityTier::Standard,
            );
            ready_detail_cal.record_observation_at(&k, f64::from(ev_cnt), dt.timestamp_millis(), now_ms);
        }
        // 600 unrelated noisy rules that would overflow a shared 512-stratum tenant map!
        for n in 0..600usize {
            let rid = Uuid::now_v7();
            rule_tenants.insert(rid, "acme".to_string());
            rows.push(BatchRuleMatchCalibrationRow {
                rule_id: rid,
                detected_at: now - Duration::hours(2),
                event_count: 500 + (n as i32 % 50),
                source_types: vec![format!("noisy_src_{}", n % 30)],
                first_class_uid: Some(6003),
                total_rule_matches: 100,
            });
        }

        let isolated = ingest_rule_match_rows_isolated(rows, &rule_tenants, 30, now_ms);
        let window_ms = Some(30 * 86_400_000);

        let key_sparse = StratumKey::for_target_with_unit(
            "acme",
            CalibrationTargetKind::LiveRule,
            CalibrationUnit::MatchEvents,
            &sparse_id.to_string(),
        );
        let r_sparse = isolated[&sparse_id].evaluate_readiness_in_window(&key_sparse, now_ms, window_ms, None);
        assert_eq!(
            r_sparse.sample_count, 5,
            "sparse rule MUST stay at 5 samples (future row rejected AND zero TenantGlobal pollution from 600 noisy rules!), got: {r_sparse:?}"
        );
        assert!(!r_sparse.ready_for_promotion);

        let key_ready = StratumKey::for_target_with_unit(
            "acme",
            CalibrationTargetKind::LiveRule,
            CalibrationUnit::MatchEvents,
            &ready_id.to_string(),
        );
        let r_summary_ready =
            isolated[&ready_id].evaluate_readiness_in_window(&key_ready, now_ms, window_ms, None);
        let r_detail_ready =
            ready_detail_cal.evaluate_readiness_in_window(&key_ready, now_ms, window_ms, None);
        assert_eq!(r_summary_ready.sample_count, r_detail_ready.sample_count);
        assert_eq!(
            r_summary_ready.ready_for_promotion,
            r_detail_ready.ready_for_promotion
        );
        assert_eq!(
            r_summary_ready.recommended_threshold,
            r_detail_ready.recommended_threshold
        );
        assert_eq!(
            r_summary_ready.held_out_exceedance_rate,
            r_detail_ready.held_out_exceedance_rate
        );
    }

    #[test]
    fn fable_r4_p1_19_baseline_isolated_summary_matches_detail_with_no_tenant_global_leak() {
        // P1-19: Sparse baseline `cold_sparse` (4 episodes) alongside a busy baseline
        // `busy_other` (60 episodes in the SAME tenant & unit). Both detail (single-slug
        // fresh calibrator) and summary (`ingest_baseline_episode_rows_isolated`) MUST
        // evaluate IDENTICAL sample_count, fallback_level, threshold, and readiness with
        // ZERO `TenantGlobal` cross-target leakage!
        let now = chrono::DateTime::from_timestamp_millis(1_760_000_000_000).unwrap();
        let now_ms = now.timestamp_millis();
        let mk_row = |slug: &str, i: i64, bits: f64, total: i64| EpisodeCalibrationRow {
            matched_slug: slug.to_string(),
            measurements_json: serde_json::to_value(vec![BaselineMeasurementRecord {
                deviation_uid: format!("d-{slug}-{i}"),
                relation: format!("custom.{slug}"),
                family: "iam".to_string(),
                subject: "alice".to_string(),
                object: "role-1".to_string(),
                observed: 1.0,
                expected: 0.05,
                peer_expected: 0.02,
                surprise_bits: bits,
                active_days: 14,
                coverage: "established".to_string(),
                baseline_version: 2,
                shadow: false,
                privileged: false,
                origin_source_type: "aws_cloudtrail".to_string(),
                parser_quarantined: false,
                fast_lane_ewma: 0.0,
                lexical_perplexity_bits: 0.0,
                privileged_budget_30d: 0,
                event_time: now - Duration::hours(i + 1),
                exemplar_event_uids: Vec::new(),
            }])
            .unwrap(),
            asset_tier: Some("standard".to_string()),
            origin_source_types: vec!["aws_cloudtrail".to_string()],
            total_rel_episodes: total,
        };

        let mut slug_modes = HashMap::new();
        slug_modes.insert(
            "cold_sparse".to_string(),
            ("cold_sparse".to_string(), BaselineDefinitionMode::Categorical),
        );
        slug_modes.insert(
            "busy_other".to_string(),
            ("busy_other".to_string(), BaselineDefinitionMode::Categorical),
        );

        let mut batch_rows = Vec::new();
        let mut detail_sparse_rows = Vec::new();
        for i in 0..4i64 {
            let r = mk_row("cold_sparse", i, 5.0 + i as f64 * 0.2, 4);
            batch_rows.push(r.clone());
            detail_sparse_rows.push(r);
        }
        for i in 0..60i64 {
            batch_rows.push(mk_row("busy_other", i, 12.0 + (i % 3) as f64 * 0.1, 60));
        }

        let denied = BTreeSet::new();
        let summary_cals = ingest_baseline_episode_rows_isolated(
            "acme",
            batch_rows,
            &slug_modes,
            30,
            now_ms,
            &denied,
        );
        let mut detail_cal = StratumCalibrator::default();
        ingest_baseline_episode_rows(
            &mut detail_cal,
            "acme",
            detail_sparse_rows,
            &slug_modes,
            30,
            now_ms,
            &denied,
        );

        let key = StratumKey::for_target_with_unit(
            "acme",
            CalibrationTargetKind::CustomBaseline,
            CalibrationUnit::SurpriseBits,
            "cold_sparse",
        );
        let window_ms = Some(30 * 86_400_000);
        let r_summary =
            summary_cals["cold_sparse"].evaluate_readiness_in_window(&key, now_ms, window_ms, None);
        let r_detail = detail_cal.evaluate_readiness_in_window(&key, now_ms, window_ms, None);
        assert_eq!(r_summary.sample_count, 4);
        assert_eq!(r_summary.sample_count, r_detail.sample_count);
        assert_eq!(r_summary.fallback_level, r_detail.fallback_level);
        assert_eq!(r_summary.recommended_threshold, r_detail.recommended_threshold);
        assert_eq!(r_summary.ready_for_promotion, r_detail.ready_for_promotion);
        assert_ne!(
            r_detail.fallback_level,
            StratumFallbackLevel::TenantGlobal,
            "isolated detail must NEVER borrow busy_other's TenantGlobal mass!"
        );
    }

    #[test]
    fn fable_r5_p2_36_shared_detail_and_summary_schema_compatibility_sql() {
        let primary_open = build_baseline_episode_calibration_sql("be.asset_tier", false);
        let legacy_open = build_baseline_episode_calibration_sql("NULL::text", false);
        let legacy_restricted = build_baseline_episode_calibration_sql("NULL::text", true);

        // Both primary and N-1 fallback queries enforce lower + upper bounds and deterministic ordering.
        for sql in [&primary_open, &legacy_open, &legacy_restricted] {
            assert!(sql.contains("be.last_seen >= $2"));
            assert!(sql.contains("be.last_seen <= $7"));
            assert!(sql.contains("ORDER BY matched_slug ASC, last_seen DESC, id DESC"));
        }
        assert!(primary_open.contains("be.asset_tier AS asset_tier"));
        assert!(legacy_open.contains("NULL::text AS asset_tier"));
        assert!(!legacy_open.contains("be.asset_tier"));
        assert!(legacy_restricted.contains("cardinality(be.origin_source_types) > 0"));
    }
}
