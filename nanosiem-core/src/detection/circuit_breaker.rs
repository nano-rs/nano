// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6532: Shared Open-Core Storm Breaker Persistence, High-Diversity Chain
//! Reserve, and MSSP Fleet Sensor Storm Detection.
//!
//! Lives in `nanosiem-core` so BOTH `nanosiem-rules` (`CaseStormBreaker` /
//! `StormBreakerCaseGroupingHook`) AND `nanosiem-core::fusion` share one source
//! of truth for:
//! 1. [`StormLane`] (`Standard` 20/15m vs `HighDiversityChain` 10/15m reserve
//!    for `>= 3`-family fusion chains or approved critical tripwires).
//! 2. [`PgStormBreakerStore`] backing `case_storm_breaker_buckets` so restarts
//!    and multi-replica `nanosiem-jobs` converge on accurate bucket counts.
//! 3. [`FleetSensorStormDetector`] backing `fusion_fleet_sensor_hits` (MSSP
//!    5-tenant / 10-minute fleet storm collapse with critical & `>= 3`-family
//!    exemptions).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::models::Alert;

/// Env var for the dedicated `>= 3`-family chain reserve per rolling 15-minute window.
pub const ENV_HIGH_DIVERSITY_RESERVE_15M: &str = "NANO_CASE_STORM_HIGH_DIVERSITY_RESERVE_15M";

/// Default dedicated case reserve for high-diversity (`>= 3`-family) fusion chains per 15m.
pub const DEFAULT_HIGH_DIVERSITY_RESERVE_PER_15M: usize = 10;

/// Minimum distinct evidence families required to qualify for the dedicated
/// high-diversity chain reserve and fleet-storm exemption.
pub const HIGH_DIVERSITY_MIN_FAMILIES: usize = 3;

/// Default MSSP fleet sensor storm threshold: same non-critical sensor tripping
/// across `>= 5` distinct tenants within 10 minutes.
pub const DEFAULT_FLEET_STORM_TENANT_THRESHOLD: usize = 5;

/// Default MSSP fleet sensor storm rolling window in seconds (10 minutes).
pub const DEFAULT_FLEET_STORM_WINDOW_SECS: i64 = 600;

/// Deterministic synthetic rule UUID for fusion-delivered chain alerts when
/// `alert.rule_id` is `None`, ensuring fusion chains are accounted in the
/// dedicated [`StormLane::HighDiversityChain`] 10/15m reserve bucket instead
/// of bypassing storm accounting.
///
/// Value: `01960000-0000-7000-8000-667573696f6e` ("fusion" ASCII suffix).
pub const FUSION_CHAIN_STORM_RULE_ID: Uuid =
    Uuid::from_u128(0x0196_0000_0000_7000_8000_6675_7369_6f6e);

/// Partition lane for [`CaseStormBreaker`] so noisy single-rule storms never
/// bury quiet high-diversity (`>= 3`-family) chains into a roll-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StormLane {
    /// Standard per-rule bucket (default 20 new cases / 15m).
    Standard,
    /// Dedicated high-diversity chain reserve (default 10 new cases / 15m) for
    /// `>= 3`-family entity fusion chains and human-approved critical tripwires.
    HighDiversityChain,
}

impl StormLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::HighDiversityChain => "high_diversity_chain",
        }
    }

    pub fn grouping_key_prefix(self) -> &'static str {
        match self {
            Self::Standard => "storm_rollup",
            Self::HighDiversityChain => "storm_rollup:hd",
        }
    }
}

/// Inspect an alert's `matched_events` payload to determine whether it qualifies
/// for the dedicated [`StormLane::HighDiversityChain`] reserve.
///
/// Qualifies when any event carries fusion provenance indicating either:
/// - `_nano_fusion_family_count >= 3`
/// - `_nano_fusion_families` array with `len() >= 3`
/// - `_nano_fusion_critical_tripwire == true`
pub fn classify_alert_storm_lane(alert: &Alert) -> StormLane {
    let qualifies_item = |obj: &serde_json::Value| -> bool {
        let Some(map) = obj.as_object() else {
            return false;
        };
        if map
            .get("_nano_fusion_critical_tripwire")
            .and_then(|v| v.as_bool())
            == Some(true)
        {
            return true;
        }
        if map
            .get("_nano_fusion_family_count")
            .and_then(|v| v.as_u64())
            .is_some_and(|n| n as usize >= HIGH_DIVERSITY_MIN_FAMILIES)
        {
            return true;
        }
        if map
            .get("_nano_fusion_families")
            .and_then(|v| v.as_array())
            .is_some_and(|arr| arr.len() >= HIGH_DIVERSITY_MIN_FAMILIES)
        {
            return true;
        }
        false
    };

    match &alert.matched_events {
        serde_json::Value::Array(items) if items.iter().any(qualifies_item) => {
            StormLane::HighDiversityChain
        }
        serde_json::Value::Object(_) if qualifies_item(&alert.matched_events) => {
            StormLane::HighDiversityChain
        }
        _ => StormLane::Standard,
    }
}

/// Returns `true` when `alert` was produced by deterministic entity fusion
/// (`_nano_producer_lineage == "fusion"` or `_nano_fusion_trigger` present),
/// ensuring BOTH 2-family (`Standard` lane) and `>= 3`-family / tripwire
/// (`HighDiversityChain` lane) fusion alerts are governed by `CaseStormBreaker`.
pub fn is_fusion_alert(alert: &Alert) -> bool {
    let matches_item = |obj: &serde_json::Value| -> bool {
        let Some(map) = obj.as_object() else {
            return false;
        };
        map.get("_nano_producer_lineage")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("fusion"))
            || map.contains_key("_nano_fusion_trigger")
            || map.contains_key("_nano_fusion_family_count")
    };
    match &alert.matched_events {
        serde_json::Value::Array(items) => items.iter().any(matches_item),
        serde_json::Value::Object(_) => matches_item(&alert.matched_events),
        _ => false,
    }
}

/// Deterministic durable storm episode ID derived from `(window_bucket)`,
/// tagged with the high bit so durable PG episodes never collide with local
/// monotonic `next_episode_id` values and stay stable across calls/replicas
/// within the same storm bucket.
pub fn durable_storm_episode_id(window_bucket: i64) -> u64 {
    (window_bucket as u64 & 0x7FFF_FFFF_FFFF_FFFF) | (1u64 << 63)
}

/// Normalize an optional tenant label to the durable Postgres partition key.
pub fn normalize_storm_tenant(tenant_id: Option<&str>) -> String {
    tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("global")
        .to_string()
}

/// Compute the deterministic window bucket index for `now` and `window_secs`.
pub fn storm_window_bucket(now: DateTime<Utc>, window_secs: u64) -> i64 {
    let span = i64::try_from(window_secs.max(1)).unwrap_or(900);
    now.timestamp().div_euclid(span)
}

/// Durable bucket snapshot read from `case_storm_breaker_buckets`.
#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct PgStormBucketState {
    pub tenant_id: String,
    pub lane: String,
    pub rule_id: Uuid,
    pub window_bucket: i64,
    pub window_secs: i32,
    pub new_case_count: i32,
    pub overflow_attempts: i64,
    pub rolled_up_count: i64,
    pub grouping_key: Option<String>,
    pub rollup_case_id: Option<Uuid>,
    pub rollup_case_number: Option<i64>,
    pub window_started_at: DateTime<Utc>,
    pub last_new_case_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Durable PostgreSQL backing store for `CaseStormBreaker` (`case_storm_breaker_buckets`).
#[derive(Debug, Clone)]
pub struct PgStormBreakerStore {
    pool: PgPool,
}

impl PgStormBreakerStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Read the active window bucket state for `(tenant_id, lane, rule_id)` at `now`.
    /// Inspects the current bucket AND the immediately preceding bucket ONLY when
    /// the preceding bucket's `last_new_case_at` falls strictly inside the rolling
    /// `window_secs` interval (NEVER `updated_at`, so `record_overflow_attempt`
    /// cannot artificially hold a storm open ~2x!).
    pub async fn read_rolling_window_state(
        &self,
        tenant_id: Option<&str>,
        lane: StormLane,
        rule_id: Uuid,
        window_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<RollingBucketSummary, sqlx::Error> {
        let tenant = normalize_storm_tenant(tenant_id);
        let bucket = storm_window_bucket(now, window_secs);
        let cutoff = now - Duration::seconds(i64::try_from(window_secs.max(1)).unwrap_or(900));

        let rows: Vec<PgStormBucketState> = sqlx::query_as(
            r#"
            SELECT tenant_id, lane, rule_id, window_bucket, window_secs,
                   new_case_count, overflow_attempts, rolled_up_count,
                   grouping_key, rollup_case_id, rollup_case_number,
                   window_started_at, last_new_case_at, updated_at
            FROM case_storm_breaker_buckets
            WHERE tenant_id = $1
              AND lane = $2
              AND rule_id = $3
              AND (
                  window_bucket = $4
                  OR (window_bucket = $5 AND COALESCE(last_new_case_at, window_started_at) > $6)
              )
            ORDER BY window_bucket DESC
            "#,
        )
        .bind(&tenant)
        .bind(lane.as_str())
        .bind(rule_id)
        .bind(bucket)
        .bind(bucket.saturating_sub(1))
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?;

        Ok(summarize_rolling_buckets_at(&rows, bucket, cutoff))
    }

    /// Atomically increment `new_case_count` and advance `last_new_case_at` for
    /// `(tenant_id, lane, rule_id, window_bucket)`.
    pub async fn record_new_case(
        &self,
        tenant_id: Option<&str>,
        lane: StormLane,
        rule_id: Uuid,
        window_secs: u64,
        now: DateTime<Utc>,
    ) -> Result<PgStormBucketState, sqlx::Error> {
        let tenant = normalize_storm_tenant(tenant_id);
        let bucket = storm_window_bucket(now, window_secs);
        let window_secs_i32 = i32::try_from(window_secs.max(1)).unwrap_or(900);

        sqlx::query_as(
            r#"
            INSERT INTO case_storm_breaker_buckets (
                tenant_id, lane, rule_id, window_bucket, window_secs,
                new_case_count, window_started_at, last_new_case_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, 1, $6, $6, $6)
            ON CONFLICT (tenant_id, lane, rule_id, window_bucket)
            DO UPDATE SET
                new_case_count = case_storm_breaker_buckets.new_case_count + 1,
                last_new_case_at = GREATEST(
                    COALESCE(case_storm_breaker_buckets.last_new_case_at, EXCLUDED.last_new_case_at),
                    EXCLUDED.last_new_case_at
                ),
                updated_at = GREATEST(case_storm_breaker_buckets.updated_at, EXCLUDED.updated_at)
            RETURNING tenant_id, lane, rule_id, window_bucket, window_secs,
                      new_case_count, overflow_attempts, rolled_up_count,
                      grouping_key, rollup_case_id, rollup_case_number,
                      window_started_at, last_new_case_at, updated_at
            "#,
        )
        .bind(&tenant)
        .bind(lane.as_str())
        .bind(rule_id)
        .bind(bucket)
        .bind(window_secs_i32)
        .bind(now)
        .fetch_one(&self.pool)
        .await
    }

    /// Atomically record an overflow attempt (and optional roll-up case metadata)
    /// into `case_storm_breaker_buckets`. Deliberately does NOT update
    /// `last_new_case_at` so overflow traffic cannot extend a storm window.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_overflow_attempt(
        &self,
        tenant_id: Option<&str>,
        lane: StormLane,
        rule_id: Uuid,
        window_secs: u64,
        grouping_key: &str,
        now: DateTime<Utc>,
    ) -> Result<PgStormBucketState, sqlx::Error> {
        let tenant = normalize_storm_tenant(tenant_id);
        let bucket = storm_window_bucket(now, window_secs);
        let window_secs_i32 = i32::try_from(window_secs.max(1)).unwrap_or(900);

        sqlx::query_as(
            r#"
            INSERT INTO case_storm_breaker_buckets (
                tenant_id, lane, rule_id, window_bucket, window_secs,
                new_case_count, overflow_attempts, grouping_key,
                window_started_at, last_new_case_at, updated_at
            )
            VALUES ($1, $2, $3, $4, $5, 0, 1, $6, $7, NULL, $7)
            ON CONFLICT (tenant_id, lane, rule_id, window_bucket)
            DO UPDATE SET
                overflow_attempts = case_storm_breaker_buckets.overflow_attempts + 1,
                grouping_key = COALESCE(case_storm_breaker_buckets.grouping_key, EXCLUDED.grouping_key),
                updated_at = GREATEST(case_storm_breaker_buckets.updated_at, EXCLUDED.updated_at)
            RETURNING tenant_id, lane, rule_id, window_bucket, window_secs,
                      new_case_count, overflow_attempts, rolled_up_count,
                      grouping_key, rollup_case_id, rollup_case_number,
                      window_started_at, last_new_case_at, updated_at
            "#,
        )
        .bind(&tenant)
        .bind(lane.as_str())
        .bind(rule_id)
        .bind(bucket)
        .bind(window_secs_i32)
        .bind(grouping_key)
        .bind(now)
        .fetch_one(&self.pool)
        .await
    }

    /// Persist the confirmed roll-up case `(id, case_number)` and optionally
    /// increment `rolled_up_count` when `newly_attached == true`.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_rollup_stored(
        &self,
        tenant_id: Option<&str>,
        lane: StormLane,
        rule_id: Uuid,
        window_secs: u64,
        case_id: Uuid,
        case_number: i64,
        newly_attached: bool,
        now: DateTime<Utc>,
    ) -> Result<(), sqlx::Error> {
        let tenant = normalize_storm_tenant(tenant_id);
        let bucket = storm_window_bucket(now, window_secs);
        let inc: i64 = if newly_attached { 1 } else { 0 };

        sqlx::query(
            r#"
            UPDATE case_storm_breaker_buckets
            SET rollup_case_id = $5,
                rollup_case_number = $6,
                rolled_up_count = rolled_up_count + $7,
                updated_at = GREATEST(updated_at, $8)
            WHERE tenant_id = $1
              AND lane = $2
              AND rule_id = $3
              AND window_bucket = $4
            "#,
        )
        .bind(&tenant)
        .bind(lane.as_str())
        .bind(rule_id)
        .bind(bucket)
        .bind(case_id)
        .bind(case_number)
        .bind(inc)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Prune stale bucket rows older than `cutoff` to keep the table compact.
    pub async fn prune_older_than(&self, cutoff: DateTime<Utc>) -> Result<u64, sqlx::Error> {
        let res = sqlx::query("DELETE FROM case_storm_breaker_buckets WHERE updated_at < $1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

/// Aggregated rolling-window state across the current + overlapping prior bucket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RollingBucketSummary {
    pub rolling_new_cases: usize,
    pub current_overflow_attempts: u64,
    pub current_rolled_up_count: u64,
    pub grouping_key: Option<String>,
    pub rollup_case_id: Option<Uuid>,
    pub rollup_case_number: Option<i64>,
    pub window_started_at: Option<DateTime<Utc>>,
}

/// Pure helper summarizing current + overlapping previous bucket rows so
/// multi-replica bucket roll-ups are deterministically testable without PG.
pub fn summarize_rolling_buckets(
    rows: &[PgStormBucketState],
    current_bucket: i64,
) -> RollingBucketSummary {
    summarize_rolling_buckets_at(rows, current_bucket, DateTime::<Utc>::MIN_UTC)
}

/// Time-bounded variant of [`summarize_rolling_buckets`] verifying that any
/// preceding bucket row contributes ONLY when its `last_new_case_at` (never
/// `updated_at` bumped by overflow traffic!) falls strictly after `cutoff`.
pub fn summarize_rolling_buckets_at(
    rows: &[PgStormBucketState],
    current_bucket: i64,
    cutoff: DateTime<Utc>,
) -> RollingBucketSummary {
    let mut summary = RollingBucketSummary::default();
    for row in rows {
        if row.window_bucket < current_bucket {
            let effective_new_ts = row.last_new_case_at.unwrap_or(row.window_started_at);
            if effective_new_ts <= cutoff {
                continue;
            }
        }
        if row.new_case_count > 0 {
            summary.rolling_new_cases = summary
                .rolling_new_cases
                .saturating_add(row.new_case_count as usize);
        }
        if row.window_bucket == current_bucket {
            summary.current_overflow_attempts = row.overflow_attempts.max(0) as u64;
            summary.current_rolled_up_count = row.rolled_up_count.max(0) as u64;
            summary.grouping_key = row.grouping_key.clone();
            summary.rollup_case_id = row.rollup_case_id;
            summary.rollup_case_number = row.rollup_case_number;
            summary.window_started_at = Some(row.window_started_at);
        } else if summary.rollup_case_id.is_none() && row.rollup_case_id.is_some() {
            summary.grouping_key = row.grouping_key.clone();
            summary.rollup_case_id = row.rollup_case_id;
            summary.rollup_case_number = row.rollup_case_number;
            summary.window_started_at = Some(row.window_started_at);
        }
    }
    summary
}

// ============================================================================
// MSSP Fleet Sensor Storm Collapse (5+ distinct tenants in 10 minutes)
// ============================================================================

/// Configuration for [`FleetSensorStormDetector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetStormConfig {
    /// Minimum distinct tenants tripping the same non-critical sensor within
    /// `window_secs` before suppressing fleet storm noise. Default: `5`.
    pub distinct_tenant_threshold: usize,
    /// Rolling window in seconds. Default: `600` (10 minutes).
    pub window_secs: i64,
}

impl Default for FleetStormConfig {
    fn default() -> Self {
        Self {
            distinct_tenant_threshold: DEFAULT_FLEET_STORM_TENANT_THRESHOLD,
            window_secs: DEFAULT_FLEET_STORM_WINDOW_SECS,
        }
    }
}

/// Verdict returned by [`FleetSensorStormDetector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FleetStormVerdict {
    /// Normal traffic below cross-tenant fleet storm threshold.
    Allow { distinct_tenants: usize },
    /// High-priority exemption: critical tripwires and `>= 3`-family fusion
    /// chains are NEVER suppressed by a fleet sensor storm.
    Exempt {
        reason: &'static str,
        distinct_tenants: usize,
    },
    /// Same non-critical sensor tripped across `>= threshold` distinct tenants
    /// within the rolling 10-minute window -> collapse into 1 fleet notice.
    SuppressFleetStorm {
        sensor_id: String,
        distinct_tenants: usize,
        window_secs: i64,
    },
}

impl FleetStormVerdict {
    pub fn is_suppressed(&self) -> bool {
        matches!(self, Self::SuppressFleetStorm { .. })
    }
}

/// In-memory + optional PostgreSQL (`fusion_fleet_sensor_hits`) MSSP cross-tenant
/// fleet sensor storm detector.
#[derive(Debug, Clone)]
pub struct FleetSensorStormDetector {
    config: FleetStormConfig,
    /// sensor_id -> (tenant_id -> last_hit_at)
    hits: Arc<Mutex<HashMap<String, HashMap<String, DateTime<Utc>>>>>,
    pg_pool: Option<PgPool>,
}

impl Default for FleetSensorStormDetector {
    fn default() -> Self {
        Self::new(FleetStormConfig::default())
    }
}

impl FleetSensorStormDetector {
    pub fn new(config: FleetStormConfig) -> Self {
        Self {
            config: FleetStormConfig {
                distinct_tenant_threshold: config.distinct_tenant_threshold.max(1),
                window_secs: config.window_secs.max(60),
            },
            hits: Arc::new(Mutex::new(HashMap::new())),
            pg_pool: None,
        }
    }

    pub fn with_pg_pool(mut self, pool: PgPool) -> Self {
        self.pg_pool = Some(pool);
        self
    }

    pub fn config(&self) -> FleetStormConfig {
        self.config
    }

    /// Synchronous in-memory evaluation (fast path + deterministic unit tests).
    ///
    /// Critical sensors (`is_critical == true`) and `>= 3`-family fusion chains
    /// (`family_count >= 3`) are ALWAYS exempt from fleet storm suppression.
    pub fn record_and_check_at(
        &self,
        sensor_id: &str,
        tenant_id: &str,
        is_critical: bool,
        family_count: usize,
        now: DateTime<Utc>,
    ) -> FleetStormVerdict {
        let sensor = sensor_id.trim();
        let tenant = tenant_id.trim();
        if sensor.is_empty() || tenant.is_empty() {
            return FleetStormVerdict::Allow {
                distinct_tenants: 0,
            };
        }

        let cutoff = now - Duration::seconds(self.config.window_secs);
        let distinct_tenants = {
            let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
            // Prune stale tenant entries across tracked sensors and drop empty keys (P2-1).
            map.retain(|_, tenants| {
                tenants.retain(|_, ts| *ts > cutoff);
                !tenants.is_empty()
            });
            let entry = map.entry(sensor.to_string()).or_default();
            entry.insert(tenant.to_string(), now);
            entry.len()
        };

        self.evaluate_verdict(sensor, is_critical, family_count, distinct_tenants)
    }

    /// Durable PostgreSQL-backed evaluation (`fusion_fleet_sensor_hits`) across
    /// replicas; falls back cleanly to the in-memory fast path if no pool is
    /// configured or on transient DB error.
    pub async fn record_and_check_durable_at(
        &self,
        sensor_id: &str,
        tenant_id: &str,
        is_critical: bool,
        family_count: usize,
        now: DateTime<Utc>,
    ) -> FleetStormVerdict {
        let local = self.record_and_check_at(sensor_id, tenant_id, is_critical, family_count, now);
        let Some(ref pool) = self.pg_pool else {
            return local;
        };
        let sensor = sensor_id.trim();
        let tenant = tenant_id.trim();
        if sensor.is_empty() || tenant.is_empty() {
            return local;
        }

        let bucket_minute = now.timestamp().div_euclid(60);
        let min_bucket_minute = (now - Duration::seconds(self.config.window_secs))
            .timestamp()
            .div_euclid(60);

        let write_res = sqlx::query(
            r#"
            INSERT INTO fusion_fleet_sensor_hits (
                sensor_id, tenant_id, bucket_minute, hit_count, is_critical, first_hit_at, last_hit_at
            )
            VALUES ($1, $2, $3, 1, $4, $5, $5)
            ON CONFLICT (sensor_id, tenant_id, bucket_minute)
            DO UPDATE SET
                hit_count = fusion_fleet_sensor_hits.hit_count + 1,
                is_critical = fusion_fleet_sensor_hits.is_critical OR EXCLUDED.is_critical,
                last_hit_at = GREATEST(fusion_fleet_sensor_hits.last_hit_at, EXCLUDED.last_hit_at)
            "#,
        )
        .bind(sensor)
        .bind(tenant)
        .bind(bucket_minute)
        .bind(is_critical)
        .bind(now)
        .execute(pool)
        .await;

        if let Err(err) = write_res {
            tracing::warn!(
                sensor_id = %sensor,
                tenant_id = %tenant,
                error = %format!("{err:#}"),
                "Failed writing fusion_fleet_sensor_hits; using local fleet storm state"
            );
            return local;
        }

        let count_res: Result<i64, sqlx::Error> = sqlx::query_scalar(
            r#"
            SELECT COUNT(DISTINCT tenant_id)
            FROM fusion_fleet_sensor_hits
            WHERE sensor_id = $1
              AND bucket_minute >= $2
              AND last_hit_at > $3
            "#,
        )
        .bind(sensor)
        .bind(min_bucket_minute)
        .bind(now - Duration::seconds(self.config.window_secs))
        .fetch_one(pool)
        .await;

        match count_res {
            Ok(distinct) => self.evaluate_verdict(
                sensor,
                is_critical,
                family_count,
                distinct.max(0) as usize,
            ),
            Err(err) => {
                tracing::warn!(
                    sensor_id = %sensor,
                    error = %format!("{err:#}"),
                    "Failed querying fusion_fleet_sensor_hits; using local fleet storm state"
                );
                local
            }
        }
    }

    fn evaluate_verdict(
        &self,
        sensor_id: &str,
        is_critical: bool,
        family_count: usize,
        distinct_tenants: usize,
    ) -> FleetStormVerdict {
        if is_critical {
            return FleetStormVerdict::Exempt {
                reason: "critical_tripwire",
                distinct_tenants,
            };
        }
        if family_count >= HIGH_DIVERSITY_MIN_FAMILIES {
            return FleetStormVerdict::Exempt {
                reason: "high_diversity_chain",
                distinct_tenants,
            };
        }
        if distinct_tenants >= self.config.distinct_tenant_threshold {
            FleetStormVerdict::SuppressFleetStorm {
                sensor_id: sensor_id.to_string(),
                distinct_tenants,
                window_secs: self.config.window_secs,
            }
        } else {
            FleetStormVerdict::Allow { distinct_tenants }
        }
    }

    /// Number of distinct sensor keys currently retained in memory (for tests/metrics).
    pub fn tracked_sensor_count(&self) -> usize {
        self.hits.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Return the set of currently active tenants for `sensor_id` within the window.
    pub fn active_tenants_at(&self, sensor_id: &str, now: DateTime<Utc>) -> HashSet<String> {
        let cutoff = now - Duration::seconds(self.config.window_secs);
        let map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        map.get(sensor_id.trim())
            .map(|tenants| {
                tenants
                    .iter()
                    .filter(|(_, ts)| **ts > cutoff)
                    .map(|(t, _)| t.clone())
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AlertStatus, Severity};

    fn sample_alert(matched_events: serde_json::Value) -> Alert {
        Alert {
            id: Uuid::new_v4(),
            rule_id: None,
            rule_name: Some("Fusion Test".to_string()),
            rule_query: None,
            severity: Severity::High,
            status: AlertStatus::New,
            disposition: None,
            matched_events,
            matched_event_count: Some(1),
            event_hash: None,
            assigned_to: None,
            assigned_by: None,
            assigned_at: None,
            assignee_name: None,
            acknowledged_by: None,
            acknowledged_at: None,
            closed_by: None,
            closed_at: None,
            created_at: Utc::now(),
            triage_verdict: None,
            triage_confidence: None,
            triage_verdict_details: None,
            case_id: None,
            kind: "risk_notable".to_string(),
            source_id: None,
            source_types: vec!["windows_event".to_string()],
        }
    }

    #[test]
    fn classify_alert_storm_lane_routes_three_family_chains_and_tripwires_to_reserve() {
        let standard = sample_alert(serde_json::json!([{"device": {"hostname": "wks-01"}}]));
        assert_eq!(classify_alert_storm_lane(&standard), StormLane::Standard);

        let two_families = sample_alert(serde_json::json!([{
            "_nano_fusion_family_count": 2,
            "_nano_fusion_families": ["execution", "identity_session"]
        }]));
        assert_eq!(classify_alert_storm_lane(&two_families), StormLane::Standard);

        let three_families = sample_alert(serde_json::json!([{
            "_nano_fusion_family_count": 3,
            "_nano_fusion_families": ["execution", "identity_session", "credential_abuse"]
        }]));
        assert_eq!(
            classify_alert_storm_lane(&three_families),
            StormLane::HighDiversityChain
        );

        let tripwire = sample_alert(serde_json::json!([{
            "_nano_fusion_critical_tripwire": true
        }]));
        assert_eq!(
            classify_alert_storm_lane(&tripwire),
            StormLane::HighDiversityChain
        );
    }

    #[test]
    fn summarize_rolling_buckets_sums_across_boundary_for_multi_replica_convergence() {
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_900, 0).unwrap();
        let rule_id = Uuid::new_v4();
        let cur = storm_window_bucket(t0, 900);
        let prev_case = Uuid::new_v4();

        let rows = vec![
            PgStormBucketState {
                tenant_id: "acme".to_string(),
                lane: StormLane::Standard.as_str().to_string(),
                rule_id,
                window_bucket: cur,
                window_secs: 900,
                new_case_count: 12,
                overflow_attempts: 3,
                rolled_up_count: 2,
                grouping_key: Some("storm_rollup:acme:cur".to_string()),
                rollup_case_id: Some(prev_case),
                rollup_case_number: Some(77),
                window_started_at: t0,
                last_new_case_at: Some(t0),
                updated_at: t0,
            },
            PgStormBucketState {
                tenant_id: "acme".to_string(),
                lane: StormLane::Standard.as_str().to_string(),
                rule_id,
                window_bucket: cur - 1,
                window_secs: 900,
                new_case_count: 9,
                overflow_attempts: 0,
                rolled_up_count: 0,
                grouping_key: None,
                rollup_case_id: None,
                rollup_case_number: None,
                window_started_at: t0 - Duration::seconds(600),
                last_new_case_at: Some(t0 - Duration::seconds(100)),
                updated_at: t0 - Duration::seconds(100),
            },
        ];

        let summary = summarize_rolling_buckets_at(&rows, cur, t0 - Duration::seconds(900));
        assert_eq!(summary.rolling_new_cases, 21);
        assert_eq!(summary.current_overflow_attempts, 3);
        assert_eq!(summary.current_rolled_up_count, 2);
        assert_eq!(summary.rollup_case_id, Some(prev_case));
        assert_eq!(summary.rollup_case_number, Some(77));

        // P1-4 regression: overflow attempts bumping `updated_at` on the prior bucket
        // MUST NOT keep an expired prior bucket alive past `cutoff` when `last_new_case_at <= cutoff`!
        let stale_prev_with_fresh_overflow = vec![PgStormBucketState {
            tenant_id: "acme".to_string(),
            lane: StormLane::Standard.as_str().to_string(),
            rule_id,
            window_bucket: cur - 1,
            window_secs: 900,
            new_case_count: 20,
            overflow_attempts: 50,
            rolled_up_count: 50,
            grouping_key: Some("storm_rollup:acme:prev".to_string()),
            rollup_case_id: Some(prev_case),
            rollup_case_number: Some(77),
            window_started_at: t0 - Duration::seconds(1_200),
            last_new_case_at: Some(t0 - Duration::seconds(1_000)),
            // Updated recently by overflow traffic, but NO new case inside rolling 900s window!
            updated_at: t0 - Duration::seconds(10),
        }];
        let cleared = summarize_rolling_buckets_at(
            &stale_prev_with_fresh_overflow,
            cur,
            t0 - Duration::seconds(900),
        );
        assert_eq!(
            cleared.rolling_new_cases, 0,
            "expired prior bucket must not stay open just because overflow bumped updated_at"
        );
    }

    #[test]
    fn fleet_sensor_storm_collapses_at_five_tenants_and_exempts_critical_and_high_diversity() {
        let detector = FleetSensorStormDetector::default();
        let t0 = DateTime::<Utc>::from_timestamp(1_760_400_000, 0).unwrap();

        // First 4 distinct tenants within 10m -> Allow.
        for i in 1..=4 {
            let verdict = detector.record_and_check_at(
                "fusion_t0_unusual_lolbin_exec",
                &format!("tenant-{i}"),
                false,
                1,
                t0 + Duration::seconds(i * 15),
            );
            assert_eq!(
                verdict,
                FleetStormVerdict::Allow {
                    distinct_tenants: i as usize
                }
            );
            assert!(!verdict.is_suppressed());
        }

        // 5th distinct tenant within 10m -> SuppressFleetStorm!
        let v5 = detector.record_and_check_at(
            "fusion_t0_unusual_lolbin_exec",
            "tenant-5",
            false,
            1,
            t0 + Duration::seconds(90),
        );
        assert_eq!(
            v5,
            FleetStormVerdict::SuppressFleetStorm {
                sensor_id: "fusion_t0_unusual_lolbin_exec".to_string(),
                distinct_tenants: 5,
                window_secs: 600,
            }
        );
        assert!(v5.is_suppressed());

        // Critical tripwire is ALWAYS exempt even during a 6-tenant fleet storm!
        let v_crit = detector.record_and_check_at(
            "fusion_t0_unusual_lolbin_exec",
            "tenant-6",
            true,
            1,
            t0 + Duration::seconds(100),
        );
        assert_eq!(
            v_crit,
            FleetStormVerdict::Exempt {
                reason: "critical_tripwire",
                distinct_tenants: 6,
            }
        );
        assert!(!v_crit.is_suppressed());

        // >=3-family fusion chain is ALWAYS exempt even during a fleet storm!
        let v_hd = detector.record_and_check_at(
            "fusion_t0_unusual_lolbin_exec",
            "tenant-7",
            false,
            3,
            t0 + Duration::seconds(110),
        );
        assert_eq!(
            v_hd,
            FleetStormVerdict::Exempt {
                reason: "high_diversity_chain",
                distinct_tenants: 7,
            }
        );
        assert!(!v_hd.is_suppressed());

        // After the 10-minute window passes, fleet storm self-clears cleanly.
        let v_clear = detector.record_and_check_at(
            "fusion_t0_unusual_lolbin_exec",
            "tenant-8",
            false,
            1,
            t0 + Duration::seconds(800),
        );
        assert_eq!(
            v_clear,
            FleetStormVerdict::Allow {
                distinct_tenants: 1
            }
        );
    }

    #[test]
    fn migration_466_is_strictly_additive_and_defines_required_tables() {
        let sql = include_str!(
            "../../../migrations/postgres/466_entity_fusion_and_storm_breaker.sql"
        );
        for table in [
            "entity_fusion_observations",
            "entity_fusion_state",
            "entity_fusion_shadow_events",
            "case_storm_breaker_buckets",
            "fusion_fleet_sensor_hits",
            "fusion_scan_ledger",
            "fusion_worker_watermarks",
            "entity_fusion_inbox",
        ] {
            assert!(
                sql.contains(&format!("CREATE TABLE IF NOT EXISTS {table}")),
                "migration 466 missing table {table}"
            );
        }
        assert!(!sql.to_ascii_uppercase().contains("DROP TABLE"));
        assert!(!sql.to_ascii_uppercase().contains("ALTER TABLE"));
    }
}
