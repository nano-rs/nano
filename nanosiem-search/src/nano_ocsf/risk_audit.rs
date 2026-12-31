// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native `nanostore` Detection Findings (`class_uid = 2004`), Risk Scoring & Platform Audit
//! Cutover (`NAN-6009`).
//!
//! Keeps all risk & audit `NanoOcsfBackend` methods cleanly isolated in one dedicated module
//! with zero ClickHouse dependencies:
//! 1. **OCSF 1.9.0 `class_uid = 2004` (`Detection Finding`)** event builder + alert entity/origin
//!    extraction for the stateless detection scheduler.
//! 2. **Native Risk Scoring** (`risk_entities`, `risk_overview`, `risk_time_windowed`,
//!    `risk_notable_count`, `risk_entity_activity`) over `class_uid = 2004` segments with exact
//!    4-tier TTL decay (`0-24h / 1-3d / 3-5d / 5-7d / >7d`), Postgres `risk_clears` boundary
//!    filtering, watchlist score weights, entity-type precedence, and fail-closed `ScopeSet` RBAC.
//! 3. **Native Platform Audit** (`query_audit_logs`, `export_audit_logs`, `audit_action_types`,
//!    `audit_resource_types`) over `source_type = "audit"` (`class_uid = 3002` & `6003`) segments
//!    with filtering, TypeID-aware case-insensitive `q` search, pagination, facets, and fail-closed
//!    `ScopeSet` / tenant RBAC isolation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use chrono::{DateTime, Duration, Utc};
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::query::npl::CiCompiledFilter;
use nano_spool::query::{optimize_plan, AggFunc, AggSpec, NplPlan, PipeStage, SortKey};
use nano_spool::storage::dremel::{
    ArrayStructStripe, ColumnData, COL_CLASS_UID, COL_EVENT_TIME_MS, COL_SOURCE_TYPE,
    COL_SOURCE_TYPE_ID,
};
use nano_spool::storage::{ColdSegmentRef, LiveStoreSnapshot, SegmentReader};
use nano_spool::types::{is_reserved_finding_source_type, CmpOp, FilterExpr, RbacScope};
use nanosiem_core::audit::query::normalize_audit_search;
use nanosiem_core::audit::{ClickHouseAuditEntry, ClickHouseAuditQuery, ROUTINE_AUDIT_ACTIONS};
use nanosiem_core::auth::{deny_bind_values, ScopeSet};
use nanosiem_core::risk::clickhouse_sql::{
    cleared_at_for, normalize_cleared_map, risk_entity_key, CLOUD_ACCOUNT_ENTITY_TYPE,
    ENTITY_TYPE_PRECEDENCE,
};
use nanosiem_core::risk::score_weights::{weighted_score, EntityScoreWeights};
use nanosiem_core::risk::{
    EntityDailyCount, EntityRiskSummary, RiskAnalyticsOverview, RiskDecayConfig, RiskFilter,
    RiskLevel, RiskNotableConfig, RiskTimeWindow, TimeWindowedRiskScore,
};
use nanosiem_core::EntitySignalSummary;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::backend::NanoOcsfBackend;
use crate::error::SearchError;

pub use nanosiem_rules::detection::nano_signals::finding_2004::{
    build_ocsf_detection_finding_2004, default_risk_score_for_severity,
    extract_origin_source_types, extract_risk_entity_from_alert, infer_risk_entity_type,
    infer_risk_entity_type_for_rows, map_subject_kind_to_risk_entity_type,
    ocsf_analytic_state_for_rule_mode, ocsf_observable_type_for_entity, ocsf_risk_level_for_score,
    DetectionFinding2004Input, OCSF_CLASS_DETECTION_FINDING,
};
use nanosiem_rules::detection::nano_signals::finding_2004::json_value_to_i64;
#[cfg(test)]
use nanosiem_rules::detection::nano_signals::finding_2004::MAX_FINDING_EVIDENCE_ITEM_BYTES;
pub use nanosiem_rules::detection::nano_signals::DEFAULT_NANO_OCSF_INGEST_URL;

/// Maximum number of raw audit rows scanned in a single nanostore query/export call on large hosts.
const AUDIT_SCAN_CAP: usize = 200_000;
/// Maximum number of finding rows scanned in a single risk aggregation call on large hosts.
const RISK_SCAN_CAP: usize = 500_000;
/// Hard ceiling for `risk_notable_count`, matching `MAX_RISK_RESULT_ROWS`.
const MAX_RISK_RESULT_ROWS: i64 = 1_000;

/// Cgroup-scaled audit scan ceiling (`50_000` on `<= 5_120 MiB`, `200_000` above).
fn configured_audit_scan_cap() -> usize {
    if nano_spool::sizing::effective_container_memory_mib() <= 5_120 {
        50_000
    } else {
        AUDIT_SCAN_CAP
    }
}

/// Cgroup-scaled risk finding scan ceiling (`100_000` on `<= 5_120 MiB`, `500_000` above).
fn configured_risk_scan_cap() -> usize {
    if nano_spool::sizing::effective_container_memory_mib() <= 5_120 {
        100_000
    } else {
        RISK_SCAN_CAP
    }
}

struct BlockingSemaphore {
    avail: Mutex<usize>,
    cvar: Condvar,
}

struct BlockingSemaphorePermit<'a>(&'a BlockingSemaphore);

impl BlockingSemaphore {
    fn new(permits: usize) -> Self {
        Self {
            avail: Mutex::new(permits.max(1)),
            cvar: Condvar::new(),
        }
    }

    fn acquire(&self) -> BlockingSemaphorePermit<'_> {
        let mut avail = self.avail.lock().unwrap_or_else(|e| e.into_inner());
        while *avail == 0 {
            avail = self.cvar.wait(avail).unwrap_or_else(|e| e.into_inner());
        }
        *avail -= 1;
        BlockingSemaphorePermit(self)
    }
}

impl Drop for BlockingSemaphorePermit<'_> {
    fn drop(&mut self) {
        let mut avail = self.0.avail.lock().unwrap_or_else(|e| e.into_inner());
        *avail += 1;
        self.0.cvar.notify_one();
    }
}

/// Shared concurrency semaphore (`2` permits on `<= 5_120 MiB`, `4` above) gating heavy risk and
/// audit row scans so concurrent API clicks cannot stack multiple multi-hundred-MiB scans.
static RISK_AUDIT_SCAN_SEM: OnceLock<BlockingSemaphore> = OnceLock::new();

fn acquire_risk_audit_scan_permit() -> BlockingSemaphorePermit<'static> {
    RISK_AUDIT_SCAN_SEM
        .get_or_init(|| {
            let permits = if nano_spool::sizing::effective_container_memory_mib() <= 5_120 {
                2
            } else {
                4
            };
            BlockingSemaphore::new(permits)
        })
        .acquire()
}

/// Resolve ALL configured `nanostore` HTTP ingest URLs from environment variables (WS3 P1-6).
///
/// Precedence:
/// 1. `NANO_OCSF_INGEST_URLS` (comma/whitespace-separated) + `NANO_OCSF_INGEST_URL` if distinct
/// 2. `http://127.0.0.1:18080/ingest` when `NANO_OCSF_DATA_DIR` is set and non-empty
/// 3. Empty `Vec` (ClickHouse mode)
pub fn resolve_nano_ocsf_ingest_urls() -> Vec<String> {
    let mut urls = Vec::new();
    if let Ok(raw_list) = std::env::var("NANO_OCSF_INGEST_URLS") {
        for part in raw_list.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = part.trim().trim_end_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.ends_with("/ingest") {
                trimmed.to_string()
            } else if let Some(base) = trimmed.strip_suffix("/health") {
                format!("{base}/ingest")
            } else {
                format!("{trimmed}/ingest")
            };
            if !urls.iter().any(|existing| existing == &normalized) {
                urls.push(normalized);
            }
        }
    }
    if let Ok(url) = std::env::var("NANO_OCSF_INGEST_URL") {
        let trimmed = url.trim();
        if !trimmed.is_empty() && !urls.iter().any(|existing| existing == trimmed) {
            urls.push(trimmed.to_string());
        }
    }
    if !urls.is_empty() {
        return urls;
    }
    if let Ok(dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        if !dir.trim().is_empty() {
            return vec![DEFAULT_NANO_OCSF_INGEST_URL.to_string()];
        }
    }
    Vec::new()
}

/// Resolve the primary `nanostore` HTTP ingest URL from environment variables.
///
/// Precedence:
/// 1. First entry of `NANO_OCSF_INGEST_URLS` (if set and non-empty)
/// 2. `NANO_OCSF_INGEST_URL` (if set and non-empty)
/// 3. `http://127.0.0.1:18080/ingest` when `NANO_OCSF_DATA_DIR` is set and non-empty
/// 4. `None` (ClickHouse mode)
pub fn resolve_nano_ocsf_ingest_url() -> Option<String> {
    resolve_nano_ocsf_ingest_urls().into_iter().next()
}

// ============================================================================
// 2. Native `nanostore` Risk Scoring Types & Engine
// ============================================================================

/// Overview result returned by [`NanoOcsfBackend::risk_overview`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoRiskOverview {
    pub overview_24h: RiskAnalyticsOverview,
    pub overview_7d: RiskAnalyticsOverview,
    /// `(entity_type, distinct_entities)` over the 7-day window, sorted by count DESC, type ASC.
    pub entity_types: Vec<(String, i64)>,
    /// `true` when the underlying finding scan or cold-tier read hit a row/byte cap (`A5.3`).
    #[serde(default)]
    pub truncated: bool,
    /// Explicit human-readable truncation / partial-scan warnings (`A5.3`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Explicit result envelope for native `nanostore` Risk queries carrying truncation and warning
/// metadata (`A5.3`) so callers never silently present capped rollups or result sets as complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoRiskQueryResult<T> {
    pub data: T,
    /// `true` when either the underlying finding scan (`RISK_SCAN_CAP` / `QueryResult.truncated`)
    /// or the result row limit capped returned data.
    pub truncated: bool,
    /// Explicit human-readable warnings explaining why results were truncated.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Explicit result envelope for native `nanostore` Audit log queries and exports (`A5.3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoAuditQueryResult {
    pub entries: Vec<ClickHouseAuditEntry>,
    pub total: u64,
    /// `true` when either the underlying audit scan (`AUDIT_SCAN_CAP` / `QueryResult.truncated`)
    /// or the query/export `limit` capped returned entries.
    pub truncated: bool,
    /// `true` specifically when the underlying scan hit its hard row/byte cap (meaning `total`
    /// is a lower bound rather than an exact total).
    pub scan_truncated: bool,
    /// Explicit human-readable warnings explaining any scan or result-limit truncation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Explicit result envelope for native `nanostore` Audit facet queries (`A5.3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoAuditFacetsResult {
    pub actions: Vec<String>,
    pub sources: Vec<String>,
    /// `true` when the underlying 90-day audit scan hit `AUDIT_SCAN_CAP` or `QueryResult.truncated`.
    pub truncated: bool,
    /// Explicit human-readable warnings explaining any partial-facet scan truncation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Internal scan output carrying both rows and explicit truncation/warning metadata (`A5.3`).
pub(crate) struct ScannedRows {
    rows: Vec<BTreeMap<String, Value>>,
    truncated: bool,
    warnings: Vec<String>,
    /// Execution tier reported by `nano-spool` (`"gear1-rust"`, `"gear2-duckdb"`, etc.),
    /// or `None` when the scan short-circuited before executing any query.
    #[allow(dead_code)]
    executed_gear: Option<String>,
}

impl ScannedRows {
    fn empty() -> Self {
        Self {
            rows: Vec::new(),
            truncated: false,
            warnings: Vec::new(),
            executed_gear: None,
        }
    }
}

/// Match operator for [`NanoWatchlistSuggestPattern`] (mirrors enterprise `SuggestOp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NanoWatchlistSuggestOp {
    Exact,
    Prefix,
    Suffix,
}

impl NanoWatchlistSuggestOp {
    pub fn code(self) -> u8 {
        match self {
            Self::Exact => 0,
            Self::Prefix => 1,
            Self::Suffix => 2,
        }
    }

    pub fn matches(self, lowered_entity: &str, text: &str) -> bool {
        match self {
            Self::Exact => lowered_entity == text,
            Self::Prefix => lowered_entity.starts_with(text),
            Self::Suffix => lowered_entity.ends_with(text),
        }
    }
}

/// One bound pattern for [`NanoOcsfBackend::risk_watchlist_suggest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoWatchlistSuggestPattern {
    pub group: u16,
    pub op: NanoWatchlistSuggestOp,
    pub text: String,
}

/// One observed entity row returned by [`NanoOcsfBackend::risk_watchlist_suggest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoWatchlistSuggestRow {
    pub value_index: u16,
    pub entity: String,
    pub entity_type: String,
    pub last_seen_us: i64,
    pub pattern_index: u32,
}

/// One `(hour bucket, rule, entity, clear side)` aggregate returned by
/// [`NanoOcsfBackend::risk_timeline_buckets`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoRiskTimelineBucket {
    pub hours_ago: u32,
    pub rule_id: String,
    pub rule_name: String,
    pub entity: String,
    pub cleared_at_us: i64,
    pub post_clear: bool,
    pub severity: String,
    pub fires: u64,
    pub score_sum: i64,
    pub last_fire_us: i64,
    pub last_fire_score: i32,
    pub mitre_tactics: Vec<String>,
}

/// Entity-grain decayed risk rollup computed natively from `nanostore` OCSF `2004` segments.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoRiskEntityRollup {
    pub entity: String,
    pub entity_type: String,
    /// Effective (watchlist-weighted) 24h decayed risk score.
    pub score_24h: i64,
    /// Effective (watchlist-weighted) 7d decayed risk score.
    pub score_7d: i64,
    /// Unweighted (base) 24h decayed risk score.
    pub base_decayed_score_24h: i64,
    /// Unweighted (base) 7d decayed risk score.
    pub base_decayed_score_7d: i64,
    /// Undecayed 24h raw score sum.
    pub raw_score_24h: i64,
    /// Undecayed 7d raw score sum.
    pub raw_score_7d: i64,
    /// Applied read-time watchlist weight (`0.0` when unweighted).
    pub watch_weight: f64,
    pub findings_24h: u64,
    pub findings_7d: u64,
    pub distinct_rules_24h: u64,
    pub distinct_rules_7d: u64,
    pub last_finding_at: Option<DateTime<Utc>>,
    pub last_rule_name: Option<String>,
    pub last_severity: Option<String>,
}

impl NanoRiskEntityRollup {
    /// Convert into [`EntityRiskSummary`] for `/api/risk/entities`.
    pub fn into_summary(self, window: RiskTimeWindow) -> EntityRiskSummary {
        let is_24h = matches!(window, RiskTimeWindow::Last24Hours);
        let (decayed, base, count) = if is_24h {
            (
                self.score_24h,
                self.base_decayed_score_24h,
                self.findings_24h,
            )
        } else {
            (
                self.score_7d,
                self.base_decayed_score_7d,
                self.findings_7d,
            )
        };
        let weight = Some(self.watch_weight).filter(|w| w.is_finite() && *w > 0.0);
        let risk_score = decayed.clamp(0, i32::MAX as i64) as i32;
        EntityRiskSummary {
            entity: self.entity,
            entity_type: self.entity_type,
            risk_score,
            signal_count: count.min(i32::MAX as u64) as i32,
            last_signal_at: self.last_finding_at,
            last_rule_name: self.last_rule_name,
            last_severity: self.last_severity,
            risk_level: RiskLevel::from_score(risk_score),
            base_risk_score: weight.map(|_| base.clamp(0, i32::MAX as i64) as i32),
            watch_weight: weight,
        }
    }

    /// Convert into [`TimeWindowedRiskScore`] for `/api/risk/time-windowed`.
    pub fn into_time_windowed(self) -> TimeWindowedRiskScore {
        let weight = Some(self.watch_weight).filter(|w| w.is_finite() && *w > 0.0);
        TimeWindowedRiskScore {
            entity: self.entity,
            entity_type: self.entity_type,
            risk_score_24h: self.raw_score_24h,
            risk_score_7d: self.raw_score_7d,
            decayed_score_24h: self.score_24h,
            decayed_score_7d: self.score_7d,
            finding_count_24h: self.findings_24h.min(i64::MAX as u64) as i64,
            finding_count_7d: self.findings_7d.min(i64::MAX as u64) as i64,
            last_finding_at: self.last_finding_at,
            last_rule_name: self.last_rule_name,
            last_severity: self.last_severity,
            base_decayed_score_24h: weight.map(|_| self.base_decayed_score_24h),
            base_decayed_score_7d: weight.map(|_| self.base_decayed_score_7d),
            watch_weight: weight,
        }
    }
}

/// Resolve per-finding `row_entity_type` matching `nanosiem_core::risk::clickhouse_sql::ENTITY_TYPE_SQL`.
fn resolve_finding_row_entity_type(entity: &str, stamped_type: &str) -> &'static str {
    if entity.contains('@') {
        return "email";
    }
    match stamped_type.trim().to_ascii_lowercase().as_str() {
        "ip" => return "ip",
        "hostname" | "host" => return "hostname",
        "user" => return "user",
        "hash" => return "hash",
        "cloud_account" => return CLOUD_ACCOUNT_ENTITY_TYPE,
        _ => {}
    }
    if entity.parse::<std::net::Ipv4Addr>().is_ok() || entity.parse::<std::net::Ipv6Addr>().is_ok() {
        return "ip";
    }
    if entity.contains('.') {
        return "hostname";
    }
    "user"
}

fn entity_type_precedence_rank(entity_type: &str) -> usize {
    ENTITY_TYPE_PRECEDENCE
        .iter()
        .position(|&t| t == entity_type)
        .unwrap_or(ENTITY_TYPE_PRECEDENCE.len())
}

/// Exact 4-tier TTL decay weight matching `nanosiem_core::risk::clickhouse_sql::DECAY_FACTOR_EXPR`.
fn finding_decay_factor(
    ts_us: i64,
    cutoff_24h_us: i64,
    cutoff_3d_us: i64,
    cutoff_5d_us: i64,
    cutoff_7d_us: i64,
    decay: &RiskDecayConfig,
) -> f64 {
    if ts_us >= cutoff_24h_us {
        decay.decay_0_24h
    } else if ts_us >= cutoff_3d_us {
        decay.decay_1_3d
    } else if ts_us >= cutoff_5d_us {
        decay.decay_3_5d
    } else if ts_us >= cutoff_7d_us {
        decay.decay_5_7d
    } else {
        0.0
    }
}

/// Decay band cut-offs (µs) for the `/api/risk` stepwise decay.
#[derive(Debug, Clone, Copy)]
struct AuditDecayCutoffs {
    cutoff_24h_us: i64,
    cutoff_3d_us: i64,
    cutoff_5d_us: i64,
    cutoff_7d_us: i64,
}

impl AuditDecayCutoffs {
    /// Decay band of `ts_us`: 0 = last 24h, 1 = 1-3d, 2 = 3-5d, 3 = 5-7d, `None` = older.
    fn band(&self, ts_us: i64) -> Option<usize> {
        if ts_us >= self.cutoff_24h_us {
            Some(0)
        } else if ts_us >= self.cutoff_3d_us {
            Some(1)
        } else if ts_us >= self.cutoff_5d_us {
            Some(2)
        } else if ts_us >= self.cutoff_7d_us {
            Some(3)
        } else {
            None
        }
    }

    fn factor(&self, ts_us: i64, decay: &RiskDecayConfig) -> f64 {
        finding_decay_factor(
            ts_us,
            self.cutoff_24h_us,
            self.cutoff_3d_us,
            self.cutoff_5d_us,
            self.cutoff_7d_us,
            decay,
        )
    }
}

/// Returns `true` when a `class_uid = 2004` segment header's complete `source_type_names`
/// inventory proves it contains ZERO internal NanoSIEM detection-finding sources (e.g., an
/// external customer or Etch-forged `gcp_logging`, `aws_guardduty`, or `crowdstrike_edr` segment),
/// so Risk Index readers can prune it before opening or downloading.
///
/// Conservative: returns `false` (keep for row-level filtering) when `source_type_ids` is empty,
/// contains catch-all quarantine `0`, omits any ID from `source_type_names`, or contains any empty
/// or internal detection-finding source name.
pub(crate) fn segment_is_exclusively_external_2004(
    source_type_ids: &[u16],
    source_type_names: &BTreeMap<u16, String>,
) -> bool {
    !source_type_ids.is_empty()
        && !source_type_ids.contains(&0)
        && !source_type_names.is_empty()
        && source_type_ids
            .iter()
            .all(|id| source_type_names.contains_key(id))
        && source_type_names.values().all(|name| {
            let lc = name.trim().to_ascii_lowercase();
            !lc.is_empty() && !is_reserved_finding_source_type(&lc)
        })
}

/// Returns `true` if a projected `class_uid = 2004` row belongs to NanoSIEM's internal
/// detection-finding pipeline rather than an external customer or Etch-forged `2004` source.
///
/// Backward-compatible with legacy/minimal rows where neither `source_type` nor
/// `metadata.log_source` is present; whenever either is present and non-empty, it MUST be a
/// RESERVED name ([`is_reserved_finding_source_type`]). The wider
/// [`super::adapter::is_detection_finding_source_name`] list is for hiding rows (RBAC): some of
/// its names (`signal`, `detection_findings`, ...) can be used by any log sender, so trusting
/// them here would let a sender write its own entity risk.
pub(crate) fn is_internal_detection_finding_row(row: &BTreeMap<String, Value>) -> bool {
    if let Some(st) = row_str(row, "source_type") {
        return is_reserved_finding_source_type(&st);
    }
    if let Some(ls) = row_str(row, "metadata.log_source") {
        return is_reserved_finding_source_type(&ls);
    }
    true
}

/// Pushed-down `source_type` filter restricting `class_uid = 2004` Risk scans to NanoSIEM's
/// internal detection-finding source names (plus legacy empty `source_type`, which is then
/// verified against `metadata.log_source` row-by-row) so external vendor/Etch `2004` rows never
/// crowd real findings out of `RISK_SCAN_CAP` or `SIGNALS_RISK_SCAN_CAP`.
pub(crate) fn internal_detection_finding_source_filter() -> FilterExpr {
    let mut allowed: Vec<String> = nano_spool::types::RESERVED_FINDING_SOURCE_TYPES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    allowed.push(String::new());
    FilterExpr::InSet {
        field: "source_type".to_string(),
        values: Arc::new(allowed),
    }
}

/// Per-row entity-risk contribution of a projected `2004` finding row (the exact filter and
/// extraction the raw rollup applies; origin RBAC, clears and decay are applied by callers).
fn audit_row_contribution(
    row: &BTreeMap<String, Value>,
    cutoff_7d_us: i64,
) -> Option<super::risk_aggregate::RiskContribution> {
    if !is_internal_detection_finding_row(row)
        || is_live_bakein_finding(row)
        || is_finding_rate_cap_summary(row)
    {
        return None;
    }
    let ts_ms = extract_row_i64(row, "event_time_ms")?;
    if ts_ms.saturating_mul(1_000) < cutoff_7d_us {
        return None;
    }
    let entity = extract_finding_entity(row);
    if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
        return None;
    }
    let score = extract_finding_risk_score(row);
    if score <= 0 {
        return None;
    }
    let stamped_type = extract_finding_stamped_type(row);
    let row_etype = resolve_finding_row_entity_type(&entity, &stamped_type);
    Some(super::risk_aggregate::RiskContribution {
        type_rank: entity_type_precedence_rank(row_etype),
        entity_type: row_etype.to_string(),
        entity,
        ts_ms,
        score: score as f64,
        rule_id: extract_finding_rule_id(row),
        rule_name: extract_finding_rule_name(row),
        severity: extract_finding_severity(row),
        tactics: Vec::new(),
    })
}

fn new_entity_accumulator(entity_type: String, rank: usize) -> EntityAccumulator {
    EntityAccumulator {
        entity_type,
        entity_type_rank: rank,
        raw_score_24h: 0,
        raw_score_7d: 0,
        band_scores: [0; 4],
        findings_24h: 0,
        findings_7d: 0,
        rules_24h: HashSet::new(),
        rules_7d: HashSet::new(),
        last_ts_ms: i64::MIN,
        last_rule_name: String::new(),
        last_severity: String::new(),
    }
}

/// Fold one raw finding row into `accs` (the original per-row rollup logic).
fn accumulate_audit_row(
    accs: &mut HashMap<String, EntityAccumulator>,
    row: &BTreeMap<String, Value>,
    cutoffs: &AuditDecayCutoffs,
    cleared: &HashMap<String, DateTime<Utc>>,
    decay_config: &RiskDecayConfig,
) {
    let Some(c) = audit_row_contribution(row, cutoffs.cutoff_7d_us) else {
        return;
    };
    let ts_us = c.ts_ms.saturating_mul(1_000);
    // Respect Postgres `risk_clears` boundary: keep strictly post-clear findings
    // (matched case-insensitively, NAN-6140).
    if let Some(cleared_at) = cleared_at_for(cleared, &c.entity) {
        if ts_us <= cleared_at.timestamp_micros() {
            return;
        }
    }
    let decay_factor = cutoffs.factor(ts_us, decay_config);
    if decay_factor <= 0.0 {
        return;
    }
    let Some(band) = cutoffs.band(ts_us) else {
        return;
    };
    let in_24h = band == 0;
    let score = c.score as i64;
    let rule_id = c.rule_id;
    let entry = accs
        .entry(c.entity)
        .or_insert_with(|| new_entity_accumulator(c.entity_type.clone(), c.type_rank));
    if c.type_rank < entry.entity_type_rank {
        entry.entity_type = c.entity_type;
        entry.entity_type_rank = c.type_rank;
    }
    entry.raw_score_7d = entry.raw_score_7d.saturating_add(score);
    entry.band_scores[band] = entry.band_scores[band].saturating_add(score);
    entry.findings_7d = entry.findings_7d.saturating_add(1);
    if !rule_id.is_empty() {
        entry.rules_7d.insert(rule_id.clone());
    }
    if in_24h {
        entry.raw_score_24h = entry.raw_score_24h.saturating_add(score);
        entry.findings_24h = entry.findings_24h.saturating_add(1);
        if !rule_id.is_empty() {
            entry.rules_24h.insert(rule_id);
        }
    }
    if c.ts_ms >= entry.last_ts_ms {
        entry.last_ts_ms = c.ts_ms;
        entry.last_rule_name = c.rule_name;
        entry.last_severity = c.severity;
    }
}

/// Fold one pre-summed hourly bucket into `accs`. The caller guarantees the bucket's hour lies
/// wholly inside one decay band and wholly on one side of the entity's clear.
fn accumulate_audit_bucket(
    accs: &mut HashMap<String, EntityAccumulator>,
    entity: &str,
    entity_type: &str,
    b: &super::risk_aggregate::HourBucket,
    cutoffs: &AuditDecayCutoffs,
    cleared: &HashMap<String, DateTime<Utc>>,
    decay_config: &RiskDecayConfig,
) {
    let ts_us = b.min_ts_ms.saturating_mul(1_000);
    if let Some(cleared_at) = cleared_at_for(cleared, entity) {
        if ts_us <= cleared_at.timestamp_micros() {
            return;
        }
    }
    let decay_factor = cutoffs.factor(ts_us, decay_config);
    if decay_factor <= 0.0 {
        return;
    }
    let Some(band) = cutoffs.band(ts_us) else {
        return;
    };
    let in_24h = band == 0;
    let score = b.sum_score.round() as i64;
    let entry = accs
        .entry(entity.to_string())
        .or_insert_with(|| new_entity_accumulator(entity_type.to_string(), b.type_rank));
    if b.type_rank < entry.entity_type_rank {
        entry.entity_type = entity_type.to_string();
        entry.entity_type_rank = b.type_rank;
    }
    entry.raw_score_7d = entry.raw_score_7d.saturating_add(score);
    entry.band_scores[band] = entry.band_scores[band].saturating_add(score);
    entry.findings_7d = entry.findings_7d.saturating_add(b.count);
    entry.rules_7d.extend(b.rules.iter().cloned());
    if in_24h {
        entry.raw_score_24h = entry.raw_score_24h.saturating_add(score);
        entry.findings_24h = entry.findings_24h.saturating_add(b.count);
        entry.rules_24h.extend(b.rules.iter().cloned());
    }
    if b.last_ts_ms >= entry.last_ts_ms {
        entry.last_ts_ms = b.last_ts_ms;
        entry.last_rule_name = b.last_rule_name.clone();
        entry.last_severity = b.last_severity.clone();
    }
}

fn finish_audit_rollups(
    accs: HashMap<String, EntityAccumulator>,
    weights: &EntityScoreWeights,
    decay: &RiskDecayConfig,
) -> Vec<NanoRiskEntityRollup> {
    let factors = [
        decay.decay_0_24h,
        decay.decay_1_3d,
        decay.decay_3_5d,
        decay.decay_5_7d,
    ];
    let mut rollups = Vec::with_capacity(accs.len());
    for (entity, acc) in accs {
        // Per-band integer sums times the band factor: identical for raw rows and pre-summed
        // hourly buckets regardless of accumulation order.
        let decayed_24h = (acc.band_scores[0] as f64) * factors[0];
        let decayed_7d = acc
            .band_scores
            .iter()
            .zip(factors)
            .map(|(s, f)| (*s as f64) * f)
            .fold(0.0, |a, b| a + b);
        let base_24h = decayed_24h.round_ties_even() as i64;
        let base_7d = decayed_7d.round_ties_even() as i64;
        let w = weights.weight(&entity);
        let score_24h = weighted_score(base_24h, w);
        let score_7d = weighted_score(base_7d, w);
        rollups.push(NanoRiskEntityRollup {
            entity,
            entity_type: acc.entity_type,
            score_24h,
            score_7d,
            base_decayed_score_24h: base_24h,
            base_decayed_score_7d: base_7d,
            raw_score_24h: acc.raw_score_24h,
            raw_score_7d: acc.raw_score_7d,
            watch_weight: w,
            findings_24h: acc.findings_24h,
            findings_7d: acc.findings_7d,
            distinct_rules_24h: acc.rules_24h.len() as u64,
            distinct_rules_7d: acc.rules_7d.len() as u64,
            last_finding_at: DateTime::<Utc>::from_timestamp_millis(acc.last_ts_ms),
            last_rule_name: (!acc.last_rule_name.is_empty()).then_some(acc.last_rule_name),
            last_severity: (!acc.last_severity.is_empty()).then_some(acc.last_severity),
        });
    }
    rollups
}

/// Per-segment row cap when folding a `2004` segment into the entity-risk aggregate.
const RISK_AGG_FOLD_ROW_CAP: usize = 5_000_000;

pub(crate) fn risk_fold_segment_ids(
    hot: &[Arc<SegmentReader>],
    cold: &[ColdSegmentRef],
) -> Vec<super::risk_aggregate::FoldSegmentId> {
    // Content identity, not just `(segment_id, row_count)`: a GDPR `RedactFields` rewrite keeps
    // both but rewrites the bytes (audit P0-2).
    hot.iter()
        .map(|s| {
            let m = s.meta();
            super::risk_aggregate::FoldSegmentId {
                segment_id: m.segment_id.clone(),
                row_count: m.row_count,
                content: format!(
                    "hot|{}|{}|{}|{}|{}",
                    m.segment_file_bytes,
                    m.raw_wire_bytes,
                    m.min_event_time_ms,
                    m.max_event_time_ms,
                    m.path
                ),
                max_event_time_ms: m.max_event_time_ms,
            }
        })
        .chain(cold.iter().map(|c| super::risk_aggregate::FoldSegmentId {
            segment_id: format!("cold:{}", c.segment_id),
            row_count: c.row_count,
            content: format!("cold|{}|{}|{}", c.sha256, c.object_key, c.bytes),
            max_event_time_ms: c.max_event_time_ms,
        }))
        .collect()
}

struct EntityAccumulator {
    entity_type: String,
    entity_type_rank: usize,
    raw_score_24h: i64,
    raw_score_7d: i64,
    /// Integer score sums per decay band (0 = 24h, 1 = 1-3d, 2 = 3-5d, 3 = 5-7d).
    band_scores: [i64; 4],
    findings_24h: u64,
    findings_7d: u64,
    rules_24h: HashSet<String>,
    rules_7d: HashSet<String>,
    last_ts_ms: i64,
    last_rule_name: String,
    last_severity: String,
}

impl NanoOcsfBackend {
    fn risk_audit_snapshot(&self) -> Arc<LiveStoreSnapshot> {
        self.refresh_metadata_snapshot()
    }

    // ------------------------------------------------------------------------
    // Risk Endpoints (`/api/risk/*`)
    // ------------------------------------------------------------------------

    fn effective_risk_tenant(&self, tenant_override: Option<&str>) -> Option<String> {
        tenant_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| self.tenant_filter().map(str::to_string))
    }

    /// Compute paginated risky entities (`/api/risk/entities`) natively from
    /// `nanostore` OCSF `2004` segments + Postgres `risk_clears` & watchlist weights.
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_entities(
        self: &Arc<Self>,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        self.risk_entities_for_tenant(window, filter, decay_config, cleared, weights, scope, None)
            .await
    }

    /// Tenant-scoped variant of [`Self::risk_entities`] enforcing `tenant_override` (falling back
    /// to `self.tenant_filter()` when `None`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_entities_for_tenant(
        self: &Arc<Self>,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        let this = Arc::clone(self);
        let filter = filter.clone();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_entities_sync_at(
                window,
                &filter,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("risk_entities worker failed: {e}")))?
    }

    /// Compute 24h & 7d risk overview band counts + entity-type facet (`/api/risk/overview`).
    pub async fn risk_overview(
        self: &Arc<Self>,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<NanoRiskOverview, SearchError> {
        self.risk_overview_for_tenant(decay_config, cleared, weights, scope, None)
            .await
    }

    /// Tenant-scoped variant of [`Self::risk_overview`] enforcing `tenant_override` (falling back
    /// to `self.tenant_filter()` when `None`).
    pub async fn risk_overview_for_tenant(
        self: &Arc<Self>,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskOverview, SearchError> {
        let this = Arc::clone(self);
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_overview_sync_at(
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("risk_overview worker failed: {e}")))?
    }

    /// Compute time-windowed 24h + 7d decayed entity risk scores (`/api/risk/time-windowed`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_time_windowed(
        self: &Arc<Self>,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<Vec<TimeWindowedRiskScore>, SearchError> {
        self.risk_time_windowed_for_tenant(
            min_score_24h,
            min_score_7d,
            limit,
            decay_config,
            cleared,
            weights,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped variant of [`Self::risk_time_windowed`] enforcing `tenant_override` (falling
    /// back to `self.tenant_filter()` when `None`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_time_windowed_for_tenant(
        self: &Arc<Self>,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<Vec<TimeWindowedRiskScore>, SearchError> {
        let this = Arc::clone(self);
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_time_windowed_sync_at(
                min_score_24h,
                min_score_7d,
                limit,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_time_windowed worker failed: {e}"))
        })?
    }

    /// Count entities at/above the configured notable risk thresholds (`/api/risk/notable-count`).
    pub async fn risk_notable_count(
        self: &Arc<Self>,
        notable_config: &RiskNotableConfig,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<u64, SearchError> {
        self.risk_notable_count_for_tenant(
            notable_config,
            decay_config,
            cleared,
            weights,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped variant of [`Self::risk_notable_count`] enforcing `tenant_override` (falling
    /// back to `self.tenant_filter()` when `None`).
    pub async fn risk_notable_count_for_tenant(
        self: &Arc<Self>,
        notable_config: &RiskNotableConfig,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<u64, SearchError> {
        let this = Arc::clone(self);
        let notable_config = notable_config.clone();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_notable_count_sync_at(
                &notable_config,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_notable_count worker failed: {e}"))
        })?
    }

    /// Compute 28-day daily finding counts per entity (`/api/risk/entity-activity`).
    pub async fn risk_entity_activity(
        self: &Arc<Self>,
        entities: &[(String, String)],
        scope: &ScopeSet,
    ) -> Result<HashMap<String, Vec<EntityDailyCount>>, SearchError> {
        self.risk_entity_activity_for_tenant(entities, scope, None)
            .await
    }

    /// Tenant-scoped variant of [`Self::risk_entity_activity`] enforcing `tenant_override` (falling
    /// back to `self.tenant_filter()` when `None`).
    pub async fn risk_entity_activity_for_tenant(
        self: &Arc<Self>,
        entities: &[(String, String)],
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<HashMap<String, Vec<EntityDailyCount>>, SearchError> {
        if entities.is_empty() {
            return Ok(HashMap::new());
        }
        let this = Arc::clone(self);
        let entities = entities.to_vec();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_entity_activity_sync_at(&entities, &scope, tenant.as_deref(), Utc::now())
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_entity_activity worker failed: {e}"))
        })?
    }

    /// Log sources behind the findings a `dataset=risk` search ending at `end` reads (NAN-6320
    /// f057). `entities` limits the read to those entities, in chunks; `None` reads all findings.
    ///
    /// The scan groups by entity and source, so the answer does not depend on how many findings
    /// there are. Filters are built as values, never as query text, so `DOMAIN\user` is safe.
    pub async fn risk_finding_origins_for_tenant(
        self: &Arc<Self>,
        entities: Option<Vec<String>>,
        end: DateTime<Utc>,
        tenant_id: &str,
        lane: super::duckdb_pushdown::SearchLane,
    ) -> Result<RiskFindingOrigins, SearchError> {
        let this = Arc::clone(self);
        let tenant = tenant_id.to_string();
        tokio::task::spawn_blocking(move || {
            let read = || {
                this.risk_finding_origins_sync(
                    entities.as_deref(),
                    end.timestamp_millis(),
                    &tenant,
                    lane,
                )
            };
            // A segment can be replaced by compaction between the snapshot and the read.
            read().or_else(|_| read())
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("risk origin worker failed: {e}")))?
    }

    fn risk_finding_origins_sync(
        &self,
        entities: Option<&[String]>,
        end_ms: i64,
        tenant_id: &str,
        lane: super::duckdb_pushdown::SearchLane,
    ) -> Result<RiskFindingOrigins, SearchError> {
        // The same start as the `dataset=risk` scan (`cutover.rs`).
        let start_ms = super::risk_aggregate::hour_floor(end_ms.saturating_sub(7 * 86_400_000));
        let snap = self.risk_audit_snapshot();
        let scope = ScopeSet::unrestricted().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&scope, &snap, Some(tenant_id));
        let source_filter = CiCompiledFilter::compile(&internal_detection_finding_source_filter()).ok();
        let opened = self.resolve_segments_for_query_with_filter_and_cancel(
            &snap,
            &rbac,
            Some(OCSF_CLASS_DETECTION_FINDING),
            None,
            Some(start_ms),
            Some(end_ms),
            source_filter.as_ref(),
            None,
        )?;
        let cold: Vec<ColdSegmentRef> = snap
            .cold_segments
            .iter()
            .filter(|c| {
                !segment_is_exclusively_external_2004(&c.source_type_ids, &c.source_type_names)
            })
            .cloned()
            .collect();
        let mut out = RiskFindingOrigins {
            complete: opened.skipped_corrupt_segments == 0,
            ..Default::default()
        };
        if opened.segments.is_empty() && cold.is_empty() {
            return Ok(out);
        }
        let mut by: Vec<String> = [
            "source_type",
            "metadata.log_source",
            "finding_info.data_sources",
            "unmapped.origin_source_types",
            "unmapped.origin_source_types_csv",
        ]
        .map(String::from)
        .to_vec();
        if entities.is_some() {
            by.extend(FINDING_ENTITY_COLUMNS.map(String::from));
        }
        let chunks: Vec<(&[String], Option<FilterExpr>)> = match entities {
            None => vec![(&[], None)],
            Some(list) => list
                .chunks(RISK_ORIGIN_ENTITY_CHUNK)
                .map(|chunk| {
                    let filter = build_finding_entity_filter(chunk).map(|stamped| {
                        let values = Arc::new(chunk.to_vec());
                        let fallback = FINDING_ENTITY_COLUMNS[STAMPED_ENTITY_COLUMNS..].iter().map(
                            |col| FilterExpr::InSet {
                                field: col.to_string(),
                                values: Arc::clone(&values),
                            },
                        );
                        FilterExpr::Or(std::iter::once(stamped).chain(fallback).collect())
                    });
                    (chunk, filter)
                })
                .collect(),
        };
        let _scan_permit = acquire_risk_audit_scan_permit();
        for (chunk, entity_filter) in chunks {
            let mut filters = vec![
                FilterExpr::Compare {
                    field: "class_uid".to_string(),
                    op: CmpOp::Eq,
                    value: OCSF_CLASS_DETECTION_FINDING.to_string(),
                },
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
                internal_detection_finding_source_filter(),
                super::cutover::not_live_bakein_finding_filter(),
            ];
            filters.extend(entity_filter);
            let plan = optimize_plan(NplPlan {
                search: FilterExpr::And(filters),
                stages: vec![PipeStage::Stats {
                    aggs: vec![AggSpec { func: AggFunc::Count, alias: "count".to_string() }],
                    by: by.clone(),
                }],
            });
            let res = self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                &plan,
                &opened.segments,
                &cold,
                &rbac,
                lane,
                None,
            )?;
            out.complete &= !res.truncated;
            for row in &res.rows {
                if !is_internal_detection_finding_row(row) {
                    continue;
                }
                let origins = extract_row_origin_source_types(row);
                let origins = if origins.is_empty() { vec![String::new()] } else { origins };
                out.all.extend(origins.iter().cloned());
                let stamped =
                    first_non_empty_row_str(row, &FINDING_ENTITY_COLUMNS[..STAMPED_ENTITY_COLUMNS]);
                // An old finding without a stamped entity can match any of the names it was
                // selected by, so it counts for each of them.
                let named: Vec<String> = match &stamped {
                    Some(entity) => vec![risk_entity_key(entity)],
                    None => chunk.iter().map(|e| risk_entity_key(e)).collect(),
                };
                for entity in named {
                    out.by_entity.entry(entity).or_default().extend(origins.iter().cloned());
                }
            }
        }
        Ok(out)
    }

    /// Compute 7-day decayed base + effective scores for a specific set of watchlist member
    /// values (matched case-insensitively) over `nanostore` OCSF `2004` segments.
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_member_scores(
        self: &Arc<Self>,
        values: &[String],
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        self.risk_member_scores_for_tenant(values, decay_config, cleared, weights, scope, None)
            .await
    }

    /// Tenant-scoped variant of [`Self::risk_member_scores`] enforcing `tenant_override` (falling
    /// back to `self.tenant_filter()` when `None`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_member_scores_for_tenant(
        self: &Arc<Self>,
        values: &[String],
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let this = Arc::clone(self);
        let values = values.to_vec();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_member_scores_sync_at(
                &values,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_member_scores worker failed: {e}"))
        })?
    }

    /// Suggest observed risk-entity variants over the trailing 28-day window matching the
    /// bound exact/prefix/suffix patterns (`POST /api/risk/watchlists/suggest`), enforcing
    /// fail-closed `ScopeSet` RBAC with zero ClickHouse queries.
    pub async fn risk_watchlist_suggest(
        self: &Arc<Self>,
        patterns: &[NanoWatchlistSuggestPattern],
        per_value_limit: usize,
        lookback_days: i64,
        scope: &ScopeSet,
    ) -> Result<Vec<NanoWatchlistSuggestRow>, SearchError> {
        self.risk_watchlist_suggest_for_tenant(
            patterns,
            per_value_limit,
            lookback_days,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped variant of [`Self::risk_watchlist_suggest`] enforcing `tenant_override`
    /// (falling back to `self.tenant_filter()` when `None`).
    pub async fn risk_watchlist_suggest_for_tenant(
        self: &Arc<Self>,
        patterns: &[NanoWatchlistSuggestPattern],
        per_value_limit: usize,
        lookback_days: i64,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<Vec<NanoWatchlistSuggestRow>, SearchError> {
        if patterns.is_empty() || per_value_limit == 0 {
            return Ok(Vec::new());
        }
        let this = Arc::clone(self);
        let patterns = patterns.to_vec();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_watchlist_suggest_sync_at(
                &patterns,
                per_value_limit,
                lookback_days,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_watchlist_suggest worker failed: {e}"))
        })?
    }

    /// Compute anchor-aligned hourly `(hours_ago, rule_id, entity, clear side)` buckets over
    /// `[anchor - lookback_hours, anchor)` for `GET /api/entities/{type}/{value}/risk-timeline`,
    /// enforcing fail-closed `ScopeSet` RBAC with zero ClickHouse queries.
    pub async fn risk_timeline_buckets(
        self: &Arc<Self>,
        entities: &[String],
        anchor: DateTime<Utc>,
        lookback_hours: u32,
        max_bucket_rows: usize,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
    ) -> Result<(Vec<NanoRiskTimelineBucket>, bool), SearchError> {
        self.risk_timeline_buckets_for_tenant(
            entities,
            anchor,
            lookback_hours,
            max_bucket_rows,
            cleared,
            scope,
            None,
        )
        .await
    }

    /// Tenant-scoped variant of [`Self::risk_timeline_buckets`] enforcing `tenant_override`
    /// (falling back to `self.tenant_filter()` when `None`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_timeline_buckets_for_tenant(
        self: &Arc<Self>,
        entities: &[String],
        anchor: DateTime<Utc>,
        lookback_hours: u32,
        max_bucket_rows: usize,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<(Vec<NanoRiskTimelineBucket>, bool), SearchError> {
        if entities.is_empty() || max_bucket_rows == 0 {
            return Ok((Vec::new(), false));
        }
        let this = Arc::clone(self);
        let entities = entities.to_vec();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_timeline_buckets_sync_at(
                &entities,
                anchor,
                lookback_hours,
                max_bucket_rows,
                &cleared,
                &scope,
                tenant.as_deref(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_timeline_buckets worker failed: {e}"))
        })?
    }

    /// Fetch recent positive-score internal NanoSIEM detection findings for the given entities
    /// (backing Entity Context / Risk Detail Sheet Recent Matches). Excludes external/Etch
    /// `class_uid = 2004` telemetry, `risk_score <= 0` ghosts, `RuleMode::Live` bake-in rows,
    /// breaker summaries, cleared findings, and origin-denied findings under restricted scopes.
    pub async fn risk_entity_signals_for_tenant(
        self: &Arc<Self>,
        entities: &[String],
        lookback_days: i64,
        limit: i64,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<Vec<EntitySignalSummary>, SearchError> {
        if entities.is_empty() || limit <= 0 || scope.signals_denied() {
            return Ok(Vec::new());
        }
        let this = Arc::clone(self);
        let entities = entities.to_vec();
        let cleared = normalize_cleared_map(cleared);
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);
        let now = Utc::now();

        tokio::task::spawn_blocking(move || {
            this.risk_entity_signals_sync_at(
                &entities,
                lookback_days,
                limit,
                &cleared,
                &scope,
                tenant.as_deref(),
                now,
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_entity_signals worker failed: {e}"))
        })?
    }

    /// Tenant-scoped variant of [`Self::risk_entities`] returning explicit truncation & warning
    /// metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_entities_with_meta_for_tenant(
        self: &Arc<Self>,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<Vec<EntityRiskSummary>>, SearchError> {
        let this = Arc::clone(self);
        let filter = filter.clone();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_entities_with_meta_sync_at(
                window,
                &filter,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("risk_entities worker failed: {e}")))?
    }

    /// Compute paginated risky entities (`/api/risk/entities`) with explicit truncation & warning
    /// metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_entities_with_meta(
        self: &Arc<Self>,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
    ) -> Result<NanoRiskQueryResult<Vec<EntityRiskSummary>>, SearchError> {
        self.risk_entities_with_meta_for_tenant(
            window,
            filter,
            decay_config,
            cleared,
            weights,
            scope,
            None,
        )
        .await
    }

    /// Compute time-windowed 24h + 7d decayed entity risk scores with explicit truncation &
    /// warning metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_time_windowed_with_meta_for_tenant(
        self: &Arc<Self>,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<Vec<TimeWindowedRiskScore>>, SearchError> {
        let this = Arc::clone(self);
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_time_windowed_with_meta_sync_at(
                min_score_24h,
                min_score_7d,
                limit,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_time_windowed worker failed: {e}"))
        })?
    }

    /// Count notable risk entities with explicit truncation & warning metadata (`A5.3`).
    pub async fn risk_notable_count_with_meta_for_tenant(
        self: &Arc<Self>,
        notable_config: &RiskNotableConfig,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<u64>, SearchError> {
        let this = Arc::clone(self);
        let notable_config = notable_config.clone();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_notable_count_with_meta_sync_at(
                &notable_config,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_notable_count worker failed: {e}"))
        })?
    }

    /// Compute 28-day daily finding counts per entity with explicit truncation & warning metadata
    /// (`A5.3`).
    pub async fn risk_entity_activity_with_meta_for_tenant(
        self: &Arc<Self>,
        entities: &[(String, String)],
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<HashMap<String, Vec<EntityDailyCount>>>, SearchError> {
        if entities.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: HashMap::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let this = Arc::clone(self);
        let entities = entities.to_vec();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_entity_activity_with_meta_sync_at(
                &entities,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_entity_activity worker failed: {e}"))
        })?
    }

    /// Compute 7-day decayed watchlist member scores with explicit truncation & warning metadata
    /// (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub async fn risk_member_scores_with_meta_for_tenant(
        self: &Arc<Self>,
        values: &[String],
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<Vec<EntityRiskSummary>>, SearchError> {
        if values.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let this = Arc::clone(self);
        let values = values.to_vec();
        let decay_config = decay_config.clone();
        // NAN-6140: fold clear keys once so every per-row lookup is case-insensitive.
        let cleared = normalize_cleared_map(cleared);
        let weights = weights.clone();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_member_scores_with_meta_sync_at(
                &values,
                &decay_config,
                &cleared,
                &weights,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_member_scores worker failed: {e}"))
        })?
    }

    /// Suggest observed risk-entity variants with explicit truncation & warning metadata (`A5.3`).
    pub async fn risk_watchlist_suggest_with_meta_for_tenant(
        self: &Arc<Self>,
        patterns: &[NanoWatchlistSuggestPattern],
        per_value_limit: usize,
        lookback_days: i64,
        scope: &ScopeSet,
        tenant_override: Option<&str>,
    ) -> Result<NanoRiskQueryResult<Vec<NanoWatchlistSuggestRow>>, SearchError> {
        if patterns.is_empty() || per_value_limit == 0 {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let this = Arc::clone(self);
        let patterns = patterns.to_vec();
        let scope = scope.clone();
        let tenant = self.effective_risk_tenant(tenant_override);

        tokio::task::spawn_blocking(move || {
            this.risk_watchlist_suggest_with_meta_sync_at(
                &patterns,
                per_value_limit,
                lookback_days,
                &scope,
                tenant.as_deref(),
                Utc::now(),
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("risk_watchlist_suggest worker failed: {e}"))
        })?
    }

    /// Compute entity-grain decayed rollups anchored at `now` with optional tenant isolation.
    #[allow(clippy::too_many_arguments)]
    pub fn risk_rollups_sync_at(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<NanoRiskEntityRollup>, SearchError> {
        Ok(self
            .risk_rollups_with_meta_sync_at(decay_config, cleared, weights, scope, tenant_id, now)?
            .data)
    }

    /// Compute entity-grain decayed rollups anchored at `now` with explicit truncation & warning
    /// metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_rollups_with_meta_sync_at(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<Vec<NanoRiskEntityRollup>>, SearchError> {
        // Design 2B: unrestricted scopes read the incremental hourly entity-risk aggregate
        // (no 7-day re-scan, no `RISK_SCAN_CAP` truncation); restricted scopes fail closed to
        // the origin-filtered raw scan below.
        if let Some(res) = self.risk_rollups_via_aggregate(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
        )? {
            return Ok(res);
        }
        self.risk_rollups_with_scan_cap_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
            configured_risk_scan_cap(),
        )
    }

    /// Entity rollups from the hourly aggregate ([`super::risk_aggregate`]). `Ok(None)` when the
    /// aggregate does not apply (restricted scope, disabled, too many residual hours).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn risk_rollups_via_aggregate(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<NanoRiskQueryResult<Vec<NanoRiskEntityRollup>>>, SearchError> {
        use super::risk_aggregate::{hour_floor, residual_hours, HOUR_MS};
        if scope.is_restricted() || !super::risk_aggregate::aggregate_enabled() {
            return Ok(None);
        }
        let snap = self.risk_audit_snapshot();
        let cutoff_24h = now - Duration::hours(24);
        let cutoff_3d = now - Duration::days(3);
        let cutoff_5d = now - Duration::days(5);
        let cutoff_7d = now - Duration::days(7);
        let cutoffs = AuditDecayCutoffs {
            cutoff_24h_us: cutoff_24h.timestamp_micros(),
            cutoff_3d_us: cutoff_3d.timestamp_micros(),
            cutoff_5d_us: cutoff_5d.timestamp_micros(),
            cutoff_7d_us: cutoff_7d.timestamp_micros(),
        };
        let cutoff_7d_ms = cutoff_7d.timestamp_millis();
        let from_hour = hour_floor(cutoff_7d_ms);
        // Hours whose findings straddle a decay band or a clear are read raw.
        let instants = [
            cutoff_24h.timestamp_millis(),
            cutoff_3d.timestamp_millis(),
            cutoff_5d.timestamp_millis(),
            cutoff_7d_ms,
        ]
        .into_iter()
        .chain(cleared.values().map(|c| c.timestamp_millis()));
        let Some(residual) = residual_hours(instants, from_hour, None) else {
            return Ok(None);
        };

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);
        let (hot, cold) = self.risk_2004_segments_for_aggregate(&snap, &rbac, cutoff_7d_ms);
        let ids = risk_fold_segment_ids(&hot, &cold);
        let merged = self.risk_aggregate().merged(
            "risk_api",
            rbac.tenant_id.as_deref(),
            &ids,
            from_hour,
            Some(i64::MAX),
            |i, from| {
                let (h, c) = if i < hot.len() {
                    (Some(&hot[i]), None)
                } else {
                    (None, Some(&cold[i - hot.len()]))
                };
                self.fold_finding_segment_streaming(h, c, &rbac, from, RISK_AGG_FOLD_ROW_CAP)
            },
        )?;

        let mut accs: HashMap<String, EntityAccumulator> = HashMap::new();
        for ((entity, etype, hour), b) in &merged.buckets {
            if residual.contains(hour) {
                continue;
            }
            accumulate_audit_bucket(&mut accs, entity, etype, b, &cutoffs, cleared, decay_config);
        }
        let mut truncated = merged.truncated;
        let mut warnings = Vec::new();
        for hour in &residual {
            let scanned = self.scan_finding_rows_range(
                &hot,
                &cold,
                &rbac,
                *hour,
                Some(hour + HOUR_MS),
                configured_risk_scan_cap(),
            )?;
            truncated |= scanned.truncated;
            warnings.extend(scanned.warnings);
            for row in &scanned.rows {
                accumulate_audit_row(&mut accs, row, &cutoffs, cleared, decay_config);
            }
        }
        if merged.truncated {
            warnings.push(
                "a risk findings segment exceeded the aggregate fold row cap; rollups may be partial"
                    .to_string(),
            );
        }
        metrics::counter!("nanosiem_risk_aggregate_segment_folds_total")
            .increment(merged.folded_now as u64);
        Ok(Some(NanoRiskQueryResult {
            data: finish_audit_rollups(accs, weights, decay_config),
            truncated,
            warnings,
        }))
    }

    /// Hot `2004` segments plus (de-duplicated) cold `2004` refs overlapping `[from_ms, ∞)`.
    pub(crate) fn risk_2004_segments_for_aggregate(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        from_ms: i64,
    ) -> (Vec<Arc<SegmentReader>>, Vec<ColdSegmentRef>) {
        self.risk_2004_segments_for_aggregate_with_hot(snap, rbac, from_ms, None)
    }

    /// Resolve hot `class_uid = 2004` segments overlapping `[start_ms, end_ms]` with pre-open
    /// internal-finding source pruning (P3-8) so single-source external/Etch `2004` segments
    /// (e.g. `gcp_logging`, `aws_guardduty`) are skipped before disk/HTTP `.seg` open.
    fn resolve_internal_finding_segments_for_window(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
    ) -> Vec<Arc<SegmentReader>> {
        let source_filter =
            CiCompiledFilter::compile(&internal_detection_finding_source_filter()).ok();
        self.resolve_segments_for_query_with_filter_and_cancel(
            snap,
            rbac,
            Some(OCSF_CLASS_DETECTION_FINDING),
            None,
            start_ms,
            end_ms,
            source_filter.as_ref(),
            None,
        )
        .map(|o| o.segments)
        .unwrap_or_default()
        .into_iter()
        .filter(|s| {
            let m = s.meta();
            !segment_is_exclusively_external_2004(&m.source_type_ids, &m.source_type_names)
        })
        .collect()
    }

    /// [`Self::risk_2004_segments_for_aggregate`] reusing hot `2004` readers the caller already
    /// opened for the same snapshot and RBAC scope (audit P2-4: `dataset=risk` used to open every
    /// hot `2004` segment twice). Readers ending before `from_ms` are dropped.
    pub(crate) fn risk_2004_segments_for_aggregate_with_hot(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        from_ms: i64,
        prefetched_hot: Option<&[Arc<SegmentReader>]>,
    ) -> (Vec<Arc<SegmentReader>>, Vec<ColdSegmentRef>) {
        let hot: Vec<Arc<SegmentReader>> = match prefetched_hot {
            Some(h) => h
                .iter()
                .filter(|s| {
                    let m = s.meta();
                    m.class_uid == OCSF_CLASS_DETECTION_FINDING
                        && m.max_event_time_ms >= from_ms
                        && !segment_is_exclusively_external_2004(
                            &m.source_type_ids,
                            &m.source_type_names,
                        )
                })
                .cloned()
                .collect(),
            None => {
                self.resolve_internal_finding_segments_for_window(snap, rbac, Some(from_ms), None)
            }
        };
        let mut cold = Vec::new();
        if self.has_overlapping_cold_for_window(
            snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(from_ms),
            None,
            rbac,
        ) {
            let hot_ids: HashSet<&str> = hot.iter().map(|s| s.meta().segment_id.as_str()).collect();
            let (surviving, _) = nano_spool::query::gear2_duckdb::prune_cold_segments(
                &snap.cold_segments,
                Some(OCSF_CLASS_DETECTION_FINDING),
                (Some(from_ms), None),
                rbac,
            );
            cold = surviving
                .into_iter()
                .filter(|c| {
                    !hot_ids.contains(c.segment_id.as_str())
                        && !segment_is_exclusively_external_2004(
                            &c.source_type_ids,
                            &c.source_type_names,
                        )
                })
                .cloned()
                .collect();
        }
        (hot, cold)
    }

    #[allow(clippy::too_many_arguments)]
    fn risk_rollups_with_scan_cap_sync_at(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        scan_cap: usize,
    ) -> Result<NanoRiskQueryResult<Vec<NanoRiskEntityRollup>>, SearchError> {
        let snap = self.risk_audit_snapshot();
        let cutoff_24h = now - Duration::hours(24);
        let cutoff_3d = now - Duration::days(3);
        let cutoff_5d = now - Duration::days(5);
        let cutoff_7d = now - Duration::days(7);

        let cutoff_24h_us = cutoff_24h.timestamp_micros();
        let cutoff_3d_us = cutoff_3d.timestamp_micros();
        let cutoff_5d_us = cutoff_5d.timestamp_micros();
        let cutoff_7d_us = cutoff_7d.timestamp_micros();
        let cutoff_7d_ms = cutoff_7d.timestamp_millis();

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let active_segs =
            self.resolve_internal_finding_segments_for_window(&snap, &rbac, Some(cutoff_7d_ms), None);
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(cutoff_7d_ms),
            None,
            &rbac,
        );
        if active_segs.is_empty() && !has_cold {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        let scanned =
            self.scan_finding_rows_capped(&active_segs, &snap, &rbac, cutoff_7d_ms, scan_cap)?;
        if scanned.rows.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: scanned.truncated,
                warnings: scanned.warnings,
            });
        }

        let origin_deny: Option<HashSet<String>> = if scope.is_restricted() {
            Some(
                deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        let cutoffs = AuditDecayCutoffs {
            cutoff_24h_us,
            cutoff_3d_us,
            cutoff_5d_us,
            cutoff_7d_us,
        };
        let mut accs: HashMap<String, EntityAccumulator> = HashMap::new();
        for row in scanned.rows {
            if let Some(ref deny_set) = origin_deny {
                if !finding_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            accumulate_audit_row(&mut accs, &row, &cutoffs, cleared, decay_config);
        }

        Ok(NanoRiskQueryResult {
            data: finish_audit_rollups(accs, weights, decay_config),
            truncated: scanned.truncated,
            warnings: scanned.warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn risk_entities_sync_at(
        &self,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        Ok(self
            .risk_entities_with_meta_sync_at(
                window,
                filter,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
                now,
            )?
            .data)
    }

    /// Compute paginated risky entities with explicit truncation & warning metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_entities_with_meta_sync_at(
        &self,
        window: RiskTimeWindow,
        filter: &RiskFilter,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<Vec<EntityRiskSummary>>, SearchError> {
        let limit = filter.limit.unwrap_or(50).clamp(1, MAX_RISK_RESULT_ROWS) as usize;
        let offset = filter.offset.unwrap_or(0).max(0) as usize;
        let min_score = filter.min_score.unwrap_or(0).max(0) as i64;
        let max_score = filter.max_score.map(|m| (m.max(0) as i64).max(min_score));
        let canonical_type = filter.canonical_entity_type();
        let is_24h = matches!(window, RiskTimeWindow::Last24Hours);

        let rollups_res = self.risk_rollups_with_meta_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
        )?;
        let mut warnings = rollups_res.warnings;
        let mut truncated = rollups_res.truncated;

        let mut filtered: Vec<NanoRiskEntityRollup> = rollups_res
            .data
            .into_iter()
            .filter(|r| {
                let (score, count) = if is_24h {
                    (r.score_24h, r.findings_24h)
                } else {
                    (r.score_7d, r.findings_7d)
                };
                if count == 0 || score < min_score {
                    return false;
                }
                if let Some(max) = max_score {
                    if score > max {
                        return false;
                    }
                }
                if let Some(ref et) = canonical_type {
                    if r.entity_type != *et {
                        return false;
                    }
                }
                if let Some(level) = filter.risk_level {
                    let score_i32 = score.clamp(0, i32::MAX as i64) as i32;
                    if RiskLevel::from_score(score_i32) != level {
                        return false;
                    }
                }
                true
            })
            .collect();

        filtered.sort_by(|a, b| {
            let (sa, ca) = if is_24h {
                (a.score_24h, a.findings_24h)
            } else {
                (a.score_7d, a.findings_7d)
            };
            let (sb, cb) = if is_24h {
                (b.score_24h, b.findings_24h)
            } else {
                (b.score_7d, b.findings_7d)
            };
            sb.cmp(&sa)
                .then_with(|| cb.cmp(&ca))
                .then_with(|| a.entity.cmp(&b.entity))
        });

        let total_matched = filtered.len();
        if total_matched > offset.saturating_add(limit) {
            truncated = true;
            warnings.push(format!(
                "risk entities results capped at {limit} rows (offset {offset}, {total_matched} matching entities)"
            ));
        }

        let data = filtered
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|r| r.into_summary(window))
            .collect();

        Ok(NanoRiskQueryResult {
            data,
            truncated,
            warnings,
        })
    }

    pub fn risk_overview_sync_at(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskOverview, SearchError> {
        self.risk_overview_with_scan_cap_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
            configured_risk_scan_cap(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn risk_overview_with_scan_cap_sync_at(
        &self,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        scan_cap: usize,
    ) -> Result<NanoRiskOverview, SearchError> {
        // NAN-6140: the overview bands the SAME rollups the entity list reads
        // (hourly aggregate first, then the raw scan), under the same decay,
        // clears and weights, so the counts and the list can never disagree.
        // A non-default cap (tests) pins the capped raw scan.
        let rollups_res = if scan_cap == configured_risk_scan_cap() || scan_cap == RISK_SCAN_CAP {
            self.risk_rollups_with_meta_sync_at(decay_config, cleared, weights, scope, tenant_id, now)?
        } else {
            self.risk_rollups_with_scan_cap_sync_at(
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
                now,
                scan_cap,
            )?
        };
        let rollups = rollups_res.data;

        let band = |use_24h: bool| -> RiskAnalyticsOverview {
            let mut out = RiskAnalyticsOverview {
                total_entities: 0,
                critical_entities: 0,
                high_entities: 0,
                medium_entities: 0,
                low_entities: 0,
                total_signals: 0,
                avg_risk_score: 0.0,
            };
            let mut sum = 0.0f64;
            for r in &rollups {
                let (score, count) = if use_24h {
                    (r.score_24h, r.findings_24h)
                } else {
                    (r.score_7d, r.findings_7d)
                };
                if score <= 0 {
                    continue;
                }
                out.total_entities += 1;
                if score > 70 {
                    out.critical_entities += 1;
                } else if score > 50 {
                    out.high_entities += 1;
                } else if score > 30 {
                    out.medium_entities += 1;
                } else {
                    out.low_entities += 1;
                }
                out.total_signals += count.min(i64::MAX as u64) as i64;
                sum += score as f64;
            }
            if out.total_entities > 0 {
                out.avg_risk_score = sum / out.total_entities as f64;
            }
            out
        };

        let mut facet: HashMap<&str, i64> = HashMap::new();
        for r in &rollups {
            *facet.entry(r.entity_type.as_str()).or_insert(0) += 1;
        }
        let mut entity_types: Vec<(String, i64)> =
            facet.into_iter().map(|(t, c)| (t.to_string(), c)).collect();
        entity_types.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

        Ok(NanoRiskOverview {
            overview_24h: band(true),
            overview_7d: band(false),
            entity_types,
            truncated: rollups_res.truncated,
            warnings: rollups_res.warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn risk_time_windowed_sync_at(
        &self,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<TimeWindowedRiskScore>, SearchError> {
        Ok(self
            .risk_time_windowed_with_meta_sync_at(
                min_score_24h,
                min_score_7d,
                limit,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
                now,
            )?
            .data)
    }

    /// Compute time-windowed 24h + 7d decayed entity risk scores with explicit truncation &
    /// warning metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_time_windowed_with_meta_sync_at(
        &self,
        min_score_24h: Option<i32>,
        min_score_7d: Option<i32>,
        limit: i64,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<Vec<TimeWindowedRiskScore>>, SearchError> {
        let min_24h = min_score_24h.unwrap_or(0).max(0) as i64;
        let min_7d = min_score_7d.unwrap_or(0).max(0) as i64;
        let clamped_limit = limit.clamp(1, 1_000_000) as usize;

        let rollups_res = self.risk_rollups_with_meta_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
        )?;
        let mut warnings = rollups_res.warnings;
        let mut truncated = rollups_res.truncated;

        let mut hits: Vec<NanoRiskEntityRollup> = rollups_res
            .data
            .into_iter()
            .filter(|r| r.score_24h >= min_24h || r.score_7d >= min_7d)
            .collect();

        hits.sort_by(|a, b| {
            b.score_24h
                .cmp(&a.score_24h)
                .then_with(|| b.score_7d.cmp(&a.score_7d))
                .then_with(|| a.entity.cmp(&b.entity))
        });

        let total_hits = hits.len();
        if total_hits > clamped_limit {
            truncated = true;
            warnings.push(format!(
                "time-windowed risk results capped at {clamped_limit} rows ({total_hits} matching entities)"
            ));
        }

        let data = hits
            .into_iter()
            .take(clamped_limit)
            .map(NanoRiskEntityRollup::into_time_windowed)
            .collect();

        Ok(NanoRiskQueryResult {
            data,
            truncated,
            warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn risk_notable_count_sync_at(
        &self,
        notable_config: &RiskNotableConfig,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<u64, SearchError> {
        Ok(self
            .risk_notable_count_with_meta_sync_at(
                notable_config,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
                now,
            )?
            .data)
    }

    /// Count notable entities with explicit truncation & warning metadata (`A5.3`, checking
    /// `MAX_RISK_RESULT_ROWS + 1` as well as underlying finding-scan truncation).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_notable_count_with_meta_sync_at(
        &self,
        notable_config: &RiskNotableConfig,
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<u64>, SearchError> {
        let rollups_res = self.risk_rollups_with_meta_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
        )?;
        let mut warnings = rollups_res.warnings;
        let mut truncated = rollups_res.truncated;
        let max_rows = MAX_RISK_RESULT_ROWS as usize;
        let raw_count = rollups_res
            .data
            .into_iter()
            .filter(|r| {
                let t24 = notable_config.threshold_24h_for(&r.entity_type).max(0) as i64;
                let t7 = notable_config.threshold_7d_for(&r.entity_type).max(0) as i64;
                r.score_24h >= t24 || r.score_7d >= t7
            })
            .take(max_rows + 1)
            .count();
        let count = if raw_count > max_rows {
            truncated = true;
            warnings.push(format!(
                "risk notable count capped at {MAX_RISK_RESULT_ROWS} entities"
            ));
            max_rows as u64
        } else {
            raw_count as u64
        };
        Ok(NanoRiskQueryResult {
            data: count,
            truncated,
            warnings,
        })
    }

    pub fn risk_entity_activity_sync_at(
        &self,
        entities: &[(String, String)],
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<HashMap<String, Vec<EntityDailyCount>>, SearchError> {
        Ok(self
            .risk_entity_activity_with_meta_sync_at(entities, scope, tenant_id, now)?
            .data)
    }

    /// Compute 28-day daily finding counts per entity with explicit truncation & warning metadata
    /// (`A5.3`).
    pub fn risk_entity_activity_with_meta_sync_at(
        &self,
        entities: &[(String, String)],
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<HashMap<String, Vec<EntityDailyCount>>>, SearchError> {
        if entities.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: HashMap::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let snap = self.risk_audit_snapshot();
        let cutoff = now - Duration::days(28);
        let cutoff_ms = cutoff.timestamp_millis();

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let active_segs =
            self.resolve_internal_finding_segments_for_window(&snap, &rbac, Some(cutoff_ms), None);
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(cutoff_ms),
            None,
            &rbac,
        );
        if active_segs.is_empty() && !has_cold {
            return Ok(NanoRiskQueryResult {
                data: HashMap::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        let requested_entity_vals: Vec<String> = entities.iter().map(|(e, _)| e.clone()).collect();
        let entity_filter = build_finding_entity_filter(&requested_entity_vals);
        let scanned = self.scan_finding_rows_with_filter(
            &active_segs,
            &snap,
            &rbac,
            cutoff_ms,
            entity_filter,
        )?;
        if scanned.rows.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: HashMap::new(),
                truncated: scanned.truncated,
                warnings: scanned.warnings,
            });
        }

        let origin_deny: Option<HashSet<String>> = if scope.is_restricted() {
            Some(
                deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        // Map the case-folded entity value -> all requested `entity|entity_type`
        // keys for that entity (case-insensitive match, NAN-6140).
        let mut requested_keys_by_entity: HashMap<String, Vec<String>> = HashMap::new();
        for (entity, etype) in entities {
            let keys = requested_keys_by_entity
                .entry(risk_entity_key(entity))
                .or_default();
            let key = format!("{entity}|{etype}");
            if !keys.contains(&key) {
                keys.push(key);
            }
        }

        let mut counts: HashMap<String, BTreeMap<String, i64>> = HashMap::new();
        for row in scanned.rows {
            if !is_internal_detection_finding_row(&row)
                || is_live_bakein_finding(&row)
                || is_finding_rate_cap_summary(&row)
                || extract_finding_risk_score(&row) <= 0
            {
                continue;
            }
            let Some(ts_ms) = extract_row_i64(&row, "event_time_ms") else {
                continue;
            };
            if ts_ms < cutoff_ms {
                continue;
            }
            if let Some(ref deny_set) = origin_deny {
                if !finding_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            let entity = extract_finding_entity(&row);
            let Some(keys) = requested_keys_by_entity.get(&risk_entity_key(&entity)) else {
                continue;
            };
            let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ts_ms) else {
                continue;
            };
            let day = dt.format("%Y-%m-%d").to_string();
            for key in keys {
                *counts
                    .entry(key.clone())
                    .or_default()
                    .entry(day.clone())
                    .or_insert(0) += 1;
            }
        }

        let data = counts
            .into_iter()
            .map(|(k, by_day)| {
                let series = by_day
                    .into_iter()
                    .map(|(date, count)| EntityDailyCount { date, count })
                    .collect();
                (k, series)
            })
            .collect();

        Ok(NanoRiskQueryResult {
            data,
            truncated: scanned.truncated,
            warnings: scanned.warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn risk_member_scores_sync_at(
        &self,
        values: &[String],
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<EntityRiskSummary>, SearchError> {
        Ok(self
            .risk_member_scores_with_meta_sync_at(
                values,
                decay_config,
                cleared,
                weights,
                scope,
                tenant_id,
                now,
            )?
            .data)
    }

    /// Compute 7-day decayed watchlist member scores with explicit truncation & warning metadata
    /// (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_member_scores_with_meta_sync_at(
        &self,
        values: &[String],
        decay_config: &RiskDecayConfig,
        cleared: &HashMap<String, DateTime<Utc>>,
        weights: &EntityScoreWeights,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<Vec<EntityRiskSummary>>, SearchError> {
        if values.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let wanted: HashSet<String> = values
            .iter()
            .map(|v| v.trim().to_lowercase())
            .filter(|v| !v.is_empty())
            .collect();
        if wanted.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        let rollups_res = self.risk_rollups_with_meta_sync_at(
            decay_config,
            cleared,
            weights,
            scope,
            tenant_id,
            now,
        )?;
        let mut warnings = rollups_res.warnings;
        let mut truncated = rollups_res.truncated;
        let mut matched: Vec<NanoRiskEntityRollup> = rollups_res
            .data
            .into_iter()
            .filter(|r| r.findings_7d > 0 && wanted.contains(&r.entity.to_lowercase()))
            .collect();
        matched.sort_by(|a, b| {
            b.score_7d
                .cmp(&a.score_7d)
                .then_with(|| b.findings_7d.cmp(&a.findings_7d))
                .then_with(|| a.entity.cmp(&b.entity))
        });

        let max_rows = MAX_RISK_RESULT_ROWS as usize;
        if matched.len() > max_rows {
            truncated = true;
            warnings.push(format!(
                "risk member scores capped at {MAX_RISK_RESULT_ROWS} rows ({} matched)",
                matched.len()
            ));
        }

        let data = matched
            .into_iter()
            .take(max_rows)
            .map(|r| r.into_summary(RiskTimeWindow::Last7Days))
            .collect();

        Ok(NanoRiskQueryResult {
            data,
            truncated,
            warnings,
        })
    }

    pub fn risk_watchlist_suggest_sync_at(
        &self,
        patterns: &[NanoWatchlistSuggestPattern],
        per_value_limit: usize,
        lookback_days: i64,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<NanoWatchlistSuggestRow>, SearchError> {
        Ok(self
            .risk_watchlist_suggest_with_meta_sync_at(
                patterns,
                per_value_limit,
                lookback_days,
                scope,
                tenant_id,
                now,
            )?
            .data)
    }

    /// Suggest observed risk-entity variants with explicit truncation & warning metadata (`A5.3`).
    pub fn risk_watchlist_suggest_with_meta_sync_at(
        &self,
        patterns: &[NanoWatchlistSuggestPattern],
        per_value_limit: usize,
        lookback_days: i64,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoRiskQueryResult<Vec<NanoWatchlistSuggestRow>>, SearchError> {
        if patterns.is_empty() || per_value_limit == 0 {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let snap = self.risk_audit_snapshot();
        let start = now - Duration::days(lookback_days.max(1));
        let start_us = start.timestamp_micros();
        let end_us = now.timestamp_micros();
        let start_ms = start.timestamp_millis();

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let active_segs =
            self.resolve_internal_finding_segments_for_window(&snap, &rbac, Some(start_ms), None);
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(start_ms),
            None,
            &rbac,
        );
        if active_segs.is_empty() && !has_cold {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        let scanned = self.scan_finding_rows(&active_segs, &snap, &rbac, start_ms)?;
        let mut truncated = scanned.truncated;
        let mut warnings = scanned.warnings;
        if scanned.rows.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated,
                warnings,
            });
        }

        let origin_deny: Option<HashSet<String>> = if scope.is_restricted() {
            Some(
                deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        // Step 1: Collect distinct observed entities matching at least one pattern,
        // applying entity-type precedence and keeping the latest timestamp per entity.
        // Clear boundaries are deliberately NOT applied (cleared entities still score
        // again on their next finding).
        struct ObservedEntity {
            entity_type: &'static str,
            type_rank: usize,
            last_seen_us: i64,
        }
        let mut observed: HashMap<String, ObservedEntity> = HashMap::new();

        for row in scanned.rows {
            if !is_internal_detection_finding_row(&row)
                || is_live_bakein_finding(&row)
                || is_finding_rate_cap_summary(&row)
                || extract_finding_risk_score(&row) <= 0
            {
                continue;
            }
            let Some(ts_ms) = extract_row_i64(&row, "event_time_ms") else {
                continue;
            };
            let ts_us = ts_ms.saturating_mul(1_000);
            if ts_us < start_us || ts_us >= end_us {
                continue;
            }
            if let Some(ref deny_set) = origin_deny {
                if !finding_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            let entity = extract_finding_entity(&row);
            if entity.is_empty() || entity.eq_ignore_ascii_case("unknown") {
                continue;
            }
            let lowered = entity.to_lowercase();
            if !patterns.iter().any(|p| p.op.matches(&lowered, &p.text)) {
                continue;
            }

            let stamped_type = extract_finding_stamped_type(&row);
            let row_etype = resolve_finding_row_entity_type(&entity, &stamped_type);
            let rank = entity_type_precedence_rank(row_etype);

            let entry = observed.entry(entity).or_insert(ObservedEntity {
                entity_type: row_etype,
                type_rank: rank,
                last_seen_us: ts_us,
            });
            if rank < entry.type_rank {
                entry.entity_type = row_etype;
                entry.type_rank = rank;
            }
            if ts_us > entry.last_seen_us {
                entry.last_seen_us = ts_us;
            }
        }

        // Step 2: Attribute each observed entity to its matching value groups, keeping
        // the lowest op code (exact before prefix/suffix) and lowest 1-based pattern_index.
        struct Candidate {
            value_index: u16,
            entity: String,
            entity_type: &'static str,
            last_seen_us: i64,
            min_op: u8,
            pattern_index: u32,
        }
        let mut by_group_entity: HashMap<(u16, String), Candidate> = HashMap::new();
        for (entity, obs) in observed {
            let lowered = entity.to_lowercase();
            for (idx, pat) in patterns.iter().enumerate() {
                if !pat.op.matches(&lowered, &pat.text) {
                    continue;
                }
                let pat_idx = (idx + 1) as u32;
                let op_code = pat.op.code();
                let key = (pat.group, entity.clone());
                match by_group_entity.get_mut(&key) {
                    Some(existing) => {
                        if op_code < existing.min_op {
                            existing.min_op = op_code;
                        }
                        if pat_idx < existing.pattern_index {
                            existing.pattern_index = pat_idx;
                        }
                    }
                    None => {
                        by_group_entity.insert(
                            key,
                            Candidate {
                                value_index: pat.group,
                                entity: entity.clone(),
                                entity_type: obs.entity_type,
                                last_seen_us: obs.last_seen_us,
                                min_op: op_code,
                                pattern_index: pat_idx,
                            },
                        );
                    }
                }
            }
        }

        // Step 3: Sort (value_index ASC, min_op ASC, last_seen_us DESC, entity ASC) and cap
        // per value_index at `per_value_limit`.
        let mut candidates: Vec<Candidate> = by_group_entity.into_values().collect();
        candidates.sort_by(|a, b| {
            a.value_index
                .cmp(&b.value_index)
                .then_with(|| a.min_op.cmp(&b.min_op))
                .then_with(|| b.last_seen_us.cmp(&a.last_seen_us))
                .then_with(|| a.entity.cmp(&b.entity))
        });

        let mut per_group_counts: HashMap<u16, usize> = HashMap::new();
        let mut out = Vec::new();
        let mut per_value_capped_count = 0usize;
        for c in candidates {
            let count = per_group_counts.entry(c.value_index).or_insert(0);
            if *count >= per_value_limit {
                per_value_capped_count += 1;
                continue;
            }
            *count += 1;
            out.push(NanoWatchlistSuggestRow {
                value_index: c.value_index,
                entity: c.entity,
                entity_type: c.entity_type.to_string(),
                last_seen_us: c.last_seen_us,
                pattern_index: c.pattern_index,
            });
        }
        if per_value_capped_count > 0 {
            truncated = true;
            warnings.push(format!(
                "watchlist suggestions capped at {per_value_limit} per value ({per_value_capped_count} additional matches omitted)"
            ));
        }
        Ok(NanoRiskQueryResult {
            data: out,
            truncated,
            warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn risk_timeline_buckets_sync_at(
        &self,
        entities: &[String],
        anchor: DateTime<Utc>,
        lookback_hours: u32,
        max_bucket_rows: usize,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<(Vec<NanoRiskTimelineBucket>, bool), SearchError> {
        let res = self.risk_timeline_buckets_with_scan_cap_sync_at(
            entities,
            anchor,
            lookback_hours,
            max_bucket_rows,
            cleared,
            scope,
            tenant_id,
            configured_risk_scan_cap(),
        )?;
        Ok((res.data, res.truncated))
    }

    /// Compute hourly risk timeline buckets with explicit truncation & warning metadata (`A5.3`).
    #[allow(clippy::too_many_arguments)]
    pub fn risk_timeline_buckets_with_meta_sync_at(
        &self,
        entities: &[String],
        anchor: DateTime<Utc>,
        lookback_hours: u32,
        max_bucket_rows: usize,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
    ) -> Result<NanoRiskQueryResult<Vec<NanoRiskTimelineBucket>>, SearchError> {
        self.risk_timeline_buckets_with_scan_cap_sync_at(
            entities,
            anchor,
            lookback_hours,
            max_bucket_rows,
            cleared,
            scope,
            tenant_id,
            configured_risk_scan_cap(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn risk_timeline_buckets_with_scan_cap_sync_at(
        &self,
        entities: &[String],
        anchor: DateTime<Utc>,
        lookback_hours: u32,
        max_bucket_rows: usize,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        scan_cap: usize,
    ) -> Result<NanoRiskQueryResult<Vec<NanoRiskTimelineBucket>>, SearchError> {
        if entities.is_empty() || max_bucket_rows == 0 {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }
        let snap = self.risk_audit_snapshot();
        let anchor_us = anchor.timestamp_micros();
        let lookback = anchor - Duration::hours(i64::from(lookback_hours.max(1)));
        let lookback_us = lookback.timestamp_micros();
        let lookback_ms = lookback.timestamp_millis();
        let anchor_ms = anchor.timestamp_millis();

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let active_segs = self.resolve_internal_finding_segments_for_window(
            &snap,
            &rbac,
            Some(lookback_ms),
            Some(anchor_ms),
        );
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(lookback_ms),
            Some(anchor_ms),
            &rbac,
        );
        if active_segs.is_empty() && !has_cold {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        // Bound the scan to `[lookback, anchor)` BEFORE the newest-first cap so
        // findings after a past anchor can never crowd the window out of the
        // cap (NAN-6140).
        let cold = if has_cold {
            self.risk_2004_cold_refs_in_window(&snap, &rbac, &active_segs, lookback_ms, anchor_ms)
        } else {
            Vec::new()
        };
        let entity_filter = build_finding_entity_filter(entities);
        let scanned = self.scan_finding_rows_range_with_filter(
            &active_segs,
            &cold,
            &rbac,
            lookback_ms,
            Some(anchor_ms),
            scan_cap,
            entity_filter,
        )?;
        let mut truncated = scanned.truncated;
        let mut warnings = scanned.warnings;
        if scanned.rows.is_empty() {
            return Ok(NanoRiskQueryResult {
                data: Vec::new(),
                truncated,
                warnings,
            });
        }

        let origin_deny: Option<HashSet<String>> = if scope.is_restricted() {
            Some(
                deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        // Case-insensitive entity match (NAN-6140).
        let entity_set: HashSet<String> = entities.iter().map(|e| risk_entity_key(e)).collect();

        #[derive(Hash, PartialEq, Eq)]
        struct BucketKey {
            hours_ago: u32,
            rule_id: String,
            entity: String,
            cleared_at_us: i64,
            post_clear: bool,
        }
        struct BucketAcc {
            rule_name: String,
            severity: String,
            fires: u64,
            score_sum: i64,
            last_fire_us: i64,
            last_fire_score: i32,
            mitre_tactics: Vec<String>,
        }

        let mut accs: HashMap<BucketKey, BucketAcc> = HashMap::new();

        for row in scanned.rows {
            if !is_internal_detection_finding_row(&row)
                || is_live_bakein_finding(&row)
                || is_finding_rate_cap_summary(&row)
                || extract_finding_risk_score(&row) <= 0
            {
                continue;
            }
            let Some(ts_ms) = extract_row_i64(&row, "event_time_ms") else {
                continue;
            };
            let ts_us = ts_ms.saturating_mul(1_000);
            if ts_us < lookback_us || ts_us >= anchor_us {
                continue;
            }
            if let Some(ref deny_set) = origin_deny {
                if !finding_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            let entity = extract_finding_entity(&row);
            if !entity_set.contains(&risk_entity_key(&entity)) {
                continue;
            }

            let delta_us = anchor_us.saturating_sub(1).saturating_sub(ts_us);
            if delta_us < 0 {
                continue;
            }
            let hours_ago = (delta_us / 3_600_000_000) as u32;
            let cleared_at_us = cleared_at_for(cleared, &entity)
                .map(DateTime::timestamp_micros)
                .unwrap_or(0);
            let post_clear = ts_us > cleared_at_us;
            let rule_id = extract_finding_rule_id(&row);
            let rule_name = extract_finding_rule_name(&row);
            let severity = extract_finding_severity(&row);
            let risk_score = extract_finding_risk_score(&row);
            let risk_score_i32 = risk_score.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            let tactics = extract_finding_mitre_tactics(&row);

            let key = BucketKey {
                hours_ago,
                rule_id,
                entity,
                cleared_at_us,
                post_clear,
            };
            let entry = accs.entry(key).or_insert_with(|| BucketAcc {
                rule_name: rule_name.clone(),
                severity: severity.clone(),
                fires: 0,
                score_sum: 0,
                last_fire_us: i64::MIN,
                last_fire_score: 0,
                mitre_tactics: Vec::new(),
            });
            entry.fires = entry.fires.saturating_add(1);
            entry.score_sum = entry.score_sum.saturating_add(risk_score);
            if ts_us >= entry.last_fire_us {
                entry.last_fire_us = ts_us;
                entry.last_fire_score = risk_score_i32;
                entry.rule_name = rule_name;
                entry.severity = severity;
            }
            for tactic in tactics {
                if !entry.mitre_tactics.contains(&tactic) {
                    entry.mitre_tactics.push(tactic);
                }
            }
        }

        let mut buckets: Vec<NanoRiskTimelineBucket> = accs
            .into_iter()
            .map(|(k, v)| NanoRiskTimelineBucket {
                hours_ago: k.hours_ago,
                rule_id: k.rule_id,
                rule_name: v.rule_name,
                entity: k.entity,
                cleared_at_us: k.cleared_at_us,
                post_clear: k.post_clear,
                severity: v.severity,
                fires: v.fires,
                score_sum: v.score_sum,
                last_fire_us: v.last_fire_us,
                last_fire_score: v.last_fire_score,
                mitre_tactics: v.mitre_tactics,
            })
            .collect();

        buckets.sort_by(|a, b| {
            a.hours_ago
                .cmp(&b.hours_ago)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.entity.cmp(&b.entity))
                .then_with(|| a.post_clear.cmp(&b.post_clear))
        });

        let total_buckets = buckets.len();
        if total_buckets > max_bucket_rows {
            truncated = true;
            warnings.push(format!(
                "risk timeline buckets capped at {max_bucket_rows} rows ({total_buckets} buckets)"
            ));
            buckets.truncate(max_bucket_rows);
        }
        Ok(NanoRiskQueryResult {
            data: buckets,
            truncated,
            warnings,
        })
    }

    /// Synchronous core for [`Self::risk_entity_signals_for_tenant`] (NAN-6256 P1-3).
    ///
    /// Queries internal `class_uid = 2004` detection findings via [`Self::scan_finding_rows_with_filter`]
    /// so external/Etch `2004` logs, `risk_score <= 0` ghosts, `RuleMode::Live` bake-in rows,
    /// breaker summaries, cleared findings, and origin-denied findings never leak into Entity
    /// Context / Risk Detail Sheet Recent Matches.
    #[allow(clippy::too_many_arguments)]
    pub fn risk_entity_signals_sync_at(
        &self,
        entities: &[String],
        lookback_days: i64,
        limit: i64,
        cleared: &HashMap<String, DateTime<Utc>>,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Vec<EntitySignalSummary>, SearchError> {
        if entities.is_empty() || limit <= 0 || scope.signals_denied() {
            return Ok(Vec::new());
        }
        let wanted: HashSet<String> = entities
            .iter()
            .map(|e| risk_entity_key(e))
            .filter(|e| !e.is_empty())
            .collect();
        if wanted.is_empty() {
            return Ok(Vec::new());
        }
        let snap = self.risk_audit_snapshot();
        let start = now - Duration::days(lookback_days.max(1));
        let start_ms = start.timestamp_millis();

        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let active_segs =
            self.resolve_internal_finding_segments_for_window(&snap, &rbac, Some(start_ms), None);
        let has_cold = self.has_overlapping_cold_for_window(
            &snap,
            Some(OCSF_CLASS_DETECTION_FINDING),
            Some(start_ms),
            None,
            &rbac,
        );
        if active_segs.is_empty() && !has_cold {
            return Ok(Vec::new());
        }

        let entity_filter = build_finding_entity_filter(entities);
        let scanned = self.scan_finding_rows_with_filter(
            &active_segs,
            &snap,
            &rbac,
            start_ms,
            entity_filter,
        )?;
        if scanned.rows.is_empty() {
            return Ok(Vec::new());
        }

        let cleared_norm = normalize_cleared_map(cleared);
        let origin_deny: Option<HashSet<String>> = if scope.is_restricted() {
            Some(
                deny_bind_values(scope.deny_set())
                    .into_iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect(),
            )
        } else {
            None
        };

        let mut out: Vec<EntitySignalSummary> = Vec::new();
        for row in scanned.rows {
            if !is_internal_detection_finding_row(&row)
                || is_live_bakein_finding(&row)
                || is_finding_rate_cap_summary(&row)
            {
                continue;
            }
            if let Some(ref deny_set) = origin_deny {
                if !finding_origin_visible(&row, deny_set) {
                    continue;
                }
            }
            let score = extract_finding_risk_score(&row);
            if score <= 0 {
                continue;
            }
            let Some(ts_ms) = extract_row_i64(&row, "event_time_ms") else {
                continue;
            };
            if ts_ms < start_ms {
                continue;
            }
            let Some(timestamp) = DateTime::<Utc>::from_timestamp_millis(ts_ms) else {
                continue;
            };
            let entity = extract_finding_entity(&row);
            if entity.is_empty() || !wanted.contains(&risk_entity_key(&entity)) {
                continue;
            }
            if cleared_at_for(&cleared_norm, &entity).is_some_and(|c| timestamp <= *c) {
                continue;
            }
            let id = first_non_empty_row_str(
                &row,
                &["_id", "id", "metadata.uid", "finding_info.uid"],
            )
            .unwrap_or_default();
            let rule_id = extract_finding_rule_id(&row);
            let rule_name = extract_finding_rule_name(&row);
            let severity = extract_finding_severity(&row);
            let signal_type =
                extract_finding_signal_type(&row).unwrap_or_else(|| "detection".to_string());

            out.push(EntitySignalSummary {
                id,
                timestamp,
                rule_id,
                rule_name,
                severity,
                risk_score: score.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
                signal_type,
            });
        }

        out.sort_by(|a, b| b.timestamp.cmp(&a.timestamp).then_with(|| b.id.cmp(&a.id)));
        out.truncate(limit as usize);
        Ok(out)
    }

    /// Cold `2004` refs overlapping `[from_ms, until_ms)` that are not already
    /// covered by the `hot` readers (the bounded twin of
    /// [`Self::risk_2004_segments_for_aggregate_with_hot`]'s cold half).
    fn risk_2004_cold_refs_in_window(
        &self,
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        hot: &[Arc<SegmentReader>],
        from_ms: i64,
        until_ms: i64,
    ) -> Vec<ColdSegmentRef> {
        let hot_ids: HashSet<&str> = hot.iter().map(|s| s.meta().segment_id.as_str()).collect();
        let (surviving, _) = nano_spool::query::gear2_duckdb::prune_cold_segments(
            &snap.cold_segments,
            Some(OCSF_CLASS_DETECTION_FINDING),
            (Some(from_ms), Some(until_ms)),
            rbac,
        );
        surviving
            .into_iter()
            .filter(|c| {
                !hot_ids.contains(c.segment_id.as_str())
                    && !segment_is_exclusively_external_2004(
                        &c.source_type_ids,
                        &c.source_type_names,
                    )
            })
            .cloned()
            .collect()
    }

    fn scan_finding_rows(
        &self,
        active_segs: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        cutoff_ms: i64,
    ) -> Result<ScannedRows, SearchError> {
        self.scan_finding_rows_capped(
            active_segs,
            snap,
            rbac,
            cutoff_ms,
            configured_risk_scan_cap(),
        )
    }

    /// `2004` finding rows (projected like [`Self::scan_finding_rows_capped`]) with
    /// `from_ms <= event_time_ms < until_ms` over an explicit hot + cold segment set.
    pub(crate) fn scan_finding_rows_range(
        &self,
        hot: &[Arc<SegmentReader>],
        cold: &[ColdSegmentRef],
        rbac: &RbacScope,
        from_ms: i64,
        until_ms: Option<i64>,
        scan_cap: usize,
    ) -> Result<ScannedRows, SearchError> {
        self.scan_finding_rows_range_with_filter(hot, cold, rbac, from_ms, until_ms, scan_cap, None)
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_finding_rows_range_with_filter(
        &self,
        hot: &[Arc<SegmentReader>],
        cold: &[ColdSegmentRef],
        rbac: &RbacScope,
        from_ms: i64,
        until_ms: Option<i64>,
        scan_cap: usize,
        extra_filter: Option<FilterExpr>,
    ) -> Result<ScannedRows, SearchError> {
        // NANO-SERVER-14: prune to segments overlapping `[from_ms, until_ms)` and clamp
        // `PipeStage::Head` to `max_possible_rows` so residual-hour scans with <= 65,536
        // total candidate rows stay in Gear-1 Pure Rust instead of escalating to Gear-2 DuckDB.
        let hot_filtered: Vec<Arc<SegmentReader>> = hot
            .iter()
            .filter(|s| {
                let m = s.meta();
                m.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && m.max_event_time_ms >= from_ms
                    && until_ms.is_none_or(|u| m.min_event_time_ms < u)
                    && !segment_is_exclusively_external_2004(
                        &m.source_type_ids,
                        &m.source_type_names,
                    )
            })
            .cloned()
            .collect();
        let cold_filtered: Vec<ColdSegmentRef> = cold
            .iter()
            .filter(|c| {
                (c.class_uid == 0 || c.class_uid == OCSF_CLASS_DETECTION_FINDING)
                    && c.max_event_time_ms >= from_ms
                    && until_ms.is_none_or(|u| c.min_event_time_ms < u)
                    && !segment_is_exclusively_external_2004(
                        &c.source_type_ids,
                        &c.source_type_names,
                    )
            })
            .cloned()
            .collect();
        if hot_filtered.is_empty() && cold_filtered.is_empty() {
            return Ok(ScannedRows::empty());
        }
        let all_row_counts_known = cold_filtered.iter().all(|c| c.row_count > 0);
        let max_possible_rows: usize = hot_filtered
            .iter()
            .map(|s| usize::try_from(s.meta().row_count).unwrap_or(usize::MAX))
            .fold(0usize, usize::saturating_add)
            .saturating_add(
                cold_filtered
                    .iter()
                    .map(|c| usize::try_from(c.row_count).unwrap_or(usize::MAX))
                    .fold(0usize, usize::saturating_add),
            );
        if all_row_counts_known && max_possible_rows == 0 {
            return Ok(ScannedRows::empty());
        }

        let _scan_permit = acquire_risk_audit_scan_permit();
        let cap = scan_cap.max(1);
        let effective_head = if all_row_counts_known {
            cap.saturating_add(1).min(max_possible_rows)
        } else {
            cap.saturating_add(1)
        };
        let mut filters = vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: OCSF_CLASS_DETECTION_FINDING.to_string(),
            },
            FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: from_ms.to_string(),
            },
            internal_detection_finding_source_filter(),
            super::cutover::not_live_bakein_finding_filter(),
        ];
        if let Some(until) = until_ms {
            filters.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Lt,
                value: until.to_string(),
            });
        }
        if let Some(extra) = extra_filter {
            filters.push(extra);
        }
        let plan = optimize_plan(NplPlan {
            search: FilterExpr::And(filters),
            stages: vec![
                PipeStage::Sort(vec![nano_spool::query::SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(effective_head),
                PipeStage::Table(finding_projection_columns()),
            ],
        });
        let mut qres =
            self.execute_plan_hot_and_cold_refs(&plan, &hot_filtered, &cold_filtered, rbac)?;
        let hit_cap = qres.rows.len() > cap;
        let mut warnings = Vec::new();
        if hit_cap {
            qres.rows.truncate(cap);
            warnings.push(format!(
                "risk findings scan hit row cap ({cap}); rollups and scores may be partial"
            ));
        } else if qres.truncated {
            warnings.push(
                "risk findings scan was truncated by underlying query/cold-tier limit; rollups may be partial"
                    .to_string(),
            );
        }
        Ok(ScannedRows {
            rows: qres.rows,
            truncated: hit_cap || qres.truncated,
            warnings,
            executed_gear: Some(qres.executed_gear),
        })
    }

    /// Stream one hot `SegmentReader` (stripe-by-stripe) OR one cold `ColdSegmentRef` (Arrow
    /// batch-by-batch via `stream_cold_parquet_plan_arrow_only_with_cache`) directly into compact
    /// `HourBucket`s without materializing up to `5,000,000` 55-column `BTreeMap` rows in RAM
    /// (Carbon #481 #8).
    fn fold_finding_segment_streaming(
        &self,
        hot: Option<&Arc<SegmentReader>>,
        cold: Option<&ColdSegmentRef>,
        rbac: &RbacScope,
        from_ms: i64,
        row_cap: usize,
    ) -> Result<super::risk_aggregate::SegmentFold, SearchError> {
        let cap = row_cap.max(1);
        let from_us = from_ms.saturating_mul(1_000);
        let mut acc_buckets: super::risk_aggregate::Buckets = HashMap::new();
        let mut folded_rows = 0usize;
        let mut truncated = false;

        if let Some(seg) = hot {
            if rbac.allows_segment(&seg.meta().tenant_id, &seg.meta().source_type_ids)
                && seg.meta().class_uid == OCSF_CLASS_DETECTION_FINDING
                && seg.meta().max_event_time_ms >= from_ms
                && !segment_is_exclusively_external_2004(
                    &seg.meta().source_type_ids,
                    &seg.meta().source_type_names,
                )
            {
                let rate_cap_prefix =
                    format!("unmapped.{}", super::finding_breaker::FINDING_RATE_CAP_MARKER);
                const STATIC_FOLD_SCALAR_COLS: &[&str] = &[
                    "event_time_ms",
                    "source_type",
                    "metadata.log_source",
                    "severity",
                    "severity_id",
                    "risk_score",
                    "finding_info.uid",
                    "finding_info.title",
                    "finding_info.types",
                    "finding_info.analytic.uid",
                    "finding_info.analytic.name",
                    "finding_info.analytic.state_id",
                    "finding_info.analytic.state",
                    "resources.uid",
                    "resources.name",
                    "resources.type",
                    "observables.value",
                    "observables.type_id",
                    "unmapped",
                    "unmapped.rule_mode",
                    "unmapped.signal_type",
                    "unmapped.risk_entity",
                    "unmapped.risk_entity_type",
                    "unmapped.risk_score",
                    "unmapped.rule_id",
                    "unmapped.rule_name",
                    "unmapped.rate_cap_summary",
                    "unmapped_tail",
                ];
                let seg_class_uid = seg.class_uid();
                for s_idx in 0..seg.stripe_count() {
                    let Some(s_dir) = seg.stripe_dir(s_idx) else {
                        continue;
                    };
                    if s_dir.row_count == 0 || s_dir.max_event_time_ms < from_ms {
                        continue;
                    }
                    let tail_all_null = s_dir
                        .columns
                        .get("unmapped_tail")
                        .is_none_or(|c| c.null_count == Some(s_dir.row_count));
                    let mut fold_cols: Vec<&str> =
                        Vec::with_capacity(STATIC_FOLD_SCALAR_COLS.len() + 5);
                    for &sys_col in &[
                        COL_EVENT_TIME_MS,
                        COL_SOURCE_TYPE_ID,
                        COL_SOURCE_TYPE,
                        COL_CLASS_UID,
                    ] {
                        if s_dir.columns.contains_key(sys_col) {
                            fold_cols.push(sys_col);
                        }
                    }
                    for &col in STATIC_FOLD_SCALAR_COLS {
                        if col == "unmapped_tail" && tail_all_null {
                            continue;
                        }
                        if s_dir.columns.contains_key(col) {
                            fold_cols.push(col);
                        }
                    }
                    for col_name in s_dir.columns.keys() {
                        if col_name
                            .strip_prefix(rate_cap_prefix.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
                        {
                            fold_cols.push(col_name.as_str());
                        }
                    }
                    let batch = seg.read_stripe_columns(s_idx, &fold_cols).map_err(|e| {
                        SearchError::QueryError(format!(
                            "failed reading risk segment stripe columns: {e}"
                        ))
                    })?;
                    let finding_types_arr: Option<ArrayStructStripe> = if s_dir
                        .arrays
                        .contains_key("finding_info.types")
                    {
                        Some(
                            seg.read_array_struct_stripe(s_idx, "finding_info.types")
                                .map_err(|e| {
                                    SearchError::QueryError(format!(
                                        "failed reading risk segment finding_info.types array: {e}"
                                    ))
                                })?,
                        )
                    } else {
                        None
                    };
                    let resources_arr: Option<ArrayStructStripe> =
                        if let Some(arr_dir) = s_dir.arrays.get("resources") {
                            let res_cols: Vec<&str> = ["uid", "name", "type"]
                                .into_iter()
                                .filter(|c| arr_dir.columns.contains_key(*c))
                                .collect();
                            if res_cols.is_empty() {
                                None
                            } else {
                                Some(
                                    seg.read_array_struct_columns(s_idx, "resources", &res_cols)
                                        .map_err(|e| {
                                            SearchError::QueryError(format!(
                                                "failed reading risk segment resources array: {e}"
                                            ))
                                        })?,
                                )
                            }
                        } else {
                            None
                        };
                    let observables_arr: Option<ArrayStructStripe> =
                        if let Some(arr_dir) = s_dir.arrays.get("observables") {
                            let obs_cols: Vec<&str> = ["value", "type_id"]
                                .into_iter()
                                .filter(|c| arr_dir.columns.contains_key(*c))
                                .collect();
                            if obs_cols.is_empty() {
                                None
                            } else {
                                Some(
                                    seg.read_array_struct_columns(s_idx, "observables", &obs_cols)
                                        .map_err(|e| {
                                            SearchError::QueryError(format!(
                                                "failed reading risk segment observables array: {e}"
                                            ))
                                        })?,
                                )
                            }
                        } else {
                            None
                        };
                    let has_st_id_col = batch.column(COL_SOURCE_TYPE_ID).is_some();
                    let single_stripe_st_id: Option<u16> = if s_dir.source_type_ids.len() == 1 {
                        Some(s_dir.source_type_ids[0])
                    } else {
                        None
                    };
                    let payload_cols: Vec<(&str, &ColumnData)> = batch
                        .columns
                        .iter()
                        .filter_map(|(name, col)| {
                            let n = name.as_str();
                            if n == COL_EVENT_TIME_MS
                                || n == COL_SOURCE_TYPE_ID
                                || n == COL_SOURCE_TYPE
                                || n == COL_CLASS_UID
                                || n == "event_time_ms"
                            {
                                None
                            } else {
                                Some((n, col))
                            }
                        })
                        .collect();

                    let mut stripe_contribs = Vec::new();
                    for r in 0..(s_dir.row_count as usize) {
                        let row_class = batch
                            .get_u64(COL_CLASS_UID, r)
                            .map(|v| v as u32)
                            .unwrap_or(seg_class_uid);
                        if row_class != OCSF_CLASS_DETECTION_FINDING {
                            continue;
                        }
                        let Some(ts_ms) = batch
                            .get_i64(COL_EVENT_TIME_MS, r)
                            .or_else(|| batch.get_i64("event_time_ms", r))
                        else {
                            continue;
                        };
                        if ts_ms < from_ms {
                            continue;
                        }
                        let st_id = if has_st_id_col {
                            batch.get_u64(COL_SOURCE_TYPE_ID, r).unwrap_or(0) as u16
                        } else if let Some(single) = single_stripe_st_id {
                            single
                        } else {
                            let r_u32 = r as u32;
                            s_dir
                                .id_ranges
                                .iter()
                                .find_map(|&(id, start, end, _, _)| {
                                    (r_u32 >= start && r_u32 < end).then_some(id)
                                })
                                .unwrap_or(0)
                        };
                        if !rbac.allows(st_id) {
                            continue;
                        }
                        // NAN-6256 (P1-2): read `COL_SOURCE_TYPE` (`_source_type`) first so even
                        // quarantine (`source_type_id == 0`) external `2004` rows (e.g.
                        // `aws_guardduty` with `st_id == 0` and no payload `source_type`) are
                        // identified authoritatively and rejected before row allocation.
                        let resolved_st_name: Option<&str> = {
                            let col_st = batch.get_str(COL_SOURCE_TYPE, r).trim();
                            if !col_st.is_empty() {
                                Some(col_st)
                            } else if st_id != 0 {
                                seg.meta()
                                    .source_type_names
                                    .get(&st_id)
                                    .map(String::as_str)
                                    .or_else(|| {
                                        seg.source_type_ranges()
                                            .iter()
                                            .find(|sr| sr.source_type_id == st_id)
                                            .map(|sr| sr.source_type.as_str())
                                    })
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                            } else {
                                None
                            }
                        };
                        if let Some(st_name) = resolved_st_name {
                            if !super::adapter::is_detection_finding_source_name(
                                &st_name.to_ascii_lowercase(),
                            ) {
                                continue;
                            }
                        }
                        let mut row = BTreeMap::new();
                        row.insert("event_time_ms".to_string(), json!(ts_ms));
                        for &(col_name, col_data) in &payload_cols {
                            if let Some(val) = col_data.to_json_value(r) {
                                row.insert(col_name.to_string(), val);
                            }
                        }
                        if let Some(st_name) = resolved_st_name {
                            row.insert("source_type".to_string(), Value::String(st_name.to_string()));
                        }
                        if let Some(ref ft_arr) = finding_types_arr {
                            let val = ft_arr.reconstruct_row(r);
                            if !val.is_null() && !matches!(&val, Value::Array(a) if a.is_empty()) {
                                row.insert("finding_info.types".to_string(), val);
                            }
                        }
                        if let Some(ref res_arr) = resources_arr {
                            let range = res_arr.row_leaf_range(r);
                            if !range.is_empty() {
                                for (dst, child) in [
                                    ("resources.uid", "uid"),
                                    ("resources.name", "name"),
                                    ("resources.type", "type"),
                                ] {
                                    if let Some(col) = res_arr.columns.get(child) {
                                        if let Some(first) = range.clone().find_map(|idx| {
                                            col.to_json_value(idx).filter(|v| {
                                                !v.is_null()
                                                    && !matches!(v, Value::String(s) if s.is_empty())
                                            })
                                        }) {
                                            row.insert(dst.to_string(), first);
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(ref obs_arr) = observables_arr {
                            let range = obs_arr.row_leaf_range(r);
                            if !range.is_empty() {
                                for (dst, child) in [
                                    ("observables.value", "value"),
                                    ("observables.type_id", "type_id"),
                                ] {
                                    if let Some(col) = obs_arr.columns.get(child) {
                                        if let Some(first) = range.clone().find_map(|idx| {
                                            col.to_json_value(idx).filter(|v| {
                                                !v.is_null()
                                                    && !matches!(v, Value::String(s) if s.is_empty())
                                            })
                                        }) {
                                            row.insert(dst.to_string(), first);
                                        }
                                    }
                                }
                            }
                        }
                        if !is_internal_detection_finding_row(&row) || is_live_bakein_finding(&row)
                        {
                            continue;
                        }
                        if folded_rows >= cap {
                            truncated = true;
                            break;
                        }
                        folded_rows += 1;
                        if let Some(c) = audit_row_contribution(&row, from_us) {
                            stripe_contribs.push(c);
                        }
                    }
                    if !stripe_contribs.is_empty() {
                        let partial = super::risk_aggregate::fold_contributions(stripe_contribs);
                        merge_hour_buckets(&mut acc_buckets, partial);
                    }
                    if truncated {
                        break;
                    }
                }
            }
        } else if let Some(cref) = cold {
            if !segment_is_exclusively_external_2004(&cref.source_type_ids, &cref.source_type_names)
            {
                if let Some(cold_store) = self.effective_cold_store() {
                    let cache_dir = self.cold_cache_dir();
                    let cache = nano_spool::query::gear2_duckdb::shared_cold_lru_cache(&cache_dir)
                        .map_err(|e| {
                            SearchError::QueryError(format!("cold LRU cache open failed: {e}"))
                        })?;
                    let lane = super::lanes::current_active_search_lane()
                        .unwrap_or_else(|| self.default_search_lane());
                    let (duck_cfg, _spill_guard) = self.try_duckdb_config_for_lane(lane)?;
                    let plan = optimize_plan(NplPlan {
                        search: FilterExpr::And(vec![
                            FilterExpr::Compare {
                                field: "class_uid".to_string(),
                                op: CmpOp::Eq,
                                value: OCSF_CLASS_DETECTION_FINDING.to_string(),
                            },
                            FilterExpr::Compare {
                                field: "event_time_ms".to_string(),
                                op: CmpOp::Gte,
                                value: from_ms.to_string(),
                            },
                            internal_detection_finding_source_filter(),
                            super::cutover::not_live_bakein_finding_filter(),
                        ]),
                        stages: vec![PipeStage::Table(finding_fold_projection_columns())],
                    });
                    let empty_array_leaves = HashSet::new();
                    let (_scan_stats, cstats, _stopped) =
                        nano_spool::query::gear2_duckdb::stream_cold_parquet_plan_arrow_only_with_cache(
                            &plan,
                            std::slice::from_ref(cref),
                            &cold_store,
                            &cache,
                            rbac,
                            &duck_cfg,
                            Some(self.engine_for_lane(lane).duckdb_gate()),
                            lane.cold_parquet_pool(),
                            None,
                            |batch| {
                                if batch.num_rows() == 0 {
                                    return Ok(true);
                                }
                                let remaining = cap.saturating_sub(folded_rows);
                                if remaining == 0 {
                                    truncated = true;
                                    return Ok(false);
                                }
                                let (_, rows, _) =
                                    nano_spool::query::gear2_duckdb::record_batches_to_rows_with_array_leaves_capped(
                                        std::slice::from_ref(&batch),
                                        remaining.saturating_add(1),
                                        &empty_array_leaves,
                                        0,
                                    );
                                let mut batch_contribs = Vec::with_capacity(rows.len());
                                for row in &rows {
                                    if !is_internal_detection_finding_row(row)
                                        || is_live_bakein_finding(row)
                                    {
                                        continue;
                                    }
                                    if folded_rows >= cap {
                                        truncated = true;
                                        break;
                                    }
                                    folded_rows += 1;
                                    if let Some(c) = audit_row_contribution(row, from_us) {
                                        batch_contribs.push(c);
                                    }
                                }
                                if !batch_contribs.is_empty() {
                                    let partial =
                                        super::risk_aggregate::fold_contributions(batch_contribs);
                                    merge_hour_buckets(&mut acc_buckets, partial);
                                }
                                Ok(!truncated)
                            },
                        )
                        .map_err(|e| SearchError::QueryError(e.to_string()))?;
                    truncated |= cstats.truncated;
                }
            }
        }

        Ok(super::risk_aggregate::SegmentFold {
            from_hour_ms: from_ms,
            buckets: acc_buckets,
            truncated,
            untimed_rows: 0,
        })
    }

    fn scan_finding_rows_with_filter(
        &self,
        active_segs: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        cutoff_ms: i64,
        extra_filter: Option<FilterExpr>,
    ) -> Result<ScannedRows, SearchError> {
        self.scan_finding_rows_capped_with_filter(
            active_segs,
            snap,
            rbac,
            cutoff_ms,
            configured_risk_scan_cap(),
            extra_filter,
        )
    }

    fn scan_finding_rows_capped(
        &self,
        active_segs: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        cutoff_ms: i64,
        scan_cap: usize,
    ) -> Result<ScannedRows, SearchError> {
        self.scan_finding_rows_capped_with_filter(active_segs, snap, rbac, cutoff_ms, scan_cap, None)
    }

    fn scan_finding_rows_capped_with_filter(
        &self,
        active_segs: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        cutoff_ms: i64,
        scan_cap: usize,
        extra_filter: Option<FilterExpr>,
    ) -> Result<ScannedRows, SearchError> {
        // NANO-SERVER-14: prune to `2004` segments overlapping `[cutoff_ms, ∞)` and clamp
        // `PipeStage::Head` to `max_possible_rows` whenever total hot + overlapping cold row
        // counts are known accurately so scans <= 65,536 rows stay on Gear-1 Pure Rust.
        let hot_filtered: Vec<Arc<SegmentReader>> = active_segs
            .iter()
            .filter(|s| {
                let m = s.meta();
                m.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && m.max_event_time_ms >= cutoff_ms
                    && !segment_is_exclusively_external_2004(
                        &m.source_type_ids,
                        &m.source_type_names,
                    )
            })
            .cloned()
            .collect();
        let cold_filtered: Vec<ColdSegmentRef> = if self.effective_cold_store().is_some()
            && !snap.cold_segments.is_empty()
        {
            let (surviving, _) = nano_spool::query::gear2_duckdb::prune_cold_segments(
                &snap.cold_segments,
                Some(OCSF_CLASS_DETECTION_FINDING),
                (Some(cutoff_ms), None),
                rbac,
            );
            surviving
                .into_iter()
                .filter(|c| {
                    !segment_is_exclusively_external_2004(
                        &c.source_type_ids,
                        &c.source_type_names,
                    )
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if hot_filtered.is_empty() && cold_filtered.is_empty() {
            return Ok(ScannedRows::empty());
        }
        let all_row_counts_known = cold_filtered.iter().all(|c| c.row_count > 0);
        let max_possible_rows: usize = hot_filtered
            .iter()
            .map(|s| usize::try_from(s.meta().row_count).unwrap_or(usize::MAX))
            .fold(0usize, usize::saturating_add)
            .saturating_add(
                cold_filtered
                    .iter()
                    .map(|c| usize::try_from(c.row_count).unwrap_or(usize::MAX))
                    .fold(0usize, usize::saturating_add),
            );
        if all_row_counts_known && max_possible_rows == 0 {
            return Ok(ScannedRows::empty());
        }

        let _scan_permit = acquire_risk_audit_scan_permit();
        let cap = scan_cap.max(1);
        let effective_head = if all_row_counts_known {
            cap.saturating_add(1).min(max_possible_rows)
        } else {
            cap.saturating_add(1)
        };
        let mut filters = vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: OCSF_CLASS_DETECTION_FINDING.to_string(),
            },
            FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: cutoff_ms.to_string(),
            },
            internal_detection_finding_source_filter(),
            // Push RuleMode::Live bake-in exclusion into the scan filter BEFORE top-K capping so
            // noisy bake-in rules can never starve real Alerting findings out of `RISK_SCAN_CAP`!
            super::cutover::not_live_bakein_finding_filter(),
        ];
        if let Some(extra) = extra_filter {
            filters.push(extra);
        }
        let search = FilterExpr::And(filters);
        let plan = optimize_plan(NplPlan {
            search,
            stages: vec![
                // P2-7: Sort descending by event_time_ms BEFORE capping so active recent findings
                // are never truncated away by older segments within the 28-day window.
                PipeStage::Sort(vec![nano_spool::query::SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(effective_head),
                PipeStage::Table(finding_projection_columns()),
            ],
        });
        let mut qres =
            self.execute_plan_hot_and_cold_refs(&plan, &hot_filtered, &cold_filtered, rbac)?;
        let hit_scan_cap = qres.rows.len() > cap;
        let engine_truncated = qres.truncated;
        let mut warnings = Vec::new();
        if hit_scan_cap {
            qres.rows.truncate(cap);
            tracing::warn!(
                cap,
                "NanoOcsfBackend risk findings scan hit row cap; rollups may be partial"
            );
            warnings.push(format!(
                "risk findings scan hit row cap ({cap}); rollups and scores may be partial"
            ));
        } else if engine_truncated {
            tracing::warn!(
                "NanoOcsfBackend risk findings scan truncated by underlying query/cold-tier limit"
            );
            warnings.push(
                "risk findings scan was truncated by underlying query/cold-tier limit; rollups may be partial"
                    .to_string(),
            );
        }
        Ok(ScannedRows {
            rows: qres.rows,
            truncated: hit_scan_cap || engine_truncated,
            warnings,
            executed_gear: Some(qres.executed_gear),
        })
    }

    // ------------------------------------------------------------------------
    // 3. Native Platform Audit (`/api/audit*`)
    // ------------------------------------------------------------------------

    /// Query platform audit logs natively from `nanostore` `source_type = "audit"`
    /// segments (`class_uid = 3002` & `6003`), returning `(page_entries, total_matching)`.
    pub async fn query_audit_logs(
        self: &Arc<Self>,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
    ) -> Result<(Vec<ClickHouseAuditEntry>, u64), SearchError> {
        let this = Arc::clone(self);
        let query = query.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            this.query_audit_logs_sync_at(&query, &scope, None, Utc::now(), 50, 1_000)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("query_audit_logs worker failed: {e}")))?
    }

    /// Export platform audit logs natively from `nanostore` `source_type = "audit"` segments
    /// (up to 100,000 rows matching the ClickHouse export contract).
    pub async fn export_audit_logs(
        self: &Arc<Self>,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
    ) -> Result<Vec<ClickHouseAuditEntry>, SearchError> {
        let this = Arc::clone(self);
        let query = query.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let (entries, _) =
                this.query_audit_logs_sync_at(&query, &scope, None, Utc::now(), 10_000, 100_000)?;
            Ok(entries)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("export_audit_logs worker failed: {e}"))
        })?
    }

    /// Return sorted distinct non-empty `action` values from the last 90 days of `audit` logs.
    pub async fn audit_action_types(
        self: &Arc<Self>,
        scope: &ScopeSet,
    ) -> Result<Vec<String>, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let (actions, _) = this.audit_facets_sync_at(&scope, None, Utc::now())?;
            Ok(actions)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("audit_action_types worker failed: {e}"))
        })?
    }

    /// Return sorted distinct non-empty `source` (subsystem) values from the last 90 days
    /// of `audit` logs (matching `GET /api/audit/resource-types` -> `get_distinct_sources()`).
    pub async fn audit_resource_types(
        self: &Arc<Self>,
        scope: &ScopeSet,
    ) -> Result<Vec<String>, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let (_, sources) = this.audit_facets_sync_at(&scope, None, Utc::now())?;
            Ok(sources)
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("audit_resource_types worker failed: {e}"))
        })?
    }

    /// Query platform audit logs natively with explicit truncation & warning metadata (`A5.3`).
    pub async fn query_audit_logs_with_meta(
        self: &Arc<Self>,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
    ) -> Result<NanoAuditQueryResult, SearchError> {
        let this = Arc::clone(self);
        let query = query.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            this.query_audit_logs_with_meta_sync_at(&query, &scope, None, Utc::now(), 50, 1_000)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("query_audit_logs worker failed: {e}")))?
    }

    /// Export platform audit logs natively with explicit truncation & warning metadata (`A5.3`,
    /// up to 100,000 rows matching the ClickHouse export contract).
    pub async fn export_audit_logs_with_meta(
        self: &Arc<Self>,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
    ) -> Result<NanoAuditQueryResult, SearchError> {
        let this = Arc::clone(self);
        let query = query.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            this.query_audit_logs_with_meta_sync_at(
                &query,
                &scope,
                None,
                Utc::now(),
                10_000,
                100_000,
            )
        })
        .await
        .map_err(|e| {
            SearchError::InternalError(format!("export_audit_logs worker failed: {e}"))
        })?
    }

    /// Return sorted distinct `(actions, sources)` facets with explicit truncation & warning
    /// metadata (`A5.3`).
    pub async fn audit_facets_with_meta(
        self: &Arc<Self>,
        scope: &ScopeSet,
    ) -> Result<NanoAuditFacetsResult, SearchError> {
        let this = Arc::clone(self);
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            this.audit_facets_with_meta_sync_at(&scope, None, Utc::now())
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("audit_facets worker failed: {e}")))?
    }

    /// Synchronous audit query anchored at `now` with explicit optional tenant isolation.
    pub fn query_audit_logs_sync_at(
        &self,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        default_limit: i64,
        max_limit: i64,
    ) -> Result<(Vec<ClickHouseAuditEntry>, u64), SearchError> {
        let res = self.query_audit_logs_with_meta_sync_at(
            query,
            scope,
            tenant_id,
            now,
            default_limit,
            max_limit,
        )?;
        Ok((res.entries, res.total))
    }

    /// Synchronous audit query anchored at `now` returning explicit truncation & warning metadata
    /// (`A5.3`).
    pub fn query_audit_logs_with_meta_sync_at(
        &self,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        default_limit: i64,
        max_limit: i64,
    ) -> Result<NanoAuditQueryResult, SearchError> {
        self.query_audit_logs_with_scan_cap_sync_at(
            query,
            scope,
            tenant_id,
            now,
            default_limit,
            max_limit,
            configured_audit_scan_cap(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn query_audit_logs_with_scan_cap_sync_at(
        &self,
        query: &ClickHouseAuditQuery,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        default_limit: i64,
        max_limit: i64,
        scan_cap: usize,
    ) -> Result<NanoAuditQueryResult, SearchError> {
        let snap = self.risk_audit_snapshot();
        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let start = query
            .start_time
            .unwrap_or_else(|| now - Duration::days(30));
        let end = query.end_time.unwrap_or(now);
        let start_ms = start.timestamp_millis();
        let end_ms = end.timestamp_millis();

        // Carbon #481 #7: pass `source_type_hint = Some(&["audit"])` BEFORE opening hot segment
        // readers AND prune cold Parquet segments to `audit` so non-audit segments are never opened.
        let audit_hint = [String::from("audit")];
        let window_hot = self
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                None,
                Some(&audit_hint),
                Some(start_ms),
                Some(end_ms),
                None,
            )?
            .segments;
        let active_segs = select_audit_segments(&window_hot, &rbac, start_ms, Some(end_ms));
        let audit_cold = filter_cold_segments_by_source_hint(
            &snap.cold_segments,
            "audit",
            Some(start_ms),
            Some(end_ms),
            &rbac,
        );
        if active_segs.is_empty() && audit_cold.is_empty() {
            return Ok(NanoAuditQueryResult {
                entries: Vec::new(),
                total: 0,
                truncated: false,
                scan_truncated: false,
                warnings: Vec::new(),
            });
        }

        let normalized_search = normalize_audit_search(query.search.as_deref());
        let search_needle_lc = normalized_search.as_deref().map(str::to_lowercase);
        let actor_filter = query.actor_id.map(|u| u.to_string());
        let action_filter = query
            .action
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let source_filter = query
            .source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let resource_type_filter = query
            .resource_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Push selective audit filters down BEFORE `Head(AUDIT_SCAN_CAP + 1)` so targeted
        // audit queries never starve on noisy audit volumes.
        let mut extra_preds: Vec<FilterExpr> = Vec::new();
        if let Some(ref actor_id) = actor_filter {
            extra_preds.push(FilterExpr::Or(
                [
                    "actor.user.uid",
                    "user.uid",
                    "unmapped.actor_id",
                    "unmapped_tail",
                ]
                .into_iter()
                .map(|col| FilterExpr::Compare {
                    field: col.to_string(),
                    op: CmpOp::ContainsIgnoreCase,
                    value: actor_id.clone(),
                })
                .collect(),
            ));
        }
        if let Some(action) = action_filter {
            extra_preds.push(FilterExpr::Or(
                [
                    "api.operation",
                    "metadata.event_code",
                    "activity_name",
                    "unmapped.action",
                    "unmapped_tail",
                ]
                .into_iter()
                .map(|col| FilterExpr::Compare {
                    field: col.to_string(),
                    op: CmpOp::ContainsIgnoreCase,
                    value: action.to_string(),
                })
                .collect(),
            ));
        }
        if let Some(source) = source_filter {
            extra_preds.push(FilterExpr::Or(
                [
                    "api.service.name",
                    "service.name",
                    "unmapped.source",
                    "unmapped_tail",
                ]
                .into_iter()
                .map(|col| FilterExpr::Compare {
                    field: col.to_string(),
                    op: CmpOp::ContainsIgnoreCase,
                    value: source.to_string(),
                })
                .collect(),
            ));
        }
        if let Some(rt) = resource_type_filter {
            extra_preds.push(FilterExpr::Or(
                [
                    "resources.type",
                    "observables.value",
                    "observables",
                    "unmapped.resource_type",
                    "unmapped_tail",
                ]
                .into_iter()
                .map(|col| FilterExpr::Compare {
                    field: col.to_string(),
                    op: CmpOp::ContainsIgnoreCase,
                    value: rt.to_string(),
                })
                .collect(),
            ));
        }
        if let Some(ref needle) = normalized_search {
            extra_preds.push(FilterExpr::Keyword(needle.clone()));
        }

        let eff_scan_cap = scan_cap.min(configured_audit_scan_cap()).max(1);
        let limit = query
            .limit
            .unwrap_or(default_limit)
            .clamp(1, max_limit) as usize;
        let offset = query.offset.unwrap_or(0).max(0) as usize;
        let has_post_filter = actor_filter.is_some()
            || action_filter.is_some()
            || source_filter.is_some()
            || resource_type_filter.is_some()
            || query.success.is_some()
            || search_needle_lc.is_some();

        // Pushed into every scan and the count below, so routine rows never use
        // up the scan cap. `is_routine` re-checks each entry: it reads fallback
        // columns this predicate does not.
        let routine_preds: Vec<FilterExpr> = if query.exclude_routine {
            let eq = |field: &str, value: &str| FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: value.to_string(),
            };
            vec![FilterExpr::Not(Box::new(FilterExpr::And(vec![
                FilterExpr::Or(ROUTINE_AUDIT_ACTIONS.iter().map(|a| eq("api.operation", a)).collect()),
                eq("status_id", "1"),
            ])))]
        } else {
            Vec::new()
        };
        extra_preds.extend(routine_preds.iter().cloned());

        // When no client-side text/entity filter reduces rows and `offset + limit < eff_scan_cap`,
        // count total rows via zero-materialization `stats count` and fetch ONLY `Head(offset + limit)`
        // projected rows instead of materializing up to 50k–200k full audit rows in RAM.
        let page_end = offset.saturating_add(limit);
        if !has_post_filter && page_end < eff_scan_cap {
            let mut count_preds = vec![
                FilterExpr::Compare {
                    field: "source_type".to_string(),
                    op: CmpOp::Eq,
                    value: "audit".to_string(),
                },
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
            ];
            count_preds.extend(routine_preds.iter().cloned());
            let count_plan = optimize_plan(NplPlan {
                search: FilterExpr::And(count_preds),
                stages: vec![PipeStage::Stats {
                    aggs: vec![AggSpec {
                        func: AggFunc::Count,
                        alias: "count".to_string(),
                    }],
                    by: Vec::new(),
                }],
            });
            if let Ok(count_qres) =
                self.execute_plan_hot_and_cold_refs(&count_plan, &active_segs, &audit_cold, &rbac)
            {
                let exact_total: u64 = count_qres
                    .rows
                    .iter()
                    .filter_map(|r| extract_row_i64(r, "count"))
                    .map(|n| n.max(0) as u64)
                    .sum();
                let count_engine_truncated = count_qres.truncated;
                if exact_total == 0 {
                    let mut warnings = Vec::new();
                    if count_engine_truncated {
                        warnings.push(
                            "audit log scan was truncated by underlying query/cold-tier limit; results and totals may be partial"
                                .to_string(),
                        );
                    }
                    return Ok(NanoAuditQueryResult {
                        entries: Vec::new(),
                        total: 0,
                        truncated: count_engine_truncated,
                        scan_truncated: count_engine_truncated,
                        warnings,
                    });
                }

                let page_scanned = self.scan_audit_rows_capped(
                    &active_segs,
                    &snap,
                    &rbac,
                    start_ms,
                    Some(end_ms),
                    routine_preds,
                    page_end,
                    true,
                )?;
                let ScannedRows {
                    rows: page_rows,
                    truncated: _,
                    warnings: page_scan_warnings,
                    ..
                } = page_scanned;
                let page_engine_truncated = page_scan_warnings
                    .iter()
                    .any(|w| w.contains("underlying query/cold-tier limit"));

                let mut page_entries: Vec<ClickHouseAuditEntry> =
                    Vec::with_capacity(page_rows.len());
                let mut seen_ids: HashSet<String> = HashSet::with_capacity(page_rows.len());
                let mut skipped_in_page = 0usize;
                for row in page_rows {
                    let Some(entry) = row_to_audit_entry(&row) else {
                        skipped_in_page += 1;
                        continue;
                    };
                    let ts_ms = entry.timestamp.timestamp_millis();
                    if ts_ms < start_ms || ts_ms > end_ms {
                        skipped_in_page += 1;
                        continue;
                    }
                    if query.exclude_routine && entry.is_routine() {
                        skipped_in_page += 1;
                        continue;
                    }
                    if !entry.event_id.is_empty() && !seen_ids.insert(entry.event_id.clone()) {
                        skipped_in_page += 1;
                        continue;
                    }
                    page_entries.push(entry);
                }

                if skipped_in_page == 0 {
                    page_entries.sort_by(|a, b| {
                        b.timestamp
                            .cmp(&a.timestamp)
                            .then_with(|| b.event_id.cmp(&a.event_id))
                    });
                    let hit_scan_cap = exact_total > eff_scan_cap as u64;
                    let engine_truncated = count_engine_truncated || page_engine_truncated;
                    let scan_truncated = hit_scan_cap || engine_truncated;
                    let total = exact_total.min(eff_scan_cap as u64);
                    let mut warnings = Vec::new();
                    if hit_scan_cap {
                        warnings.push(format!(
                            "audit log scan hit row cap ({eff_scan_cap}); results and totals may be partial"
                        ));
                    } else if engine_truncated {
                        warnings.push(
                            "audit log scan was truncated by underlying query/cold-tier limit; results and totals may be partial"
                                .to_string(),
                        );
                    }
                    let page_truncated = total > page_end as u64;
                    if page_truncated {
                        warnings.push(format!(
                            "audit log results capped at {limit} rows (offset {offset}, {total} matched)"
                        ));
                    }
                    let page = page_entries.into_iter().skip(offset).take(limit).collect();
                    return Ok(NanoAuditQueryResult {
                        entries: page,
                        total,
                        truncated: scan_truncated || page_truncated,
                        scan_truncated,
                        warnings,
                    });
                }
            }
        }

        let scanned = self.scan_audit_rows_capped(
            &active_segs,
            &snap,
            &rbac,
            start_ms,
            Some(end_ms),
            extra_preds,
            eff_scan_cap,
            false,
        )?;
        let ScannedRows {
            rows: scanned_rows,
            truncated: scan_truncated,
            mut warnings,
            ..
        } = scanned;
        if scanned_rows.is_empty() {
            return Ok(NanoAuditQueryResult {
                entries: Vec::new(),
                total: 0,
                truncated: scan_truncated,
                scan_truncated,
                warnings,
            });
        }

        let mut entries: Vec<ClickHouseAuditEntry> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        for row in scanned_rows {
            let Some(entry) = row_to_audit_entry(&row) else {
                continue;
            };
            let ts_ms = entry.timestamp.timestamp_millis();
            if ts_ms < start_ms || ts_ms > end_ms {
                continue;
            }
            if let Some(ref actor_id) = actor_filter {
                if !entry
                    .actor_id
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(actor_id))
                {
                    continue;
                }
            }
            if let Some(action) = action_filter {
                if !entry
                    .action
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(action))
                {
                    continue;
                }
            }
            if let Some(source) = source_filter {
                if !entry
                    .source
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(source))
                {
                    continue;
                }
            }
            if let Some(rt) = resource_type_filter {
                if !entry
                    .resource_type
                    .as_deref()
                    .is_some_and(|r| r.eq_ignore_ascii_case(rt))
                {
                    continue;
                }
            }
            if let Some(expected_success) = query.success {
                let is_success = entry
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("success"));
                if is_success != expected_success {
                    continue;
                }
            }
            if query.exclude_routine && entry.is_routine() {
                continue;
            }
            if let Some(ref needle_lc) = search_needle_lc {
                if !audit_entry_matches_search(&entry, needle_lc) {
                    continue;
                }
            }
            if !entry.event_id.is_empty() && !seen_ids.insert(entry.event_id.clone()) {
                continue;
            }
            entries.push(entry);
        }

        entries.sort_by(|a, b| {
            b.timestamp
                .cmp(&a.timestamp)
                .then_with(|| b.event_id.cmp(&a.event_id))
        });

        let total = entries.len() as u64;
        let page_truncated = entries.len() > page_end;
        if page_truncated {
            warnings.push(format!(
                "audit log results capped at {limit} rows (offset {offset}, {total} matched)"
            ));
        }
        let page = entries.into_iter().skip(offset).take(limit).collect();

        Ok(NanoAuditQueryResult {
            entries: page,
            total,
            truncated: scan_truncated || page_truncated,
            scan_truncated,
            warnings,
        })
    }

    /// Synchronous distinct `(actions, sources)` facets over the last 90 days of audit logs.
    pub fn audit_facets_sync_at(
        &self,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(Vec<String>, Vec<String>), SearchError> {
        let res = self.audit_facets_with_meta_sync_at(scope, tenant_id, now)?;
        Ok((res.actions, res.sources))
    }

    /// Synchronous distinct `(actions, sources)` facets with explicit truncation & warning
    /// metadata (`A5.3`).
    pub fn audit_facets_with_meta_sync_at(
        &self,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<NanoAuditFacetsResult, SearchError> {
        self.audit_facets_with_scan_cap_sync_at(
            scope,
            tenant_id,
            now,
            configured_audit_scan_cap(),
        )
    }

    fn audit_facets_with_scan_cap_sync_at(
        &self,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        now: DateTime<Utc>,
        scan_cap: usize,
    ) -> Result<NanoAuditFacetsResult, SearchError> {
        let snap = self.risk_audit_snapshot();
        let risk_scope = scope.clone().with_signals_denied(false);
        let rbac = self.scope_set_to_rbac_for_snapshot_and_tenant(&risk_scope, &snap, tenant_id);

        let start_ms = (now - Duration::days(90)).timestamp_millis();
        // Carbon #481 #7/#8: prune both hot AND cold segments to `source_type = "audit"` BEFORE
        // opening readers, and project ONLY the narrow action/source facet fields (`PipeStage::Table`)
        // instead of materializing 200k full `select_all_fields` audit events in RAM.
        let audit_hint = [String::from("audit")];
        let window_hot = self
            .resolve_segments_for_query_with_hints_and_cancel(
                &snap,
                &rbac,
                None,
                Some(&audit_hint),
                Some(start_ms),
                None,
                None,
            )?
            .segments;
        let active_segs = select_audit_segments(&window_hot, &rbac, start_ms, None);
        let audit_cold = filter_cold_segments_by_source_hint(
            &snap.cold_segments,
            "audit",
            Some(start_ms),
            None,
            &rbac,
        );
        if active_segs.is_empty() && audit_cold.is_empty() {
            return Ok(NanoAuditFacetsResult {
                actions: Vec::new(),
                sources: Vec::new(),
                truncated: false,
                warnings: Vec::new(),
            });
        }

        let scanned = self.scan_audit_facets_capped(
            &active_segs,
            &audit_cold,
            &rbac,
            start_ms,
            None,
            scan_cap,
        )?;
        let mut actions = BTreeSet::new();
        let mut sources = BTreeSet::new();
        for row in scanned.rows {
            if let Some((act, src)) = extract_audit_facet_pair(&row) {
                if let Some(a) = act.filter(|s| !s.is_empty()) {
                    actions.insert(a);
                }
                if let Some(s) = src.filter(|s| !s.is_empty()) {
                    sources.insert(s);
                }
            }
        }
        Ok(NanoAuditFacetsResult {
            actions: actions.into_iter().collect(),
            sources: sources.into_iter().collect(),
            truncated: scanned.truncated,
            warnings: scanned.warnings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_audit_facets_capped(
        &self,
        active_segs: &[Arc<SegmentReader>],
        audit_cold: &[ColdSegmentRef],
        rbac: &RbacScope,
        start_ms: i64,
        end_ms: Option<i64>,
        scan_cap: usize,
    ) -> Result<ScannedRows, SearchError> {
        let _scan_permit = acquire_risk_audit_scan_permit();
        let cap = scan_cap.min(configured_audit_scan_cap()).max(1);
        let mut preds = vec![
            FilterExpr::Compare {
                field: "source_type".to_string(),
                op: CmpOp::Eq,
                value: "audit".to_string(),
            },
            FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: start_ms.to_string(),
            },
        ];
        if let Some(end) = end_ms {
            preds.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Lte,
                value: end.to_string(),
            });
        }
        let plan = optimize_plan(NplPlan {
            search: FilterExpr::And(preds),
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(cap.saturating_add(1)),
                PipeStage::Table(audit_facet_projection_columns()),
            ],
        });
        let mut qres = self.execute_plan_hot_and_cold_refs(&plan, active_segs, audit_cold, rbac)?;
        let hit_scan_cap = qres.rows.len() > cap;
        let engine_truncated = qres.truncated;
        let mut warnings = Vec::new();
        if hit_scan_cap {
            qres.rows.truncate(cap);
            warnings.push(format!(
                "audit log facet scan hit row cap ({cap}); facet values may be partial"
            ));
        } else if engine_truncated {
            warnings.push(
                "audit log facet scan was truncated by underlying query/cold-tier limit; facet values may be partial"
                    .to_string(),
            );
        }
        Ok(ScannedRows {
            rows: qres.rows,
            truncated: hit_scan_cap || engine_truncated,
            warnings,
            executed_gear: Some(qres.executed_gear),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_audit_rows_capped(
        &self,
        active_segs: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        start_ms: i64,
        end_ms: Option<i64>,
        extra_preds: Vec<FilterExpr>,
        scan_cap: usize,
        suppress_cap_warning: bool,
    ) -> Result<ScannedRows, SearchError> {
        let _scan_permit = acquire_risk_audit_scan_permit();
        let cap = scan_cap.min(configured_audit_scan_cap()).max(1);
        let mut preds = vec![
            FilterExpr::Compare {
                field: "source_type".to_string(),
                op: CmpOp::Eq,
                value: "audit".to_string(),
            },
            FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Gte,
                value: start_ms.to_string(),
            },
        ];
        if let Some(end) = end_ms {
            preds.push(FilterExpr::Compare {
                field: "event_time_ms".to_string(),
                op: CmpOp::Lte,
                value: end.to_string(),
            });
        }
        preds.extend(extra_preds);
        // Project ONLY `audit_projection_columns()` plus any dynamic `api.request.data.*`
        // columns/arrays discovered on `active_segs` via `PipeStage::Table(...)` instead of
        // `select_all_fields = true` (eliminating raw_data / unrelated column bloat in RAM!).
        let mut projected_cols = audit_projection_columns();
        let mut projected_set: HashSet<String> = projected_cols.iter().cloned().collect();
        for seg in active_segs {
            for s_dir in &seg.footer().stripes {
                for col in s_dir.columns.keys() {
                    if col.starts_with("api.request.data.") && projected_set.insert(col.clone()) {
                        projected_cols.push(col.clone());
                    }
                }
            }
            for arr_path in seg.array_paths() {
                if (arr_path == "api.request.data" || arr_path.starts_with("api.request.data."))
                    && projected_set.insert(arr_path.to_string())
                {
                    projected_cols.push(arr_path.to_string());
                }
            }
        }
        let plan = optimize_plan(NplPlan {
            search: FilterExpr::And(preds),
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(cap.saturating_add(1)),
                PipeStage::Table(projected_cols),
            ],
        });
        let audit_cold = filter_cold_segments_by_source_hint(
            &snap.cold_segments,
            "audit",
            Some(start_ms),
            end_ms,
            rbac,
        );
        let mut qres = self.execute_plan_hot_and_cold_refs(&plan, active_segs, &audit_cold, rbac)?;
        let hit_scan_cap = qres.rows.len() > cap;
        let engine_truncated = qres.truncated;
        let mut warnings = Vec::new();
        if hit_scan_cap {
            qres.rows.truncate(cap);
            if !suppress_cap_warning {
                tracing::warn!(
                    cap,
                    "NanoOcsfBackend audit log scan hit row cap; results may be partial"
                );
                warnings.push(format!(
                    "audit log scan hit row cap ({cap}); results and totals may be partial"
                ));
            }
        } else if engine_truncated {
            tracing::warn!(
                "NanoOcsfBackend audit log scan truncated by underlying query/cold-tier limit"
            );
            warnings.push(
                "audit log scan was truncated by underlying query/cold-tier limit; results may be partial"
                    .to_string(),
            );
        }
        Ok(ScannedRows {
            rows: qres.rows,
            truncated: hit_scan_cap || engine_truncated,
            warnings,
            executed_gear: Some(qres.executed_gear),
        })
    }
}

// ============================================================================
// Segment Pruning, Column Projection & Row Extraction Helpers
// ============================================================================

/// Filter cold Parquet segment refs by `source_type` hint, time window, and RBAC BEFORE opening
/// or scanning cold files (Carbon #481 #7).
pub(crate) fn filter_cold_segments_by_source_hint(
    cold_segments: &[ColdSegmentRef],
    source_hint: &str,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    rbac: &RbacScope,
) -> Vec<ColdSegmentRef> {
    let hint_id = deterministic_source_type_id(source_hint);
    let hint_slice = [source_hint.to_string()];
    cold_segments
        .iter()
        .filter(|cref| {
            let tenant_ok = rbac.tenant_id.as_deref().is_none_or(|t| {
                cref.tenant_ids.is_empty()
                    || cref.tenant_ids.iter().any(|x| x.eq_ignore_ascii_case(t))
            });
            if !tenant_ok {
                return false;
            }
            if !cref.source_type_ids.is_empty() && !cref.source_type_ids.iter().any(|&id| rbac.allows(id)) {
                return false;
            }
            if start_ms.is_some_and(|s| cref.max_event_time_ms < s) {
                return false;
            }
            if end_ms.is_some_and(|e| cref.min_event_time_ms > e) {
                return false;
            }
            if !cref.source_type_names.is_empty() {
                if !nano_spool::query::source_type_hint_matches_names(
                    Some(&hint_slice[..]),
                    &cref.source_type_names,
                ) {
                    return false;
                }
            } else if !cref.source_type_ids.is_empty() && !cref.source_type_ids.contains(&hint_id) {
                return false;
            }
            true
        })
        .cloned()
        .collect()
}

/// Entities named in one origin scan. Longer lists are read in several scans.
const RISK_ORIGIN_ENTITY_CHUNK: usize = 50;

/// Where a finding names its entity, best first: the [`STAMPED_ENTITY_COLUMNS`] nano writes
/// (`extract_finding_entity`), then the event columns old findings without a stamp rely on.
const STAMPED_ENTITY_COLUMNS: usize = 4;
const FINDING_ENTITY_COLUMNS: [&str; 8] = [
    "resources.uid",
    "resources.name",
    "observables.value",
    "unmapped.risk_entity",
    "actor.user.name",
    "user.name",
    "device.hostname",
    "src_endpoint.ip",
];

/// Result of [`NanoOcsfBackend::risk_finding_origins_for_tenant`]. An empty name in a set means
/// that some finding has no recorded source.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RiskFindingOrigins {
    /// Sources per entity, keyed by `nanosiem_core::risk::risk_entity_key`.
    pub by_entity: BTreeMap<String, BTreeSet<String>>,
    pub all: BTreeSet<String>,
    /// `false` when part of the findings could not be read.
    pub complete: bool,
}

/// Build a lossless case-insensitive entity pushdown predicate for `class_uid = 2004` findings
/// (`resources.uid`, `resources.name`, `observables.value`, `unmapped.risk_entity`, and
/// `unmapped_tail` legacy fallback) so `risk_entity_activity` and `risk_timeline_buckets` never
/// materialize 500k unrelated findings across all entities (Carbon #481 #8).
pub(crate) fn build_finding_entity_filter(entities: &[String]) -> Option<FilterExpr> {
    let mut seen = HashSet::new();
    let mut unique: Vec<String> = Vec::new();
    for raw in entities {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            unique.push(trimmed.to_string());
        }
    }
    if unique.is_empty() || unique.len() > 64 {
        return None;
    }
    let arc_vals = Arc::new(unique.clone());
    let mut branches: Vec<FilterExpr> = Vec::with_capacity(4 + unique.len());
    for col in [
        "resources.uid",
        "resources.name",
        "observables.value",
        "unmapped.risk_entity",
    ] {
        if unique.len() == 1 {
            branches.push(FilterExpr::Compare {
                field: col.to_string(),
                op: CmpOp::Eq,
                value: unique[0].clone(),
            });
        } else {
            branches.push(FilterExpr::InSet {
                field: col.to_string(),
                values: Arc::clone(&arc_vals),
            });
        }
    }
    for val in &unique {
        branches.push(FilterExpr::Compare {
            field: "unmapped_tail".to_string(),
            op: CmpOp::Contains,
            value: val.clone(),
        });
    }
    Some(FilterExpr::Or(branches))
}

fn merge_hour_buckets(
    dst: &mut super::risk_aggregate::Buckets,
    src: super::risk_aggregate::Buckets,
) {
    for (key, b) in src {
        dst.entry(key)
            .and_modify(|existing| {
                existing.count += b.count;
                existing.sum_score += b.sum_score;
                existing.sum_exp += b.sum_exp;
                existing.rules.extend(b.rules.iter().cloned());
                existing.tactics.extend(b.tactics.iter().cloned());
                existing.min_ts_ms = existing.min_ts_ms.min(b.min_ts_ms);
                existing.max_ts_ms = existing.max_ts_ms.max(b.max_ts_ms);
                if b.last_ts_ms >= existing.last_ts_ms {
                    existing.last_ts_ms = b.last_ts_ms;
                    existing.last_rule_name = b.last_rule_name.clone();
                    existing.last_severity = b.last_severity.clone();
                }
            })
            .or_insert(b);
    }
}

/// Minimal columns required to fold a `class_uid = 2004` finding into an `HourBucket`.
fn finding_fold_projection_columns() -> Vec<String> {
    [
        "event_time_ms",
        "source_type",
        "metadata.log_source",
        "severity",
        "severity_id",
        "risk_score",
        "finding_info.uid",
        "finding_info.title",
        "finding_info.types",
        "finding_info.analytic.uid",
        "finding_info.analytic.name",
        "finding_info.analytic.state_id",
        "finding_info.analytic.state",
        "resources.uid",
        "resources.name",
        "resources.type",
        "observables.value",
        "observables.type_id",
        "unmapped.rule_mode",
        "unmapped.signal_type",
        "unmapped.risk_entity",
        "unmapped.risk_entity_type",
        "unmapped.risk_score",
        "unmapped.rule_id",
        "unmapped.rule_name",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Minimal projected columns for `audit_facets_with_scan_cap_sync_at` (replaces `select_all_fields`
/// with narrow 9-column projection — Carbon #481 #8).
pub(crate) fn audit_facet_projection_columns() -> Vec<String> {
    [
        "event_time_ms",
        "api.operation",
        "metadata.event_code",
        "unmapped.action",
        "activity_name",
        "api.service.name",
        "service.name",
        "unmapped.source",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Extract `(action, source)` facet pair from a narrowly projected audit row, matching
/// [`row_to_audit_entry`] precedence identically.
fn extract_audit_facet_pair(row: &BTreeMap<String, Value>) -> Option<(Option<String>, Option<String>)> {
    let ts_ms = extract_row_i64(row, "event_time_ms")?;
    DateTime::<Utc>::from_timestamp_millis(ts_ms)?;
    let tail = parse_unmapped_tail(row);
    let unmapped_str = |key: &str| -> Option<String> {
        row_str(row, &format!("unmapped.{key}")).or_else(|| {
            tail.as_ref()
                .and_then(|t| t.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
    };
    let action = first_non_empty_row_str(row, &["api.operation", "metadata.event_code"])
        .or_else(|| unmapped_str("action"))
        .or_else(|| row_str(row, "activity_name"));
    let source = first_non_empty_row_str(row, &["api.service.name", "service.name"])
        .or_else(|| unmapped_str("source"));
    Some((action, source))
}

fn select_audit_segments(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    start_ms: i64,
    end_ms: Option<i64>,
) -> Vec<Arc<SegmentReader>> {
    let audit_stid = deterministic_source_type_id("audit");
    segments
        .iter()
        .filter(|seg| {
            let meta = seg.meta();
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                return false;
            }
            if meta.max_event_time_ms < start_ms {
                return false;
            }
            if let Some(end) = end_ms {
                if meta.min_event_time_ms > end {
                    return false;
                }
            }
            // Match segments that contain `source_type = "audit"` and ensure RBAC allows that id.
            let mut matching_ids: Vec<u16> = meta
                .source_type_names
                .iter()
                .filter_map(|(&id, name)| name.eq_ignore_ascii_case("audit").then_some(id))
                .collect();
            if matching_ids.is_empty() && meta.source_type_ids.contains(&audit_stid) {
                matching_ids.push(audit_stid);
            }
            matching_ids.iter().any(|&id| rbac.allows(id))
        })
        .cloned()
        .collect()
}

fn finding_projection_columns() -> Vec<String> {
    [
        "_id",
        "event_time_ms",
        "source_type",
        "metadata.log_source",
        "severity",
        "severity_id",
        "is_alert",
        "count",
        "risk_score",
        "risk_level_id",
        "risk_level",
        "risk_details",
        "metadata.uid",
        "metadata.correlation_uid",
        "metadata.tenant_uid",
        "metadata.labels",
        "finding_info.uid",
        "finding_info.title",
        "finding_info.types",
        "finding_info.data_sources",
        "finding_info.related_events_count",
        "finding_info.analytic.uid",
        "finding_info.analytic.name",
        "finding_info.analytic.state_id",
        "finding_info.analytic.state",
        "finding_info.analytic.algorithm",
        "attacks.tactics.uid",
        "attacks.tactic.uid",
        "attacks.technique.uid",
        "attacks.sub_technique.uid",
        "finding_info.attacks.tactics.uid",
        "finding_info.attacks.tactic.uid",
        "resources.uid",
        "resources.name",
        "resources.type",
        "observables.name",
        "observables.value",
        "observables.type_id",
        "observables.type",
        // Legacy `unmapped.*` fallbacks for older historical segments
        "unmapped.risk_entity",
        "unmapped.risk_entity_type",
        "unmapped.risk_entity_field",
        "unmapped.risk_score",
        "unmapped.risk_factors",
        "unmapped.rule_id",
        "unmapped.rule_name",
        "unmapped.rule_mode",
        "unmapped.signal_type",
        "unmapped.origin_source_types",
        "unmapped.origin_source_types_csv",
        "unmapped.mitre_tactics",
        "unmapped.dedup_hash",
        "unmapped.is_late_arrival_backcheck",
        "unmapped.detection_path",
        "unmapped.tenant_id",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

fn audit_projection_columns() -> Vec<String> {
    [
        "_id",
        "event_time_ms",
        "class_uid",
        "source_type",
        "message",
        "status",
        "status_id",
        "activity_name",
        "metadata.uid",
        "metadata.event_code",
        "actor.invoked_by",
        "actor.app_uid",
        "actor.app_name",
        "actor.user.name",
        "actor.user.uid",
        "actor.user.email_addr",
        "user.name",
        "user.uid",
        "user.email_addr",
        "api.operation",
        "api.service.name",
        "api.token.uid",
        "api.token.name",
        "api.request.uid",
        "api.request.data",
        "authentication_token.uid",
        "authentication_token.name",
        "service.name",
        "session.uid",
        "src_endpoint.ip",
        "src_endpoint.hostname",
        "http_request.user_agent",
        "resources.type",
        "resources.uid",
        "resources.name",
        "observables",
        // Legacy `unmapped.*` fallbacks for older historical segments
        "unmapped.event_id",
        "unmapped.source",
        "unmapped.action",
        "unmapped.status",
        "unmapped.actor_id",
        "unmapped.actor_name",
        "unmapped.actor_email",
        "unmapped.api_key_id",
        "unmapped.api_key_name",
        "unmapped.ip_address",
        "unmapped.user_agent",
        "unmapped.resource_type",
        "unmapped.resource_id",
        "unmapped.resource_name",
        "unmapped.success",
        "unmapped.details",
        "unmapped.details_json",
        "unmapped_tail",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// P2-7: Returns `true` when an OCSF `class_uid = 2004` finding row came from a `RuleMode::Live`
/// bake-in rule (canonical `finding_info.analytic.state_id == 3` / `state == "Experimental"` /
/// `finding_info.types` containing `"detection_match"`, with fallback to legacy
/// `unmapped.rule_mode == "live"` or `unmapped.signal_type == "detection_match"`).
/// Bake-in findings are recorded for tuning/evaluation and must never inflate entity risk scores.
fn is_live_bakein_finding(row: &BTreeMap<String, Value>) -> bool {
    if extract_row_i64(row, "finding_info.analytic.state_id") == Some(3) {
        return true;
    }
    if let Some(state) = row_str(row, "finding_info.analytic.state") {
        if state.eq_ignore_ascii_case("experimental") {
            return true;
        }
    }
    if let Some(sig_type) = extract_finding_signal_type(row) {
        if sig_type.eq_ignore_ascii_case("detection_match") {
            return true;
        }
    }
    if let Some(mode) = row_str(row, "unmapped.rule_mode") {
        if mode.eq_ignore_ascii_case("live") {
            return true;
        }
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if tail
            .get("rule_mode")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("live"))
        {
            return true;
        }
        if tail
            .get("signal_type")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("detection_match"))
        {
            return true;
        }
    }
    false
}

/// `true` for the summary `2004` finding the scheduled-detection rate breaker emits in place of
/// suppressed findings ([`super::finding_breaker`]). It names no entity and carries no risk, so
/// it must never reach entity-risk rollups (audit P1-2).
fn is_finding_rate_cap_summary(row: &BTreeMap<String, Value>) -> bool {
    use super::finding_breaker::{FINDING_RATE_CAP_MARKER, FINDING_RATE_CAP_TYPE};
    if let Some(v) = row.get("finding_info.types") {
        let mut items = BTreeSet::new();
        collect_string_list(v, &mut items);
        if items.contains(FINDING_RATE_CAP_TYPE) {
            return true;
        }
    }
    let marker_key = format!("unmapped.{FINDING_RATE_CAP_MARKER}");
    if row.iter().any(|(k, v)| {
        !v.is_null()
            && !matches!(v, Value::String(s) if s.trim().is_empty())
            && k.strip_prefix(marker_key.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    }) {
        return true;
    }
    if row
        .get("unmapped")
        .is_some_and(|u| u.get(FINDING_RATE_CAP_MARKER).is_some())
    {
        return true;
    }
    parse_unmapped_tail(row).is_some_and(|t| t.get(FINDING_RATE_CAP_MARKER).is_some())
}

/// Extract signal type (`"alert"` / `"detection_match"`), reading canonical `finding_info.types`
/// FIRST with fallback to legacy `unmapped.signal_type`.
fn extract_finding_signal_type(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(v) = row.get("finding_info.types") {
        let mut items = BTreeSet::new();
        collect_string_list(v, &mut items);
        if items.iter().any(|s| s == "detection_match") {
            return Some("detection_match".to_string());
        }
        if let Some(first) = items.into_iter().next() {
            return Some(first);
        }
    }
    if let Some(s) = row_str(row, "unmapped.signal_type") {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("signal_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

/// Extract rule mode (`"alerting"` / `"live"` / `"paused"`), reading canonical
/// `finding_info.analytic.{state_id,state}` FIRST with fallback to legacy `unmapped.rule_mode`.
#[allow(dead_code)]
fn extract_finding_rule_mode(row: &BTreeMap<String, Value>) -> Option<String> {
    match extract_row_i64(row, "finding_info.analytic.state_id") {
        Some(1) => return Some("alerting".to_string()),
        Some(2) => return Some("suppressed".to_string()),
        Some(3) => return Some("live".to_string()),
        _ => {}
    }
    if let Some(state) = row_str(row, "finding_info.analytic.state") {
        match state.to_ascii_lowercase().as_str() {
            "active" => return Some("alerting".to_string()),
            "experimental" => return Some("live".to_string()),
            "suppressed" => return Some("suppressed".to_string()),
            "unknown" => {}
            other => return Some(other.to_string()),
        }
    }
    if let Some(s) = row_str(row, "unmapped.rule_mode") {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("rule_mode")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

#[allow(dead_code)]
fn extract_finding_dedup_hash(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(s) = first_non_empty_row_str(row, &["metadata.correlation_uid", "unmapped.dedup_hash"]) {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("dedup_hash")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

#[allow(dead_code)]
fn extract_finding_is_late_arrival_backcheck(row: &BTreeMap<String, Value>) -> bool {
    if let Some(labels) = row.get("metadata.labels") {
        let mut set = BTreeSet::new();
        collect_string_list(labels, &mut set);
        if set.contains("late_arrival_backcheck") {
            return true;
        }
    }
    if let Some(raw) = row_str(row, "unmapped.is_late_arrival_backcheck") {
        return raw.eq_ignore_ascii_case("true");
    }
    parse_unmapped_tail(row)
        .and_then(|t| t.get("is_late_arrival_backcheck").and_then(Value::as_bool))
        .unwrap_or(false)
}

#[allow(dead_code)]
fn extract_finding_detection_path(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(s) = first_non_empty_row_str(
        row,
        &["finding_info.analytic.algorithm", "unmapped.detection_path"],
    ) {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("detection_path")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

#[allow(dead_code)]
fn extract_finding_tenant_id(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(s) = first_non_empty_row_str(row, &["metadata.tenant_uid", "unmapped.tenant_id"]) {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("tenant_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

#[allow(dead_code)]
fn extract_finding_risk_entity_field(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(s) = first_non_empty_row_str(row, &["observables.name", "unmapped.risk_entity_field"])
    {
        return Some(s);
    }
    parse_unmapped_tail(row).and_then(|tail| {
        tail.get("risk_entity_field")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    })
}

#[allow(dead_code)]
fn extract_finding_risk_factors(row: &BTreeMap<String, Value>) -> Vec<String> {
    if let Some(details) = row_str(row, "risk_details") {
        let out: Vec<String> = details
            .split("; ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if !out.is_empty() {
            return out;
        }
    }
    if let Some(val) = row.get("unmapped.risk_factors") {
        let mut set = BTreeSet::new();
        collect_string_list(val, &mut set);
        if !set.is_empty() {
            return set.into_iter().collect();
        }
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(arr) = tail.get("risk_factors").and_then(Value::as_array) {
            return arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
        }
    }
    Vec::new()
}

fn finding_origin_visible(row: &BTreeMap<String, Value>, deny_set: &HashSet<String>) -> bool {
    let origins = extract_row_origin_source_types(row);
    // Fail-closed for restricted viewers (mirrors `RiskFindingsSource::with_source_scope`):
    // findings without attributable origin provenance or touching any denied origin are hidden.
    // Carbon-15 P1-7: normalize case, `_ocsf` suffix, and deny `"unknown"`/empty origins.
    if origins.is_empty() {
        return false;
    }
    !origins.iter().any(|o| {
        let lc = o.trim().to_ascii_lowercase();
        if lc.is_empty() || lc == "unknown" {
            return true;
        }
        let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
        deny_set.iter().any(|d| {
            let dlc = d.trim().to_ascii_lowercase();
            let dbase = dlc.strip_suffix("_ocsf").unwrap_or(dlc.as_str());
            dlc == lc || dbase == base
        })
    })
}

fn extract_row_origin_source_types(row: &BTreeMap<String, Value>) -> Vec<String> {
    let mut out = BTreeSet::new();
    // 1. Canonical OCSF 1.10.0 `finding_info.data_sources` FIRST.
    if let Some(val) = row.get("finding_info.data_sources") {
        collect_string_list(val, &mut out);
    }
    if !out.is_empty() {
        return out.into_iter().collect();
    }
    // 2. Legacy `unmapped.origin_source_types*` fallback for older segments.
    if let Some(csv) = row_str(row, "unmapped.origin_source_types_csv") {
        for part in csv.split(',') {
            let lc = part.trim().to_ascii_lowercase();
            if !lc.is_empty() {
                out.insert(lc);
            }
        }
    }
    if let Some(val) = row.get("unmapped.origin_source_types") {
        collect_string_list(val, &mut out);
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(v) = tail.get("origin_source_types") {
            collect_string_list(v, &mut out);
        }
        if let Some(csv) = tail
            .get("origin_source_types_csv")
            .and_then(Value::as_str)
        {
            for part in csv.split(',') {
                let lc = part.trim().to_ascii_lowercase();
                if !lc.is_empty() {
                    out.insert(lc);
                }
            }
        }
    }
    out.into_iter().collect()
}

fn collect_string_list(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let lc = s.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        out.insert(lc);
                    }
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    collect_string_list(&Value::Array(arr), out);
                    return;
                }
            }
            for part in trimmed.split(',') {
                let lc = part.trim().to_ascii_lowercase();
                if !lc.is_empty() {
                    out.insert(lc);
                }
            }
        }
        _ => {}
    }
}

fn extract_finding_entity(row: &BTreeMap<String, Value>) -> String {
    // Canonical OCSF 1.10.0 `resources[0].{uid,name}` / `observables[0].value` FIRST,
    // falling back to legacy `unmapped.risk_entity`.
    if let Some(s) = first_non_empty_row_str(
        row,
        &[
            "resources.uid",
            "resources.name",
            "observables.value",
            "unmapped.risk_entity",
        ],
    ) {
        return s;
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(s) = tail
            .get("risk_entity")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn extract_finding_stamped_type(row: &BTreeMap<String, Value>) -> String {
    // Canonical OCSF 1.10.0 `resources.type` FIRST, then `observables.type_id`, then legacy `unmapped`.
    if let Some(s) = row_str(row, "resources.type") {
        return s;
    }
    if let Some(tid) = extract_row_i64(row, "observables.type_id") {
        let inferred = match tid {
            1 => Some("hostname"),
            2 => Some("ip"),
            4 => Some("user"),
            5 => Some("email"),
            8 => Some("hash"),
            10 => Some(CLOUD_ACCOUNT_ENTITY_TYPE),
            _ => None,
        };
        if let Some(t) = inferred {
            return t.to_string();
        }
    }
    if let Some(s) = row_str(row, "unmapped.risk_entity_type") {
        return s;
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(s) = tail
            .get("risk_entity_type")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn extract_finding_risk_score(row: &BTreeMap<String, Value>) -> i64 {
    if let Some(v) = extract_row_i64(row, "risk_score")
        .or_else(|| extract_row_i64(row, "unmapped.risk_score"))
    {
        return v;
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(v) = tail.get("risk_score").and_then(json_value_to_i64) {
            return v;
        }
    }
    0
}

fn extract_finding_rule_id(row: &BTreeMap<String, Value>) -> String {
    // Canonical OCSF 1.10.0 `finding_info.analytic.uid` FIRST, falling back to legacy `unmapped.rule_id`.
    if let Some(s) = first_non_empty_row_str(
        row,
        &[
            "finding_info.analytic.uid",
            "unmapped.rule_id",
            "finding_info.uid",
        ],
    ) {
        return s;
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(s) = tail
            .get("rule_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn extract_finding_rule_name(row: &BTreeMap<String, Value>) -> String {
    // Canonical OCSF 1.10.0 `finding_info.analytic.name` / `finding_info.title` FIRST.
    if let Some(s) = first_non_empty_row_str(
        row,
        &[
            "finding_info.analytic.name",
            "finding_info.title",
            "unmapped.rule_name",
        ],
    ) {
        return s;
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(s) = tail
            .get("rule_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    String::new()
}

fn extract_finding_severity(row: &BTreeMap<String, Value>) -> String {
    if let Some(s) = row_str(row, "severity") {
        return s.to_ascii_lowercase();
    }
    match extract_row_i64(row, "severity_id").unwrap_or(0) {
        5 => "critical".to_string(),
        4 => "high".to_string(),
        3 => "medium".to_string(),
        2 => "low".to_string(),
        1 => "informational".to_string(),
        _ => "unknown".to_string(),
    }
}

fn push_unique_tactic(out: &mut Vec<String>, s: &str) {
    let trimmed = s.trim();
    if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
        out.push(trimmed.to_string());
    }
}

fn push_mitre_tactics_from_val(out: &mut Vec<String>, val: &Value) {
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    push_unique_tactic(out, s);
                }
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') {
                if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(trimmed) {
                    for item in arr {
                        if let Some(t) = item.as_str() {
                            push_unique_tactic(out, t);
                        }
                    }
                    return;
                }
            }
            for part in trimmed.split(',') {
                push_unique_tactic(out, part);
            }
        }
        _ => {}
    }
}

fn extract_finding_mitre_tactics(row: &BTreeMap<String, Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // 1. Canonical OCSF 1.10.0 `attacks[].tactics[].uid` & `attacks[].tactic.uid` FIRST
    //    (plus `finding_info.attacks.*`).
    for key in [
        "attacks.tactics.uid",
        "attacks.tactic.uid",
        "finding_info.attacks.tactics.uid",
        "finding_info.attacks.tactic.uid",
    ] {
        if let Some(v) = row.get(key) {
            push_mitre_tactics_from_val(&mut out, v);
        }
    }
    if !out.is_empty() {
        return out;
    }
    // 2. Legacy `unmapped.mitre_tactics` fallback for older segments.
    if let Some(v) = row.get("unmapped.mitre_tactics") {
        push_mitre_tactics_from_val(&mut out, v);
    }
    if let Some(tail) = parse_unmapped_tail(row) {
        if let Some(v) = tail.get("mitre_tactics") {
            push_mitre_tactics_from_val(&mut out, v);
        }
    }
    out
}

fn extract_observable_by_name(row: &BTreeMap<String, Value>, target_name: &str) -> Option<String> {
    let parsed_owned: Option<Value>;
    let arr = match row.get("observables")? {
        Value::Array(a) => a,
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.starts_with('[') {
                return None;
            }
            parsed_owned = serde_json::from_str::<Value>(trimmed).ok();
            parsed_owned.as_ref().and_then(Value::as_array)?
        }
        _ => return None,
    };
    for item in arr {
        let Some(obj) = item.as_object() else {
            continue;
        };
        if obj
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
        {
            if let Some(val) = obj
                .get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn row_to_audit_entry(row: &BTreeMap<String, Value>) -> Option<ClickHouseAuditEntry> {
    let ts_ms = extract_row_i64(row, "event_time_ms")?;
    let timestamp = DateTime::<Utc>::from_timestamp_millis(ts_ms)?;
    let tail = parse_unmapped_tail(row);

    let unmapped_str = |key: &str| -> Option<String> {
        row_str(row, &format!("unmapped.{key}")).or_else(|| {
            tail.as_ref()
                .and_then(|t| t.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
    };

    // Canonical OCSF 1.10.0 paths FIRST, with legacy `unmapped.*` fallbacks for older segments.
    let event_id = row_str(row, "metadata.uid")
        .or_else(|| unmapped_str("event_id"))
        .or_else(|| row_str(row, "_id"))
        .unwrap_or_default();

    let is_system_actor = row_str(row, "actor.invoked_by")
        .is_some_and(|s| s.eq_ignore_ascii_case("system"));

    let actor_id = row_str(row, "actor.user.uid")
        .or_else(|| {
            if is_system_actor {
                None
            } else {
                row_str(row, "user.uid").filter(|u| !u.eq_ignore_ascii_case("system"))
            }
        })
        .or_else(|| unmapped_str("actor_id"));
    let actor_email = first_non_empty_row_str(row, &["actor.user.email_addr", "user.email_addr"])
        .or_else(|| unmapped_str("actor_email"));
    let user = row_str(row, "actor.user.name")
        .or_else(|| {
            if is_system_actor {
                None
            } else {
                row_str(row, "user.name")
            }
        })
        .or_else(|| unmapped_str("actor_name"))
        .or_else(|| actor_email.clone());

    let action = first_non_empty_row_str(row, &["api.operation", "metadata.event_code"])
        .or_else(|| unmapped_str("action"))
        .or_else(|| row_str(row, "activity_name"));
    let source = first_non_empty_row_str(row, &["api.service.name", "service.name"])
        .or_else(|| unmapped_str("source"));

    let src_ip = first_non_empty_row_str(row, &["src_endpoint.ip", "src_endpoint.hostname"])
        .or_else(|| unmapped_str("ip_address"));
    let user_agent =
        row_str(row, "http_request.user_agent").or_else(|| unmapped_str("user_agent"));

    let status = match extract_row_i64(row, "status_id") {
        Some(1) => Some("success".to_string()),
        Some(2) => Some("failure".to_string()),
        _ => None,
    }
    .or_else(|| row_str(row, "status").map(|s| s.to_ascii_lowercase()))
    .or_else(|| unmapped_str("status").map(|s| s.to_ascii_lowercase()))
    .or_else(|| {
        unmapped_str("success").map(|b| {
            if b.eq_ignore_ascii_case("true") {
                "success".to_string()
            } else {
                "failure".to_string()
            }
        })
    });

    let session_uid = row_str(row, "session.uid");
    let resource_type = row_str(row, "resources.type")
        .or_else(|| extract_observable_by_name(row, "resource.type"))
        .or_else(|| session_uid.as_ref().map(|_| "session".to_string()))
        .or_else(|| unmapped_str("resource_type"));
    let resource_id = row_str(row, "resources.uid")
        .or(session_uid)
        .or_else(|| extract_observable_by_name(row, "resource.uid"))
        .or_else(|| unmapped_str("resource_id"));
    let resource_name = row_str(row, "resources.name")
        .or_else(|| extract_observable_by_name(row, "resource.name"))
        .or_else(|| unmapped_str("resource_name"));

    let api_key_id = first_non_empty_row_str(
        row,
        &[
            "api.token.uid",
            "authentication_token.uid",
            "actor.app_uid",
        ],
    )
    .or_else(|| unmapped_str("api_key_id"));
    let api_key_name = first_non_empty_row_str(
        row,
        &[
            "api.token.name",
            "authentication_token.name",
            "actor.app_name",
        ],
    )
    .or_else(|| unmapped_str("api_key_name"));

    let message = row_str(row, "message").unwrap_or_default();

    let details = extract_audit_details(row, tail.as_ref());
    let success_bool = status
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("success"));

    let metadata = json!({
        "event_id": event_id,
        "actor_id": actor_id,
        "actor_name": user,
        "actor_email": actor_email,
        "api_key_id": api_key_id,
        "api_key_name": api_key_name,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "resource_name": resource_name,
        "success": success_bool,
        "details": details,
    });

    Some(ClickHouseAuditEntry {
        event_id,
        timestamp,
        user,
        action,
        source,
        src_ip,
        user_agent,
        status,
        message,
        metadata,
        actor_id,
        resource_type,
        resource_id,
        resource_name,
        api_key_id,
        api_key_name,
    })
}

fn insert_nested_json_path(root: &mut Map<String, Value>, dotted: &str, value: Value) {
    let mut parts = dotted.split('.');
    let Some(first) = parts.next() else {
        return;
    };
    let rest: Vec<&str> = parts.collect();
    if rest.is_empty() {
        root.insert(first.to_string(), value);
        return;
    }
    let entry = root
        .entry(first.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !entry.is_object() {
        *entry = Value::Object(Map::new());
    }
    if let Value::Object(map) = entry {
        insert_nested_json_path(map, &rest.join("."), value);
    }
}

fn extract_audit_details(row: &BTreeMap<String, Value>, tail: Option<&Value>) -> Value {
    // 1. Canonical OCSF 1.10.0 `api.request.data` direct value (scalar/array/object).
    if let Some(v) = row.get("api.request.data") {
        match v {
            Value::String(s) if !s.trim().is_empty() => {
                let trimmed = s.trim();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                        if !parsed.is_null() {
                            return parsed;
                        }
                    }
                }
                return Value::String(s.clone());
            }
            Value::Object(m) if !m.is_empty() => return Value::Object(m.clone()),
            Value::Array(a) if !a.is_empty() => return Value::Array(a.clone()),
            Value::Number(_) | Value::Bool(_) => return v.clone(),
            _ => {}
        }
    }

    // 2. Canonical OCSF 1.10.0 flattened `api.request.data.*` columns produced by Dremel-lite.
    let mut reconstructed = Map::new();
    for (k, v) in row {
        let Some(subpath) = k.strip_prefix("api.request.data.") else {
            continue;
        };
        if subpath.is_empty() {
            continue;
        }
        match v {
            Value::Null => continue,
            Value::String(s) if s.is_empty() => continue,
            Value::Array(a) if a.is_empty() => continue,
            Value::Object(o) if o.is_empty() => continue,
            _ => insert_nested_json_path(&mut reconstructed, subpath, v.clone()),
        }
    }
    if !reconstructed.is_empty() {
        return Value::Object(reconstructed);
    }

    // 3. Legacy fallback: `unmapped.details_json` string when present on historical segments.
    if let Some(raw) = row_str(row, "unmapped.details_json").or_else(|| {
        tail.and_then(|t| t.get("details_json"))
            .and_then(Value::as_str)
            .map(String::from)
    }) {
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if !parsed.is_null() {
                return parsed;
            }
        }
    }

    // 4. Legacy fallback: `unmapped.details` (either direct Value or JSON string).
    if let Some(v) = row.get("unmapped.details") {
        match v {
            Value::String(s) if !s.trim().is_empty() => {
                if let Ok(parsed) = serde_json::from_str::<Value>(s.trim()) {
                    return parsed;
                }
                return Value::String(s.clone());
            }
            Value::Object(m) if !m.is_empty() => return Value::Object(m.clone()),
            Value::Array(a) if !a.is_empty() => return Value::Array(a.clone()),
            Value::Number(_) | Value::Bool(_) => return v.clone(),
            _ => {}
        }
    }

    // 5. Legacy fallback: `unmapped_tail["details"]`.
    if let Some(v) = tail.and_then(|t| t.get("details")) {
        if !v.is_null() {
            return v.clone();
        }
    }

    Value::Null
}

/// Case-insensitive free-text search matching ClickHouse `AUDIT_SEARCH_CONDITION`
/// semantics: searches event fields AND metadata/details VALUES (ignoring JSON object
/// key names so queries like `q=actor` or `q=key` do not match every audit row).
fn audit_entry_matches_search(entry: &ClickHouseAuditEntry, needle_lc: &str) -> bool {
    let contains_ci = |s: &str| s.to_lowercase().contains(needle_lc);

    if contains_ci(&entry.message) || contains_ci(&entry.event_id) {
        return true;
    }
    for opt in [
        entry.action.as_deref(),
        entry.user.as_deref(),
        entry.src_ip.as_deref(),
        entry.source.as_deref(),
        entry.user_agent.as_deref(),
        entry.status.as_deref(),
        entry.actor_id.as_deref(),
        entry.resource_type.as_deref(),
        entry.resource_id.as_deref(),
        entry.resource_name.as_deref(),
        entry.api_key_id.as_deref(),
        entry.api_key_name.as_deref(),
    ] {
        if let Some(v) = opt {
            if contains_ci(v) {
                return true;
            }
        }
    }

    json_leaf_values_contain_ci(&entry.metadata, needle_lc)
}

fn json_leaf_values_contain_ci(val: &Value, needle_lc: &str) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => s.to_lowercase().contains(needle_lc),
        Value::Number(n) => n.to_string().to_lowercase().contains(needle_lc),
        Value::Bool(b) => (if *b { "true" } else { "false" }).contains(needle_lc),
        Value::Array(arr) => arr.iter().any(|v| json_leaf_values_contain_ci(v, needle_lc)),
        Value::Object(map) => map
            .values()
            .any(|v| json_leaf_values_contain_ci(v, needle_lc)),
    }
}

fn parse_unmapped_tail(row: &BTreeMap<String, Value>) -> Option<Value> {
    let raw = row.get("unmapped_tail")?.as_str()?.trim();
    if raw.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(raw).ok()
}

fn row_str(row: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    match row.get(key)? {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        Value::Array(arr) => arr.iter().find_map(|item| {
            item.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        }),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn first_non_empty_row_str(row: &BTreeMap<String, Value>, keys: &[&str]) -> Option<String> {
    for &key in keys {
        if let Some(s) = row_str(row, key) {
            return Some(s);
        }
    }
    None
}

fn extract_row_i64(row: &BTreeMap<String, Value>, key: &str) -> Option<i64> {
    row.get(key).and_then(json_value_to_i64)
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// f137: only names ingest refuses from untrusted senders prove that a finding is nano's own.
    #[test]
    fn f137_risk_trusts_only_finding_source_names_ingest_reserves() {
        let row = |st: &str| BTreeMap::from([("source_type".to_string(), serde_json::json!(st))]);
        let by_log_source =
            |st: &str| BTreeMap::from([("metadata.log_source".to_string(), serde_json::json!(st))]);
        for own in ["detection_finding", "findings", "SIGNALS"] {
            assert!(is_internal_detection_finding_row(&row(own)), "{own}");
            assert!(is_internal_detection_finding_row(&by_log_source(own)), "{own}");
            assert!(!segment_is_exclusively_external_2004(
                &[5],
                &BTreeMap::from([(5u16, own.to_string())])
            ));
        }
        for forged in ["signal", "detection_findings", "detection_finding_ocsf", "nanosiem_detection"] {
            assert!(!is_internal_detection_finding_row(&row(forged)), "{forged}");
            assert!(!is_internal_detection_finding_row(&by_log_source(forged)), "{forged}");
            assert!(segment_is_exclusively_external_2004(
                &[5],
                &BTreeMap::from([(5u16, forged.to_string())])
            ));
            let FilterExpr::InSet { values, .. } = internal_detection_finding_source_filter() else {
                panic!("source filter shape changed");
            };
            assert!(!values.iter().any(|v| v == forged), "{forged}");
        }
    }
    use chrono::TimeZone;
    use nano_spool::ingest::registry::ParserRegistry;
    use nano_spool::storage::live_store::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
    };
    use nano_spool::storage::writer::WriterConfig;
    use nano_spool::types::{DirtyDataPolicy, OcsfRecord};
    use nanosiem_core::audit::{AuditEmitter, AuditEvent, AuditSource};
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ingest_ocsf_json(
        registry: &ParserRegistry,
        tenant_id: &str,
        source_hint: &str,
        payload: &Value,
        ingest_time_ms: i64,
    ) -> OcsfRecord {
        let raw = serde_json::to_string(payload).unwrap();
        registry.parse_raw_for_tenant(tenant_id, Some(source_hint), &raw, ingest_time_ms, 1)
    }

    fn commit_seg(
        dir: &Path,
        coord: &ManifestCoordinator,
        seg_id: &str,
        tenant_id: &str,
        records: Vec<OcsfRecord>,
    ) {
        let fname = format!("{seg_id}.seg");
        let path = dir.join(&fname);
        let (meta, _) = write_segment_atomic_with_sidecar(
            &path,
            records,
            WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: tenant_id.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
            .unwrap();
    }

    fn permissive_registry() -> ParserRegistry {
        // Allow historical timestamps up to 365 days in tests so multi-day decay/activity
        // fixtures are never clock-skew clamped.
        let policy = DirtyDataPolicy {
            max_past_skew_ms: 365 * 86_400_000,
            max_future_skew_ms: 86_400_000,
            ..DirtyDataPolicy::default()
        };
        ParserRegistry::new().with_dirty_data_policy(policy)
    }

    #[test]
    fn ocsf_2004_finding_round_trip_risk_scoring_decay_clears_notable_overview_and_activity() {
        let tmp = TempDirGuard::new("nano_risk_audit_2004");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let registry = permissive_registry();

        let now = Utc.with_ymd_and_hms(2026, 11, 20, 12, 0, 0).unwrap();
        let now_ms = now.timestamp_millis();

        let rule_a = Uuid::now_v7().to_string();
        let rule_b = Uuid::now_v7().to_string();
        let rule_c = Uuid::now_v7().to_string();
        let restricted_rule = Uuid::now_v7().to_string();

        // Build real OCSF 2004 findings spanning all 5 decay buckets:
        // Entity 1: "10.10.0.5" (ip)
        //   - 2h ago:  score 80 (rule_a) -> 24h decay 1.0 => 80
        //   - 48h ago: score 50 (rule_b) -> 1-3d decay 0.7 => 35
        //   - 4d ago:  score 50 (rule_a) -> 3-5d decay 0.4 => 20
        //   - 6d ago:  score 50 (rule_c) -> 5-7d decay 0.2 => 10
        //   - 10d ago: score 90 (rule_a) -> >7d excluded   => 0 (but visible in 28d activity!)
        //   Total base_24h = 80, base_7d = 80 + 35 + 20 + 10 = 145, distinct_rules_7d = 3
        let make_finding = |uid: &str,
                            rule_id: &str,
                            rule_name: &str,
                            sev: &str,
                            score: i32,
                            entity: &str,
                            etype: &str,
                            ts: DateTime<Utc>,
                            origins: &[String],
                            backcheck: bool| {
            let ev = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
                finding_uid: uid,
                rule_id,
                rule_name,
                severity: sev,
                risk_score: score,
                risk_entity: entity,
                risk_entity_type: etype,
                risk_entity_field: Some("src_endpoint.ip"),
                detection_path: if backcheck {
                    "nanostore_backcheck"
                } else {
                    "nanostore_scheduled"
                },
                signal_type: "alert",
                rule_mode: "alerting",
                is_late_arrival_backcheck: backcheck,
                dedup_hash: &format!("hash_{uid}"),
                match_count: 3,
                event_time_ms: ts.timestamp_millis(),
                matched_rows: &[json!({
                    "src_endpoint.ip": entity,
                    "source_type": origins.first().cloned().unwrap_or_default(),
                })],
                origin_source_types: origins,
                mitre_tactics: &["TA0006".to_string()],
                mitre_techniques: &["T1110".to_string()],
                tenant_id: Some("tenant_alpha"),
            });
            assert!(ev.get("unmapped").is_none(), "expected zero unmapped keys: {ev:#}");
            assert_eq!(ev["class_uid"], 2004);
            assert_eq!(ev["metadata"]["version"], "1.10.0");
            assert_eq!(ev["metadata"]["log_source"], "signals");
            assert_eq!(ev["metadata"]["log_name"], "signals");
            assert_eq!(ev["source_type"], "signals");
            assert_eq!(ev["finding_info"]["analytic"]["uid"], rule_id);
            assert_eq!(ev["finding_info"]["analytic"]["state_id"], 1);
            assert_eq!(ev["finding_info"]["analytic"]["state"], "Active");
            assert_eq!(ev["metadata"]["correlation_uid"], format!("hash_{uid}"));
            assert_eq!(ev["metadata"]["tenant_uid"], "tenant_alpha");
            if backcheck {
                assert_eq!(ev["metadata"]["labels"], json!(["late_arrival_backcheck"]));
            } else {
                assert!(ev["metadata"].get("labels").is_none());
            }
            ev
        };

        let public_origin = vec!["okta_ocsf".to_string()];
        let restricted_origin = vec!["insider_threat".to_string()];

        let f1 = make_finding(
            "f1",
            &rule_a,
            "SSH Brute Force",
            "high",
            80,
            "10.10.0.5",
            "ip",
            now - Duration::hours(2),
            &public_origin,
            false,
        );
        let f2 = make_finding(
            "f2",
            &rule_b,
            "Port Scan",
            "medium",
            50,
            "10.10.0.5",
            "ip",
            now - Duration::hours(48),
            &public_origin,
            true,
        );
        let f3 = make_finding(
            "f3",
            &rule_a,
            "SSH Brute Force",
            "medium",
            50,
            "10.10.0.5",
            "ip",
            now - Duration::days(4),
            &public_origin,
            false,
        );
        let f4 = make_finding(
            "f4",
            &rule_c,
            "Rare Geo Login",
            "medium",
            50,
            "10.10.0.5",
            "ip",
            now - Duration::days(6),
            &public_origin,
            false,
        );
        let f5_old = make_finding(
            "f5",
            &rule_a,
            "Historical Scan",
            "critical",
            90,
            "10.10.0.5",
            "ip",
            now - Duration::days(10),
            &public_origin,
            false,
        );

        // Entity 2: "wks-fin-01" (stamped hostname — will test clear boundary!)
        //   - 5h ago: score 60 (PRE-clear!)
        //   - 1h ago: score 40 (POST-clear!)
        let f6_pre_clear = make_finding(
            "f6",
            &rule_a,
            "Encoded PowerShell",
            "high",
            60,
            "wks-fin-01",
            "hostname",
            now - Duration::hours(5),
            &public_origin,
            false,
        );
        let f7_post_clear = make_finding(
            "f7",
            &rule_b,
            "Suspicious Child Process",
            "medium",
            40,
            "wks-fin-01",
            "hostname",
            now - Duration::hours(1),
            &public_origin,
            false,
        );

        // Entity 3: "exec@corp.com" (email, from restricted origin `insider_threat`)
        let f8_restricted = make_finding(
            "f8",
            &restricted_rule,
            "Insider Data Staging",
            "critical",
            95,
            "exec@corp.com",
            "email",
            now - Duration::hours(1),
            &restricted_origin,
            false,
        );

        // Commit tenant_alpha findings via direct-OCSF fast path
        let alpha_records: Vec<OcsfRecord> = [
            &f1,
            &f2,
            &f3,
            &f4,
            &f5_old,
            &f6_pre_clear,
            &f7_post_clear,
            &f8_restricted,
        ]
        .iter()
        .map(|ev| ingest_ocsf_json(&registry, "tenant_alpha", "signals", ev, now_ms))
        .collect();
        commit_seg(&tmp.0, &coord, "seg_findings_alpha", "tenant_alpha", alpha_records);

        // Tenant B finding (must never leak into tenant_alpha queries!)
        let f9_beta = make_finding(
            "f9",
            &rule_a,
            "Tenant Beta Alert",
            "critical",
            99,
            "198.51.100.77",
            "ip",
            now - Duration::hours(1),
            &public_origin,
            false,
        );
        let beta_records = vec![ingest_ocsf_json(
            &registry,
            "tenant_beta",
            "signals",
            &f9_beta,
            now_ms,
        )];
        commit_seg(&tmp.0, &coord, "seg_findings_beta", "tenant_beta", beta_records);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let decay = RiskDecayConfig::default(); // 1.0, 0.7, 0.4, 0.2
        let mut cleared = HashMap::new();
        // Clear wks-fin-01 at now - 3h => excludes f6 (-5h), keeps f7 (-1h)!
        cleared.insert("wks-fin-01".to_string(), now - Duration::hours(3));

        // Watchlist weight +50% on 10.10.0.5
        let weights = EntityScoreWeights::from_rows(vec![("10.10.0.5".to_string(), 50)]);
        let unrestricted = ScopeSet::unrestricted();

        // 1. Verify rollups (decay + clears + weights + distinct_rules_7d + tenant isolation)
        let rollups = backend
            .risk_rollups_sync_at(
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        assert_eq!(rollups.len(), 3, "tenant_beta must be isolated out");

        let ip_rollup = rollups.iter().find(|r| r.entity == "10.10.0.5").unwrap();
        assert_eq!(ip_rollup.entity_type, "ip");
        assert_eq!(ip_rollup.raw_score_24h, 80);
        assert_eq!(ip_rollup.raw_score_7d, 230); // 80 + 50 + 50 + 50 (10d excluded)
        assert_eq!(ip_rollup.base_decayed_score_24h, 80);
        assert_eq!(ip_rollup.base_decayed_score_7d, 145); // 80 + 35 + 20 + 10
        assert_eq!(ip_rollup.score_24h, 120); // round(80 * 1.5)
        assert_eq!(ip_rollup.score_7d, 218); // round_half_even(145 * 1.5 = 217.5) = 218
        assert_eq!(ip_rollup.distinct_rules_7d, 3);
        assert_eq!(ip_rollup.last_rule_name.as_deref(), Some("SSH Brute Force"));
        assert_eq!(ip_rollup.last_severity.as_deref(), Some("high"));

        let host_rollup = rollups.iter().find(|r| r.entity == "wks-fin-01").unwrap();
        assert_eq!(host_rollup.entity_type, "hostname");
        assert_eq!(host_rollup.score_24h, 40, "pre-clear finding f6 must be excluded");
        assert_eq!(host_rollup.score_7d, 40);
        assert_eq!(host_rollup.findings_7d, 1);
        assert_eq!(
            host_rollup.last_rule_name.as_deref(),
            Some("Suspicious Child Process")
        );

        // 2. Verify `/api/risk/entities` with canonical `host` -> `hostname` filter
        let host_entities = backend
            .risk_entities_sync_at(
                RiskTimeWindow::Last24Hours,
                &RiskFilter {
                    entity_type: Some("host".to_string()),
                    ..Default::default()
                },
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        assert_eq!(host_entities.len(), 1);
        assert_eq!(host_entities[0].entity, "wks-fin-01");
        assert_eq!(host_entities[0].risk_score, 40);
        assert_eq!(host_entities[0].risk_level, RiskLevel::Medium);

        // 3. Verify `/api/risk/overview` bands & entity-type facet
        let overview = backend
            .risk_overview_sync_at(
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        // 24h scores: 10.10.0.5 (120 -> critical), exec@corp.com (95 -> critical), wks-fin-01 (40 -> medium)
        assert_eq!(overview.overview_24h.total_entities, 3);
        assert_eq!(overview.overview_24h.critical_entities, 2);
        assert_eq!(overview.overview_24h.medium_entities, 1);
        assert_eq!(overview.overview_24h.total_signals, 3);
        // 7d signals: 4 (10.10.0.5) + 1 (wks-fin-01) + 1 (exec@corp.com) = 6
        assert_eq!(overview.overview_7d.total_entities, 3);
        assert_eq!(overview.overview_7d.total_signals, 6);
        assert_eq!(overview.entity_types.len(), 3);

        // 4. Verify `/api/risk/notable-count` with threshold 100 (only 10.10.0.5 qualifies)
        let notable_cfg = RiskNotableConfig {
            enabled: true,
            threshold_24h: 100,
            threshold_7d: 200,
            cooldown_minutes: 240,
            entity_type_overrides: HashMap::new(),
        };
        let notable = backend
            .risk_notable_count_sync_at(
                &notable_cfg,
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        assert_eq!(notable, 1);

        // 5. Verify `/api/risk/time-windowed` min_score filtering
        let tw = backend
            .risk_time_windowed_sync_at(
                Some(90),
                Some(200),
                50,
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        assert_eq!(tw.len(), 2); // 10.10.0.5 (120/218) and exec@corp.com (95/95)
        assert_eq!(tw[0].entity, "10.10.0.5");
        assert_eq!(tw[0].base_decayed_score_7d, Some(145));
        assert_eq!(tw[0].watch_weight, Some(0.5));

        // 6. Verify `/api/risk/entity-activity` 28-day heatmap includes the 10d-old finding!
        let activity = backend
            .risk_entity_activity_sync_at(
                &[("10.10.0.5".to_string(), "ip".to_string())],
                &unrestricted,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        let ip_days = activity.get("10.10.0.5|ip").unwrap();
        let total_28d: i64 = ip_days.iter().map(|d| d.count).sum();
        assert_eq!(total_28d, 5, "all 5 findings within 28d (including 10d-old) counted");

        // 7. Verify RBAC ScopeSet denies `insider_threat` findings fail-closed!
        let restricted_scope = ScopeSet::from_denied(
            ["insider_threat".to_string()].into_iter().collect(),
        );
        let scoped_rollups = backend
            .risk_rollups_sync_at(
                &decay,
                &cleared,
                &weights,
                &restricted_scope,
                Some("tenant_alpha"),
                now,
            )
            .unwrap();
        assert_eq!(scoped_rollups.len(), 2);
        assert!(
            !scoped_rollups.iter().any(|r| r.entity == "exec@corp.com"),
            "restricted origin finding must be hidden from restricted viewer"
        );
    }

    /// NAN-6182: `exclude_routine` drops successful key use and refreshes, on
    /// the counted page and on the filtered scan, and keeps their failures.
    #[test]
    fn exclude_routine_drops_successful_access_rows_and_keeps_failures() {
        let tmp = TempDirGuard::new("nano_audit_routine");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let registry = permissive_registry();
        let now = Utc.with_ymd_and_hms(2026, 11, 20, 15, 0, 0).unwrap();
        let actions = [
            ("token_refresh", true),
            ("token_refresh", false),
            ("apikey_authenticated", true),
            ("rule_created", true),
            ("auth_session_refreshed", true),
            ("login_success", true),
            ("rule_created", false),
        ];
        let mut by_class: std::collections::BTreeMap<i64, Vec<_>> = Default::default();
        for (i, (action, success)) in actions.iter().enumerate() {
            let source = if action.starts_with("rule") { AuditSource::Detection } else { AuditSource::Auth };
            let mut ev = AuditEvent::builder(source, *action)
                .actor(Some(Uuid::now_v7()), Some("alice".to_string()))
                .success(*success)
                .build();
            ev.occurred_at = now - Duration::minutes(i as i64 + 1);
            let ocsf = AuditEmitter::to_nano_ocsf_event(&ev);
            let class = ocsf["class_uid"].as_i64().unwrap();
            by_class.entry(class).or_default().push(ingest_ocsf_json(
                &registry,
                "tenant_alpha",
                "audit",
                &ocsf,
                now.timestamp_millis(),
            ));
        }
        for (class, records) in by_class {
            commit_seg(&tmp.0, &coord, &format!("seg_audit_{class}"), "tenant_alpha", records);
        }
        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let ask = |query: ClickHouseAuditQuery| {
            let (rows, total) = backend
                .query_audit_logs_sync_at(&query, &ScopeSet::unrestricted(), Some("tenant_alpha"), now, 50, 1_000)
                .unwrap();
            let names: Vec<(String, bool)> = rows
                .iter()
                .map(|r| (r.action.clone().unwrap(), r.status.as_deref() == Some("success")))
                .collect();
            (names, total)
        };
        let named = |rows: &[(&str, bool)]| rows.iter().map(|(a, s)| (a.to_string(), *s)).collect::<Vec<_>>();
        assert_eq!(ask(ClickHouseAuditQuery::default()), (named(&actions), 7));
        let kept = [("token_refresh", false), ("rule_created", true), ("login_success", true), ("rule_created", false)];
        let only = ClickHouseAuditQuery { exclude_routine: true, ..Default::default() };
        assert_eq!(ask(only.clone()), (named(&kept), 4));
        assert_eq!(ask(ClickHouseAuditQuery { limit: Some(2), ..only.clone() }), (named(&kept[..2]), 4));
        assert_eq!(ask(ClickHouseAuditQuery { success: Some(true), ..only }), (named(&kept[1..3]), 2));
    }

    #[test]
    fn ocsf_audit_round_trip_filtering_search_facets_and_rbac_tenant_isolation() {
        let tmp = TempDirGuard::new("nano_risk_audit_logs");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let registry = permissive_registry();

        let now = Utc.with_ymd_and_hms(2026, 11, 20, 15, 0, 0).unwrap();
        let now_ms = now.timestamp_millis();

        let alice_id = Uuid::now_v7();
        let bob_id = Uuid::now_v7();
        let rule_id = Uuid::now_v7();
        let api_key_id = Uuid::now_v7();

        // 1. Auth login failure (class_uid = 3002)
        let mut auth_ev = AuditEvent::builder(AuditSource::Auth, "login_failed")
            .actor(Some(alice_id), Some("alice@corp.com".to_string()))
            .client(Some("198.51.100.10".to_string()), Some("NanoWeb/2.0".to_string()))
            .success(false)
            .details(json!({ "reason": "invalid_mfa_code", "attempts": 3 }))
            .build();
        auth_ev.occurred_at = now - Duration::minutes(5);
        let auth_ocsf = AuditEmitter::to_nano_ocsf_event(&auth_ev);
        assert_eq!(auth_ocsf["class_uid"], 3002);
        assert_eq!(auth_ocsf["metadata"]["log_source"], "audit");
        assert_eq!(auth_ocsf["source_type"], "audit");

        // 2. Detection rule creation via API key (class_uid = 6003)
        let mut det_ev = AuditEvent::builder(AuditSource::Detection, "rule_created")
            .actor(Some(bob_id), Some("Bob Analyst".to_string()))
            .api_key(Some(api_key_id), Some("ci-deployer".to_string()))
            .resource("detection_rule", Some(rule_id), Some("Lateral RDP".to_string()))
            .client(Some("10.0.1.25".to_string()), Some("curl/8.4".to_string()))
            .success(true)
            .details(json!({ "mode": "alerting", "nested": { "ticket": "SEC-9912" } }))
            .build();
        det_ev.occurred_at = now - Duration::minutes(2);
        let det_ocsf = AuditEmitter::to_nano_ocsf_event(&det_ev);
        assert_eq!(det_ocsf["class_uid"], 6003);
        assert_eq!(det_ocsf["metadata"]["log_source"], "audit");

        // 3. Tenant B audit event (must stay isolated from tenant_alpha!)
        let mut beta_ev = AuditEvent::builder(AuditSource::User, "user_deleted")
            .actor(Some(Uuid::now_v7()), Some("beta-admin".to_string()))
            .resource("user", Some(Uuid::now_v7()), Some("victim".to_string()))
            .success(true)
            .build();
        beta_ev.occurred_at = now - Duration::minutes(1);
        let beta_ocsf = AuditEmitter::to_nano_ocsf_event(&beta_ev);

        // Commit separate segments per class_uid (matching LiveIngestPipeline partitioning!)
        // Notice: each segment has only 1 row — this ALSO proves 1-row unshredded `unmapped_tail`
        // round-trips 100% losslessly!
        let rec_auth = ingest_ocsf_json(&registry, "tenant_alpha", "audit", &auth_ocsf, now_ms);
        let rec_det = ingest_ocsf_json(&registry, "tenant_alpha", "audit", &det_ocsf, now_ms);
        let rec_beta = ingest_ocsf_json(&registry, "tenant_beta", "audit", &beta_ocsf, now_ms);

        commit_seg(&tmp.0, &coord, "seg_audit_3002_a", "tenant_alpha", vec![rec_auth]);
        commit_seg(&tmp.0, &coord, "seg_audit_6003_a", "tenant_alpha", vec![rec_det]);
        commit_seg(&tmp.0, &coord, "seg_audit_6003_b", "tenant_beta", vec![rec_beta]);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let unrestricted = ScopeSet::unrestricted();

        // A. Unfiltered tenant_alpha query returns both 3002 & 6003 newest-first, never tenant_beta
        let (rows, total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery::default(),
                &unrestricted,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].action.as_deref(), Some("rule_created"));
        assert_eq!(rows[0].source.as_deref(), Some("detection"));
        assert_eq!(rows[0].api_key_name.as_deref(), Some("ci-deployer"));
        assert_eq!(rows[0].metadata["details"]["nested"]["ticket"], "SEC-9912");
        assert_eq!(rows[1].action.as_deref(), Some("login_failed"));
        assert_eq!(rows[1].source.as_deref(), Some("auth"));
        assert_eq!(rows[1].status.as_deref(), Some("failure"));
        assert_eq!(rows[1].user.as_deref(), Some("alice@corp.com"));
        assert_eq!(rows[1].metadata["details"]["reason"], "invalid_mfa_code");

        // B. Filter by `source=auth` + `success=false`
        let (auth_only, auth_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery {
                    source: Some("auth".to_string()),
                    success: Some(false),
                    ..Default::default()
                },
                &unrestricted,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(auth_total, 1);
        assert_eq!(auth_only[0].actor_id.as_deref(), Some(alice_id.to_string().as_str()));

        // C. Free-text `q` search matches nested `details` value case-insensitively
        let (q_nested, q_nested_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery {
                    search: Some("sec-9912".to_string()),
                    ..Default::default()
                },
                &unrestricted,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(q_nested_total, 1);
        assert_eq!(q_nested[0].action.as_deref(), Some("rule_created"));

        // D. Free-text `q` search decodes pasted TypeID (`key_...`) -> UUID!
        let key_typeid =
            nanosiem_core::typeid::encode(nanosiem_core::typeid::api_key::PREFIX, &api_key_id);
        let (q_typeid, q_typeid_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery {
                    search: Some(key_typeid),
                    ..Default::default()
                },
                &unrestricted,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(q_typeid_total, 1);
        assert_eq!(q_typeid[0].action.as_deref(), Some("rule_created"));

        // E. Free-text `q="actor_id"` must NOT spuriously match JSON key names!
        let (_, q_key_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery {
                    search: Some("actor_id".to_string()),
                    ..Default::default()
                },
                &unrestricted,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(q_key_total, 0);

        // F. Action & resource/source facets for tenant_alpha
        let (actions, sources) = backend
            .audit_facets_sync_at(&unrestricted, Some("tenant_alpha"), now)
            .unwrap();
        assert_eq!(actions, vec!["login_failed", "rule_created"]);
        assert_eq!(sources, vec!["auth", "detection"]);

        // G. RBAC ScopeSet denying `audit` returns 0 rows & 0 facets (fail-closed!)
        let deny_audit = ScopeSet::from_denied(["audit".to_string()].into_iter().collect());
        let (denied_rows, denied_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery::default(),
                &deny_audit,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(denied_total, 0);
        assert!(denied_rows.is_empty());
        let (denied_actions, denied_sources) = backend
            .audit_facets_sync_at(&deny_audit, Some("tenant_alpha"), now)
            .unwrap();
        assert!(denied_actions.is_empty());
        assert!(denied_sources.is_empty());

        // H. RBAC ScopeSet denying an unrelated source (`insider_threat`) still allows `audit`
        let deny_other = ScopeSet::from_denied(["insider_threat".to_string()].into_iter().collect());
        let (_, allowed_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery::default(),
                &deny_other,
                Some("tenant_alpha"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(allowed_total, 2);
    }

    #[tokio::test]
    async fn empty_store_returns_clean_empty_risk_and_audit_responses() {
        let tmp = TempDirGuard::new("nano_risk_audit_empty");
        let _coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());

        let decay = RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();

        let entities = backend
            .risk_entities(
                RiskTimeWindow::Last24Hours,
                &RiskFilter::default(),
                &decay,
                &cleared,
                &weights,
                &scope,
            )
            .await
            .unwrap();
        assert!(entities.is_empty());

        let overview = backend
            .risk_overview(&decay, &cleared, &weights, &scope)
            .await
            .unwrap();
        assert_eq!(overview.overview_24h.total_entities, 0);
        assert_eq!(overview.overview_7d.total_entities, 0);
        assert!(overview.entity_types.is_empty());

        let tw = backend
            .risk_time_windowed(None, None, 50, &decay, &cleared, &weights, &scope)
            .await
            .unwrap();
        assert!(tw.is_empty());

        let notable = backend
            .risk_notable_count(&RiskNotableConfig::default(), &decay, &cleared, &weights, &scope)
            .await
            .unwrap();
        assert_eq!(notable, 0);

        let activity = backend
            .risk_entity_activity(&[("10.0.0.1".to_string(), "ip".to_string())], &scope)
            .await
            .unwrap();
        assert!(activity.is_empty());

        let (audit_rows, audit_total) = backend
            .query_audit_logs(&ClickHouseAuditQuery::default(), &scope)
            .await
            .unwrap();
        assert_eq!(audit_total, 0);
        assert!(audit_rows.is_empty());

        let exported = backend
            .export_audit_logs(&ClickHouseAuditQuery::default(), &scope)
            .await
            .unwrap();
        assert!(exported.is_empty());
        assert!(backend.audit_action_types(&scope).await.unwrap().is_empty());
        assert!(backend.audit_resource_types(&scope).await.unwrap().is_empty());
    }

    #[test]
    fn watchlist_suggest_member_scores_and_timeline_buckets_enforce_rbac_clears_and_precedence() {
        let tmp = TempDirGuard::new("nano_risk_stragglers");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let registry = permissive_registry();

        let anchor = Utc.with_ymd_and_hms(2026, 11, 20, 12, 0, 0).unwrap();
        let anchor_ms = anchor.timestamp_millis();
        let rule_a = uuid::Uuid::now_v7().to_string();
        let rule_b = uuid::Uuid::now_v7().to_string();

        let make_finding = |uid: &str,
                            rule_id: &str,
                            rule_name: &str,
                            sev: &str,
                            score: i32,
                            entity: &str,
                            etype: &str,
                            ts: DateTime<Utc>,
                            origins: &[String],
                            tactics: &[String]| {
            build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
                finding_uid: uid,
                rule_id,
                rule_name,
                severity: sev,
                risk_score: score,
                risk_entity: entity,
                risk_entity_type: etype,
                risk_entity_field: Some("actor.user.name"),
                detection_path: "nanostore_tier0_realtime",
                signal_type: "alert",
                rule_mode: "alerting",
                is_late_arrival_backcheck: false,
                dedup_hash: &format!("h_{uid}"),
                match_count: 1,
                event_time_ms: ts.timestamp_millis(),
                matched_rows: &[],
                origin_source_types: origins,
                mitre_tactics: tactics,
                mitre_techniques: &["T1059".to_string()],
                tenant_id: Some("tenant_alpha"),
            })
        };

        let okta = vec!["okta_ocsf".to_string()];
        let secret = vec!["hr_payroll".to_string()];
        let unattributed: Vec<String> = Vec::new();
        let tac_exec = vec!["TA0002".to_string()];
        let tac_init = vec!["TA0001".to_string()];

        // Findings spanning pre-clear (-4h), post-clear (-30m), multiple jsmith variants,
        // a restricted-origin variant, and an unattributed-origin variant.
        let events = vec![
            make_finding(
                "s1",
                &rule_a,
                "Rule Pre Clear",
                "critical",
                80,
                "JSmith",
                "user",
                anchor - Duration::hours(4) + Duration::minutes(15),
                &okta,
                &tac_init,
            ),
            make_finding(
                "s2",
                &rule_b,
                "Rule Post Clear",
                "high",
                40,
                "JSmith",
                "user",
                anchor - Duration::minutes(30),
                &okta,
                &tac_exec,
            ),
            // Same entity seen with email type -> email wins precedence over user.
            make_finding(
                "s3",
                &rule_a,
                "Phishing Login",
                "medium",
                30,
                "jsmith@corp.com",
                "user",
                anchor - Duration::hours(2),
                &okta,
                &tac_init,
            ),
            make_finding(
                "s4",
                &rule_b,
                "Domain Logon",
                "low",
                20,
                "CORP\\jsmith",
                "user",
                anchor - Duration::days(3),
                &okta,
                &tac_exec,
            ),
            // Restricted origin variant: MUST be hidden from restricted viewer.
            make_finding(
                "s5",
                &rule_b,
                "Payroll Export",
                "critical",
                90,
                "SECRET\\jsmith",
                "user",
                anchor - Duration::minutes(15),
                &secret,
                &tac_exec,
            ),
            // Unattributed origin: MUST be hidden from restricted viewer (fail-closed).
            make_finding(
                "s6",
                &rule_b,
                "Legacy Finding",
                "high",
                70,
                "LEGACY\\jsmith",
                "user",
                anchor - Duration::minutes(10),
                &unattributed,
                &tac_exec,
            ),
            // Pre-window (> 28d old) must be excluded from suggest.
            make_finding(
                "s7",
                &rule_a,
                "Ancient Finding",
                "low",
                10,
                "OLD\\jsmith",
                "user",
                anchor - Duration::days(35),
                &okta,
                &tac_init,
            ),
        ];

        let records: Vec<OcsfRecord> = events
            .iter()
            .map(|ev| ingest_ocsf_json(&registry, "tenant_alpha", "signals", ev, anchor_ms))
            .collect();
        commit_seg(&tmp.0, &coord, "seg_stragglers", "tenant_alpha", records);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let unrestricted = ScopeSet::unrestricted();
        let restricted = ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());

        // 1. Watchlist suggest
        let patterns = vec![
            NanoWatchlistSuggestPattern {
                group: 0,
                op: NanoWatchlistSuggestOp::Exact,
                text: "jsmith".to_string(),
            },
            NanoWatchlistSuggestPattern {
                group: 0,
                op: NanoWatchlistSuggestOp::Suffix,
                text: "\\jsmith".to_string(),
            },
            NanoWatchlistSuggestPattern {
                group: 0,
                op: NanoWatchlistSuggestOp::Prefix,
                text: "jsmith@".to_string(),
            },
        ];

        let full_suggest = backend
            .risk_watchlist_suggest_sync_at(
                &patterns,
                16,
                28,
                &unrestricted,
                Some("tenant_alpha"),
                anchor,
            )
            .unwrap();
        // Exact match sorts first (`JSmith`), followed by newest variants; ancient excluded.
        assert_eq!(full_suggest.len(), 5);
        assert_eq!(full_suggest[0].entity, "JSmith");
        assert_eq!(full_suggest[0].pattern_index, 1);
        let email_row = full_suggest
            .iter()
            .find(|r| r.entity == "jsmith@corp.com")
            .unwrap();
        assert_eq!(email_row.entity_type, "email");
        assert!(!full_suggest.iter().any(|r| r.entity == "OLD\\jsmith"));

        let scoped_suggest = backend
            .risk_watchlist_suggest_sync_at(
                &patterns,
                16,
                28,
                &restricted,
                Some("tenant_alpha"),
                anchor,
            )
            .unwrap();
        assert_eq!(scoped_suggest.len(), 3);
        assert!(
            !scoped_suggest
                .iter()
                .any(|r| r.entity == "SECRET\\jsmith" || r.entity == "LEGACY\\jsmith"),
            "restricted viewer must not see denied or unattributed origin variants"
        );

        // 2. Watchlist member scores (case-insensitive lookup + clear + weight + RBAC)
        let decay = RiskDecayConfig::default();
        let mut cleared = HashMap::new();
        cleared.insert("JSmith".to_string(), anchor - Duration::hours(2));
        let weights = EntityScoreWeights::from_rows(vec![
            ("jsmith".to_string(), 50),
            ("secret\\jsmith".to_string(), 100),
        ]);

        let full_members = backend
            .risk_member_scores_sync_at(
                &["jsmith".to_string(), "secret\\jsmith".to_string()],
                &decay,
                &cleared,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                anchor,
            )
            .unwrap();
        assert_eq!(full_members.len(), 2);
        let jsmith_score = full_members.iter().find(|m| m.entity == "JSmith").unwrap();
        assert_eq!(jsmith_score.base_risk_score, Some(40), "pre-clear s1 excluded");
        assert_eq!(jsmith_score.risk_score, 60, "40 * (1 + 0.5) = 60");

        let scoped_members = backend
            .risk_member_scores_sync_at(
                &["jsmith".to_string(), "secret\\jsmith".to_string()],
                &decay,
                &cleared,
                &weights,
                &restricted,
                Some("tenant_alpha"),
                anchor,
            )
            .unwrap();
        assert_eq!(scoped_members.len(), 1);
        assert_eq!(scoped_members[0].entity, "JSmith");

        // 3. Risk timeline buckets (anchor-aligned hours_ago, pre/post clear split, MITRE tactics, RBAC, truncation)
        let (buckets, truncated) = backend
            .risk_timeline_buckets_sync_at(
                &[
                    "JSmith".to_string(),
                    "SECRET\\jsmith".to_string(),
                    "LEGACY\\jsmith".to_string(),
                ],
                anchor,
                336,
                10_000,
                &cleared,
                &restricted,
                Some("tenant_alpha"),
            )
            .unwrap();
        assert!(!truncated);
        assert_eq!(
            buckets.len(),
            2,
            "restricted viewer sees only JSmith's two okta buckets (not SECRET or LEGACY)"
        );
        // Sorted newest bucket first (`hours_ago ASC`):
        assert_eq!(buckets[0].hours_ago, 0);
        assert!(buckets[0].post_clear);
        assert_eq!(buckets[0].score_sum, 40);
        assert_eq!(buckets[0].mitre_tactics, vec!["TA0002".to_string()]);

        assert_eq!(buckets[1].hours_ago, 3);
        assert!(!buckets[1].post_clear);
        assert_eq!(buckets[1].cleared_at_us, (anchor - Duration::hours(2)).timestamp_micros());
        assert_eq!(buckets[1].score_sum, 80);
        assert_eq!(buckets[1].mitre_tactics, vec!["TA0001".to_string()]);

        // Truncation check when max_bucket_rows is smaller than total buckets.
        let (capped, was_truncated) = backend
            .risk_timeline_buckets_sync_at(
                &["JSmith".to_string()],
                anchor,
                336,
                1,
                &cleared,
                &restricted,
                Some("tenant_alpha"),
            )
            .unwrap();
        assert!(was_truncated);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].hours_ago, 0, "truncation keeps newest buckets");

        // NAN-6140: clears and requested entities match case-insensitively.
        let mut cleared_lc = HashMap::new();
        cleared_lc.insert("jsmith".to_string(), anchor - Duration::hours(2));
        let members_lc = backend
            .risk_member_scores_sync_at(
                &["JSMITH".to_string()],
                &decay,
                &cleared_lc,
                &weights,
                &unrestricted,
                Some("tenant_alpha"),
                anchor,
            )
            .unwrap();
        let jsmith_lc = members_lc.iter().find(|m| m.entity == "JSmith").unwrap();
        assert_eq!(
            jsmith_lc.base_risk_score,
            Some(40),
            "a lowercase clear still excludes JSmith's pre-clear finding"
        );
        let (buckets_lc, _) = backend
            .risk_timeline_buckets_sync_at(
                &["jsmith".to_string()],
                anchor,
                336,
                10_000,
                &cleared_lc,
                &restricted,
                Some("tenant_alpha"),
            )
            .unwrap();
        assert_eq!(buckets_lc.len(), 2, "lowercase request matches JSmith's buckets");
        assert!(buckets_lc[0].post_clear);
        assert!(!buckets_lc[1].post_clear);
        assert_eq!(
            buckets_lc[1].cleared_at_us,
            (anchor - Duration::hours(2)).timestamp_micros()
        );

        // NAN-6140 + Carbon #481 #8: a past anchor bounds the scan BEFORE the newest-first cap,
        // so findings after the anchor (s2, s5, s6) cannot crowd the window out; AND entity
        // predicate pushdown prunes unrelated entities (`s3`, `s4`) before the scan cap so a
        // single-entity query for `jsmith` is not truncated by unrelated entities!
        let past_anchor = anchor - Duration::hours(1);
        let bounded_single = backend
            .risk_timeline_buckets_with_scan_cap_sync_at(
                &["jsmith".to_string()],
                past_anchor,
                336,
                10_000,
                &HashMap::new(),
                &unrestricted,
                Some("tenant_alpha"),
                2,
            )
            .unwrap();
        assert_eq!(bounded_single.data.len(), 1, "s1 is inside the anchor-bounded window");
        assert_eq!(bounded_single.data[0].score_sum, 80);
        assert!(
            !bounded_single.truncated,
            "entity predicate pushdown must prune s3/s4 before the cap"
        );

        let bounded_multi = backend
            .risk_timeline_buckets_with_scan_cap_sync_at(
                &[
                    "jsmith".to_string(),
                    "jsmith@corp.com".to_string(),
                    "CORP\\jsmith".to_string(),
                ],
                past_anchor,
                336,
                10_000,
                &HashMap::new(),
                &unrestricted,
                Some("tenant_alpha"),
                2,
            )
            .unwrap();
        assert!(
            bounded_multi.data.iter().any(|b| b.entity == "JSmith" && b.score_sum == 80),
            "s1 must still survive inside the capped, anchor-bounded window (s2/s5/s6 excluded)"
        );
        assert!(bounded_multi.truncated, "the cap was still hit across 3 matching entities");
    }

    #[test]
    fn p2_7_live_bakein_findings_excluded_from_risk_rollups_and_scan_orders_newest_first() {
        let dir = std::env::temp_dir().join(format!(
            "nanosiem_p2_7_risk_bakein_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let t_old = (now - Duration::hours(5)).timestamp_millis();
        let t_new = (now - Duration::minutes(15)).timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");

        let alerting_finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "alert-1",
            rule_id: "r-alert",
            rule_name: "Prod Alert Rule",
            severity: "high",
            risk_score: 70,
            risk_entity: "alice",
            risk_entity_type: "user",
            risk_entity_field: Some("actor.user.name"),
            detection_path: "nanostore_realtime",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: false,
            dedup_hash: "d1",
            match_count: 1,
            event_time_ms: t_old,
            matched_rows: &[],
            origin_source_types: &["okta".to_string()],
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });
        // Even if a bake-in finding carried a non-zero risk_score, risk_audit MUST exclude it!
        let live_finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "live-1",
            rule_id: "r-live",
            rule_name: "Bake-in Rule",
            severity: "critical",
            risk_score: 90,
            risk_entity: "bob-bakein",
            risk_entity_type: "user",
            risk_entity_field: Some("actor.user.name"),
            detection_path: "nanostore_realtime_live",
            signal_type: "detection_match",
            rule_mode: "live",
            is_late_arrival_backcheck: false,
            dedup_hash: "d2",
            match_count: 1,
            event_time_ms: t_new,
            matched_rows: &[],
            origin_source_types: &["okta".to_string()],
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });

        let alerting_finding_newer = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "alert-2",
            rule_id: "r-alert-2",
            rule_name: "Alerting Rule Newer",
            severity: "medium",
            risk_score: 40,
            risk_entity: "alice",
            risk_entity_type: "user",
            risk_entity_field: Some("actor.user.name"),
            detection_path: "nanostore_realtime",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: false,
            dedup_hash: "d1b",
            match_count: 1,
            event_time_ms: t_old + 60_000,
            matched_rows: &[],
            origin_source_types: &["okta".to_string()],
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });

        let recs = vec![
            nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(t_old, 2004, 1, 1),
                event_time_ms: t_old,
                ingest_time_ms: t_old,
                class_uid: 2004,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: sig_stid,
                source_type: "signals".to_string(),
                payload: alerting_finding,
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(t_old + 60_000, 2004, 1, 3),
                event_time_ms: t_old + 60_000,
                ingest_time_ms: t_old + 60_000,
                class_uid: 2004,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: sig_stid,
                source_type: "signals".to_string(),
                payload: alerting_finding_newer,
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(t_new, 2004, 1, 2),
                event_time_ms: t_new,
                ingest_time_ms: t_new,
                class_uid: 2004,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: sig_stid,
                source_type: "signals".to_string(),
                payload: live_finding,
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
        ];

        let coord = nano_spool::storage::ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = nano_spool::storage::write_segment_atomic_with_sidecar(
            &dir.join("risk_p2_7.seg"),
            recs,
            nano_spool::storage::WriterConfig {
                segment_id: "risk_p2_7".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                nano_spool::storage::ManifestSegmentEntry::from_meta(
                    &meta,
                    "risk_p2_7.seg".to_string(),
                    "l0",
                ),
                None,
            )
            .unwrap();
        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());

        // 1. Even with `signals_denied = true`, risk_rollups works (authz_guard contract)
        //    and MUST exclude `bob-bakein` (RuleMode::Live)!
        let scope = ScopeSet::unrestricted().with_signals_denied(true);
        let rollups = backend
            .risk_rollups_sync_at(
                &RiskDecayConfig::default(),
                &HashMap::new(),
                &EntityScoreWeights::default(),
                &scope,
                None,
                now,
            )
            .unwrap();
        assert_eq!(rollups.len(), 1);
        assert_eq!(rollups[0].entity, "alice");
        assert!(rollups.iter().all(|r| r.entity != "bob-bakein"));

        // 2. scan_finding_rows pushes down live bake-in exclusion (excluding `bob-bakein` BEFORE
        //    top-K capping so noisy bake-in rules can never starve real alerting findings) AND
        //    returns surviving alerting rows sorted descending by event_time_ms (newest first)!
        let snap = backend.risk_audit_snapshot();
        let scanned = backend
            .scan_finding_rows(
                &snap.open_segments().unwrap(),
                &snap,
                &RbacScope::unrestricted(),
                t_old - 10_000,
            )
            .unwrap();
        assert_eq!(scanned.rows.len(), 2);
        assert!(
            scanned
                .rows
                .iter()
                .all(|r| extract_finding_entity(r) != "bob-bakein"),
            "scan_finding_rows must push down RuleMode::Live bake-in exclusion before Head cap"
        );
        assert!(!scanned.truncated);
        let ts0 = extract_row_i64(&scanned.rows[0], "event_time_ms").unwrap();
        let ts1 = extract_row_i64(&scanned.rows[1], "event_time_ms").unwrap();
        assert!(ts0 > ts1, "scan_finding_rows MUST sort descending by event_time_ms before Head");

        // 3. Even with scan_cap = 1, newer `bob-bakein` (t_new) CANNOT starve older alerting findings!
        let capped = backend
            .scan_finding_rows_capped(
                &snap.open_segments().unwrap(),
                &snap,
                &RbacScope::unrestricted(),
                t_old - 10_000,
                1,
            )
            .unwrap();
        assert_eq!(capped.rows.len(), 1);
        assert_eq!(extract_finding_entity(&capped.rows[0]), "alice");
        assert!(capped.truncated);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f07_finding_2004_prefers_highest_risk_row_and_splits_unit_sep_factors() {
        let matched_rows = vec![
            json!({
                "raw_risk_score": 45,
                "risk_factors": "Low priority factor"
            }),
            json!({
                "raw_risk_score": 92,
                "risk_factors": "Encoded command\u{1f}Escalated\u{1f}  \u{1f}Third"
            }),
            json!({
                "raw_risk_score": 80,
                "risk_weight": 0.5,
                "risk_factors": ["Weighted down"]
            }),
        ];

        let finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "f-07-test",
            rule_id: "r-f07",
            rule_name: "Chained RBA Rule",
            severity: "high",
            risk_score: 92,
            risk_entity: "WIN-01",
            risk_entity_type: "hostname",
            risk_entity_field: Some("device.hostname"),
            detection_path: "nanostore_scheduled",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: false,
            dedup_hash: "d-f07",
            match_count: 3,
            event_time_ms: 1_765_000_000_000,
            matched_rows: &matched_rows,
            origin_source_types: &["windows_sysmon".to_string()],
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });
        assert!(finding.get("unmapped").is_none());
        assert_eq!(finding["risk_details"], "Encoded command; Escalated; Third");
        assert_eq!(finding["risk_level_id"], 4);
        assert_eq!(finding["risk_level"], "Critical");
    }

    #[test]
    fn nan_6085_signal_2004_strict_ocsf_1_10_contract_validation_and_zero_unmapped() {
        let matched = vec![json!({
            "device.hostname": "WIN-SRV-01",
            "process.name": "wmic.exe",
            "raw_risk_score": 65,
            "risk_factors": ["WMI Event Subscription", "Off-hours execution"],
            "source_type": "windows_sysmon",
        })];

        // Cover sub-technique splitting (T1546.003), unpaired tactic, backcheck label,
        // tenant_uid, correlation_uid, and every entity type.
        let cases = [
            ("ip", "198.51.100.42", Some("src_endpoint.ip"), "alerting", "alert", 85, 4, "Critical", true, 2, "IP Address"),
            ("hostname", "WIN-SRV-01", Some("device.hostname"), "live", "detection_match", 0, 0, "Info", false, 1, "Hostname"),
            ("user", "svc_backup", Some("actor.user.name"), "paused", "alert", 45, 2, "Medium", false, 4, "User Name"),
            ("email", "ops@example.com", Some("actor.user.email_addr"), "alerting", "alert", 60, 3, "High", false, 5, "Email Address"),
            ("hash", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Some("file.hashes.sha256"), "alerting", "alert", 25, 1, "Low", false, 8, "Hash"),
            ("cloud_account", "123456789012", None, "staging", "detection_match", 0, 0, "Info", false, 10, "Resource UID"),
            ("", "", None, "alerting", "alert", 50, 2, "Medium", false, 99, "Other"),
        ];

        for (etype, entity, field, mode, sig_type, score, exp_lvl_id, exp_lvl, backcheck, exp_obs_tid, exp_obs_t) in cases {
            let ev = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
                finding_uid: "019a0000-0000-7000-8000-000000000001",
                rule_id: "019a0000-0000-7000-8000-000000000002",
                rule_name: "WMI Persistence",
                severity: "high",
                risk_score: score,
                risk_entity: entity,
                risk_entity_type: etype,
                risk_entity_field: field,
                detection_path: "nanostore_scheduled",
                signal_type: sig_type,
                rule_mode: mode,
                is_late_arrival_backcheck: backcheck,
                dedup_hash: "dedup-abc-123",
                match_count: 4,
                event_time_ms: 1_765_000_000_000,
                matched_rows: &matched,
                origin_source_types: &["windows_sysmon".to_string(), "edr_events".to_string()],
                mitre_tactics: &["TA0003".to_string(), "TA0004".to_string(), "TA0001".to_string()],
                mitre_techniques: &["T1546.003".to_string()],
                tenant_id: Some("tenant-prod"),
            });

            // Zero `unmapped` keys
            assert!(ev.get("unmapped").is_none(), "case={etype}: must omit unmapped: {ev:#}");
            assert_eq!(ev["source_type"], "signals");
            assert_eq!(ev["metadata"]["version"], "1.10.0");
            assert_eq!(ev["metadata"]["log_source"], "signals");
            assert_eq!(ev["metadata"]["log_name"], "signals");
            assert_eq!(ev["metadata"]["correlation_uid"], "dedup-abc-123");
            assert_eq!(ev["metadata"]["tenant_uid"], "tenant-prod");
            assert_eq!(ev["finding_info"]["related_events_count"], 4);
            assert_eq!(ev["count"], 4);
            assert_eq!(ev["finding_info"]["types"], json!([sig_type]));
            assert_eq!(ev["finding_info"]["data_sources"], json!(["edr_events", "windows_sysmon"]));
            assert_eq!(ev["finding_info"]["analytic"]["type_id"], 1);
            assert_eq!(ev["finding_info"]["analytic"]["type"], "Rule");
            assert_eq!(ev["finding_info"]["analytic"]["algorithm"], "nanostore_scheduled");
            assert_eq!(ev["risk_score"], score);
            assert_eq!(ev["risk_level_id"], exp_lvl_id);
            assert_eq!(ev["risk_level"], exp_lvl);
            assert_eq!(ev["risk_details"], "WMI Event Subscription; Off-hours execution");

            // Sub-technique splitting: T1546.003 -> technique T1546 + sub_technique T1546.003
            let attacks = ev["attacks"].as_array().expect("attacks array expected");
            assert_eq!(attacks[0]["technique"]["uid"], "T1546");
            assert_eq!(attacks[0]["sub_technique"]["uid"], "T1546.003");
            assert_eq!(ev["metadata"]["profiles"], json!(["security_control"]));

            if !entity.is_empty() {
                assert_eq!(ev["resources"][0]["uid"], entity);
                assert_eq!(ev["resources"][0]["name"], entity);
                assert_eq!(ev["resources"][0]["type"], etype);
                assert_eq!(ev["observables"][0]["value"], entity);
                assert_eq!(ev["observables"][0]["type_id"], exp_obs_tid);
                assert_eq!(ev["observables"][0]["type"], exp_obs_t);
                assert_eq!(ev["observables"][0]["name"], field.unwrap_or("risk_entity"));
                match etype {
                    "ip" => assert_eq!(ev["resources"][0]["ip"], entity),
                    "hostname" => assert_eq!(ev["resources"][0]["hostname"], entity),
                    "user" => assert_eq!(ev["resources"][0]["user"]["name"], entity),
                    "email" => {
                        assert_eq!(ev["resources"][0]["user"]["name"], entity);
                        assert_eq!(ev["resources"][0]["user"]["email_addr"], entity);
                    }
                    _ => {}
                }
            } else {
                assert!(ev.get("resources").is_none());
                assert!(ev.get("observables").is_none());
            }

            if backcheck {
                assert_eq!(ev["metadata"]["labels"], json!(["late_arrival_backcheck"]));
            } else {
                assert!(ev["metadata"].get("labels").is_none());
            }

            // Validate directly against the embedded OCSF 1.10.0 contract!
            let mut ocsf_only = ev.clone();
            ocsf_only.as_object_mut().unwrap().remove("source_type");
            let res = nanosiem_core::schema::ocsf_validation::validate_ocsf_event(&ocsf_only);
            assert!(
                res.valid,
                "case={etype} mode={mode}: OCSF 1.10.0 contract validation failed: {:#?}\n{ocsf_only:#}",
                res.errors
            );
        }
    }

    #[test]
    fn nan_6085_backwards_compatible_readers_handle_both_canonical_and_legacy_unmapped_segments() {
        let tmp = TempDirGuard::new("nano_compat_canonical_legacy");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let registry = permissive_registry();
        let now = Utc.with_ymd_and_hms(2026, 11, 25, 12, 0, 0).unwrap();
        let now_ms = now.timestamp_millis();

        // 1. Legacy 2004 finding (older segment shape: source_type="detection_finding", fields in `unmapped.*`)
        let legacy_finding = json!({
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "category_uid": 2,
            "activity_id": 1,
            "type_uid": 200401,
            "time": (now - Duration::hours(1)).timestamp_millis(),
            "severity_id": 4,
            "severity": "High",
            "risk_score": 70,
            "source_type": "detection_finding",
            "metadata": { "version": "1.10.0", "uid": "legacy-f1", "log_source": "detection_finding" },
            "finding_info": { "uid": "legacy-f1", "title": "Legacy Rule" },
            "unmapped": {
                "rule_id": "rule-legacy",
                "rule_name": "Legacy Rule",
                "rule_mode": "alerting",
                "signal_type": "alert",
                "risk_score": 70,
                "risk_entity": "legacy-host.corp",
                "risk_entity_type": "hostname",
                "origin_source_types": ["okta_ocsf"],
                "origin_source_types_csv": "okta_ocsf",
                "mitre_tactics": ["TA0006"],
                "dedup_hash": "legacy-hash",
                "is_late_arrival_backcheck": true,
                "detection_path": "nanostore_scheduled"
            }
        });
        let canonical_finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "canon-f1",
            rule_id: "rule-canon",
            rule_name: "Canonical Rule",
            severity: "critical",
            risk_score: 85,
            risk_entity: "10.20.30.40",
            risk_entity_type: "ip",
            risk_entity_field: Some("src_endpoint.ip"),
            detection_path: "nanostore_realtime",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: true,
            dedup_hash: "canon-hash",
            match_count: 2,
            event_time_ms: (now - Duration::minutes(30)).timestamp_millis(),
            matched_rows: &[],
            origin_source_types: &["okta_ocsf".to_string()],
            mitre_tactics: &["TA0003".to_string()],
            mitre_techniques: &["T1546.003".to_string()],
            tenant_id: Some("tenant_compat"),
        });

        commit_seg(
            &tmp.0,
            &coord,
            "seg_finding_legacy",
            "tenant_compat",
            vec![ingest_ocsf_json(&registry, "tenant_compat", "detection_finding", &legacy_finding, now_ms)],
        );
        commit_seg(
            &tmp.0,
            &coord,
            "seg_finding_canon",
            "tenant_compat",
            vec![ingest_ocsf_json(&registry, "tenant_compat", "signals", &canonical_finding, now_ms)],
        );

        // 2. Legacy audit event (fields in `unmapped.*`) + Canonical 3002 session audit event
        let session_id = Uuid::now_v7();
        let legacy_audit = json!({
            "class_uid": 6003,
            "class_name": "API Activity",
            "category_uid": 6,
            "activity_id": 1,
            "type_uid": 600301,
            "time": (now - Duration::minutes(10)).timestamp_millis(),
            "message": "[detection] rule_created on detection_rule by Legacy User",
            "severity_id": 1,
            "status_id": 1,
            "status": "Success",
            "source_type": "audit",
            "metadata": { "version": "1.10.0", "uid": "legacy-aud-1", "log_source": "audit" },
            "unmapped": {
                "event_id": "legacy-aud-1",
                "source": "detection",
                "action": "rule_created",
                "status": "success",
                "actor_id": "00000000-0000-0000-0000-000000000099",
                "actor_name": "Legacy User",
                "resource_type": "detection_rule",
                "resource_id": "00000000-0000-0000-0000-000000000088",
                "resource_name": "Old Rule",
                "details_json": "{\"legacy_flag\":\"yes\"}"
            }
        });
        let mut session_ev = AuditEvent::builder(AuditSource::Auth, "logout")
            .actor(Some(Uuid::now_v7()), Some("carol@corp.com".to_string()))
            .resource("session", Some(session_id), None)
            .client(Some("192.0.2.55".to_string()), Some("NanoUI/3.0".to_string()))
            .success(true)
            .details(json!({ "terminated_by": "user_action" }))
            .build();
        session_ev.occurred_at = now - Duration::minutes(5);
        let canon_session_audit = AuditEmitter::to_nano_ocsf_event(&session_ev);
        assert!(canon_session_audit.get("unmapped").is_none());
        assert_eq!(canon_session_audit["session"]["uid"], session_id.to_string());

        commit_seg(
            &tmp.0,
            &coord,
            "seg_audit_legacy",
            "tenant_compat",
            vec![ingest_ocsf_json(&registry, "tenant_compat", "audit", &legacy_audit, now_ms)],
        );
        commit_seg(
            &tmp.0,
            &coord,
            "seg_audit_canon_session",
            "tenant_compat",
            vec![ingest_ocsf_json(&registry, "tenant_compat", "audit", &canon_session_audit, now_ms)],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let unrestricted = ScopeSet::unrestricted();

        // Both legacy and canonical findings roll up cleanly + expose MITRE tactics in timeline!
        let rollups = backend
            .risk_rollups_sync_at(
                &RiskDecayConfig::default(),
                &HashMap::new(),
                &EntityScoreWeights::default(),
                &unrestricted,
                Some("tenant_compat"),
                now,
            )
            .unwrap();
        assert_eq!(rollups.len(), 2);
        assert!(rollups.iter().any(|r| r.entity == "legacy-host.corp" && r.score_24h == 70));
        assert!(rollups.iter().any(|r| r.entity == "10.20.30.40" && r.score_24h == 85));

        let (buckets, _) = backend
            .risk_timeline_buckets_sync_at(
                &["legacy-host.corp".to_string(), "10.20.30.40".to_string()],
                now,
                24,
                100,
                &HashMap::new(),
                &unrestricted,
                Some("tenant_compat"),
            )
            .unwrap();
        let canon_bucket = buckets.iter().find(|b| b.entity == "10.20.30.40").unwrap();
        assert_eq!(canon_bucket.mitre_tactics, vec!["TA0003".to_string()]);
        let legacy_bucket = buckets.iter().find(|b| b.entity == "legacy-host.corp").unwrap();
        assert_eq!(legacy_bucket.mitre_tactics, vec!["TA0006".to_string()]);

        // Verify canonical-first helper extraction on scanned canonical finding row
        let snap = backend.risk_audit_snapshot();
        let finding_rows = backend
            .scan_finding_rows(
                &snap.open_segments().unwrap(),
                &snap,
                &RbacScope {
                    tenant_id: Some("tenant_compat".to_string()),
                    ..RbacScope::unrestricted()
                },
                (now - Duration::hours(2)).timestamp_millis(),
            )
            .unwrap();
        let canon_row = finding_rows
            .rows
            .iter()
            .find(|r| extract_finding_entity(r) == "10.20.30.40")
            .unwrap();
        assert_eq!(extract_finding_signal_type(canon_row).as_deref(), Some("alert"));
        assert_eq!(extract_finding_rule_mode(canon_row).as_deref(), Some("alerting"));
        assert_eq!(extract_finding_dedup_hash(canon_row).as_deref(), Some("canon-hash"));
        assert!(extract_finding_is_late_arrival_backcheck(canon_row));
        assert_eq!(
            extract_finding_detection_path(canon_row).as_deref(),
            Some("nanostore_realtime")
        );
        assert_eq!(extract_finding_tenant_id(canon_row).as_deref(), Some("tenant_compat"));
        assert_eq!(
            extract_finding_risk_entity_field(canon_row).as_deref(),
            Some("src_endpoint.ip")
        );

        // Both legacy and canonical audit rows query & filter cleanly!
        let (audit_entries, audit_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery::default(),
                &unrestricted,
                Some("tenant_compat"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(audit_total, 2);
        let sess_entry = audit_entries.iter().find(|e| e.action.as_deref() == Some("logout")).unwrap();
        assert_eq!(sess_entry.resource_type.as_deref(), Some("session"));
        assert_eq!(sess_entry.resource_id.as_deref(), Some(session_id.to_string().as_str()));
        assert_eq!(sess_entry.metadata["details"]["terminated_by"], "user_action");
        let leg_entry = audit_entries.iter().find(|e| e.action.as_deref() == Some("rule_created")).unwrap();
        assert_eq!(leg_entry.user.as_deref(), Some("Legacy User"));
        assert_eq!(leg_entry.resource_name.as_deref(), Some("Old Rule"));
        assert_eq!(leg_entry.metadata["details"]["legacy_flag"], "yes");

        // Resource-type filter matches canonical 3002 `session` audit event!
        let (sess_filtered, sess_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery {
                    resource_type: Some("session".to_string()),
                    ..Default::default()
                },
                &unrestricted,
                Some("tenant_compat"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(sess_total, 1);
        assert_eq!(sess_filtered[0].resource_id.as_deref(), Some(session_id.to_string().as_str()));
    }

    #[tokio::test]
    async fn nan_6099_risk_for_tenant_helpers_isolate_tenants() {
        use nano_spool::types::{mint_uuidv8, OcsfVersion};

        let dir = TempDirGuard::new("nan_6099_risk_tenant");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");
        let coord = ManifestCoordinator::open(&dir.0).unwrap();

        let mk_finding = |ts_ms: i64, seq: u64, entity: &str, rule_id: &str| OcsfRecord {
            id: mint_uuidv8(ts_ms, 2004, 1, seq),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "high",
                "risk_score": 85,
                "finding_info": {
                    "uid": format!("f-{seq}"),
                    "title": "Tenant Finding",
                    "data_sources": ["edr_process"],
                    "analytic": { "uid": rule_id, "name": rule_id, "state": "Active" }
                },
                "observables": [{ "name": "user", "value": entity, "type": "User Name" }]
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };

        for (seg_id, tenant, entity, seq) in [
            ("seg_alpha", "tenant_alpha", "alice@alpha.local", 1),
            ("seg_beta", "tenant_beta", "bob@beta.local", 2),
        ] {
            let fname = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.0.join(&fname),
                vec![mk_finding(now_ms - 60_000, seq, entity, "r-tenant")],
                WriterConfig {
                    segment_id: seg_id.into(),
                    tenant_id: tenant.into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let decay = RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();

        // 1. `risk_time_windowed_for_tenant`
        let tw_a = backend
            .risk_time_windowed_for_tenant(None, None, 50, &decay, &cleared, &weights, &scope, Some("tenant_alpha"))
            .await
            .unwrap();
        assert_eq!(tw_a.len(), 1);
        assert_eq!(tw_a[0].entity, "alice@alpha.local");

        let tw_b = backend
            .risk_time_windowed_for_tenant(None, None, 50, &decay, &cleared, &weights, &scope, Some("tenant_beta"))
            .await
            .unwrap();
        assert_eq!(tw_b.len(), 1);
        assert_eq!(tw_b[0].entity, "bob@beta.local");

        // Zero-arg wrapper on `backend.for_tenant(...)` ALSO respects `tenant_filter()`!
        let tw_view = backend
            .for_tenant(Some("tenant_alpha".to_string()))
            .risk_time_windowed(None, None, 50, &decay, &cleared, &weights, &scope)
            .await
            .unwrap();
        assert_eq!(tw_view.len(), 1);
        assert_eq!(tw_view[0].entity, "alice@alpha.local");

        // 2. `risk_overview_for_tenant`
        let ov_a = backend
            .risk_overview_for_tenant(&decay, &cleared, &weights, &scope, Some("tenant_alpha"))
            .await
            .unwrap();
        assert_eq!(ov_a.overview_24h.total_entities, 1);

        // 3. `risk_entities_for_tenant`
        let ent_a = backend
            .risk_entities_for_tenant(
                RiskTimeWindow::Last24Hours,
                &RiskFilter::default(),
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert_eq!(ent_a.len(), 1);
        assert_eq!(ent_a[0].entity, "alice@alpha.local");

        // 4. `risk_notable_count_for_tenant`
        let notable_a = backend
            .risk_notable_count_for_tenant(
                &RiskNotableConfig {
                    threshold_24h: 50,
                    threshold_7d: 50,
                    ..RiskNotableConfig::default()
                },
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert_eq!(notable_a, 1);

        // 5. `risk_entity_activity_for_tenant`
        let act_a = backend
            .risk_entity_activity_for_tenant(
                &[
                    ("alice@alpha.local".to_string(), "email".to_string()),
                    ("bob@beta.local".to_string(), "email".to_string()),
                ],
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert!(act_a.contains_key("alice@alpha.local|email"));
        assert!(!act_a.contains_key("bob@beta.local|email"));

        // 6. `risk_member_scores_for_tenant`
        let mem_a = backend
            .risk_member_scores_for_tenant(
                &["alice@alpha.local".to_string(), "bob@beta.local".to_string()],
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert_eq!(mem_a.len(), 1);
        assert_eq!(mem_a[0].entity, "alice@alpha.local");

        // 7. `risk_watchlist_suggest_for_tenant`
        let sug_a = backend
            .risk_watchlist_suggest_for_tenant(
                &[NanoWatchlistSuggestPattern {
                    group: 0,
                    op: NanoWatchlistSuggestOp::Suffix,
                    text: ".local".to_string(),
                }],
                10,
                7,
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert_eq!(sug_a.len(), 1);
        assert_eq!(sug_a[0].entity, "alice@alpha.local");

        // 8. `risk_timeline_buckets_for_tenant`
        let (tl_a, _) = backend
            .risk_timeline_buckets_for_tenant(
                &["alice@alpha.local".to_string(), "bob@beta.local".to_string()],
                now + Duration::minutes(1),
                24,
                100,
                &cleared,
                &scope,
                Some("tenant_alpha"),
            )
            .await
            .unwrap();
        assert_eq!(tl_a.len(), 1);
        assert_eq!(tl_a[0].entity, "alice@alpha.local");
    }

    fn agg_finding(i: u64, ts: i64, entity: &str, origin: &str, score: i64) -> OcsfRecord {
        use nano_spool::types::{mint_uuidv8, OcsfVersion};
        OcsfRecord {
            id: mint_uuidv8(ts, 2004, 1, i + 1),
            event_time_ms: ts,
            ingest_time_ms: ts + 2,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "high",
                "risk_score": score,
                "finding_info": {
                    "uid": format!("find-agg-{i}"),
                    "title": format!("Rule {}", i % 5),
                    "data_sources": [origin],
                    "analytic": { "uid": format!("rule-{}", i % 5), "name": format!("Rule {}", i % 5), "state": "Active" }
                },
                "observables": [{ "name": "user", "value": entity, "type": "Email Address" }],
                "attacks": [{
                    "tactic": { "uid": format!("TA000{}", 1 + i % 4), "name": "Tactic" },
                    "technique": { "uid": "T1059", "name": "Command and Scripting Interpreter" }
                }]
            }),
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        }
    }

    fn commit_agg_segment(dir: &Path, coord: &ManifestCoordinator, name: &str, recs: Vec<OcsfRecord>) {
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join(format!("{name}.seg")),
            recs,
            WriterConfig {
                segment_id: name.into(),
                tenant_id: "tenant_agg".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, format!("{name}.seg"), "l0"),
                None,
            )
            .unwrap();
    }

    fn sorted_rollups(mut v: Vec<NanoRiskEntityRollup>) -> Vec<NanoRiskEntityRollup> {
        v.sort_by(|a, b| a.entity.cmp(&b.entity));
        v
    }

    fn assert_rollups_equal(raw: &[NanoRiskEntityRollup], agg: &[NanoRiskEntityRollup]) {
        assert_eq!(raw.len(), agg.len(), "entity sets differ");
        for (r, a) in raw.iter().zip(agg) {
            assert_eq!(r.entity, a.entity);
            assert_eq!(r.entity_type, a.entity_type, "{}", r.entity);
            assert_eq!((r.score_24h, r.score_7d), (a.score_24h, a.score_7d), "{}", r.entity);
            assert_eq!(
                (r.raw_score_24h, r.raw_score_7d, r.findings_24h, r.findings_7d),
                (a.raw_score_24h, a.raw_score_7d, a.findings_24h, a.findings_7d),
                "{}",
                r.entity
            );
            assert_eq!(
                (r.distinct_rules_24h, r.distinct_rules_7d),
                (a.distinct_rules_24h, a.distinct_rules_7d),
                "{}",
                r.entity
            );
            assert_eq!(r.last_finding_at, a.last_finding_at, "{}", r.entity);
            assert_eq!(r.last_rule_name, a.last_rule_name, "{}", r.entity);
        }
    }

    /// Design 2B: the hourly aggregate is exact vs the raw 7-day scan (every decay band, a
    /// mid-window clear, findings older than 7 days), folds each segment once, folds only new
    /// segments incrementally, and restricted scopes fail closed to the origin-filtered raw scan.
    #[tokio::test]
    async fn entity_risk_aggregate_matches_raw_scan_is_incremental_and_rbac_fail_closed() {
        let dir = TempDirGuard::new("risk_agg_parity");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(&dir.0).unwrap();
        let entities = ["alice@corp.local", "bob@corp.local", "carol@corp.local"];
        let mut all: Vec<OcsfRecord> = Vec::new();
        for i in 0..640u64 {
            // ~16 minute spacing spans ~7.1 days, crossing every decay cut-off.
            let ts = now_ms - (i as i64) * 16 * 60_000 - 1_234;
            let entity = entities[(i % 3) as usize];
            // carol's findings all originate from the denied source.
            let origin = if entity.starts_with("carol") || i % 2 == 0 { "edr_process" } else { "okta" };
            all.push(agg_finding(i, ts, entity, origin, 5 + (i % 7) as i64 * 3));
        }
        let mut chunks = all.chunks(220);
        commit_agg_segment(&dir.0, &coord, "seg_agg_0", chunks.next().unwrap().to_vec());
        commit_agg_segment(&dir.0, &coord, "seg_agg_1", chunks.next().unwrap().to_vec());
        commit_agg_segment(&dir.0, &coord, "seg_agg_2", chunks.next().unwrap().to_vec());

        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let decay = RiskDecayConfig::default();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();
        let tenant = Some("tenant_agg");
        let mut cleared = HashMap::new();
        cleared.insert(
            "bob@corp.local".to_string(),
            now - Duration::hours(50) + Duration::minutes(7),
        );

        let raw = backend
            .risk_rollups_with_scan_cap_sync_at(&decay, &cleared, &weights, &scope, tenant, now, RISK_SCAN_CAP)
            .unwrap();
        assert!(!raw.truncated);
        let agg = backend
            .risk_rollups_via_aggregate(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap()
            .expect("aggregate applies to unrestricted scopes");
        assert!(!agg.truncated);
        let (raw_v, agg_v) = (sorted_rollups(raw.data), sorted_rollups(agg.data));
        assert_eq!(raw_v.len(), 3);
        assert!(raw_v.iter().all(|r| r.findings_7d > 0 && r.findings_24h > 0));
        assert_rollups_equal(&raw_v, &agg_v);
        // The public entry point now serves from the aggregate.
        let public = backend
            .risk_rollups_with_meta_sync_at(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap();
        assert_rollups_equal(&raw_v, &sorted_rollups(public.data));
        assert_eq!(backend.risk_aggregate().folds_total(), 3, "each segment folded exactly once");

        // Incremental: a newly flushed finding segment is folded alone, and parity holds.
        commit_agg_segment(
            &dir.0,
            &coord,
            "seg_agg_3",
            (0..30u64)
                .map(|j| agg_finding(10_000 + j, now_ms - (j as i64) * 41 * 60_000, "dave@corp.local", "okta", 50))
                .collect(),
        );
        let _ = backend.refresh_metadata_snapshot();
        let raw2 = backend
            .risk_rollups_with_scan_cap_sync_at(&decay, &cleared, &weights, &scope, tenant, now, RISK_SCAN_CAP)
            .unwrap();
        let agg2 = backend
            .risk_rollups_via_aggregate(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap()
            .unwrap();
        assert_eq!(backend.risk_aggregate().folds_total(), 4, "only the new segment folded");
        assert_rollups_equal(&sorted_rollups(raw2.data), &sorted_rollups(agg2.data));

        // RBAC: restricted scopes never read the provenance-free aggregate.
        let restricted = ScopeSet::from_denied(["edr_process".to_string()].into_iter().collect());
        assert!(backend
            .risk_rollups_via_aggregate(&decay, &cleared, &weights, &restricted, tenant, now)
            .unwrap()
            .is_none());
        let r = sorted_rollups(
            backend
                .risk_rollups_with_meta_sync_at(&decay, &cleared, &weights, &restricted, tenant, now)
                .unwrap()
                .data,
        );
        assert!(r.iter().all(|e| !e.entity.starts_with("carol")), "denied-origin entity hidden");
        let alice_r = r.iter().find(|e| e.entity.starts_with("alice")).unwrap();
        let alice_u = raw_v.iter().find(|e| e.entity.starts_with("alice")).unwrap();
        assert!(alice_r.findings_7d < alice_u.findings_7d, "denied-origin findings filtered");
        assert_eq!(backend.risk_aggregate().folds_total(), 4, "restricted path did not fold");
    }

    /// Design 2B: `dataset=risk` entity rows from the hourly aggregate match the raw rollup
    /// (continuous decay, 24h boundary, >7d drop-off, future-dated findings) and fold once.
    #[tokio::test]
    async fn dataset_risk_aggregate_matches_raw_rollup() {
        let dir = TempDirGuard::new("risk_agg_dataset");
        let now_ms = Utc::now().timestamp_millis();
        let coord = ManifestCoordinator::open(&dir.0).unwrap();
        let entities = ["alice@corp.local", "bob@corp.local", "carol@corp.local"];
        let mut all: Vec<OcsfRecord> = (0..640u64)
            .map(|i| {
                let ts = now_ms - (i as i64) * 16 * 60_000 - 4_321;
                agg_finding(i, ts, entities[(i % 3) as usize], "okta", 5 + (i % 7) as i64 * 3)
            })
            .collect();
        all.push(agg_finding(9_000, now_ms + 5 * 60_000, "alice@corp.local", "okta", 33));
        all.push(agg_finding(9_001, now_ms + 9 * 60_000, "erin@corp.local", "okta", 21));
        let mut chunks = all.chunks(230);
        commit_agg_segment(&dir.0, &coord, "seg_ds_0", chunks.next().unwrap().to_vec());
        commit_agg_segment(&dir.0, &coord, "seg_ds_1", chunks.next().unwrap().to_vec());
        commit_agg_segment(&dir.0, &coord, "seg_ds_2", chunks.next().unwrap().to_vec());
        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let snap = backend.risk_audit_snapshot();
        let mut rbac = backend.scope_set_to_rbac_for_snapshot(&ScopeSet::unrestricted(), &snap);
        rbac.tenant_id = Some("tenant_agg".to_string());

        let (hot, cold) = backend.risk_2004_segments_for_aggregate(&snap, &rbac, now_ms - 9 * 86_400_000);
        let (rows, truncated) = backend
            .scan_risk_dataset_rows(&hot, &cold, &rbac, now_ms - 9 * 86_400_000, None, None, 1_000_000)
            .unwrap();
        assert!(!truncated);
        assert_eq!(rows.len(), all.len());
        let raw = super::super::cutover::rollup_entity_risk_rows(&rows, now_ms);
        let (agg, agg_truncated) = backend
            .risk_dataset_rows_via_aggregate(&snap, &rbac, None, now_ms)
            .unwrap()
            .expect("aggregate applies");
        assert!(!agg_truncated);
        assert_eq!(backend.risk_aggregate().folds_total(), 3);
        assert_eq!(raw.len(), agg.len());
        assert_eq!(raw.len(), 4, "alice, bob, carol, erin (future-dated)");
        for (r, a) in raw.iter().zip(&agg) {
            assert_eq!(r["entity"], a["entity"], "same ordering");
            for k in [
                "entity_type",
                "findings_24h",
                "findings_7d",
                "distinct_rules_24h",
                "distinct_rules_7d",
                "distinct_tactics_24h",
                "distinct_tactics_7d",
                "last_finding_at",
                "last_rule_name",
                "raw_score_24h",
                "raw_score_7d",
            ] {
                assert_eq!(r[k], a[k], "{} {k}", r["entity"]);
            }
            for k in ["score_24h", "score_7d", "risk_score"] {
                let (x, y) = (r[k].as_f64().unwrap(), a[k].as_f64().unwrap());
                assert!((x - y).abs() <= 0.011, "{} {k}: raw={x} agg={y}", r["entity"]);
            }
        }
        assert!(raw.iter().any(|r| r["distinct_tactics_7d"].as_u64().unwrap_or(0) > 0));
        // Warm read: no re-fold.
        backend.risk_dataset_rows_via_aggregate(&snap, &rbac, None, now_ms).unwrap();
        assert_eq!(backend.risk_aggregate().folds_total(), 3);
    }

    fn rate_cap_summary_record(i: u64, ts: i64) -> OcsfRecord {
        use super::super::finding_breaker::{build_rate_cap_summary_finding, SuppressedRuleFindings};
        use nano_spool::types::{mint_uuidv8, OcsfVersion};
        let payload = build_rate_cap_summary_finding(
            &SuppressedRuleFindings {
                tenant_id: Some("tenant_agg".into()),
                rule_id: "rule-noisy".into(),
                rule_name: "Noisy rule".into(),
                emitted: 500,
                suppressed: 1_500,
                cap_kind: "run",
                cap: 500,
            },
            ts,
        );
        OcsfRecord {
            id: mint_uuidv8(ts, 2004, 1, i + 1),
            event_time_ms: ts,
            ingest_time_ms: ts + 2,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("signals"),
            source_type: "signals".to_string(),
            payload,
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        }
    }

    /// Audit P1-2: the finding-rate breaker's summary `2004` finding names no entity. It must
    /// not create a phantom `unknown` entity in `dataset=risk` (raw rollup or aggregate) nor in
    /// `/api/risk`. Also covers P2-4: reusing prefetched hot readers gives the same rows.
    #[tokio::test]
    async fn breaker_summary_finding_creates_no_phantom_risk_entity() {
        let dir = TempDirGuard::new("risk_breaker_summary");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(&dir.0).unwrap();
        let mut recs: Vec<OcsfRecord> = (0..40u64)
            .map(|i| agg_finding(i, now_ms - (i as i64) * 3 * 3_600_000 - 999, "alice@corp.local", "okta", 10))
            .collect();
        // Summaries both inside the anchor hour (raw residual window) and in folded hours.
        recs.push(rate_cap_summary_record(9_100, now_ms - 60_000));
        recs.push(rate_cap_summary_record(9_101, now_ms - 30 * 3_600_000));
        commit_agg_segment(&dir.0, &coord, "seg_cap_0", recs);
        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let snap = backend.risk_audit_snapshot();
        let mut rbac = backend.scope_set_to_rbac_for_snapshot(&ScopeSet::unrestricted(), &snap);
        rbac.tenant_id = Some("tenant_agg".to_string());

        // The per-row rollup rejects a summary row on its own (not only via the scan filter).
        let summary_row = rate_cap_summary_record(1, now_ms - 1_000).payload;
        assert!(
            super::super::cutover::rollup_entity_risk_rows(&[summary_row], now_ms).is_empty(),
            "summary finding must not become an `unknown` entity"
        );

        // The pushed-down scan filter drops the summaries before the top-K cap.
        let (hot, cold) = backend.risk_2004_segments_for_aggregate(&snap, &rbac, now_ms - 9 * 86_400_000);
        let (rows, _) = backend
            .scan_risk_dataset_rows(&hot, &cold, &rbac, now_ms - 9 * 86_400_000, None, None, 1_000_000)
            .unwrap();
        assert_eq!(rows.len(), 40, "summary findings are excluded from risk scans");
        let raw = super::super::cutover::rollup_entity_risk_rows(&rows, now_ms);
        assert!(raw.iter().all(|r| r["entity"] != json!("unknown")));

        let (agg, _) = backend
            .risk_dataset_rows_via_aggregate(&snap, &rbac, None, now_ms)
            .unwrap()
            .expect("aggregate applies");
        let entities: Vec<&Value> = agg.iter().map(|r| &r["entity"]).collect();
        assert_eq!(entities, vec![&json!("alice@corp.local")], "no phantom entity in dataset=risk");
        let (agg_pref, _) = backend
            .risk_dataset_rows_via_aggregate_with_hot(&snap, &rbac, Some(now_ms), now_ms, Some(&hot))
            .unwrap()
            .expect("aggregate applies");
        assert_eq!(agg, agg_pref, "prefetched hot readers give identical rows");

        let rollups = backend
            .risk_rollups_sync_at(
                &RiskDecayConfig::default(),
                &HashMap::new(),
                &EntityScoreWeights::default(),
                &ScopeSet::unrestricted(),
                Some("tenant_agg"),
                now,
            )
            .unwrap();
        assert_eq!(rollups.len(), 1);
        assert_eq!(rollups[0].entity, "alice@corp.local");
        assert_eq!(rollups[0].findings_7d, 40, "summaries are not counted as findings");
    }

    /// Audit P0-2: cold fold identity includes the object's content (sha256 / key / bytes), so a
    /// GDPR `RedactFields` rewrite that keeps `segment_id` + `row_count` yields a new fold id.
    #[test]
    fn cold_fold_id_changes_when_gdpr_rewrite_keeps_id_and_row_count() {
        let mk = |sha: &str, key: &str, bytes: u64| -> ColdSegmentRef {
            serde_json::from_value(json!({
                "segment_id": "seg_cold_1",
                "object_key": key,
                "object_uri": format!("file:///cold/{key}"),
                "class_uid": 2004,
                "min_event_time_ms": 1_000,
                "max_event_time_ms": 2_000,
                "row_count": 7,
                "bytes": bytes,
                "sha256": sha,
            }))
            .unwrap()
        };
        let before = risk_fold_segment_ids(&[], &[mk("aa", "cold/seg_cold_1.parquet", 4096)]);
        let after = risk_fold_segment_ids(&[], &[mk("bb", "cold/seg_cold_1_gdpr9_000001.parquet", 4011)]);
        assert_eq!(before[0].segment_id, after[0].segment_id);
        assert_eq!(before[0].row_count, after[0].row_count);
        assert_ne!(before[0], after[0], "rewritten content must not reuse the cached fold");
        assert_eq!(before[0].max_event_time_ms, 2_000);
        // Only the sha256 changing is enough on its own.
        let same_key = risk_fold_segment_ids(&[], &[mk("cc", "cold/seg_cold_1.parquet", 4096)]);
        assert_ne!(before[0], same_key[0]);
    }

    /// Audit P2-2: a window-straddling segment whose file vanished (concurrent GC) is skipped
    /// from EVERY telemetry total, not just the window counts.
    #[tokio::test]
    async fn telemetry_overview_skips_unopenable_straddling_segment_from_totals() {
        let dir = TempDirGuard::new("tel_open_fail");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(&dir.0).unwrap();
        // Both segments straddle the 1h cutoff, so both must be opened.
        let straddle = |base: u64| {
            vec![
                agg_finding(base, now_ms - 2 * 3_600_000, "alice@corp.local", "okta", 10),
                agg_finding(base + 1, now_ms - 20 * 60_000, "alice@corp.local", "okta", 10),
            ]
        };
        commit_agg_segment(&dir.0, &coord, "tel_ok", straddle(0));
        commit_agg_segment(&dir.0, &coord, "tel_gone", straddle(10));
        // A non-straddling segment committed last, so with a one-reader cache `tel_gone` is not
        // served from the reader cache once its file is gone.
        commit_agg_segment(
            &dir.0,
            &coord,
            "tel_filler",
            vec![agg_finding(20, now_ms - 5 * 3_600_000, "bob@corp.local", "okta", 10)],
        );
        let live = nano_spool::storage::live_store::LiveOcsfStore::open_with_cache_caps(
            &dir.0,
            nano_spool::storage::ColdTierConfig::disabled(),
            1,
            1,
        )
        .unwrap();
        let backend = Arc::new(NanoOcsfBackend::from_store(Arc::new(live)));
        let _ = backend.refresh_metadata_snapshot();
        // The file is gone / replaced after the snapshot (concurrent GC). Unlinking alone is not
        // enough on unix (a pooled FD still reads it), so replace it with bytes that cannot open.
        std::fs::remove_file(dir.0.join("tel_gone.seg")).unwrap();
        std::fs::write(dir.0.join("tel_gone.seg"), b"not a segment").unwrap();
        let (ov, opened) = backend.telemetry_overview_with_open_count(&ScopeSet::unrestricted(), now);
        assert_eq!(opened, 1, "only the surviving straddling segment opened");
        assert_eq!(ov.total_events, 3, "vanished segment not counted in total_events");
        assert_eq!(ov.events_last_hour, 1);
        assert_eq!(ov.events_last_24h, 3);
    }

    #[tokio::test]
    async fn test_a5_3_risk_and_audit_explicit_truncation_flags_and_warnings() {
        use nano_spool::types::{mint_uuidv8, OcsfVersion};

        let dir = TempDirGuard::new("a5_3_truncation");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");
        let audit_stid = deterministic_source_type_id("audit");
        let coord = ManifestCoordinator::open(&dir.0).unwrap();

        // 1. Seed 5 distinct Risk findings (`class_uid = 2004`) across 5 entities.
        let findings: Vec<OcsfRecord> = (0..5u64)
            .map(|i| {
                let ts = now_ms - ((i as i64) + 1) * 60_000;
                let entity = format!("user{i}@corp.local");
                OcsfRecord {
                    id: mint_uuidv8(ts, 2004, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 2,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: sig_stid,
                    source_type: "signals".to_string(),
                    payload: json!({
                        "class_uid": 2004,
                        "severity": "high",
                        "risk_score": 80 - (i as i64) * 5,
                        "finding_info": {
                            "uid": format!("find-a53-{i}"),
                            "title": format!("Rule {i}"),
                            "data_sources": ["edr_process"],
                            "analytic": {
                                "uid": format!("rule-{i}"),
                                "name": format!("Rule {i}"),
                                "state": "Active"
                            }
                        },
                        "observables": [{
                            "name": "user",
                            "value": entity,
                            "type": "Email Address"
                        }]
                    }),
                    wire_bytes: 256,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (f_meta, _) = write_segment_atomic_with_sidecar(
            &dir.0.join("seg_risk_a53.seg"),
            findings,
            WriterConfig {
                segment_id: "seg_risk_a53".into(),
                tenant_id: "tenant_a53".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&f_meta, "seg_risk_a53.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        // 2. Seed 5 Audit events (`source_type = "audit"`, `class_uid = 6003`).
        let audits: Vec<OcsfRecord> = (0..5u64)
            .map(|i| {
                let ts = now_ms - ((i as i64) + 1) * 30_000;
                OcsfRecord {
                    id: mint_uuidv8(ts, 6003, 1, 100 + i),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 2,
                    class_uid: 6003,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: audit_stid,
                    source_type: "audit".to_string(),
                    payload: json!({
                        "class_uid": 6003,
                        "source_type": "audit",
                        "status": "success",
                        "metadata": { "uid": format!("evt-a53-{i}") },
                        "api": {
                            "operation": format!("action_{i}"),
                            "service": { "name": format!("svc_{i}") }
                        },
                        "actor": {
                            "user": { "name": format!("actor_{i}"), "uid": format!("uid-{i}") }
                        },
                        "message": format!("audit event {i}")
                    }),
                    wire_bytes: 220,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (a_meta, _) = write_segment_atomic_with_sidecar(
            &dir.0.join("seg_audit_a53.seg"),
            audits,
            WriterConfig {
                segment_id: "seg_audit_a53".into(),
                tenant_id: "tenant_a53".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&a_meta, "seg_audit_a53.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let decay = RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();

        // --- A. Risk scan cap truncation (`limit + 1` detection) ---
        let rollups_capped = backend
            .risk_rollups_with_scan_cap_sync_at(
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_a53"),
                now,
                3,
            )
            .unwrap();
        assert_eq!(rollups_capped.data.len(), 3);
        assert!(
            rollups_capped.truncated,
            "exceeding risk scan cap MUST surface truncated=true"
        );
        assert!(
            rollups_capped
                .warnings
                .iter()
                .any(|w| w.contains("row cap (3)")),
            "warnings={:?}",
            rollups_capped.warnings
        );

        let ov_capped = backend
            .risk_overview_with_scan_cap_sync_at(
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_a53"),
                now,
                3,
            )
            .unwrap();
        assert!(ov_capped.truncated);
        assert!(!ov_capped.warnings.is_empty());

        let ov_full = backend
            .risk_overview_sync_at(&decay, &cleared, &weights, &scope, Some("tenant_a53"), now)
            .unwrap();
        assert_eq!(ov_full.overview_24h.total_entities, 5);
        assert!(!ov_full.truncated);
        assert!(ov_full.warnings.is_empty());

        // Risk timeline propagates scan-cap truncation even when bucket count <= max_bucket_rows!
        let all_entities: Vec<String> = (0..5).map(|i| format!("user{i}@corp.local")).collect();
        let tl_scan_capped = backend
            .risk_timeline_buckets_with_scan_cap_sync_at(
                &all_entities,
                now + Duration::minutes(1),
                24,
                100,
                &cleared,
                &scope,
                Some("tenant_a53"),
                3,
            )
            .unwrap();
        assert!(tl_scan_capped.truncated);
        assert!(!tl_scan_capped.warnings.is_empty());

        // --- B. Risk result-limit truncation ---
        let ent_capped = backend
            .risk_entities_with_meta_sync_at(
                RiskTimeWindow::Last24Hours,
                &RiskFilter {
                    limit: Some(2),
                    ..RiskFilter::default()
                },
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_a53"),
                now,
            )
            .unwrap();
        assert_eq!(ent_capped.data.len(), 2);
        assert!(ent_capped.truncated);
        assert!(!ent_capped.warnings.is_empty());

        let ent_full = backend
            .risk_entities_with_meta_sync_at(
                RiskTimeWindow::Last24Hours,
                &RiskFilter {
                    limit: Some(10),
                    ..RiskFilter::default()
                },
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_a53"),
                now,
            )
            .unwrap();
        assert_eq!(ent_full.data.len(), 5);
        assert!(!ent_full.truncated);
        assert!(ent_full.warnings.is_empty());

        let tw_capped = backend
            .risk_time_windowed_with_meta_sync_at(
                None,
                None,
                2,
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("tenant_a53"),
                now,
            )
            .unwrap();
        assert_eq!(tw_capped.data.len(), 2);
        assert!(tw_capped.truncated);
        assert!(!tw_capped.warnings.is_empty());

        let sug_capped = backend
            .risk_watchlist_suggest_with_meta_sync_at(
                &[NanoWatchlistSuggestPattern {
                    group: 0,
                    op: NanoWatchlistSuggestOp::Suffix,
                    text: "@corp.local".to_string(),
                }],
                2,
                7,
                &scope,
                Some("tenant_a53"),
                now,
            )
            .unwrap();
        assert_eq!(sug_capped.data.len(), 2);
        assert!(sug_capped.truncated);
        assert!(!sug_capped.warnings.is_empty());

        // --- C. Audit scan-cap & page-limit truncation ---
        let audit_scan_capped = backend
            .query_audit_logs_with_scan_cap_sync_at(
                &ClickHouseAuditQuery::default(),
                &scope,
                Some("tenant_a53"),
                now,
                50,
                1_000,
                3,
            )
            .unwrap();
        assert_eq!(audit_scan_capped.entries.len(), 3);
        assert_eq!(audit_scan_capped.total, 3);
        assert!(audit_scan_capped.scan_truncated);
        assert!(audit_scan_capped.truncated);
        assert!(
            audit_scan_capped
                .warnings
                .iter()
                .any(|w| w.contains("row cap (3)")),
            "warnings={:?}",
            audit_scan_capped.warnings
        );

        let audit_page_capped = backend
            .query_audit_logs_with_meta_sync_at(
                &ClickHouseAuditQuery {
                    limit: Some(2),
                    ..ClickHouseAuditQuery::default()
                },
                &scope,
                Some("tenant_a53"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(audit_page_capped.entries.len(), 2);
        assert_eq!(audit_page_capped.total, 5);
        assert!(!audit_page_capped.scan_truncated);
        assert!(audit_page_capped.truncated);
        assert!(!audit_page_capped.warnings.is_empty());

        let audit_full = backend
            .query_audit_logs_with_meta_sync_at(
                &ClickHouseAuditQuery {
                    limit: Some(10),
                    ..ClickHouseAuditQuery::default()
                },
                &scope,
                Some("tenant_a53"),
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(audit_full.entries.len(), 5);
        assert_eq!(audit_full.total, 5);
        assert!(!audit_full.scan_truncated);
        assert!(!audit_full.truncated);
        assert!(audit_full.warnings.is_empty());

        // Audit facets scan-cap truncation
        let facets_capped = backend
            .audit_facets_with_scan_cap_sync_at(&scope, Some("tenant_a53"), now, 3)
            .unwrap();
        assert!(facets_capped.truncated);
        assert!(!facets_capped.warnings.is_empty());

        let facets_full = backend
            .audit_facets_with_meta_sync_at(&scope, Some("tenant_a53"), now)
            .unwrap();
        assert_eq!(facets_full.actions.len(), 5);
        assert_eq!(facets_full.sources.len(), 5);
        assert!(!facets_full.truncated);
        assert!(facets_full.warnings.is_empty());
    }

    #[test]
    fn carbon_481_risk_audit_entity_pushdown_narrow_facets_and_streaming_fold() {
        let dir = std::env::temp_dir().join(format!(
            "c481_risk_audit_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts_recent = (now - Duration::hours(2)).timestamp_millis();

        // 1. Verify `build_finding_entity_filter` pushes down canonical + legacy entity columns
        //    and returns None for empty / >64 sets.
        let single_f = build_finding_entity_filter(&["Alice@Corp.Local".to_string()]).unwrap();
        assert!(matches!(single_f, FilterExpr::Or(ref b) if b.len() == 5));
        assert!(build_finding_entity_filter(&[]).is_none());
        let too_many: Vec<String> = (0..65).map(|i| format!("ent-{i}")).collect();
        assert!(build_finding_entity_filter(&too_many).is_none());

        // 2. Verify `audit_facet_projection_columns` is strictly narrow (no `raw_data`/`message`).
        let facet_cols = audit_facet_projection_columns();
        assert!(facet_cols.len() <= 10, "facet_cols={facet_cols:?}");
        assert!(!facet_cols.iter().any(|c| c == "raw_data" || c == "message"));

        // 3. Seed multi-stripe findings + audit + unrelated non-audit segments and verify:
        //    - streaming `risk_rollups_via_aggregate` excludes live bake-in & rate-cap summaries
        //    - `risk_entity_activity` & `risk_timeline_buckets` return case-insensitive matches
        //      only for the requested entity via predicate pushdown
        //    - `audit_facets_with_scan_cap_sync_at` prunes non-audit segments & returns exact facets
        let finding_stid = deterministic_source_type_id("detection_finding");
        let audit_stid = deterministic_source_type_id("audit");
        let noise_stid = deterministic_source_type_id("sysmon");

        let mut findings = Vec::new();
        for i in 0..12u64 {
            let entity = if i < 5 { "alice@corp.local" } else { "bob@corp.local" };
            let mut payload = json!({
                "class_uid": 2004,
                "severity": "High",
                "severity_id": 4,
                "risk_score": 50,
                "finding_info": {
                    "uid": format!("f-{i}"),
                    "title": format!("Rule {i}"),
                    "types": if i == 3 {
                        json!([crate::nano_ocsf::finding_breaker::FINDING_RATE_CAP_TYPE])
                    } else {
                        json!(["alert"])
                    },
                    "analytic": { "uid": format!("r-{i}"), "name": format!("Rule {i}") }
                },
                "resources": [{ "uid": entity, "name": entity, "type": "user" }],
                "unmapped": {
                    "rule_mode": if i == 4 { "live" } else { "alerting" },
                }
            });
            if i == 3 {
                payload["unmapped"][crate::nano_ocsf::finding_breaker::FINDING_RATE_CAP_MARKER] =
                    json!({ "suppressed": 100 });
            }
            payload["metadata"] = json!({ "uid": format!("f-{i}") });
            findings.push(nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts_recent + (i as i64) * 1000, 2004, finding_stid, i + 1),
                event_time_ms: ts_recent + (i as i64) * 1000,
                ingest_time_ms: ts_recent + (i as i64) * 1000,
                class_uid: 2004,
                ocsf_version: nano_spool::types::OcsfVersion::V1_9,
                source_type_id: finding_stid,
                source_type: "detection_finding".to_string(),
                payload,
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
            });
        }

        let audit_recs: Vec<nano_spool::types::OcsfRecord> = ["login", "export", "login"]
            .into_iter()
            .enumerate()
            .map(|(i, act)| nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts_recent + (i as i64) * 1000, 6003, audit_stid, 100 + i as u64),
                event_time_ms: ts_recent + (i as i64) * 1000,
                ingest_time_ms: ts_recent + (i as i64) * 1000,
                class_uid: 6003,
                ocsf_version: nano_spool::types::OcsfVersion::V1_9,
                source_type_id: audit_stid,
                source_type: "audit".to_string(),
                payload: json!({
                    "class_uid": 6003,
                    "api": { "operation": act, "service": { "name": "nanosiem-api" } },
                    "metadata": { "uid": format!("aud-{i}") },
                    "raw_data": "HUGE_UNUSED_PAYLOAD_SHOULD_NOT_BE_PROJECTED",
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            })
            .collect();

        // Non-audit segment (must be pruned by `source_type_hint = Some("audit")`!)
        let noise_recs = vec![nano_spool::types::OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts_recent, 1007, noise_stid, 200),
            event_time_ms: ts_recent,
            ingest_time_ms: ts_recent,
            class_uid: 1007,
            ocsf_version: nano_spool::types::OcsfVersion::V1_9,
            source_type_id: noise_stid,
            source_type: "sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "api": { "operation": "should_not_appear_in_audit_facets" },
                "metadata": { "product": { "name": "sysmon_noise" }, "uid": "noise-1" }
            }),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
        }];

        let coord = nano_spool::storage::ManifestCoordinator::open(&dir).unwrap();
        for (seg_id, recs, stripe_rows) in [
            ("seg_findings_c481", findings, 4usize), // 3 stripes!
            ("seg_audit_c481", audit_recs, 100),
            ("seg_noise_c481", noise_recs, 100),
        ] {
            let rel = format!("{seg_id}.seg");
            let (meta, _) = nano_spool::storage::write_segment_atomic_with_sidecar(
                &dir.join(&rel),
                recs,
                nano_spool::storage::WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    stripe_rows,
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    nano_spool::storage::ManifestSegmentEntry::from_meta(&meta, rel, "l0"),
                    None,
                )
                .unwrap();
        }

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let scope = ScopeSet::unrestricted();
        let decay = nanosiem_core::risk::RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();

        // Streaming rollup: alice has 5 total - 1 live bake-in - 1 rate_cap_summary = 3 findings;
        // bob has 7 findings.
        let rollups = backend
            .risk_rollups_with_meta_sync_at(
                &decay,
                &cleared,
                &weights,
                &scope,
                Some("default"),
                now,
            )
            .unwrap();
        let alice = rollups.data.iter().find(|r| r.entity == "alice@corp.local").unwrap();
        let bob = rollups.data.iter().find(|r| r.entity == "bob@corp.local").unwrap();
        assert_eq!(alice.findings_24h, 3, "live bake-in and rate_cap_summary must be excluded");
        assert_eq!(bob.findings_24h, 7);

        // Entity predicate pushdown (case-insensitive): asking for ALICE returns only alice's 3!
        let act = backend
            .risk_entity_activity_with_meta_sync_at(
                &[("ALICE@CORP.LOCAL".to_string(), "user".to_string())],
                &scope,
                Some("default"),
                now,
            )
            .unwrap();
        let alice_daily_total: i64 = act
            .data
            .values()
            .flat_map(|v| v.iter())
            .map(|d| d.count)
            .sum();
        assert_eq!(
            alice_daily_total, 3,
            "entity pushdown must return only alice's 3 findings"
        );

        let (timeline, _trunc) = backend
            .risk_timeline_buckets_sync_at(
                &["ALICE@CORP.LOCAL".to_string()],
                now,
                24,
                500,
                &cleared,
                &scope,
                Some("default"),
            )
            .unwrap();
        let timeline_total: u64 = timeline.iter().map(|b| b.fires).sum();
        assert_eq!(timeline_total, 3);

        // Narrow projected audit facets: sees ONLY audit actions/sources, never sysmon noise.
        let facets = backend
            .audit_facets_with_meta_sync_at(&scope, Some("default"), now)
            .unwrap();
        assert_eq!(facets.actions, vec!["export".to_string(), "login".to_string()]);
        assert_eq!(facets.sources, vec!["nanosiem-api".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nano_server_14_residual_hour_and_capped_finding_scans_stay_on_gear1_and_short_circuit_empty()
    {
        let dir = std::env::temp_dir().join(format!(
            "nano_server_14_risk_gear1_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let hour_ms = 3_600_000i64;
        let now_ms = Utc::now().timestamp_millis();
        let residual_hour_start = (now_ms / hour_ms) * hour_ms;
        let old_hour_start = residual_hour_start - 48 * hour_ms;
        let empty_hour_start = residual_hour_start - 12 * hour_ms;

        let finding_stid = deterministic_source_type_id("detection_finding");
        let noise_stid = deterministic_source_type_id("sysmon");

        let make_finding = |ts: i64, idx: u64| nano_spool::types::OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 2004, finding_stid, idx),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 2004,
            ocsf_version: nano_spool::types::OcsfVersion::V1_9,
            source_type_id: finding_stid,
            source_type: "detection_finding".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "Medium",
                "severity_id": 3,
                "risk_score": 25,
                "finding_info": {
                    "uid": format!("f-{idx}"),
                    "title": format!("Rule {idx}"),
                    "types": ["alert"],
                    "analytic": { "uid": format!("r-{idx}"), "name": format!("Rule {idx}") }
                },
                "resources": [{ "uid": "alice@corp.local", "name": "alice@corp.local", "type": "user" }],
                "metadata": { "uid": format!("f-{idx}") },
                "unmapped": { "rule_mode": "alerting" }
            }),
            wire_bytes: 220,
            matched_rule_ids: Vec::new(),
        };

        let old_findings: Vec<_> = (0..20u64)
            .map(|i| make_finding(old_hour_start + (i as i64) * 1_000, 1 + i))
            .collect();
        let residual_findings: Vec<_> = (0..50u64)
            .map(|i| make_finding(residual_hour_start + (i as i64) * 1_000, 100 + i))
            .collect();
        let non_finding_noise = vec![nano_spool::types::OcsfRecord {
            id: nano_spool::types::mint_uuidv8(residual_hour_start + 500, 1007, noise_stid, 999),
            event_time_ms: residual_hour_start + 500,
            ingest_time_ms: residual_hour_start + 500,
            class_uid: 1007,
            ocsf_version: nano_spool::types::OcsfVersion::V1_9,
            source_type_id: noise_stid,
            source_type: "sysmon".to_string(),
            payload: json!({ "class_uid": 1007, "process": { "name": "ls" } }),
            wire_bytes: 64,
            matched_rule_ids: Vec::new(),
        }];

        let coord = nano_spool::storage::ManifestCoordinator::open(&dir).unwrap();
        for (seg_id, recs) in [
            ("seg_old_2004", old_findings),
            ("seg_residual_2004", residual_findings),
            ("seg_noise_1007", non_finding_noise),
        ] {
            let rel = format!("{seg_id}.seg");
            let (meta, _) = nano_spool::storage::write_segment_atomic_with_sidecar(
                &dir.join(&rel),
                recs,
                nano_spool::storage::WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(
                    nano_spool::storage::ManifestSegmentEntry::from_meta(&meta, rel, "l0"),
                    None,
                )
                .unwrap();
        }

        let backend = NanoOcsfBackend::open(&dir).unwrap();
        let snap = backend.risk_audit_snapshot();
        let rbac = RbacScope::unrestricted();
        let all_hot = snap.open_segments().unwrap();

        // Residual 1-hour scan with `RISK_SCAN_CAP` (500_000 > GEAR1_MAX_TIME_TOPK_HEAD) must
        // prune to the overlapping residual segment, clamp Head to 50, and stay in Gear-1 Rust!
        let residual = backend
            .scan_finding_rows_range(
                &all_hot,
                &[],
                &rbac,
                residual_hour_start,
                Some(residual_hour_start + hour_ms),
                RISK_SCAN_CAP,
            )
            .unwrap();
        assert_eq!(residual.rows.len(), 50);
        assert!(!residual.truncated);
        assert_eq!(
            residual.executed_gear.as_deref(),
            Some(nano_spool::query::EXECUTED_GEAR_GEAR1_RUST),
            "residual-hour scan with <65,536 candidate rows must execute in Gear-1 with zero DuckDB escalation"
        );

        // Non-overlapping 1-hour slice must short-circuit with zero query execution.
        let empty = backend
            .scan_finding_rows_range(
                &all_hot,
                &[],
                &rbac,
                empty_hour_start,
                Some(empty_hour_start + hour_ms),
                RISK_SCAN_CAP,
            )
            .unwrap();
        assert!(empty.rows.is_empty());
        assert!(!empty.truncated);
        assert!(
            empty.executed_gear.is_none(),
            "non-overlapping residual-hour slice must short-circuit without executing a query"
        );

        // Capped scan over `[residual_hour_start, ∞)` with `RISK_SCAN_CAP` also clamps Head and
        // stays in Gear-1 Rust, and short-circuits when cutoff is past all segments.
        let capped = backend
            .scan_finding_rows_capped(&all_hot, &snap, &rbac, residual_hour_start, RISK_SCAN_CAP)
            .unwrap();
        assert_eq!(capped.rows.len(), 50);
        assert!(!capped.truncated);
        assert_eq!(
            capped.executed_gear.as_deref(),
            Some(nano_spool::query::EXECUTED_GEAR_GEAR1_RUST)
        );

        let capped_empty = backend
            .scan_finding_rows_capped(
                &all_hot,
                &snap,
                &rbac,
                residual_hour_start + 2 * hour_ms,
                RISK_SCAN_CAP,
            )
            .unwrap();
        assert!(capped_empty.rows.is_empty());
        assert!(capped_empty.executed_gear.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finding_2004_populates_evidences_uid_from_id_or_metadata_uid_and_validates_ocsf() {
        let huge_blob = "x".repeat(4096);
        let matched = vec![
            json!({
                "id": "019a0000-0000-8000-8000-000000000111",
                "source_type": "windows_sysmon",
                "device.hostname": "WIN-SRV-01",
                "unmapped.extra": huge_blob,
            }),
            json!({
                "id": "",
                "metadata": { "uid": "meta-uid-nested-222" },
                "source_type": "okta",
            }),
            json!({
                "metadata.uid": "meta-uid-flat-333",
                "source_type": "aws_cloudtrail",
            }),
            json!({
                "source_type": "zeek_dns",
                "query.hostname": "no-id.example",
            }),
        ];

        let finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "019a0000-0000-7000-8000-000000000999",
            rule_id: "019a0000-0000-7000-8000-000000000888",
            rule_name: "Evidence UID Contract Test",
            severity: "high",
            risk_score: 75,
            risk_entity: "WIN-SRV-01",
            risk_entity_type: "hostname",
            risk_entity_field: Some("device.hostname"),
            detection_path: "nanostore_scheduled",
            signal_type: "alert",
            rule_mode: "alerting",
            is_late_arrival_backcheck: false,
            dedup_hash: "dedup-ev-uid",
            match_count: 4,
            event_time_ms: 1_765_000_000_000,
            matched_rows: &matched,
            origin_source_types: &["windows_sysmon".to_string(), "okta".to_string()],
            mitre_tactics: &["TA0002".to_string()],
            mitre_techniques: &["T1059".to_string()],
            tenant_id: None,
        });

        let evidences = finding["evidences"]
            .as_array()
            .expect("evidences array expected");
        assert_eq!(evidences.len(), 4);
        assert_eq!(evidences[0]["uid"], "019a0000-0000-8000-8000-000000000111");
        assert_eq!(evidences[0]["data"]["source_type"], "windows_sysmon");
        assert!(
            nanosiem_rules::detection::match_payload::json_len(&evidences[0])
                <= MAX_FINDING_EVIDENCE_ITEM_BYTES,
            "evidence item with uid must remain within 2 KiB cap"
        );
        assert_eq!(evidences[1]["uid"], "meta-uid-nested-222");
        assert_eq!(evidences[2]["uid"], "meta-uid-flat-333");
        assert!(
            evidences[3].get("uid").is_none(),
            "evidence without id/metadata.uid must omit uid: {:?}",
            evidences[3]
        );

        let mut ocsf_only = finding.clone();
        ocsf_only.as_object_mut().unwrap().remove("source_type");
        let res = nanosiem_core::schema::ocsf_validation::validate_ocsf_event(&ocsf_only);
        assert!(
            res.valid,
            "OCSF 1.10.0 contract validation failed with evidences[].uid: {:#?}",
            res.errors
        );
    }

    #[test]
    fn deviation_subject_kind_resolves_risk_entity_type_without_string_guessing() {
        // 1. Dotless hostname `ws-01` with explicit `deviation.subject_kind = "host"` MUST
        //    resolve to canonical `"hostname"` (never guessed as `"user"`!).
        let host_row_flat = json!({
            "class_uid": 2099,
            "deviation.subject": "ws-01",
            "deviation.subject_kind": "host",
            "deviation.relation": "custom.endpoint_anomaly",
            "deviation.origin_source_type": "windows_sysmon",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows(
                "ws-01",
                Some("deviation.subject"),
                std::slice::from_ref(&host_row_flat),
            ),
            "hostname"
        );
        let (entity, etype, field) = extract_risk_entity_from_alert(
            Some("deviation.subject"),
            "deviation.subject=ws-01",
            std::slice::from_ref(&host_row_flat),
        );
        assert_eq!(entity, "ws-01");
        assert_eq!(etype, "hostname");
        assert_eq!(field.as_deref(), Some("deviation.subject"));

        // Nested JSON `deviation: { subject_kind: "host" }` and top-level `subject_kind` / `entity_kind`.
        let host_row_nested = json!({
            "class_uid": 2099,
            "deviation": { "subject": "ws-01", "subject_kind": "host" },
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("ws-01", None, &[host_row_nested]),
            "hostname"
        );
        let top_subject_kind = json!({
            "class_uid": 2099,
            "deviation.subject": "ws-02",
            "subject_kind": "host",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("ws-02", Some("deviation.subject"), &[top_subject_kind]),
            "hostname"
        );
        let top_entity_kind = json!({
            "class_uid": 2099,
            "deviation.subject": "ws-03",
            "entity_kind": "device",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("ws-03", Some("deviation.subject"), &[top_entity_kind]),
            "hostname"
        );

        // 2. Real WS-B `class_uid = 2099` row without explicit `subject_kind` derives `host`
        //    from `deviation.relation` (`process.*` / `file.*` / `registry.*` / `network.*`).
        let wsb_host_row = json!({
            "class_uid": 2099,
            "deviation.relation": "process.host_rare_parent_child",
            "deviation.subject": "ws-01",
            "deviation.object": "winword.exe->powershell.exe",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("ws-01", Some("deviation.subject"), &[wsb_host_row]),
            "hostname"
        );

        // 3. Explicit `user` (including dotted `jane.doe`!), `ip`, `domain`, `service`/`role`/
        //    `account`/`principal`, and `cloud_account`.
        let user_row = json!({
            "class_uid": 2099,
            "deviation.subject": "jdoe",
            "deviation.subject_kind": "user",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("jdoe", Some("deviation.subject"), &[user_row]),
            "user"
        );
        let dotted_user_row = json!({
            "class_uid": 2099,
            "deviation.subject": "jane.doe",
            "deviation.subject_kind": "user",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("jane.doe", Some("deviation.subject"), &[dotted_user_row]),
            "user"
        );
        let ip_row = json!({
            "class_uid": 2099,
            "deviation.subject": "10.1.2.3",
            "deviation.subject_kind": "ip",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("10.1.2.3", Some("deviation.subject"), &[ip_row]),
            "ip"
        );
        let domain_row = json!({
            "class_uid": 2099,
            "deviation.subject": "evil.example",
            "deviation.subject_kind": "domain",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("evil.example", Some("deviation.subject"), &[domain_row]),
            "domain"
        );
        for kind in ["service", "role", "account", "principal", "service_account"] {
            let row = json!({
                "class_uid": 2099,
                "deviation.subject": "svc-deploy",
                "deviation.subject_kind": kind,
            });
            assert_eq!(
                infer_risk_entity_type_for_rows("svc-deploy", Some("deviation.subject"), &[row]),
                "user",
                "kind={kind}"
            );
        }
        let cloud_acct_row = json!({
            "class_uid": 2099,
            "deviation.subject": "123456789012",
            "deviation.subject_kind": "cloud_account",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows(
                "123456789012",
                Some("deviation.subject"),
                &[cloud_acct_row],
            ),
            CLOUD_ACCOUNT_ENTITY_TYPE
        );

        // 4. Non-subject field (`src_endpoint.ip`) on a host deviation row keeps its own type!
        let multi_field_row = json!({
            "class_uid": 2099,
            "deviation.subject": "ws-01",
            "deviation.subject_kind": "host",
            "src_endpoint.ip": "10.1.2.3",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows(
                "10.1.2.3",
                Some("src_endpoint.ip"),
                std::slice::from_ref(&multi_field_row),
            ),
            "ip"
        );
        assert_eq!(
            infer_risk_entity_type_for_rows(
                "10.1.2.3",
                None,
                std::slice::from_ref(&multi_field_row),
            ),
            "ip"
        );

        // 5. `build_ocsf_detection_finding_2004` populates `resources[0].type = "hostname"` and
        //    `resources[0].hostname = "ws-01"` when `risk_entity_type` is empty on a host deviation.
        let finding = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "019a0000-0000-7000-8000-000000001111",
            rule_id: "019a0000-0000-7000-8000-000000002222",
            rule_name: "Host Deviation Rule",
            severity: "medium",
            risk_score: 0,
            risk_entity: "ws-01",
            risk_entity_type: "",
            risk_entity_field: Some("deviation.subject"),
            detection_path: "nanostore_live",
            signal_type: "detection_match",
            rule_mode: "live",
            is_late_arrival_backcheck: false,
            dedup_hash: "dedup-dev-host",
            match_count: 1,
            event_time_ms: 1_765_000_000_000,
            matched_rows: std::slice::from_ref(&host_row_flat),
            origin_source_types: &["windows_sysmon".to_string()],
            mitre_tactics: &[],
            mitre_techniques: &[],
            tenant_id: None,
        });
        assert_eq!(finding["resources"][0]["type"], "hostname");
        assert_eq!(finding["resources"][0]["hostname"], "ws-01");
        assert_eq!(finding["observables"][0]["type_id"], 1);

        // 6. Unrelated non-deviation OCSF class with stray top-level `subject_kind` is ignored.
        let non_dev_row = json!({
            "class_uid": 3002,
            "subject_kind": "host",
        });
        assert_eq!(
            infer_risk_entity_type_for_rows("jdoe", None, &[non_dev_row]),
            "user"
        );
    }

    #[tokio::test]
    async fn nan_6256_risk_isolates_external_2004_sources_and_drops_zero_score_ghosts() {
        use nano_spool::types::{mint_uuidv8, OcsfVersion};

        let dir = TempDirGuard::new("nan_6256_risk_iso");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(&dir.0).unwrap();

        let sig_stid = deterministic_source_type_id("signals");
        let gcp_stid = deterministic_source_type_id("gcp_logging");
        let gd_stid = deterministic_source_type_id("aws_guardduty");

        // 1. Real internal `signals` finding with positive risk_score = 75 (3 hours ago, outside
        //    the current residual hour so it exercises BOTH the aggregate fold AND raw scan).
        let real_ts = now_ms - 3 * 3_600_000;
        let real_finding = OcsfRecord {
            id: mint_uuidv8(real_ts, 2004, sig_stid, 1),
            event_time_ms: real_ts,
            ingest_time_ms: real_ts + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "high",
                "severity_id": 4,
                "risk_score": 75,
                "source_type": "signals",
                "metadata": { "log_source": "signals", "uid": "f-real-1" },
                "finding_info": {
                    "uid": "f-real-1",
                    "title": "Real Brute Force Rule",
                    "types": ["alert"],
                    "data_sources": ["okta"],
                    "analytic": { "uid": "rule-real-1", "name": "Real Brute Force Rule", "state": "Active", "state_id": 1 }
                },
                "resources": [{ "uid": "alice@corp.local", "name": "alice@corp.local", "type": "email" }]
            }),
            wire_bytes: 280,
            matched_rule_ids: Vec::new(),
        };

        // 2. Newer internal `signals` ghost finding on the SAME entity with `risk_score = 0`
        //    (must NOT inflate findings_24h/7d or overwrite last_rule_name/last_severity!).
        let zero_same_ts = now_ms - 2 * 3_600_000;
        let zero_same_entity = OcsfRecord {
            id: mint_uuidv8(zero_same_ts, 2004, sig_stid, 2),
            event_time_ms: zero_same_ts,
            ingest_time_ms: zero_same_ts + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "informational",
                "severity_id": 1,
                "risk_score": 0,
                "source_type": "signals",
                "metadata": { "log_source": "signals", "uid": "f-zero-same" },
                "finding_info": {
                    "uid": "f-zero-same",
                    "title": "Zero Score Ghost Rule",
                    "types": ["alert"],
                    "data_sources": ["okta"],
                    "analytic": { "uid": "rule-zero-ghost", "name": "Zero Score Ghost Rule", "state": "Active", "state_id": 1 }
                },
                "resources": [{ "uid": "alice@corp.local", "name": "alice@corp.local", "type": "email" }]
            }),
            wire_bytes: 260,
            matched_rule_ids: Vec::new(),
        };

        // 3. Internal `signals` zero-score finding on a DIFFERENT entity inside the residual hour.
        let zero_other_ts = now_ms - 15 * 60_000;
        let zero_other_entity = OcsfRecord {
            id: mint_uuidv8(zero_other_ts, 2004, sig_stid, 3),
            event_time_ms: zero_other_ts,
            ingest_time_ms: zero_other_ts + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "low",
                "severity_id": 2,
                "risk_score": 0,
                "source_type": "signals",
                "metadata": { "log_source": "signals", "uid": "f-zero-other" },
                "finding_info": {
                    "uid": "f-zero-other",
                    "title": "Zero Only Entity Rule",
                    "types": ["alert"],
                    "data_sources": ["okta"],
                    "analytic": { "uid": "rule-zero-only", "name": "Zero Only Entity Rule", "state": "Active", "state_id": 1 }
                },
                "resources": [{ "uid": "ghost@corp.local", "name": "ghost@corp.local", "type": "email" }]
            }),
            wire_bytes: 260,
            matched_rule_ids: Vec::new(),
        };

        // 4. External/Etch `gcp_logging` misclassified 2004 row with `risk_score = 0` (standalone seg).
        let gcp_ts = now_ms - 2 * 3_600_000;
        let gcp_2004 = OcsfRecord {
            id: mint_uuidv8(gcp_ts, 2004, gcp_stid, 4),
            event_time_ms: gcp_ts,
            ingest_time_ms: gcp_ts + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: gcp_stid,
            source_type: "gcp_logging".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "high",
                "severity_id": 4,
                "risk_score": 0,
                "source_type": "gcp_logging",
                "metadata": { "log_source": "gcp_logging", "uid": "gcp-err-1" },
                "finding_info": {
                    "uid": "gcp-err-1",
                    "title": "Phase 1e Continuous Behavior Ledger cycle failed",
                    "analytic": { "uid": "gcp-nano-spool", "name": "gcp_logging" }
                },
                "resources": [{ "uid": "nano-spool-0", "name": "nano-spool-0", "type": "hostname" }]
            }),
            wire_bytes: 260,
            matched_rule_ids: Vec::new(),
        };

        // 5. External vendor `aws_guardduty` 2004 row with `risk_score = 90` — one in a standalone
        //    segment AND one co-located in the same mixed segment as `signals` (to test BOTH
        //    segment-level pruning AND row-level isolation!).
        let gd_ts = now_ms - 30 * 60_000;
        let gd_standalone = OcsfRecord {
            id: mint_uuidv8(gd_ts, 2004, gd_stid, 5),
            event_time_ms: gd_ts,
            ingest_time_ms: gd_ts + 5,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: gd_stid,
            source_type: "aws_guardduty".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "critical",
                "severity_id": 5,
                "risk_score": 90,
                "source_type": "aws_guardduty",
                "metadata": { "log_source": "aws_guardduty", "uid": "gd-1" },
                "finding_info": {
                    "uid": "gd-1",
                    "title": "UnauthorizedAccess:EC2/SSHBruteForce",
                    "analytic": { "uid": "gd-rule-1", "name": "GuardDuty" }
                },
                "resources": [{ "uid": "ec2-prod-01.aws", "name": "ec2-prod-01.aws", "type": "hostname" }]
            }),
            wire_bytes: 280,
            matched_rule_ids: Vec::new(),
        };
        let gd_mixed = OcsfRecord {
            id: mint_uuidv8(real_ts + 60_000, 2004, gd_stid, 6),
            event_time_ms: real_ts + 60_000,
            ingest_time_ms: real_ts + 60_005,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: gd_stid,
            source_type: "aws_guardduty".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "critical",
                "severity_id": 5,
                "risk_score": 90,
                "source_type": "aws_guardduty",
                "metadata": { "log_source": "aws_guardduty", "uid": "gd-mixed-1" },
                "finding_info": {
                    "uid": "gd-mixed-1",
                    "title": "GuardDuty Mixed Segment Alert",
                    "analytic": { "uid": "gd-rule-2", "name": "GuardDuty" }
                },
                "resources": [{ "uid": "alice@corp.local", "name": "alice@corp.local", "type": "email" }]
            }),
            wire_bytes: 280,
            matched_rule_ids: Vec::new(),
        };

        commit_seg(
            &dir.0,
            &coord,
            "seg_mixed_signals",
            "tenant_iso",
            vec![real_finding, zero_same_entity, zero_other_entity, gd_mixed],
        );
        commit_seg(&dir.0, &coord, "seg_gcp_external", "tenant_iso", vec![gcp_2004]);
        commit_seg(&dir.0, &coord, "seg_gd_external", "tenant_iso", vec![gd_standalone]);

        let backend = Arc::new(NanoOcsfBackend::open(&dir.0).unwrap());
        let decay = RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();
        let tenant = Some("tenant_iso");

        // Direct unit check on `audit_row_contribution`: rejects zero-score and external source_type.
        let mut ext_row = BTreeMap::new();
        ext_row.insert("event_time_ms".into(), json!(real_ts));
        ext_row.insert("source_type".into(), json!("aws_guardduty"));
        ext_row.insert("risk_score".into(), json!(90));
        ext_row.insert("resources.uid".into(), json!("ec2-prod-01.aws"));
        assert!(
            audit_row_contribution(&ext_row, (now - Duration::days(7)).timestamp_micros())
                .is_none(),
            "external source_type 2004 row must be rejected"
        );
        let mut zero_row = BTreeMap::new();
        zero_row.insert("event_time_ms".into(), json!(real_ts));
        zero_row.insert("source_type".into(), json!("signals"));
        zero_row.insert("risk_score".into(), json!(0));
        zero_row.insert("resources.uid".into(), json!("alice@corp.local"));
        assert!(
            audit_row_contribution(&zero_row, (now - Duration::days(7)).timestamp_micros())
                .is_none(),
            "zero-score internal 2004 row must be rejected"
        );

        // Segment pruning drops standalone external 2004 segments before folding/scanning.
        let snap = backend.risk_audit_snapshot();
        let rbac = backend.scope_set_to_rbac_for_snapshot_and_tenant(&scope, &snap, tenant);
        let (hot_agg, _) =
            backend.risk_2004_segments_for_aggregate(&snap, &rbac, (now - Duration::days(7)).timestamp_millis());
        let hot_ids: Vec<&str> = hot_agg.iter().map(|s| s.meta().segment_id.as_str()).collect();
        assert_eq!(
            hot_ids,
            vec!["seg_mixed_signals"],
            "pure external 2004 segments (gcp_logging, aws_guardduty) must be pruned"
        );

        // 1. Entity risk rollups (aggregate path AND raw scan path must match identically).
        let agg_rollups = backend
            .risk_rollups_via_aggregate(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap()
            .expect("aggregate applies to unrestricted scope")
            .data;
        let raw_rollups = backend
            .risk_rollups_with_scan_cap_sync_at(
                &decay,
                &cleared,
                &weights,
                &scope,
                tenant,
                now,
                RISK_SCAN_CAP,
            )
            .unwrap()
            .data;
        assert_rollups_equal(&sorted_rollups(raw_rollups), &sorted_rollups(agg_rollups.clone()));

        assert_eq!(
            agg_rollups.len(),
            1,
            "only alice@corp.local from real positive internal signal may appear: {agg_rollups:?}"
        );
        let alice = &agg_rollups[0];
        assert_eq!(alice.entity, "alice@corp.local");
        assert_eq!(alice.score_24h, 75, "aws_guardduty risk_score=90 must not inject into alice");
        assert_eq!(alice.score_7d, 75);
        assert_eq!(alice.findings_24h, 1, "zero-score ghost and external row must not inflate findings_24h");
        assert_eq!(alice.findings_7d, 1, "zero-score ghost and external row must not inflate findings_7d");
        assert_eq!(
            alice.last_rule_name.as_deref(),
            Some("Real Brute Force Rule"),
            "newer zero-score ghost must not overwrite last_rule_name"
        );
        assert_eq!(
            alice.last_severity.as_deref(),
            Some("high"),
            "newer zero-score ghost must not overwrite last_severity"
        );

        // 2. Overview & Notable count match rollups cleanly.
        let overview = backend
            .risk_overview_sync_at(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap();
        assert_eq!(overview.overview_24h.total_entities, 1);
        assert_eq!(overview.overview_7d.total_entities, 1);
        assert_eq!(overview.overview_7d.total_signals, 1);

        let notable = backend
            .risk_notable_count_sync_at(
                &RiskNotableConfig {
                    enabled: true,
                    threshold_24h: 70,
                    threshold_7d: 70,
                    cooldown_minutes: 60,
                    entity_type_overrides: HashMap::new(),
                },
                &decay,
                &cleared,
                &weights,
                &scope,
                tenant,
                now,
            )
            .unwrap();
        assert_eq!(notable, 1, "only alice (75) counts as notable; ec2-prod-01.aws (90) excluded");

        // 3. Risk timeline buckets exclude external and zero-score rows.
        let (timeline, _) = backend
            .risk_timeline_buckets_sync_at(
                &[
                    "alice@corp.local".to_string(),
                    "ghost@corp.local".to_string(),
                    "nano-spool-0".to_string(),
                    "ec2-prod-01.aws".to_string(),
                ],
                now,
                24,
                100,
                &cleared,
                &scope,
                tenant,
            )
            .unwrap();
        assert_eq!(timeline.len(), 1, "only alice's real positive finding may appear: {timeline:?}");
        assert_eq!(timeline[0].entity, "alice@corp.local");
        assert_eq!(timeline[0].fires, 1);
        assert_eq!(timeline[0].score_sum, 75);

        // 4. Entity activity excludes external and zero-score rows.
        let activity = backend
            .risk_entity_activity_sync_at(
                &[
                    ("alice@corp.local".to_string(), "email".to_string()),
                    ("ghost@corp.local".to_string(), "email".to_string()),
                    ("nano-spool-0".to_string(), "hostname".to_string()),
                    ("ec2-prod-01.aws".to_string(), "hostname".to_string()),
                ],
                &scope,
                tenant,
                now,
            )
            .unwrap();
        let alice_act: i64 = activity
            .get("alice@corp.local|email")
            .map(|v| v.iter().map(|d| d.count).sum())
            .unwrap_or(0);
        assert_eq!(alice_act, 1, "only alice's 1 real positive finding may be counted");
        assert!(!activity.contains_key("ghost@corp.local|email"));
        assert!(!activity.contains_key("nano-spool-0|hostname"));
        assert!(!activity.contains_key("ec2-prod-01.aws|hostname"));

        // 5. `dataset=risk` (aggregate path) stays 100% consistent with Risk Index rollups.
        let (ds_rows, _) = backend
            .risk_dataset_rows_via_aggregate(&snap, &rbac, None, now_ms)
            .unwrap()
            .expect("dataset=risk aggregate applies");
        assert_eq!(ds_rows.len(), 1, "dataset=risk must contain only alice: {ds_rows:?}");
        assert_eq!(ds_rows[0]["entity"], json!("alice@corp.local"));
        assert_eq!(ds_rows[0]["score_24h"], json!(75));
        assert_eq!(ds_rows[0]["findings_7d"], json!(1));
        assert_eq!(ds_rows[0]["last_rule_name"], json!("Real Brute Force Rule"));
    }

    #[test]
    fn nan_6256_quarantine_st_id_zero_external_2004_excluded_by_aggregate_and_raw_scan() {
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{OcsfRecord, OcsfVersion};
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!(
            "nano_risk_nan6256_quarantine_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let signals_stid = deterministic_source_type_id("signals");

        // Mixed `2004` segment holding:
        //  (a) a quarantine (`source_type_id == 0`) external `aws_guardduty` row with NO payload
        //      `source_type` and NO `metadata.log_source` (only the envelope `COL_SOURCE_TYPE`)
        //  (b) a real internal `signals` finding for `alice@corp.local` (score 70)
        // Place both rows 3 hours before `now` (outside the residual hour) so
        // `risk_rollups_via_aggregate` MUST run `fold_finding_segment_streaming` (exercising
        // `COL_SOURCE_TYPE` on quarantine `st_id == 0`) while `risk_rollups_with_scan_cap_sync_at`
        // exercises the raw scan path.
        let past_ms = now_ms - 3 * 3_600_000;
        let guardduty_quarantine = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(past_ms - 30_000, 2004, 0, 1),
            event_time_ms: past_ms - 30_000,
            ingest_time_ms: past_ms - 29_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 0,
            source_type: "aws_guardduty".to_string(),
            payload: json!({
                "class_uid": 2004,
                "category_uid": 2,
                "activity_id": 1,
                "type_uid": 200401,
                "severity": "critical",
                "severity_id": 5,
                "risk_score": 95,
                "finding_info": {
                    "uid": "gd-quarantine-1",
                    "title": "GuardDuty Quarantine Finding"
                },
                "resources": [
                    { "uid": "quarantine-ec2.aws", "type": "hostname" }
                ]
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let real_signal = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
            finding_uid: "019a0000-0000-7000-8000-000000009001",
            rule_id: "rule-q-real",
            rule_name: "Real Internal Finding",
            rule_mode: "alerting",
            severity: "high",
            risk_score: 70,
            signal_type: "alert",
            detection_path: "scheduled",
            risk_entity: "alice@corp.local",
            risk_entity_type: "email",
            risk_entity_field: Some("user.email_addr"),
            origin_source_types: &["okta".to_string()],
            mitre_tactics: &["TA0001".to_string()],
            mitre_techniques: &[],
            dedup_hash: "q-real-1",
            is_late_arrival_backcheck: false,
            tenant_id: Some("tenant_q"),
            matched_rows: &[],
            match_count: 1,
            event_time_ms: past_ms,
        });
        let real_rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(past_ms, 2004, signals_stid, 2),
            event_time_ms: past_ms,
            ingest_time_ms: past_ms + 1_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: signals_stid,
            source_type: "signals".to_string(),
            payload: real_signal,
            wire_bytes: 280,
            matched_rule_ids: Vec::new(),
        };
        let mut recs = vec![guardduty_quarantine, real_rec];
        recs.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));
        let fname = "seg_mixed_quarantine_2004.seg";
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join(fname),
            recs,
            WriterConfig {
                segment_id: "seg_mixed_quarantine_2004".into(),
                tenant_id: "tenant_q".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, fname.to_string(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let decay = RiskDecayConfig::default();
        let cleared = HashMap::new();
        let weights = EntityScoreWeights::default();
        let scope = ScopeSet::unrestricted();
        let tenant = Some("tenant_q");

        let agg_rollups = backend
            .risk_rollups_via_aggregate(&decay, &cleared, &weights, &scope, tenant, now)
            .unwrap()
            .expect("aggregate path applies")
            .data;
        let raw_rollups = backend
            .risk_rollups_with_scan_cap_sync_at(
                &decay,
                &cleared,
                &weights,
                &scope,
                tenant,
                now,
                configured_risk_scan_cap(),
            )
            .unwrap()
            .data;

        assert_eq!(
            agg_rollups.len(),
            1,
            "aggregate fold must drop quarantine st_id=0 external aws_guardduty 2004 row: {agg_rollups:?}"
        );
        assert_eq!(agg_rollups[0].entity, "alice@corp.local");
        assert_eq!(agg_rollups[0].score_24h, 70);
        assert_eq!(
            raw_rollups.len(),
            1,
            "raw scan must drop quarantine st_id=0 external aws_guardduty 2004 row: {raw_rollups:?}"
        );
        assert_eq!(raw_rollups[0].entity, "alice@corp.local");
        assert_eq!(raw_rollups[0].score_24h, 70);
    }

    #[tokio::test]
    async fn nan_6256_risk_entity_signals_excludes_external_2004_zero_score_live_cleared_and_denied_origin() {
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{OcsfRecord, OcsfVersion};
        use uuid::Uuid;

        let dir = std::env::temp_dir().join(format!(
            "nano_risk_nan6256_entity_signals_{}",
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();

        let signals_stid = deterministic_source_type_id("signals");
        let gd_stid = deterministic_source_type_id("aws_guardduty");
        let gcp_stid = deterministic_source_type_id("gcp_logging");

        let make_signal_rec = |seq: u64,
                               ts_ms: i64,
                               rule_id: &str,
                               rule_name: &str,
                               rule_mode: &str,
                               risk_score: i32,
                               origin: &str| {
            let finding_uid = format!("019a0000-0000-7000-8000-{seq:012}");
            let signal_type = if rule_mode == "live" {
                "detection_match"
            } else {
                "alert"
            };
            let payload = build_ocsf_detection_finding_2004(&DetectionFinding2004Input {
                finding_uid: &finding_uid,
                event_time_ms: ts_ms,
                rule_id,
                rule_name,
                rule_mode,
                severity: "high",
                risk_score,
                signal_type,
                detection_path: "scheduled",
                risk_entity: "alice@corp.local",
                risk_entity_type: "email",
                risk_entity_field: Some("user.email_addr"),
                origin_source_types: &[origin.to_string()],
                mitre_tactics: &["TA0001".to_string()],
                mitre_techniques: &[],
                dedup_hash: rule_id,
                is_late_arrival_backcheck: false,
                tenant_id: Some("tenant_sig"),
                matched_rows: &[],
                match_count: 1,
            });
            OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts_ms, 2004, signals_stid, seq),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms + 500,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: signals_stid,
                source_type: "signals".to_string(),
                payload,
                wire_bytes: 300,
                matched_rule_ids: Vec::new(),
            }
        };

        // Internal signals segment:
        //  1) Real positive finding (okta, alerting, score=75, t - 2m) -> MUST be returned
        //  2) Zero-score ghost finding (okta, alerting, score=0, t - 1m) -> MUST be excluded
        //  3) RuleMode::Live bake-in finding (okta, live, score=80, t - 90s) -> MUST be excluded
        //  4) Cleared older finding (okta, alerting, score=60, t - 2h) -> excluded when cleared at t - 1h
        //  5) Restricted-origin finding (hr_payroll, alerting, score=90, t - 3m) -> excluded when hr_payroll denied
        let mut sig_recs = vec![
            make_signal_rec(1, now_ms - 120_000, "r-real", "Real Okta Alert", "alerting", 75, "okta"),
            make_signal_rec(2, now_ms - 60_000, "r-zero", "Zero Ghost", "alerting", 0, "okta"),
            make_signal_rec(3, now_ms - 90_000, "r-live", "Live Bake-in Rule", "live", 80, "okta"),
            make_signal_rec(4, now_ms - 7_200_000, "r-old", "Pre-Clear Alert", "alerting", 60, "okta"),
            make_signal_rec(5, now_ms - 180_000, "r-hr", "HR Secret Alert", "alerting", 90, "hr_payroll"),
        ];
        sig_recs.sort_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));

        // External `aws_guardduty` and `gcp_logging` `2004` segments targeting the SAME entity!
        let gd_rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(now_ms - 30_000, 2004, gd_stid, 10),
            event_time_ms: now_ms - 30_000,
            ingest_time_ms: now_ms - 29_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: gd_stid,
            source_type: "aws_guardduty".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "critical",
                "risk_score": 95,
                "finding_info": { "uid": "gd-alice", "title": "External GuardDuty Alert" },
                "resources": [ { "uid": "alice@corp.local", "type": "email" } ]
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let gcp_rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(now_ms - 20_000, 2004, gcp_stid, 11),
            event_time_ms: now_ms - 20_000,
            ingest_time_ms: now_ms - 19_000,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: gcp_stid,
            source_type: "gcp_logging".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity": "error",
                "risk_score": 0,
                "finding_info": { "uid": "gcp-alice", "title": "External GCP Container Error" },
                "resources": [ { "uid": "alice@corp.local", "type": "email" } ]
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };

        for (seg_id, recs) in [
            ("seg_sig_entity", sig_recs),
            ("seg_gd_entity", vec![gd_rec]),
            ("seg_gcp_entity", vec![gcp_rec]),
        ] {
            let fname = format!("{seg_id}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                &dir.join(&fname),
                recs,
                WriterConfig {
                    segment_id: seg_id.into(),
                    tenant_id: "tenant_sig".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
                .unwrap();
        }

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let mut cleared = HashMap::new();
        // Mixed-case clear key at now - 1h must drop r-old (now - 2h) case-insensitively.
        cleared.insert("ALICE@CORP.LOCAL".to_string(), now - Duration::hours(1));

        // 1) Unrestricted scope: returns ONLY r-real (75) and r-hr (90), newest first.
        let unrestricted = backend
            .risk_entity_signals_for_tenant(
                &["alice@corp.local".to_string()],
                7,
                50,
                &cleared,
                &ScopeSet::unrestricted(),
                Some("tenant_sig"),
            )
            .await
            .unwrap();
        let rule_ids_open: Vec<&str> = unrestricted.iter().map(|s| s.rule_id.as_str()).collect();
        assert_eq!(
            rule_ids_open,
            vec!["r-real", "r-hr"],
            "external 2004, score<=0, RuleMode::Live, and cleared rows must be excluded: {unrestricted:?}"
        );
        assert_eq!(unrestricted[0].risk_score, 75);
        assert_eq!(unrestricted[1].risk_score, 90);

        // 2) Restricted scope denying `hr_payroll`: drops r-hr too, returning ONLY r-real.
        let denied_hr = ScopeSet::from_denied(BTreeSet::from(["hr_payroll".to_string()]));
        let restricted = backend
            .risk_entity_signals_sync_at(
                &["ALICE@CORP.LOCAL".to_string()],
                7,
                50,
                &cleared,
                &denied_hr,
                Some("tenant_sig"),
                now,
            )
            .unwrap();
        let rule_ids_restricted: Vec<&str> = restricted.iter().map(|s| s.rule_id.as_str()).collect();
        assert_eq!(
            rule_ids_restricted,
            vec!["r-real"],
            "restricted scope must also filter out hr_payroll origin finding: {restricted:?}"
        );

        // 3) signals_denied scope: fail closed with empty vec.
        let denied_signals = ScopeSet::unrestricted().with_signals_denied(true);
        let empty = backend
            .risk_entity_signals_for_tenant(
                &["alice@corp.local".to_string()],
                7,
                50,
                &cleared,
                &denied_signals,
                Some("tenant_sig"),
            )
            .await
            .unwrap();
        assert!(empty.is_empty(), "signals_denied scope must return empty");
    }
}
