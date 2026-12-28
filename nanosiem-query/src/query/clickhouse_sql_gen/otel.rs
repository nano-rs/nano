// SPDX-License-Identifier: AGPL-3.0-or-later

//! OpenTelemetry dataset selection and trace-fetch SQL (NAN-1528).
//!
//! The nPL→SQL generator ([`crate::query::ClickHouseSqlGenerator`]) is built
//! around the `logs` table and its `timestamp` column. OTLP traces and metrics
//! live in sibling MergeTree tables (`otel_spans`, `otel_metrics`) created by
//! migrations 138/140, each with its OWN time column (`start_time` / `timestamp`).
//!
//! Rather than thread profile-aware timestamp expressions through the whole
//! generator (risking divergence from today's exact UDM output — see the
//! "Phase 2b" note in `clickhouse_sql_gen.rs`), this module gives the
//! search/api layer a thin, self-contained way to:
//!   1. pick the storage table + time column for a query ([`Dataset`]), and
//!   2. fetch a full trace by id ([`trace_by_id_sql`]).
//!
//! [`Dataset`] is what the search handler maps a `from=spans` / `from=metrics`
//! selector onto; `logs` (the default) keeps flowing through the existing
//! `ClickHouseSqlGenerator::with_table("logs")` path unchanged.

use super::escape_string;
use crate::query::TimeRange;
use chrono::{DateTime, Utc};

/// Validation error returned when a dataset selector is unrecognized.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DatasetError {
    #[error(
        "Unknown dataset '{0}'. Expected one of: logs, spans, metrics, risk, signals, deviations"
    )]
    UnknownDataset(String),
}

/// The query target dataset. `Logs` is the default and preserves every
/// existing code path; `Spans`/`Metrics` point the generator at the OTLP
/// native-storage tables (NAN-1528).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Dataset {
    /// UDM/OCSF normalized logs (`logs`, time column `timestamp`). Default.
    Logs,
    /// OTLP spans (`otel_spans`, time column `start_time`).
    Spans,
    /// OTLP metric data points (`otel_metrics`, time column `timestamp`).
    Metrics,
    /// Accumulated (decayed) entity risk (NAN-1798 P2): a DERIVED dataset —
    /// one row per entity, aggregated at query time from the findings stream
    /// in the logs table by the shared risk builder
    /// (`crate::risk::clickhouse_sql::risk_dataset_base_query`). The generator
    /// swaps in a `FROM (<risk aggregation>)` subquery instead of a storage
    /// table; the 24h/7d score windows are FIXED trailing windows anchored at
    /// evaluation time, so the search time picker does not reshape them.
    Risk,
    /// Detection matches (NAN-5612): a DERIVED dataset — every detection that
    /// fired in the search window, real-time `signals` rows plus scheduled
    /// findings rows in the events table, as ONE window-bound subquery built
    /// by the shared detections builder
    /// (`nanosiem_hunts::detections::detections_source_scoped`, the same source a
    /// hunt's `{signals}` pivot reads). Time column `timestamp`. The caller's
    /// source scope is applied INSIDE both legs as well as on the outer
    /// `source_type` column (see `ClickHouseSqlGenerator::signals_base_source`).
    Signals,
    /// Continuous behavioral deviations (`deviations`, time column `timestamp`):
    /// single-source deterministic baseline measurements persisted before Top-K
    /// ranking (`nano/spool`-native `.seg` dataset). Never carries ephemeral
    /// rank or composite priority score.
    Deviations,
}

impl Default for Dataset {
    fn default() -> Self {
        Dataset::Logs
    }
}

/// Resolution grain for the generic metric rollup (migration 144), NAN-1555.
/// `core_search` selects a grain by query window so wide-window aggregate metric
/// queries read the pre-aggregated `otel_metrics_1m`/`_1h` AggregatingMergeTree
/// instead of scanning raw `otel_metrics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricRollup {
    /// 1-minute buckets (`otel_metrics_1m`, time column `minute`).
    Minute,
    /// 1-hour buckets (`otel_metrics_1h`, time column `hour`).
    Hour,
}

impl MetricRollup {
    /// The rollup storage table for this grain (unqualified, like [`Dataset::table_name`]).
    pub fn table_name(self) -> &'static str {
        match self {
            MetricRollup::Minute => "otel_metrics_1m",
            MetricRollup::Hour => "otel_metrics_1h",
        }
    }

    /// The rollup's bucket/time column.
    pub fn time_column(self) -> &'static str {
        match self {
            MetricRollup::Minute => "minute",
            MetricRollup::Hour => "hour",
        }
    }
}

impl Dataset {
    /// Parse a dataset selector value. Empty / whitespace-only selects the
    /// default [`Dataset::Logs`]; any unrecognized non-empty value returns
    /// [`DatasetError::UnknownDataset`] rather than silently falling back to
    /// `Logs`.
    pub fn from_selector(s: &str) -> Result<Self, DatasetError> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(Dataset::Logs);
        }
        Self::from_selector_strict(trimmed).ok_or_else(|| {
            DatasetError::UnknownDataset(trimmed.chars().take(64).collect())
        })
    }

    /// Parse an optional dataset selector (`None` or empty → `Ok(Dataset::Logs)`,
    /// unknown non-empty name → `Err(DatasetError::UnknownDataset)`).
    pub fn parse_optional(opt: Option<&str>) -> Result<Self, DatasetError> {
        match opt {
            None => Ok(Dataset::Logs),
            Some(s) => Self::from_selector(s),
        }
    }

    /// Strict variant of [`from_selector`](Self::from_selector): `None` for
    /// empty strings or any value that isn't a recognized selector. Used by
    /// the subsearch-bracket `dataset=<name>` parser (NAN-1562) where an empty
    /// selector is also invalid.
    pub fn from_selector_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "logs" | "log" => Some(Dataset::Logs),
            "spans" | "span" | "traces" | "trace" => Some(Dataset::Spans),
            "metrics" | "metric" => Some(Dataset::Metrics),
            "risk" => Some(Dataset::Risk),
            "signals" | "signal" => Some(Dataset::Signals),
            "deviations" | "deviation" => Some(Dataset::Deviations),
            _ => None,
        }
    }

    /// The ClickHouse storage table this dataset reads from (unqualified — the
    /// generator/executor prepends the `nanosiem.` database as needed, matching
    /// the existing `"logs"` convention). `Risk` is a DERIVED dataset whose
    /// UNDERLYING storage is the findings stream in the logs table — the
    /// generator's `with_dataset(Risk)` swap never consults this literal (it
    /// builds the derived subquery from its captured tenant logs table), so
    /// this is only the physical-scan answer for introspection callers.
    pub fn table_name(self) -> &'static str {
        match self {
            Dataset::Logs | Dataset::Risk => "logs",
            Dataset::Spans => "otel_spans",
            Dataset::Metrics => "otel_metrics",
            // NAN-5612: the real-time half of the derived detections source;
            // `with_dataset(Signals)` builds the full union, never this literal.
            Dataset::Signals => "signals",
            Dataset::Deviations => "deviations",
        }
    }

    /// The primary time column for this dataset — `timestamp` for
    /// logs/metrics/signals/deviations, `start_time` for spans (OTLP span
    /// start), and the entity's `last_finding_at` for the derived risk grain
    /// (its only time-typed column; used for the default ORDER BY — the risk
    /// windows themselves are fixed trailing windows the picker does not reshape).
    pub fn time_column(self) -> &'static str {
        match self {
            Dataset::Logs | Dataset::Metrics | Dataset::Signals | Dataset::Deviations => {
                "timestamp"
            }
            Dataset::Spans => "start_time",
            Dataset::Risk => "last_finding_at",
        }
    }
}

impl std::str::FromStr for Dataset {
    type Err = DatasetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_selector_strict(s).ok_or_else(|| {
            DatasetError::UnknownDataset(s.trim().chars().take(64).collect())
        })
    }
}

/// Promoted columns on `otel_spans` (migration 138) that nPL field tokens may
/// reference DIRECTLY when the query runs against the spans dataset (NAN-1534).
/// Scoped to spans — never merged into the logs `EXPLICIT_COLUMNS` universe — so
/// a `service_name=` / `duration_ns>` filter on a spans search resolves to the
/// real column instead of UDM's `ext.<field>` spill (`otel_spans` has no `ext`
/// column, so that spill would be a hard SQL error). Names that ALSO exist on
/// `logs` (`trace_id`, `span_id`, `src_ip`, `dest_ip`, `user`, `status_code`) are
/// listed for completeness; they would resolve via the profile anyway.
pub const SPAN_COLUMNS: &[&str] = &[
    "trace_id",
    "span_id",
    "parent_span_id",
    "start_time",
    "end_time",
    "duration_ns",
    "service_name",
    "span_name",
    "span_kind",
    "status_code",
    "status_message",
    "src_ip",
    "dest_ip",
    "user",
    "host",
];

/// Promoted columns on `otel_metrics` (migration 140) referenceable directly in
/// nPL when the query runs against the metrics dataset (NAN-1534). Same rationale
/// as [`SPAN_COLUMNS`] — `otel_metrics` has no `ext` column.
pub const METRIC_COLUMNS: &[&str] = &[
    "metric_name",
    "metric_type",
    "unit",
    "timestamp",
    "value",
    "count",
    "sum",
    "bucket_counts",
    "explicit_bounds",
    "service_name",
];

/// Numeric columns on the OTLP tables — nPL comparisons against these must NOT be
/// `lower()`-wrapped and string literals coerce to numbers (mirrors
/// `NUMERIC_UDM_FIELDS` for logs). Spans: `duration_ns`. Metrics: `value`,
/// `count`, `sum`. (Time columns are handled by the dedicated time-bound path.)
pub const OTEL_NUMERIC_COLUMNS: &[&str] = &["duration_ns", "value", "count", "sum"];

/// The column universe of the derived `risk` dataset (NAN-1798 P2) — the
/// projection of the shared risk builder's entity-grain base source
/// (`risk_dataset_base_query`), one row per entity. Same rationale as
/// [`SPAN_COLUMNS`]: nPL field tokens on a risk query resolve DIRECTLY to
/// these derived columns (the subquery has no `ext` spill, so a fallthrough
/// would be a hard SQL error). `score_24h`/`score_7d` are the canonical
/// decayed sums (presented as `decayed_score_24h/7d` by the Risk page API);
/// `raw_score_*` the undecayed sums; `distinct_rules_*`/`distinct_tactics_*`
/// the rule/tactic widths behind risk-notable conditions.
pub const RISK_COLUMNS: &[&str] = &[
    "entity",
    "entity_type",
    "score_24h",
    "score_7d",
    "raw_score_24h",
    "raw_score_7d",
    "findings_24h",
    "findings_7d",
    "distinct_rules_24h",
    "distinct_rules_7d",
    "distinct_tactics_24h",
    "distinct_tactics_7d",
    "last_finding_at",
    "last_rule_name",
    "last_severity",
];

/// Numeric columns of the `risk` dataset — every score/count/width column.
/// Comparisons must not be `lower()`-wrapped and string literals coerce to
/// numbers, so `score_24h > 100` and `score_24h > "100"` both work
/// (`last_finding_at` is time-typed, not numeric).
pub const RISK_NUMERIC_COLUMNS: &[&str] = &[
    "score_24h",
    "score_7d",
    "raw_score_24h",
    "raw_score_7d",
    "findings_24h",
    "findings_7d",
    "distinct_rules_24h",
    "distinct_rules_7d",
    "distinct_tactics_24h",
    "distinct_tactics_7d",
];

/// The column universe of the derived `signals` dataset (NAN-5612): exactly
/// the ten columns of the shared detections source
/// (`nanosiem_hunts::detections::detections_source_between`), so `dataset=signals`
/// reads what a hunt's `{signals}` pivot reads. No `ext`/Map spill: an unknown
/// field fails loudly at ClickHouse.
pub const SIGNALS_COLUMNS: &[&str] = &[
    "id",
    "timestamp",
    "rule_id",
    "rule_name",
    "severity",
    "risk_score",
    "risk_entity",
    "matched_log_id",
    "source_type",
    "detection_path",
];

/// Numeric columns of the `signals` dataset (no `lower()`, string literals
/// coerce to numbers).
pub const SIGNALS_NUMERIC_COLUMNS: &[&str] = &["risk_score"];

/// Deterministic behavioral measurement columns on the `deviations` dataset
/// (`class_uid = 2099`), aligned 1:1 with [`crate::schema::deviations`] (`deviation.*`).
/// Explicitly excludes ephemeral ranking fields (`rank`, `priority_score`,
/// `deviation.rank`, `deviation.priority_score`) so detection rules over
/// `dataset=deviations` only reference reproducible facts.
pub use crate::schema::{DEVIATIONS_COLUMNS, DEVIATIONS_NUMERIC_COLUMNS};

impl Dataset {
    /// The set of promoted columns referenceable directly in nPL for this
    /// dataset (NAN-1534). Empty for [`Dataset::Logs`] — logs field resolution is
    /// owned entirely by the active [`SchemaProfile`], so the generator's dataset
    /// overlay stays empty and every logs statement is byte-identical.
    ///
    /// [`SchemaProfile`]: crate::schema::SchemaProfile
    pub fn columns(self) -> &'static [&'static str] {
        match self {
            Dataset::Logs => &[],
            Dataset::Spans => SPAN_COLUMNS,
            Dataset::Metrics => METRIC_COLUMNS,
            Dataset::Risk => RISK_COLUMNS,
            Dataset::Signals => SIGNALS_COLUMNS,
            Dataset::Deviations => DEVIATIONS_COLUMNS,
        }
    }

    /// Numeric columns for this dataset (no `lower()`, string→number coercion).
    /// Empty for [`Dataset::Logs`] (the profile/`NUMERIC_UDM_FIELDS` own that).
    pub fn numeric_columns(self) -> &'static [&'static str] {
        match self {
            Dataset::Logs => &[],
            Dataset::Spans | Dataset::Metrics => OTEL_NUMERIC_COLUMNS,
            Dataset::Risk => RISK_NUMERIC_COLUMNS,
            Dataset::Signals => SIGNALS_NUMERIC_COLUMNS,
            Dataset::Deviations => DEVIATIONS_NUMERIC_COLUMNS,
        }
    }

    /// The selector spelling of this dataset (`dataset=<name>`, the Search
    /// `dataset` URL / request parameter).
    pub fn selector(self) -> &'static str {
        match self {
            Dataset::Logs => "logs",
            Dataset::Spans => "spans",
            Dataset::Metrics => "metrics",
            Dataset::Risk => "risk",
            Dataset::Signals => "signals",
            Dataset::Deviations => "deviations",
        }
    }

    /// Does a scan of this dataset read rows that carry a per-row
    /// `source_type` the per-source RBAC gate can bind to? `Logs` (the event
    /// tables), `Signals` (every detection carries its matched event's source),
    /// and `Deviations` (single-source per deviation row) do; the OTLP tables
    /// and the derived risk grain do not, so the injected gate is stripped
    /// there (see `strip_injected_audit_gate`).
    pub fn is_source_scoped(self) -> bool {
        matches!(self, Dataset::Logs | Dataset::Signals | Dataset::Deviations)
    }
}

/// Fully-qualified READ table name, routed to the `_distributed` wrapper on
/// clustered deployments (mirrors [`DualPool::TableNames::read`]). Local
/// otherwise. `is_clustered=false` is byte-identical to the pre-NAN-1721 literal
/// `nanosiem.<base>`, so the single-shard path (local/Saturn) is unchanged.
///
/// [`DualPool::TableNames::read`]: crate::db::dual_pool::TableNames::read
fn otel_read_table(base: &str, is_clustered: bool) -> String {
    if is_clustered {
        format!("nanosiem.{base}_distributed")
    } else {
        format!("nanosiem.{base}")
    }
}

/// Bare (no `nanosiem.` prefix) routed READ table name for a table-qualified
/// column reference (`{tbl}.col`) in a builder whose FROM is [`otel_read_table`].
/// On a cluster the FROM becomes `nanosiem.<base>_distributed`, so its column
/// qualifier must be `<base>_distributed` — the bare `<base>` no longer names any
/// table in scope and would fail to resolve. `is_clustered=false` returns the
/// plain `<base>`, keeping the emitted qualifier byte-identical.
fn otel_read_table_ref(base: &str, is_clustered: bool) -> String {
    if is_clustered {
        format!("{base}_distributed")
    } else {
        base.to_string()
    }
}

/// SQL to fetch every span of one trace, time-ordered.
///
/// Two-step, partition-pruned (NAN-1528):
///   1. resolve the trace's `[min(start), max(end)]` window from the compact
///      `otel_spans_trace_id_ts` AggregatingMergeTree (migration 139) — a tiny
///      per-trace index, so this is a point lookup served by its `trace_id`
///      bloom rather than a scan of `otel_spans`;
///   2. select the spans whose `start_time` falls in `[window_start, window_end]`
///      with the same `trace_id`, `ORDER BY start_time` so the caller can build
///      the waterfall directly.
///
/// Keeping the time bound on `otel_spans.start_time` lets ClickHouse prune
/// daily partitions instead of scanning the whole table for the `trace_id`
/// bloom. The `trace_id` is escaped (single-quote/backslash) and lowercased to
/// match the ingest-lowercased hex stored in the column.
///
/// The `LIMIT 100001` is deliberately one past the 100k display cap (NAN-1721
/// O41): the handler detects truncation by the presence of the 100001st row,
/// sets `truncated` on the response, and trims back to 100000 — otherwise a
/// giant trace silently loses spans with no indication.
pub fn trace_by_id_sql(trace_id: &str, is_clustered: bool) -> String {
    let id = escape_string(&trace_id.to_ascii_lowercase());
    let idx_table = otel_read_table("otel_spans_trace_id_ts", is_clustered);
    let spans = otel_read_table("otel_spans", is_clustered);
    format!(
        "WITH bounds AS (\n  \
           SELECT min(start) AS w_start, max(end) AS w_end\n  \
           FROM {idx_table}\n  \
           WHERE trace_id = '{id}'\n\
         )\n\
         SELECT trace_id, span_id, parent_span_id, start_time, end_time, duration_ns,\n       \
                service_name, span_name, span_kind, status_code, status_message,\n       \
                attributes, resource_attributes, events, src_ip, dest_ip, user, host\n\
         FROM {spans}\n\
         WHERE trace_id = '{id}'\n  \
           AND start_time BETWEEN (SELECT w_start FROM bounds) AND (SELECT w_end FROM bounds)\n\
         ORDER BY start_time ASC, span_id ASC\n\
         LIMIT 100001"
    )
}

/// SQL for a metric time series: one bucketed point per `step`-second interval
/// over `[time_range]`, filtered to `metric_name` (and optionally a single
/// `service_name`). Returns `(bucket, value)` ordered by bucket (NAN-1528).
///
/// `value` is `avg(value)` within the bucket — the safe default for gauges; the
/// caller chooses rate/quantile via the nPL `rate()` / `histogram_quantile()`
/// aggregations on the `metrics` dataset when it needs counter/histogram
/// semantics. `step_secs` is clamped to ≥1 to avoid a zero-width interval.
pub fn metric_timeseries_sql(
    metric_name: &str,
    service_name: Option<&str>,
    time_range: &TimeRange,
    step_secs: u64,
    is_clustered: bool,
) -> String {
    let name = escape_string(metric_name);
    let step = step_secs.max(1);
    let table = otel_read_table("otel_metrics", is_clustered);
    let mut filter = format!("metric_name = '{name}'");
    if let Some(svc) = service_name {
        if !svc.is_empty() {
            filter.push_str(&format!(" AND service_name = '{}'", escape_string(svc)));
        }
    }
    format!(
        "SELECT toStartOfInterval(timestamp, toIntervalSecond({step})) AS bucket,\n       \
                avg(value) AS value\n\
         FROM {table}\n\
         WHERE timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND ({filter})\n\
         GROUP BY bucket\n\
         ORDER BY bucket ASC\n\
         LIMIT 100000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

// ============================================================================
// Metrics v2 — query builder (agg / group_by / tag filters) + tag enumeration
// (NAN-1540). Extends the single-metric `metric_timeseries_sql` above without
// changing it (back-compat: avg, no group_by, no filters → one series). All
// string params are escaped; `agg` and `group_by` are validated against
// allowlists by the caller via [`MetricAgg::from_str`] / [`valid_tag_key`]; the
// statement carries a bounded LIMIT. Tag keys/values live in the
// `attributes Map(LowCardinality,String)` and `resource_attributes Map(...)`
// columns of `otel_metrics` — a key is matched over BOTH maps (attribute wins).
// ============================================================================

/// The aggregation a metrics-v2 query applies within each time bucket
/// (NAN-1540). Allowlisted — the api/jobs layer parses the request string via
/// [`MetricAgg::from_str`]; an unknown value is rejected before SQL generation,
/// so the emitted aggregate function is never attacker-controlled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricAgg {
    Avg,
    /// Temporality-aware sum ([`metric_sum_expr`], NAN-1734 O26): the reset-aware
    /// window delta for a CUMULATIVE counter (each point is a running total), the
    /// raw `sum(value)` for a DELTA/UNSPECIFIED series. A naive raw sum over
    /// cumulative running totals silently inflates a "requests over window" panel.
    Sum,
    Min,
    Max,
    Count,
    /// Per-second rate over the bucket/window ([`metric_rate_expr`]), temporality-
    /// and reset-aware (NAN-1721 O15 + NAN-1734 O26): the window increment
    /// (cumulative window delta for a CUMULATIVE counter, raw sum of increments for
    /// a DELTA/UNSPECIFIED counter) over the OBSERVED window seconds. Replaces the
    /// old reset-unsafe cross-series `(max-min)/secs` form.
    Rate,
    /// `quantileTDigest(0.50)(value)`.
    P50,
    /// `quantileTDigest(0.95)(value)`.
    P95,
    /// `quantileTDigest(0.99)(value)`.
    P99,
}

impl Default for MetricAgg {
    fn default() -> Self {
        MetricAgg::Avg
    }
}

/// The reset-aware WINDOW DELTA of a CUMULATIVE counter over a grouping: sums the
/// POSITIVE consecutive deltas of the time-ordered `value`s WITHIN the grouping (a
/// counter reset yields a negative delta which is dropped rather than counted as a
/// spike). For a monotonic counter with no reset this equals `last - first`.
/// Same reset rule as the NUMERATOR of the nPL metrics `rate()` form
/// (`ClickHouseSqlGenerator::metric_rate_expr` in `aggregation.rs`) and hardcodes
/// the `otel_metrics` `timestamp` time column and `value` measurement column —
/// this dataset always carries both. Cross-series contamination within a single
/// grouping remains a limitation of the nPL rate path (O15); metrics-v2 rates
/// partition full series first (NAN-4031, [`grouped_metric_rate_sql`]).
///
/// Reset rule (Prometheus `increase`): a decrease means the counter restarted
/// from zero, so the post-reset value itself is the increment (`100 -> 150 ->
/// 5 -> 20` is `50 + 5 + 15 = 70`); an unchanged counter adds zero. The nPL
/// `rate()` numerator in `aggregation.rs` applies the same rule (NAN-4902).
const METRIC_CUMULATIVE_WINDOW_DELTA_EXPR: &str = "arraySum(arrayMap((d, v) -> if(d >= 0, d, v), arrayDifference(arrayMap(p -> p.2, arraySort(p -> p.1, groupArray((timestamp, value))))), arrayMap(p -> p.2, arraySort(p -> p.1, groupArray((timestamp, value))))))";

/// Temporality-aware `sum` for the metrics dataset (NAN-1734, O26 consumer half).
/// Standard OTel SDKs export SUM metrics as CUMULATIVE by default — each point is
/// a monotonically increasing RUNNING TOTAL — so a naive `sum(value)` over a
/// window sums running totals and wildly inflates a "requests over window" panel
/// (measured: cumulative 100→150→250 sums to 500 vs the true window delta 150).
///
/// When the grouping is CUMULATIVE (`aggregation_temporality = 2`, migration 158)
/// we take the reset-aware window delta ([`METRIC_CUMULATIVE_WINDOW_DELTA_EXPR`]);
/// DELTA (1) series — where each point is already the interval increment — and
/// UNSPECIFIED (0 — the pre-158 DEFAULT for already-ingested rows, and gauges,
/// whose temporality is never stamped) pass through the raw `sum(value)`
/// unchanged. The gate is `max(aggregation_temporality) = 2`: a single
/// `metric_name` is exported with ONE temporality, so the grouping's max cleanly
/// classifies it, and the safe default (0) keeps every existing series and every
/// gauge byte-identical. Requires the `aggregation_temporality` column — present
/// on raw `otel_metrics` (which the metrics-v2 builders read); never used against
/// the rollup tables (which lack it).
fn metric_sum_expr() -> String {
    format!("if(max(aggregation_temporality) = 2, {METRIC_CUMULATIVE_WINDOW_DELTA_EXPR}, sum(value))")
}

/// Temporality-aware per-second `rate` for the metrics dataset (NAN-1721 O15 +
/// NAN-1734 O26): the window increment ([`metric_sum_expr`] — cumulative window
/// delta for a CUMULATIVE counter, raw sum of increments for a DELTA/UNSPECIFIED
/// counter) divided by the grouping's OBSERVED window seconds. For a monotonic
/// cumulative counter with no reset this equals `(last - first) / secs`. Replaces
/// the old reset-unsafe, cross-series `(max(value) - min(value)) / secs` form (and
/// its temporality-blind successor that delta-decoded DELTA counters too).
fn metric_rate_expr() -> String {
    format!(
        "{} / greatest(dateDiff('second', min(timestamp), max(timestamp)), 1)",
        metric_sum_expr()
    )
}

/// NAN-4031: per-series counter rates for metrics-v2 (monitor scalar and panel
/// timeseries).
///
/// Every complete metric series (metric, service, `mapSort`'d attribute maps —
/// an SDK may reorder its tags) is differenced on its own over the WHOLE query
/// window, before the per-series rates are summed into the requested group.
/// Interleaving two replicas at different absolute totals inside one group
/// would read every replica switch as a positive delta.
///
/// Per point, with the previous sample of the same series (`lagInFrame`):
/// - cumulative (`aggregation_temporality = 2`): the first point of a series
///   has no previous sample, so no increment (NULL); a decrease is a reset and
///   adds the post-reset value; otherwise `value - previous`;
/// - delta/unspecified: the point is already the increment.
///
/// Scalar (monitor): a series with fewer than two distinct sample timestamps
/// has no rate (NULL), otherwise `increase / observed seconds`. Timeseries: the
/// increment lands in the LATER point's bucket and the rate is
/// `increase / step`, so a counter scraped once per bucket keeps its
/// cross-bucket continuity instead of reading 0 (each bucket alone used to
/// hold one sample). All aggregates are nullable: a group whose series are all
/// undersampled is NULL (no data), never a healthy 0.
fn grouped_metric_rate_sql(
    table: &str,
    series_select: &str,
    filter: &str,
    time_range: &TimeRange,
    step_secs: Option<u64>,
) -> String {
    let points = format!(
        "SELECT {series_select}, timestamp, \
         cityHash64(metric_name, service_name, mapSort(attributes), mapSort(resource_attributes)) AS nano_sid, \
         multiIf(aggregation_temporality != 2, value, \
           row_number() OVER nano_w = 1, CAST(NULL AS Nullable(Float64)), \
           value >= lagInFrame(value) OVER nano_w, value - lagInFrame(value) OVER nano_w, \
           value) AS nano_inc\n\
         FROM {table}\n\
         WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({filter})\n\
         WINDOW nano_w AS (PARTITION BY nano_sid ORDER BY timestamp ASC \
           ROWS BETWEEN 1 PRECEDING AND CURRENT ROW)",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    );
    match step_secs {
        Some(step) => format!(
            "SELECT series_key, bucket, sum(v) AS v\n\
             FROM (SELECT series_key, toStartOfInterval(timestamp, toIntervalSecond({step})) AS bucket, \
               sum(nano_inc) / {step} AS v\n\
             FROM ({points})\n\
             GROUP BY series_key, bucket, nano_sid)\n\
             GROUP BY series_key, bucket ORDER BY series_key ASC, bucket ASC LIMIT 200000"
        ),
        None => format!(
            "SELECT series_key, sum(v) AS v, sum(row_count) AS row_count\n\
             FROM (SELECT series_key, \
               if(uniqExact(timestamp) >= 2, \
                 sum(nano_inc) / greatest(dateDiff('second', min(timestamp), max(timestamp)), 1), \
                 CAST(NULL AS Nullable(Float64))) AS v, \
               count() AS row_count\n\
             FROM ({points})\n\
             GROUP BY series_key, nano_sid)\n\
             GROUP BY series_key ORDER BY series_key ASC LIMIT 100000"
        ),
    }
}

impl MetricAgg {
    /// Parse the wire string. Returns `None` for anything outside the allowlist
    /// (the caller maps `None` → 400). Empty/absent should be treated as the
    /// default (`avg`) by the caller before calling this.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "avg" | "mean" => Some(Self::Avg),
            "sum" => Some(Self::Sum),
            "min" => Some(Self::Min),
            "max" => Some(Self::Max),
            "count" => Some(Self::Count),
            "rate" => Some(Self::Rate),
            "p50" | "median" => Some(Self::P50),
            "p95" => Some(Self::P95),
            "p99" => Some(Self::P99),
            _ => None,
        }
    }

    /// The canonical wire/string form (echoed back in the response `agg`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Avg => "avg",
            Self::Sum => "sum",
            Self::Min => "min",
            Self::Max => "max",
            Self::Count => "count",
            Self::Rate => "rate",
            Self::P50 => "p50",
            Self::P95 => "p95",
            Self::P99 => "p99",
        }
    }

    /// The ClickHouse SELECT expression producing the per-bucket scalar `v`.
    ///
    /// `Rate` is counter-reset-aware (NAN-1721 O15): it sums the POSITIVE
    /// consecutive deltas of the time-ordered `value`s WITHIN each grouping over
    /// the OBSERVED window seconds ([`metric_rate_expr`]) — the same form the nPL
    /// metrics `rate()` path emits — NOT the reset-unsafe cross-series
    /// `(max-min)/secs`. Because the rate now derives its denominator from the
    /// grouping's own `min/max(timestamp)`, no bucket/window seconds are passed.
    fn value_expr(self) -> String {
        match self {
            Self::Avg => "avg(value)".to_string(),
            // O26/NAN-1734: temporality-aware — delta-decode a CUMULATIVE counter
            // (running total) to its window increment; DELTA/UNSPECIFIED raw-sum.
            Self::Sum => metric_sum_expr(),
            Self::Min => "min(value)".to_string(),
            Self::Max => "max(value)".to_string(),
            Self::Count => "toFloat64(count())".to_string(),
            Self::Rate => metric_rate_expr(),
            Self::P50 => "quantileTDigest(0.50)(value)".to_string(),
            Self::P95 => "quantileTDigest(0.95)(value)".to_string(),
            Self::P99 => "quantileTDigest(0.99)(value)".to_string(),
        }
    }
}

/// A single `key = value` tag filter for a metrics-v2 query, matched over the
/// metric's `attributes` / `resource_attributes` maps (NAN-1540).
#[derive(Debug, Clone)]
pub struct MetricTagFilter {
    pub key: String,
    pub value: String,
}

/// A fully-specified metrics-v2 timeseries query (NAN-1540). Built by the
/// api/jobs layer from the validated request, consumed by
/// [`metric_timeseries_v2_sql`].
#[derive(Debug, Clone)]
pub struct MetricQuery<'a> {
    pub metric_name: &'a str,
    /// Restrict to a single OTLP service (the `service_name` column). Empty/None
    /// drops the predicate.
    pub service_name: Option<&'a str>,
    pub agg: MetricAgg,
    /// A tag/attribute key to split the result into one series per distinct
    /// value. `None` → a single series (label `""`). Must be a valid tag key
    /// ([`valid_tag_key`]) — the caller validates before building.
    pub group_by: Option<&'a str>,
    /// Tag filters ANDed together, each matched over attributes/resource maps.
    pub filters: &'a [MetricTagFilter],
    pub step_secs: u64,
}

/// A ClickHouse expression that resolves a tag `key` from EITHER the
/// `attributes` map or the `resource_attributes` map (attribute wins; falls
/// back to resource; `''` when absent in both). `key` is escaped. Used both as
/// a GROUP BY split key and inside tag-filter predicates so a key the caller
/// gave matches regardless of which map carries it.
fn tag_lookup_expr(key: &str) -> String {
    let k = escape_string(key);
    // `if(has(map,k), map[k], fallback)` — map[absent] yields '' for
    // Map(_,String), but be explicit so a real empty-string value and an absent
    // key are both handled and the fallback to resource is unambiguous.
    let direct = format!(
        "if(has(attributes, '{k}'), attributes['{k}'], \
         if(has(resource_attributes, '{k}'), resource_attributes['{k}'], ''))"
    );
    // NAN-3975: OTLP host/node metrics carry their node identity as a resource
    // attribute, not a Prometheus `instance` label. Fall back to it so a
    // `group_by = instance` monitor keeps one series (one incident) per node
    // instead of collapsing every node into the empty series.
    if key == "instance" {
        format!(
            "if(({direct}) = '', if(resource_attributes['host.name'] != '', \
            resource_attributes['host.name'], resource_attributes['k8s.node.name']), {direct})"
        )
    } else {
        direct
    }
}

/// Validate a tag/attribute key for use as a `group_by` or filter key
/// (NAN-1540). Keys are OTLP attribute names — letters, digits, and the usual
/// separators (`.`, `_`, `-`, `/`). Rejecting anything else keeps the escaped
/// key from being an injection surface AND screens obvious garbage early.
/// (Values are NOT restricted this way — they are always single-quote escaped.)
pub fn valid_tag_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 256
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':'))
}

/// SQL for the metrics-v2 timeseries (NAN-1540): one bucketed scalar per
/// `step_secs` interval over `[time_range]`, applying [`MetricAgg`], optional
/// `service_name`, optional per-value tag filters, and an optional `group_by`
/// tag that splits the rows into one series per distinct tag value.
///
/// When `group_by` is set the result carries a `series_key` column (the tag
/// value) and is GROUP BY (series_key, bucket); the glue pivots it into the
/// `series[]` contract. When `group_by` is absent the SELECT emits a constant
/// `'' AS series_key` so the glue's pivot is uniform (one series labelled `""`).
///
/// Single time-bound WHERE (NAN-1412 — no explicit PREWHERE), every string
/// escaped, bounded `LIMIT 200000` (buckets × series).
pub fn metric_timeseries_v2_sql(
    query: &MetricQuery,
    time_range: &TimeRange,
    is_clustered: bool,
) -> String {
    let name = escape_string(query.metric_name);
    let step = query.step_secs.max(1);
    let value_expr = query.agg.value_expr();
    let table = otel_read_table("otel_metrics", is_clustered);

    // metric_name + optional service + tag filters → the single WHERE body.
    let mut filter = format!("metric_name = '{name}'");
    if let Some(svc) = query.service_name {
        if !svc.is_empty() {
            filter.push_str(&format!(" AND service_name = '{}'", escape_string(svc)));
        }
    }
    for f in query.filters {
        // Skip empty keys; an invalid key would have been rejected at the API
        // boundary, but guard here too (defense in depth). Value is escaped.
        if f.key.is_empty() || !valid_tag_key(&f.key) {
            continue;
        }
        filter.push_str(&format!(
            " AND {} = '{}'",
            tag_lookup_expr(&f.key),
            escape_string(&f.value)
        ));
    }

    // group_by → extra split column + GROUP BY key. Absent → constant series key.
    let (series_select, group_by_keys) = match query.group_by {
        Some(key) if valid_tag_key(key) => (
            format!("{} AS series_key", tag_lookup_expr(key)),
            "series_key, bucket",
        ),
        _ => ("'' AS series_key".to_string(), "bucket"),
    };

    if query.agg == MetricAgg::Rate {
        return grouped_metric_rate_sql(&table, &series_select, &filter, time_range, Some(step));
    }

    format!(
        "SELECT {series_select},\n       \
                toStartOfInterval(timestamp, toIntervalSecond({step})) AS bucket,\n       \
                {value_expr} AS v\n\
         FROM {table}\n\
         WHERE timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND ({filter})\n\
         GROUP BY {group_by_keys}\n\
         ORDER BY series_key ASC, bucket ASC\n\
         LIMIT 200000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL to compute the metrics-v2 aggregate as a SINGLE scalar per series over
/// the whole window (no bucketing) — what the metric-monitor evaluator compares
/// to its threshold (NAN-1540). Mirrors [`metric_timeseries_v2_sql`]'s filters
/// and group_by, but aggregates the whole `[time_range]` into one row per series
/// (`series_key`, `v`, `row_count`). Bounded `LIMIT 100000` (series cardinality).
///
/// The `count() AS row_count` companion (NAN-1721 O13) is how the evaluator
/// distinguishes a genuine NO-DATA window from a real value: a no-group_by
/// aggregate over an EMPTY window still returns ONE row (with `v` NULL for
/// avg/min/max/quantiles, or 0 for count), so the service must read `row_count`
/// — it returns `None` when `row_count == 0` (or `v` is JSON null) and never
/// coerces NULL→0.0 into the breach path. A group_by scalar simply returns zero
/// rows for a vanished series, which the scheduler already treats as no-data.
/// (The `rate` denominator is the grouping's observed `min/max(timestamp)` — see
/// [`metric_rate_expr`] — so no window seconds are threaded here anymore.)
pub fn metric_scalar_sql(query: &MetricQuery, time_range: &TimeRange, is_clustered: bool) -> String {
    let name = escape_string(query.metric_name);
    let value_expr = query.agg.value_expr();
    let table = otel_read_table("otel_metrics", is_clustered);

    let mut filter = format!("metric_name = '{name}'");
    if let Some(svc) = query.service_name {
        if !svc.is_empty() {
            filter.push_str(&format!(" AND service_name = '{}'", escape_string(svc)));
        }
    }
    for f in query.filters {
        if f.key.is_empty() || !valid_tag_key(&f.key) {
            continue;
        }
        filter.push_str(&format!(
            " AND {} = '{}'",
            tag_lookup_expr(&f.key),
            escape_string(&f.value)
        ));
    }

    let (series_select, group_clause) = match query.group_by {
        Some(key) if valid_tag_key(key) => (
            format!("{} AS series_key", tag_lookup_expr(key)),
            "\nGROUP BY series_key".to_string(),
        ),
        // No group_by → a single scalar row; emit a constant key for shape parity.
        _ => ("'' AS series_key".to_string(), String::new()),
    };

    if query.agg == MetricAgg::Rate {
        return grouped_metric_rate_sql(&table, &series_select, &filter, time_range, None);
    }

    format!(
        "SELECT {series_select},\n       \
                {value_expr} AS v,\n       \
                count() AS row_count\n\
         FROM {table}\n\
         WHERE timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND ({filter}){group_clause}\n\
         ORDER BY series_key ASC\n\
         LIMIT 100000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL listing the distinct tag/attribute KEYS present for a metric over the
/// recent window (NAN-1540) — the `GET .../tags` (no `key`) contract. Unions the
/// keys of `attributes` and `resource_attributes` via `arrayJoin(mapKeys(...))`.
/// `metric_name` is escaped; bounded `LIMIT 1000` (attribute cardinality is
/// instrumentation-bounded). A `time_range` keeps the scan partition-pruned.
pub fn metric_tag_keys_sql(metric_name: &str, time_range: &TimeRange, is_clustered: bool) -> String {
    let name = escape_string(metric_name);
    let table = otel_read_table("otel_metrics", is_clustered);
    format!(
        "SELECT DISTINCT k\n\
         FROM {table}\n\
         ARRAY JOIN arrayConcat(mapKeys(attributes), mapKeys(resource_attributes)) AS k\n\
         WHERE timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND metric_name = '{name}'\n\
         ORDER BY k ASC\n\
         LIMIT 1000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL listing the distinct VALUES of one tag `key` for a metric over the window
/// (NAN-1540) — the `GET .../tags?key=` contract. `key` is resolved over both
/// maps via [`tag_lookup_expr`]; empty values (key absent) are filtered out.
/// `key` MUST be validated ([`valid_tag_key`]) by the caller; escaped here too.
/// Bounded `LIMIT 1000`.
pub fn metric_tag_values_sql(
    metric_name: &str,
    key: &str,
    time_range: &TimeRange,
    is_clustered: bool,
) -> String {
    let name = escape_string(metric_name);
    let lookup = tag_lookup_expr(key);
    let table = otel_read_table("otel_metrics", is_clustered);
    // The empty-string drop is applied OUTSIDE the DISTINCT (a subquery) so the
    // `tag_value` alias is never referenced in the same SELECT's WHERE (which
    // would either shadow a column or re-evaluate the map lookup). The inner
    // query is the bounded, partition-pruned scan; the outer just filters '' .
    format!(
        "SELECT tag_value FROM (\n  \
           SELECT DISTINCT {lookup} AS tag_value\n  \
           FROM {table}\n  \
           WHERE timestamp BETWEEN '{start}' AND '{end}'\n    \
             AND metric_name = '{name}'\n\
         )\n\
         WHERE tag_value != ''\n\
         ORDER BY tag_value ASC\n\
         LIMIT 1000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// Filters for the recent-traces list ([`recent_traces_sql`]). All optional;
/// each `None`/empty field drops its predicate so the default is "every trace
/// in the window, most recent first".
#[derive(Debug, Clone, Default)]
pub struct TraceListFilters<'a> {
    /// Restrict to a single `service_name` (matched against the root service —
    /// the span with no parent — via the `HAVING` clause).
    pub service: Option<&'a str>,
    /// Only traces that contain at least one `status_code = 'ERROR'` span.
    pub errors_only: bool,
    /// Only traces whose root span lasted at least this many nanoseconds.
    pub min_duration_ns: Option<u64>,
    /// Hard row cap (number of traces). Clamped to `[1, 1000]`; defaults to 200.
    pub limit: Option<u32>,
    /// Keyset pagination cursor (NAN-1539): when set, only traces whose
    /// `start_time` is STRICTLY BEFORE this instant are returned. Because the
    /// list is `ORDER BY start_time DESC`, paging is "give me the next page after
    /// the last row I saw" — the caller passes the previous page's last
    /// `start_time` here. A plain `<` keyset (not `<=`) avoids re-emitting the
    /// boundary row; trace_ids sharing the exact boundary `start_time` are an
    /// accepted edge (sub-second ties drop at most a handful — acceptable for a
    /// recent-traces explorer).
    pub before: Option<DateTime<Utc>>,
}

/// SQL for the recent-traces list (NAN-1534) — the Traces explorer's table.
///
/// One row per `trace_id` over `[time_range]` on `start_time` (partition-pruned),
/// aggregating per trace:
///   - `root_service`  — the service of the ROOT span (empty `parent_span_id`),
///     resolved with `argMin(service_name, length(parent_span_id))` so the
///     parent-less span wins; ties/edge cases fall back to the earliest span's
///     service. (A trace with no captured root still yields *a* service.)
///   - `root_name`     — likewise the root span's `span_name`.
///   - `span_count`    — total spans seen for the trace in the window.
///   - `error_count`   — spans with `status_code = 'ERROR'`.
///   - `duration_ns`   — root span duration (`argMin(duration_ns, length(parent_span_id))`),
///     i.e. the wall-clock span of the trace as seen by its entrypoint.
///   - `start_time`    — `min(start_time)` (trace start).
///
/// Ordered by `start_time DESC` (most recent first). Optional filters narrow by
/// root service, errors-only, and minimum root duration — all applied in a
/// `HAVING` clause over the per-trace aggregates (the root service/duration are
/// not knowable until the trace is assembled). The time bound stays a plain
/// `WHERE` on `start_time` for partition pruning (NAN-1412 single-WHERE rule;
/// the HAVING is a post-aggregation refinement, not a pushed-down filter).
pub fn recent_traces_sql(
    time_range: &TimeRange,
    filters: &TraceListFilters,
    is_clustered: bool,
) -> String {
    let limit = filters.limit.unwrap_or(200).clamp(1, 1000);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);

    // Post-aggregation refinements over the assembled per-trace row.
    let mut having: Vec<String> = Vec::new();
    if let Some(svc) = filters.service {
        if !svc.is_empty() {
            having.push(format!("root_service = '{}'", escape_string(svc)));
        }
    }
    if filters.errors_only {
        having.push("error_count > 0".to_string());
    }
    if let Some(min_ns) = filters.min_duration_ns {
        having.push(format!("duration_ns >= {min_ns}"));
    }
    // Keyset pagination cursor (NAN-1539, corrected NAN-1721 O28): a STRICT `<`
    // on the trace's START — the per-trace `min(start_time)` — applied
    // POST-AGGREGATION in the HAVING. Applying it PRE-aggregation in the WHERE
    // (the old form, `otel_spans.start_time < before`) pruned SPANS, not traces:
    // a long trace whose later spans (including its only ERROR span) started
    // AFTER the page-1 boundary would lose those spans from its per-trace
    // aggregates on page ≥2 — wrong span_count/error_count/duration, and
    // `errors_only`'s `HAVING error_count > 0` could then silently drop the whole
    // trace. Keying on `min(start_time)` is stable across pages (a trace's start
    // never moves) and matches `ORDER BY start_time DESC`. The time-range WHERE
    // bound stays for partition pruning. None drops the predicate (first page).
    if let Some(before) = filters.before {
        // Table-qualify the cursor column (NAN-1730). The SELECT list aliases
        // `min(start_time) AS start_time`; an UNQUALIFIED `min(start_time)` here
        // binds the arg to that alias → ClickHouse parses `min(min(start_time))`
        // → Code 184 ILLEGAL_AGGREGATION, 400-ing every keyset page. Qualifying
        // as `{table_ref}.start_time` binds to the COLUMN (same trick the
        // time-bound WHERE uses below), clustered-safe.
        having.push(format!(
            "min({table_ref}.start_time) < '{}'",
            crate::sql_hygiene::format_ch_bound_micros(&before)
        ));
    }
    let having_clause = if having.is_empty() {
        String::new()
    } else {
        format!("\nHAVING {}", having.join(" AND "))
    };

    // `start_time` is table-qualified in the time-bound WHERE so it binds to the
    // COLUMN, not the `min(start_time) AS start_time` alias below. An unqualified
    // ref resolves to the alias and lands an aggregate in WHERE → Code 184
    // ILLEGAL_AGGREGATION (the alias-shadows-column gotcha). The keyset cursor is
    // a HAVING refinement on that per-trace aggregate (above), never a WHERE.
    format!(
        "SELECT trace_id,\n       \
                argMin(service_name, length(parent_span_id)) AS root_service,\n       \
                argMin(span_name, length(parent_span_id)) AS root_name,\n       \
                count() AS span_count,\n       \
                countIf(status_code = 'ERROR') AS error_count,\n       \
                argMin(duration_ns, length(parent_span_id)) AS duration_ns,\n       \
                min(start_time) AS start_time\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n\
         GROUP BY trace_id{having}\n\
         ORDER BY start_time DESC\n\
         LIMIT {limit}",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
        having = having_clause,
    )
}

/// Default metric-catalog window (NAN-4098): the last 24 hours.
pub const METRIC_NAMES_DEFAULT_WINDOW_HOURS: u32 = 24;
/// Widest metric-catalog window a caller may request: 7 days.
pub const METRIC_NAMES_MAX_WINDOW_HOURS: u32 = 168;
/// Names returned before the catalog is reported `partial`. The SQL asks for
/// one more so the caller can tell "exactly the cap" from "capped".
pub const METRIC_NAMES_CAP: usize = 10_000;

/// SQL for the distinct metric-name list (NAN-1534 / NAN-4098) — the Metrics
/// explorer's dropdown source. Returns `metric_name` rows, optionally
/// restricted to a single `service_name`, name-ordered.
///
/// Bounded (NAN-4098): the old time-unbounded scan read 90 days of the minute
/// rollup on every cold catalog load. The catalog now covers the names that
/// reported in the last `window_hours` (clamped to
/// 1..=[`METRIC_NAMES_MAX_WINDOW_HOURS`]), read from the HOURLY rollup
/// `nanosiem.otel_metrics_1h` (migration 144) — ~60x fewer rows than `_1m`,
/// partition-pruned by the single time-bounded WHERE. The `_1h` 400-day TTL
/// is irrelevant inside a ≤ 7-day window. A name that stopped reporting
/// earlier is not listed; the explorer accepts typed names for it.
/// `LIMIT {cap+1}` lets the caller flag a capped catalog; `max_execution_time`
/// keeps a pathological catalog from holding a search slot.
pub fn metric_names_sql(
    service_name: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
    window_hours: u32,
    is_clustered: bool,
) -> String {
    let table = otel_read_table("otel_metrics_1h", is_clustered);
    let table_ref = otel_read_table_ref("otel_metrics_1h", is_clustered);
    let start = metric_names_window_start(now, window_hours);
    let service = service_name
        .filter(|svc| !svc.is_empty())
        .map(|svc| format!("\n  AND service_name = '{}'", escape_string(svc)))
        .unwrap_or_default();
    format!(
        "SELECT DISTINCT metric_name\n\
         FROM {table}\n\
         WHERE {table_ref}.hour BETWEEN '{start}' AND '{end}'{service}\n\
         ORDER BY metric_name ASC\n\
         LIMIT {limit}\n\
         SETTINGS max_execution_time = 30",
        start = crate::sql_hygiene::format_ch_bound_micros(&start),
        end = crate::sql_hygiene::format_ch_bound_micros(&now),
        limit = METRIC_NAMES_CAP + 1,
    )
}

/// Start of the window [`metric_names_sql`] covers for `window_hours` at `now`.
pub fn metric_names_window_start(
    now: chrono::DateTime<chrono::Utc>,
    window_hours: u32,
) -> chrono::DateTime<chrono::Utc> {
    use chrono::{DurationRound, TimeDelta};
    let hours = window_hours.clamp(1, METRIC_NAMES_MAX_WINDOW_HOURS);
    let start = now - TimeDelta::hours(i64::from(hours));
    start.duration_trunc(TimeDelta::hours(1)).unwrap_or(start)
}

// ============================================================================
// Observability console — Services overview / Service detail / SLOs (NAN-1536)
// ============================================================================
//
// These feed the tabbed Observability console (obs-app.jsx). All read with a
// single time-bounded WHERE (NAN-1412 — no explicit PREWHERE), table-qualify any
// aggregate-aliased time column to dodge the alias-shadow Code 184 trap, escape
// every string param, and carry a bounded LIMIT.
//
// SCALE NOTE (NAN-1539): the per-service RED AGGREGATES (overview, sparkline,
// per-service RED time series) read the precomputed minute rollup
// `nanosiem.otel_service_red_1m` (migration 143) instead of GROUP BYing the raw
// `otel_spans` on every load. The rollup carries, per (service, minute):
//   - `request_count` / `error_count` — SimpleAggregateFunction(sum) columns, so
//     they read with PLAIN `sum(col)` (NOT `sumMerge` — that errs Code 43 on a
//     SimpleAggregateFunction);
//   - `duration_state` — an AggregateFunction(quantilesTDigest(0.5,0.95,0.99))
//     over duration in MILLISECONDS, read via
//     `quantilesTDigestMerge(0.5,0.95,0.99)(duration_state)[i]` (already ms — no
//     `/1e6` re-divide), preserving the `pXX_ms` contract.
// The time bound is now on the `minute` column (partition-pruned the same way).
// Service-detail exemplars and recent_traces stay on raw spans (they need
// per-span rows). The emitted JSON contract is byte-for-byte unchanged.

/// Sort key for the services-overview list (NAN-1543). Allowlisted — the api
/// layer parses the wire string via [`ServicesSort::from_str`] so the emitted
/// `ORDER BY` column is never attacker-controlled. `error_rate` is a derived
/// post-aggregation scalar (the SQL has only the raw counts), so it can't be a
/// SQL `ORDER BY` column — it is applied in the glue after the row is assembled;
/// the SQL-orderable keys are the ones below. Default mirrors the historical
/// behavior (`request_count DESC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicesSort {
    /// Request volume, busiest first (the historical default).
    Rate,
    /// p95 latency, slowest first.
    P95,
    /// Service name, A→Z.
    Name,
    /// Error rate, worst first — a derived scalar, sorted in the glue (the SQL
    /// keeps the default request-count order so the glue has a stable base).
    ErrorRate,
}

impl Default for ServicesSort {
    fn default() -> Self {
        ServicesSort::Rate
    }
}

impl ServicesSort {
    /// Parse the wire string. `None` for anything outside the allowlist (the
    /// caller maps `None` → 400). Empty/absent should be treated as the default
    /// (`rate`) by the caller before calling this.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rate" | "request_count" | "requests" => Some(Self::Rate),
            "p95" | "latency" => Some(Self::P95),
            "name" | "service" => Some(Self::Name),
            "error_rate" | "errors" => Some(Self::ErrorRate),
            _ => None,
        }
    }

    /// The SQL `ORDER BY` clause body for this sort. `ErrorRate` falls back to
    /// the default count order in SQL (the glue re-sorts on the derived rate).
    fn order_by(self) -> &'static str {
        match self {
            Self::Rate | Self::ErrorRate => "request_count DESC",
            Self::P95 => "p95_ms DESC",
            Self::Name => "service ASC",
        }
    }

    /// Whether the glue must re-sort the assembled rows (only `ErrorRate`, a
    /// derived scalar the SQL can't order on).
    pub fn needs_glue_sort(self) -> bool {
        matches!(self, Self::ErrorRate)
    }
}

/// Filters for the services-overview list (NAN-1543). All optional; each
/// `None`/empty field drops its predicate so the default (no params) is the
/// historical "every service, busiest first" behavior.
///
/// `q` and `sort` are PUSHED INTO the SQL. `health` and paging (`limit`/`offset`)
/// are applied POST-AGGREGATION in the glue: `health` is derived from the
/// assembled `error_rate` + `p95` (not a SQL column), and paging must follow the
/// health filter so the page is sliced from the FILTERED set rather than from a
/// pre-filtered SQL `LIMIT`. The SQL therefore always reads the bounded top
/// `LIMIT 1000` and the glue does the health filter → re-sort → slice.
#[derive(Debug, Clone, Default)]
pub struct ServicesOverviewFilters<'a> {
    /// Case-insensitive substring match on `service_name` (pushed into the
    /// SQL WHERE on the rollup's `service_name` column).
    pub q: Option<&'a str>,
    /// Sort key. `None` → [`ServicesSort::default`] (`rate`).
    pub sort: Option<ServicesSort>,
}

/// SQL for the services-overview rows (the `GET /api/search/services` contract).
///
/// One row per `service_name` over `[time_range]`, read from the minute rollup
/// `nanosiem.otel_service_red_1m` (NAN-1539): request count, p50/p95/p99 latency
/// (ms, from the merged t-digest state), and the ERROR count. The caller derives
/// `rate_per_sec` (= count / window-secs), `error_rate` (= error_count / count),
/// and `health` from the row + window — the window duration is a request param
/// the SQL layer doesn't carry, so those scalar derivations live in the glue.
///
/// The time bound is a plain table-qualified WHERE on `minute` (partition
/// pruning); `service_name` is the GROUP BY key. NAN-1543 adds an optional
/// case-insensitive `q` substring on `service_name` (pushed into the WHERE) and
/// an allowlisted `sort` (`ORDER BY`). The hard `LIMIT 1000` is unchanged — the
/// no-filter default stays byte-identical. Health filtering + paging happen in
/// the glue (post-aggregation, see [`ServicesOverviewFilters`]).
pub fn services_overview_sql(
    time_range: &TimeRange,
    filters: &ServicesOverviewFilters,
    is_clustered: bool,
) -> String {
    let order_by = filters.sort.unwrap_or_default().order_by();
    let table = otel_read_table("otel_service_red_1m", is_clustered);
    let table_ref = otel_read_table_ref("otel_service_red_1m", is_clustered);

    // Case-insensitive substring on service_name, pushed into the time-bound
    // WHERE (NAN-1543). `lower(service_name) LIKE '%<q>%'` — the value is
    // lowercased + escaped; the rollup has no text index on service_name (it is
    // a fleet-bounded LowCardinality), so a plain substring scan is fine.
    let q_clause = match filters.q {
        Some(q) if !q.is_empty() => format!(
            "\n  AND lower(service_name) LIKE '%{}%'",
            escape_string(&q.to_ascii_lowercase())
        ),
        _ => String::new(),
    };

    format!(
        "SELECT service_name AS service,\n       \
                sum(request_count) AS request_count,\n       \
                sum(error_count) AS error_count,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[1] AS p50_ms,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[2] AS p95_ms,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[3] AS p99_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.minute BETWEEN '{start}' AND '{end}'{q_clause}\n\
         GROUP BY service_name\n\
         ORDER BY {order_by}\n\
         LIMIT 1000",
        // The rollup `minute` is a second-precision DateTime (not DateTime64), so
        // the bound is formatted WITHOUT the `%.6f` microseconds the raw-spans SQL
        // uses — a fractional literal won't parse into DateTime (Code 53). The
        // window edges round to the second, which is moot at minute granularity.
        start = crate::sql_hygiene::format_ch_bound(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound(&time_range.end),
    )
}

/// SQL for the per-service request-volume sparkline used in the overview table.
///
/// One row per `(service, bucket)` over `[time_range]`, bucketed every
/// `step_secs` seconds from the minute rollup (NAN-1539): the summed request
/// count per bucket. The glue pivots this into the per-service
/// `sparkline: [{t, v}]` arrays of the overview contract. Kept separate from
/// [`services_overview_sql`] (a second bounded round trip) because the overview
/// row is a single GROUP BY service while the sparkline is GROUP BY
/// (service, bucket). `step_secs` is clamped to ≥1; the rollup grain is 1 minute,
/// so a sub-minute step collapses onto the minute bucket (the rollup's finest
/// resolution) — fine for a sparkline.
pub fn services_sparkline_sql(time_range: &TimeRange, step_secs: u64, is_clustered: bool) -> String {
    let step = step_secs.max(1);
    let table = otel_read_table("otel_service_red_1m", is_clustered);
    let table_ref = otel_read_table_ref("otel_service_red_1m", is_clustered);
    format!(
        "SELECT service_name AS service,\n       \
                toStartOfInterval(minute, toIntervalSecond({step})) AS bucket,\n       \
                sum(request_count) AS v,\n       \
                sum(error_count) AS error_count,\n       \
                quantilesTDigestMerge(0.95)(duration_state)[1] AS p95_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.minute BETWEEN '{start}' AND '{end}'\n\
         GROUP BY service, bucket\n\
         ORDER BY service ASC, bucket ASC\n\
         LIMIT 200000",
        // Second-precision bound — see services_overview_sql (rollup `minute` is
        // a DateTime, not DateTime64; %.6f would fail to parse, Code 53).
        start = crate::sql_hygiene::format_ch_bound(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound(&time_range.end),
    )
}

/// SQL for the RED time series of one service (the `red` block of the service
/// detail contract): per-`step_secs` bucket over `[time_range]` on `start_time`,
/// for a single `service`:
///   - `rate_count`   — spans in the bucket (glue → `red.rate[].v`; divide by step
///     for a true per-sec rate if desired, but the UI plots raw bucket volume);
///   - `error_count`  — ERROR spans in the bucket (→ `red.errors[].v`);
///   - `p50_ms` / `p95_ms` / `p99_ms` — `quantileTDigest` of `duration_ns` (→ ms)
///     in the bucket (→ the `red.latency[]` `{t,p50,p95,p99}` rows).
///
/// `service` is escaped. The time bound is a plain table-qualified WHERE on the
/// rollup's `minute` column (partition pruning); `bucket` is the only GROUP BY
/// key. Reads the minute rollup `nanosiem.otel_service_red_1m` (NAN-1539): counts
/// via `sum(...)` (SimpleAggregateFunction), latency via the merged t-digest
/// (`[i]` already ms). The emitted column shape (`rate_count`, `error_count`,
/// `pXX_ms`) is unchanged — the glue/contract is byte-identical.
pub fn service_red_timeseries_sql(
    service: &str,
    time_range: &TimeRange,
    step_secs: u64,
    is_clustered: bool,
) -> String {
    let svc = escape_string(service);
    let step = step_secs.max(1);
    let table = otel_read_table("otel_service_red_1m", is_clustered);
    let table_ref = otel_read_table_ref("otel_service_red_1m", is_clustered);
    format!(
        "SELECT toStartOfInterval(minute, toIntervalSecond({step})) AS bucket,\n       \
                sum(request_count) AS rate_count,\n       \
                sum(error_count) AS error_count,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[1] AS p50_ms,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[2] AS p95_ms,\n       \
                quantilesTDigestMerge(0.50, 0.95, 0.99)(duration_state)[3] AS p99_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.minute BETWEEN '{start}' AND '{end}'\n  \
           AND service_name = '{svc}'\n\
         GROUP BY bucket\n\
         ORDER BY bucket ASC\n\
         LIMIT 100000",
        // Second-precision bound — see services_overview_sql (rollup `minute` is
        // a DateTime, not DateTime64; %.6f would fail to parse, Code 53).
        start = crate::sql_hygiene::format_ch_bound(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound(&time_range.end),
    )
}

/// SQL for the per-endpoint breakdown of one service (the `endpoints` block of
/// the service detail contract): GROUP BY `span_name` over `[time_range]` for a
/// single `service`, returning request count, ERROR count, and p95 (ms) per
/// endpoint, busiest first. The glue derives `error_rate` (= error_count/count).
/// `service` is escaped; bounded `LIMIT 500` (endpoint cardinality per service is
/// route-bounded, not data-volume-bounded).
pub fn service_endpoints_sql(service: &str, time_range: &TimeRange, is_clustered: bool) -> String {
    let svc = escape_string(service);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT span_name,\n       \
                count() AS request_count,\n       \
                countIf(status_code = 'ERROR') AS error_count,\n       \
                quantileTDigest(0.95)(duration_ns) / 1e6 AS p95_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n  \
           AND service_name = '{svc}'\n\
         GROUP BY span_name\n\
         ORDER BY request_count DESC\n\
         LIMIT 500",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL for exemplar traces of one service (the `exemplars` block of the service
/// detail contract): recent root-ish spans for `service` over `[time_range]`,
/// errored first then most-recent, surfacing `trace_id`, `duration_ms`, `error`,
/// `start_time`, `span_name`. These are click-through seeds into the trace
/// waterfall — a sampling, not an aggregate, so it reads raw span rows with a
/// tight `LIMIT` (default 20, clamped to `[1, 200]`).
///
/// `error` is `status_code = 'ERROR'`; ordering puts errored exemplars first
/// (`error DESC`) so the UI's "show me a broken trace" affordance has fodder even
/// when errors are rare. `service` is escaped.
pub fn service_exemplars_sql(
    service: &str,
    time_range: &TimeRange,
    limit: Option<u32>,
    is_clustered: bool,
) -> String {
    let svc = escape_string(service);
    let lim = limit.unwrap_or(20).clamp(1, 200);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT trace_id,\n       \
                duration_ns / 1e6 AS duration_ms,\n       \
                status_code = 'ERROR' AS error,\n       \
                start_time,\n       \
                span_name\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n  \
           AND service_name = '{svc}'\n\
         ORDER BY error DESC, start_time DESC\n\
         LIMIT {lim}",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// The SLI kind an SLO computes its `current` attainment from (NAN-1536).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SliKind {
    /// Fraction of non-ERROR spans: `1 - errorCount/total`.
    Availability,
    /// Fraction of spans faster than a latency threshold (ms).
    Latency,
}

/// SQL that computes one SLO's attainment over its window (NAN-1536). Returns a
/// single row `(total, good)` for `service` over `[time_range]` (the api layer
/// passes `now - window_days .. now`):
///   - `total` — all spans for the service in the window;
///   - `good`  — for [`SliKind::Availability`], non-ERROR spans; for
///     [`SliKind::Latency`], spans with `duration_ns <= threshold_ms * 1e6`.
///
/// The api/PG slice owns SLO CRUD + the scalar math (`current = good/total`,
/// `budget_remaining_pct`, `burn_rate`, `status`); this is purely the
/// numerator/denominator. For [`SliKind::Latency`], `latency_threshold_ms` must
/// be supplied (the api layer validates this when `sli_kind = latency`); passed
/// as `None` it degrades to the availability `good` definition so the query never
/// errors. `service` is escaped; the threshold is a numeric literal (no
/// injection surface). Single time-bound WHERE, no GROUP BY (one scalar row).
///
/// The availability SLI reads the minute rollup `nanosiem.otel_service_red_1m`
/// instead of counting raw spans (NAN-1632 3.13): its synchronous MV carries
/// exact per-minute request/error sums, so `sum(request_count)` /
/// `sum(request_count) - sum(error_count)` equal the raw `count()` /
/// `countIf(status_code != 'ERROR')` over the same buckets (TTL-matched,
/// non-Nullable). The window start is floored to the minute so the first bucket
/// is complete rather than truncated (≤1-minute edge skew either way — the
/// NAN-1539 rollup reads accepted the same shape; negligible against day-scale
/// SLO windows). Latency SLIs need the per-span duration threshold, which no
/// rollup carries — they stay on raw `otel_spans` (as does the degraded
/// missing-threshold latency fallback, keeping its historical shape).
pub fn slo_compute_sql(
    service: &str,
    sli_kind: SliKind,
    latency_threshold_ms: Option<f64>,
    time_range: &TimeRange,
    is_clustered: bool,
) -> String {
    let svc = escape_string(service);
    if sli_kind == SliKind::Availability {
        // Floor the start bound to the minute (rollup rows are keyed by
        // toStartOfMinute). The end bound needs no alignment: minute keys
        // are already aligned, so `minute <= end` selects the same buckets
        // as `minute <= floor(end)`.
        use chrono::Timelike;
        let start_aligned = time_range
            .start
            .with_second(0)
            .and_then(|t| t.with_nanosecond(0))
            .unwrap_or(time_range.start);
        let table = otel_read_table("otel_service_red_1m", is_clustered);
        let table_ref = otel_read_table_ref("otel_service_red_1m", is_clustered);
        return format!(
            "SELECT sum(request_count) AS total,\n       \
                    sum(request_count) - sum(error_count) AS good\n\
             FROM {table}\n\
             WHERE {table_ref}.minute BETWEEN '{start}' AND '{end}'\n  \
               AND service_name = '{svc}'\n\
             LIMIT 1",
            // Second-precision bounds — the rollup `minute` is a DateTime,
            // not DateTime64 (see services_overview_sql; %.6f fails Code 53).
            start = crate::sql_hygiene::format_ch_bound(&start_aligned),
            end = crate::sql_hygiene::format_ch_bound(&time_range.end),
        );
    }
    // Latency SLI, on raw spans. Threshold ms → ns; finite-guard the literal
    // (NaN/Inf would emit an un-parseable token). A missing/invalid threshold
    // falls back to the availability definition so the SLO still computes a
    // number.
    let good_expr = match latency_threshold_ms.filter(|v| v.is_finite() && *v >= 0.0) {
        Some(ms) => {
            let threshold_ns = (ms * 1e6).round() as u64;
            format!("countIf(duration_ns <= {threshold_ns})")
        }
        None => "countIf(status_code != 'ERROR')".to_string(),
    };
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT count() AS total,\n       \
                {good_expr} AS good\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n  \
           AND service_name = '{svc}'\n\
         LIMIT 1",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// Largest gap in a service's telemetry an SLO window may contain and still
/// count as fully covered (NAN-3894): 6 hours. A quiet low-volume service
/// (a request or a metric export every few hours) stays covered; telemetry
/// that was absent for longer marks the window `partial`.
pub const SLO_COVERAGE_MAX_GAP_SECS: i64 = 6 * 3600;
/// Span retention (`otel_spans` / `otel_service_red_1m` TTL, migrations
/// 138/143): 30 days.
pub const OTEL_SPAN_TTL_SECS: i64 = 30 * 86_400;

/// Per-service telemetry coverage probe for an SLO window (NAN-3894).
///
/// Returns one row: `samples`, `first_seen` (unix seconds, 0 when none) and
/// `max_gap_secs` over the TARGET service's activity in
/// `[start - SLO_COVERAGE_MAX_GAP_SECS, end]`. Activity is the union of
///   - the service's RED rollup minutes (`otel_service_red_1m`: it handled a
///     request), and
///   - the service's metric-export hours (`otel_metrics_1h`: its SDK or
///     collector was delivering even with no traffic),
/// both of which are durable rollups kept at least as long as the window.
/// [`slo_coverage_complete`] turns the row into the verdict. Each branch has
/// its own single time-bounded WHERE (no PREWHERE) on its sort-key prefix.
pub fn slo_coverage_sql(service: &str, time_range: &TimeRange, is_clustered: bool) -> String {
    let svc = escape_string(service);
    let lo = time_range.start - chrono::Duration::seconds(SLO_COVERAGE_MAX_GAP_SECS);
    let red = otel_read_table("otel_service_red_1m", is_clustered);
    let red_ref = otel_read_table_ref("otel_service_red_1m", is_clustered);
    let hourly = otel_read_table("otel_metrics_1h", is_clustered);
    let hourly_ref = otel_read_table_ref("otel_metrics_1h", is_clustered);
    format!(
        "SELECT length(a) AS samples,\n       \
                if(length(a) > 0, toUnixTimestamp(a[1]), 0) AS first_seen,\n       \
                if(length(a) > 1, arrayMax(arrayDifference(arrayMap(x -> toInt64(toUnixTimestamp(x)), a))), 0) AS max_gap_secs\n\
         FROM (\n  \
           SELECT arraySort(groupUniqArray(seen)) AS a FROM (\n    \
             SELECT {red_ref}.minute AS seen FROM {red}\n    \
             WHERE {red_ref}.minute BETWEEN '{lo_s}' AND '{hi_s}' AND service_name = '{svc}'\n    \
             UNION ALL\n    \
             SELECT toDateTime({hourly_ref}.hour, 'UTC') AS seen FROM {hourly}\n    \
             WHERE {hourly_ref}.hour BETWEEN '{lo_h}' AND '{hi_us}' AND service_name = '{svc}'\n  \
           )\n\
         )",
        // The RED `minute` is a DateTime (second precision); the hourly
        // rollup's `hour` is DateTime64 (microsecond literal). The hourly
        // lower bound is floored to the hour so the bucket holding `lo` counts.
        lo_s = crate::sql_hygiene::format_ch_bound(&lo),
        hi_s = crate::sql_hygiene::format_ch_bound(&time_range.end),
        lo_h = crate::sql_hygiene::format_ch_bound_micros(
            &chrono::DurationRound::duration_trunc(lo, chrono::Duration::hours(1)).unwrap_or(lo)
        ),
        hi_us = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// Coverage verdict for one SLO window (NAN-3894). Complete iff the target
/// service
///   - has activity at or before the window start (service-start semantics:
///     a service first seen inside the window has not been observed for the
///     whole window), and
///   - shows no gap longer than [`SLO_COVERAGE_MAX_GAP_SECS`] between
///     consecutive activity samples from there on.
///
/// `window_reaches_span_ttl`: rows before the start of a window as long as
/// the span TTL are being reaped, so for such a window activity within one
/// tolerance after the start stands in for "at or before". A trailing gap
/// (the service went silent before `end`) is NOT partial: that is a live
/// outage, reported as such rather than hidden.
pub fn slo_coverage_complete(
    samples: u64,
    first_seen_unix: i64,
    max_gap_secs: i64,
    window_start: chrono::DateTime<chrono::Utc>,
    window_reaches_span_ttl: bool,
) -> bool {
    let allowed_first = window_start.timestamp()
        + if window_reaches_span_ttl { SLO_COVERAGE_MAX_GAP_SECS } else { 0 };
    samples > 0 && first_seen_unix <= allowed_first && max_gap_secs <= SLO_COVERAGE_MAX_GAP_SECS
}

// ============================================================================
// Observability console — Infra (host inventory) (NAN-1537)
// ============================================================================
//
// The Infra waffle reads `otel_metrics`, keyed by host =
// `resource_attributes['host.name']`. Each host's gauges are the LATEST value
// per (host, metric_name) — `argMax(value, timestamp)` — over the window, so a
// host that stopped reporting still shows its last reading rather than an
// average that drags toward zero. The host-status thresholds and the
// percent-scaling of `system.cpu.utilization` (OTLP reports it 0..1) live in
// the glue; the SQL just surfaces the four raw gauges + a group label.

/// Filters for the Infra host inventory (NAN-1543). All optional; each
/// `None`/empty field drops its predicate so the default (no params) is the
/// historical "every host" behavior.
///
/// `q` / `group` / `env` are PUSHED INTO the SQL WHERE (on the host name and the
/// `resource_attributes` map). `status` is derived from the assembled CPU/mem
/// percentages, so it is applied POST-AGGREGATION in the glue; paging
/// (`limit`/`offset`) likewise slices the post-status set. The SQL reads the
/// bounded top set so the glue can compute the total + has-more signal.
#[derive(Debug, Clone, Default)]
pub struct InfraHostsFilters<'a> {
    /// Case-insensitive substring match on the host name.
    pub q: Option<&'a str>,
    /// Exact match on `resource_attributes['host.group']`.
    pub group: Option<&'a str>,
    /// Exact match on `resource_attributes['deployment.environment']`.
    pub env: Option<&'a str>,
}

/// Per-second rate of one cumulative counter within a host's GROUP BY row
/// (NAN-4902 lane F review). Samples are ordered by time and every
/// consecutive delta is summed: a negative delta is a counter reset (reboot),
/// which contributes the post-reset value rather than dropping or netting
/// the window. Divided by the time the samples span; `NULL` with fewer than
/// two samples or a zero span.
fn counter_rate_expr(metric: &str) -> String {
    let samples = format!(
        "arrayMap(p -> p.2, arraySort(p -> p.1, groupArrayIf((timestamp, value), metric_name = '{metric}')))"
    );
    format!(
        "if(countIf(metric_name = '{metric}') >= 2, \
arraySum(arrayMap((d, v) -> if(d >= 0, d, v), arrayPopFront(arrayDifference({samples})), arrayPopFront({samples}))) \
/ nullIf(dateDiff('millisecond', minIf(timestamp, metric_name = '{metric}'), maxIf(timestamp, metric_name = '{metric}')) / 1000.0, 0), NULL)"
    )
}

/// SQL for the Infra host inventory (`GET /api/search/infra/hosts`).
///
/// NAN-3972: the inventory also carries Kubernetes nodes and pods — the
/// latest `nano.infra.kind` (`node` | `pod`), `k8s.node.name`,
/// `k8s.pod.name`, `k8s.namespace.name`, `k8s.workload.name`,
/// `k8s.pod.phase`, `nano.cluster`, `cloud.region`, `host.type` resource
/// attributes; CPU cores (`system.cpu.usage` / `system.cpu.logical.count`),
/// memory bytes, `k8s.pod.restarts`, `nano.infra.health` (0 ok, 1 warn, 2
/// bad); and a network rate from the cumulative `system.network.io.total`
/// counter delta. Metadata is the latest non-empty value per row, so the
/// `group` filter is a HAVING on the aggregated label. The collector recipe
/// that emits these attributes is `docs/observability/kubernetes-collector.md`.
///
/// NAN-4028: when system.* series are absent, raw node-exporter memory/load
/// gauges and per-scrape interface-counter sums supply the same columns.
/// Existing OTel readings, including zero, always take precedence.
///
/// One row per host over `[time_range]` on `timestamp` (partition-pruned),
/// reading from `otel_metrics`. Host identity is
/// `resource_attributes['host.name']`; the group label is
/// `resource_attributes['host.group']` falling back to `service_name`. Each of
/// the four tracked gauges is the latest reading in the window via
/// `argMaxIf(value, timestamp, metric_name = '…')` so a single GROUP BY host
/// yields all four columns without four self-joins:
///   - `cpu_util`  — `system.cpu.utilization` (0..1; glue ×100 → `cpu_pct`)
///   - `mem_util`  — `system.memory.utilization` (0..1; glue ×100 → `mem_pct`)
///   - `load_1m`   — `system.cpu.load_average.1m`
///   - `net_io`    — `system.network.io` (bytes; glue → `net_bytes_per_sec`)
///
/// Hosts with an empty `host.name` are dropped (a metric with no host can't be
/// placed in the inventory). `argMaxIf` returns the metric type's default (0)
/// when a host never reported a given gauge; the glue maps an all-zero gauge to
/// a `null` field so the FE renders "–" rather than a fake 0. Single
/// time-bound WHERE (NAN-1412) in both the sample CTE and the outer read,
/// bounded `LIMIT 10000` (host cardinality is fleet-bounded, not
/// data-volume-bounded). NAN-1543 pushes the optional `q`/`env` filters into
/// the WHERE (`group` is a HAVING, see above).
pub fn infra_hosts_sql(
    time_range: &TimeRange,
    filters: &InfraHostsFilters,
    is_clustered: bool,
) -> String {
    let table = otel_read_table("otel_metrics", is_clustered);
    let table_ref = otel_read_table_ref("otel_metrics", is_clustered);
    // Pushed-down predicates on the host name + resource attributes. All values
    // lowercased (for `q`) / escaped. host.group / deployment.environment are
    // exact matches; `q` is a case-insensitive substring on the host name.
    let mut extra = String::new();
    let mut group_filter = String::new();
    if let Some(q) = filters.q {
        if !q.is_empty() {
            extra.push_str(&format!(
                "\n  AND lower(resource_attributes['host.name']) LIKE '%{}%'",
                escape_string(&q.to_ascii_lowercase())
            ));
        }
    }
    if let Some(group) = filters.group {
        if !group.is_empty() {
            group_filter.push_str(&format!("\nHAVING host_group = '{}'", escape_string(group)));
        }
    }
    if let Some(env) = filters.env {
        if !env.is_empty() {
            extra.push_str(&format!(
                "\n  AND resource_attributes['deployment.environment'] = '{}'",
                escape_string(env)
            ));
        }
    }

    // NAN-4028: aggregate node-exporter interfaces per scrape at query time.
    // Bound both UNION branches before aggregation; keep customer OTel series.
    let node_source = format!(
        "WITH infra_raw AS (SELECT resource_attributes, attributes, service_name, timestamp, metric_name, value \
         FROM {table} WHERE timestamp BETWEEN '{start}' AND '{end}' \
         AND metric_name IN ('system.cpu.utilization', 'system.memory.utilization', 'system.cpu.load_average.1m', 'system.network.io', 'system.cpu.usage', 'system.cpu.logical.count', 'system.memory.usage', 'system.network.io.total', 'k8s.pod.restarts', 'nano.infra.health', 'node_memory_MemAvailable_bytes', 'node_memory_MemTotal_bytes', 'node_load1', 'node_network_receive_bytes_total', 'node_network_transmit_bytes_total') AND resource_attributes['host.name'] != ''{extra}), \
         infra_samples AS (SELECT resource_attributes, service_name, timestamp, metric_name, value FROM infra_raw \
         UNION ALL SELECT resource_attributes, any(service_name), timestamp, 'nano.node.network.io.total', \
         sum(value) FROM infra_raw \
         WHERE metric_name IN ('node_network_receive_bytes_total', 'node_network_transmit_bytes_total') \
         AND attributes['device'] != '' AND NOT match(attributes['device'], '^(lo|veth|cali|cni|docker|flannel)') \
         GROUP BY resource_attributes, timestamp) ",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    );

    // Prefer the OTel network counter; node-exporter interface sums only
    // when the host reports no OTel network series at all.
    let net_rate = format!(
        "if(countIf(metric_name IN ('system.network.io.total', 'system.network.io')) > 0, {otel}, {node})",
        otel = counter_rate_expr("system.network.io.total"),
        node = counter_rate_expr("nano.node.network.io.total"),
    );
    format!(
        "{node_source}SELECT resource_attributes['host.name'] AS host,\n       \
                if(countIf(resource_attributes['host.group'] != '') > 0, argMaxIf(resource_attributes['host.group'], timestamp, resource_attributes['host.group'] != ''), any(service_name)) AS host_group,\n       \
                argMaxIf(resource_attributes['nano.infra.kind'], timestamp, resource_attributes['nano.infra.kind'] != '') AS kind,\n       \
                argMaxIf(resource_attributes['k8s.node.name'], timestamp, resource_attributes['k8s.node.name'] != '') AS node_name,\n       \
                argMaxIf(resource_attributes['k8s.pod.name'], timestamp, resource_attributes['k8s.pod.name'] != '') AS pod_name,\n       \
                argMaxIf(resource_attributes['k8s.namespace.name'], timestamp, resource_attributes['k8s.namespace.name'] != '') AS namespace,\n       \
                argMaxIf(resource_attributes['k8s.workload.name'], timestamp, resource_attributes['k8s.workload.name'] != '') AS workload,\n       \
                argMaxIf(resource_attributes['k8s.pod.phase'], timestamp, resource_attributes['k8s.pod.phase'] != '') AS phase,\n       \
                argMaxIf(resource_attributes['nano.cluster'], timestamp, resource_attributes['nano.cluster'] != '') AS cluster,\n       \
                argMaxIf(resource_attributes['cloud.region'], timestamp, resource_attributes['cloud.region'] != '') AS region,\n       \
                argMaxIf(resource_attributes['host.type'], timestamp, resource_attributes['host.type'] != '') AS instance_type,\n       \
                argMaxIf(value, timestamp, metric_name = 'system.cpu.usage') AS cpu_cores,\n       \
                countIf(metric_name = 'system.cpu.usage') AS cpu_cores_n,\n       \
                argMaxIf(value, timestamp, metric_name = 'system.cpu.logical.count') AS cpu_count,\n       \
                countIf(metric_name = 'system.cpu.logical.count') AS cpu_count_n,\n       \
                argMaxIf(value, timestamp, metric_name = 'system.memory.usage') AS mem_bytes,\n       \
                countIf(metric_name = 'system.memory.usage') AS mem_bytes_n,\n       \
                argMaxIf(value, timestamp, metric_name = 'k8s.pod.restarts') AS restarts,\n       \
                countIf(metric_name = 'k8s.pod.restarts') AS restarts_n,\n       \
                argMaxIf(value, timestamp, metric_name = 'nano.infra.health') AS health,\n       \
                countIf(metric_name = 'nano.infra.health') AS health_n,\n       \
                {net_rate} AS net_rate,\n       \
                argMaxIf(value, timestamp, metric_name = 'system.cpu.utilization') AS cpu_util,\n       \
                if(countIf(metric_name = 'system.memory.utilization') > 0, argMaxIf(value, timestamp, metric_name = 'system.memory.utilization'), if(countIf(metric_name = 'node_memory_MemAvailable_bytes') > 0 AND argMaxIf(value, timestamp, metric_name = 'node_memory_MemTotal_bytes') > 0, 1 - argMaxIf(value, timestamp, metric_name = 'node_memory_MemAvailable_bytes') / nullIf(argMaxIf(value, timestamp, metric_name = 'node_memory_MemTotal_bytes'), 0), NULL)) AS mem_util,\n       \
                if(countIf(metric_name = 'system.cpu.load_average.1m') > 0, argMaxIf(value, timestamp, metric_name = 'system.cpu.load_average.1m'), argMaxIf(value, timestamp, metric_name = 'node_load1')) AS load_1m,\n       \
                argMaxIf(value, timestamp, metric_name = 'system.network.io') AS net_io,\n       \
                countIf(metric_name = 'system.cpu.utilization') AS cpu_n,\n       \
                if(countIf(metric_name = 'system.memory.utilization') > 0, countIf(metric_name = 'system.memory.utilization'), if(countIf(metric_name = 'node_memory_MemAvailable_bytes') > 0 AND argMaxIf(value, timestamp, metric_name = 'node_memory_MemTotal_bytes') > 0, 1, 0)) AS mem_n,\n       \
                (countIf(metric_name = 'system.cpu.load_average.1m') + countIf(metric_name = 'node_load1')) AS load_n,\n       \
                countIf(metric_name = 'system.network.io') AS net_n\n\
         FROM infra_samples AS {table_ref}\n\
         WHERE {table_ref}.timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND metric_name IN ('system.cpu.utilization', 'system.memory.utilization', 'system.cpu.load_average.1m', 'system.network.io', 'system.cpu.usage', 'system.cpu.logical.count', 'system.memory.usage', 'system.network.io.total', 'k8s.pod.restarts', 'nano.infra.health', 'node_memory_MemAvailable_bytes', 'node_memory_MemTotal_bytes', 'node_load1', 'nano.node.network.io.total') AND resource_attributes['host.name'] != ''{extra}\n\
         GROUP BY host{group_filter}\n\
         ORDER BY host ASC\n\
         LIMIT 10000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

// ============================================================================
// Observability console — RUM (real user monitoring) (NAN-1537)
// ============================================================================
//
// RUM blends two OTLP tables:
//   - web vitals (LCP/INP/CLS) are p75 of the `web.vitals.*` metric_names from
//     `otel_metrics`;
//   - page views, JS errors and the top-pages/recent-errors breakdowns come
//     from `otel_spans`, where a RUM page span carries `attributes['page.url']`
//     (or a `pageview%` span_name) and a JS error span carries
//     `status_code = 'ERROR'` + `attributes['exception.type']`.
// Each is a separate bounded read; the glue assembles the single RUM contract.

/// SQL for the RUM web-vitals scalar block: p75 of each `web.vitals.*` metric
/// over `[time_range]` from `otel_metrics`, in one scalar row (NAN-1537).
///
/// `quantileTDigest(0.75)` matches this module's quantile convention. LCP/INP
/// are reported in ms, CLS is unitless — the SQL surfaces the raw p75 of each;
/// the glue maps them to `lcp_ms`/`inp_ms`/`cls` and nulls a vital with no data
/// points (the `*_n` count companions let the glue tell "0.0 p75" from "no
/// data"). Single time-bound WHERE, no GROUP BY (one row), `LIMIT 1`.
/// NAN-1543: an `env` filter (from [`RumFilters`]) scopes the vitals; page /
/// browser don't apply to metric rows (they carry no such attribute).
pub fn rum_web_vitals_sql(time_range: &TimeRange, filters: &RumFilters, is_clustered: bool) -> String {
    let table = otel_read_table("otel_metrics", is_clustered);
    let table_ref = otel_read_table_ref("otel_metrics", is_clustered);
    format!(
        "SELECT quantileTDigestIf(0.75)(value, metric_name = 'web.vitals.lcp') AS lcp_ms,\n       \
                quantileTDigestIf(0.75)(value, metric_name = 'web.vitals.inp') AS inp_ms,\n       \
                quantileTDigestIf(0.75)(value, metric_name = 'web.vitals.cls') AS cls,\n       \
                countIf(metric_name = 'web.vitals.lcp') AS lcp_n,\n       \
                countIf(metric_name = 'web.vitals.inp') AS inp_n,\n       \
                countIf(metric_name = 'web.vitals.cls') AS cls_n\n\
         FROM {table}\n\
         WHERE {table_ref}.timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND metric_name IN ('web.vitals.lcp', 'web.vitals.inp', 'web.vitals.cls'){env}\n\
         LIMIT 1",
        env = filters.metrics_predicate(),
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// Filters for the RUM summary (NAN-1543). All optional; each `None`/empty
/// field drops its predicate so the default (no params) is the historical
/// "all traffic" RUM summary.
///
/// `page` is a case-insensitive substring on the page URL/route; `browser` and
/// `env` are exact matches. They are pushed into the spans WHERE (page/browser
/// only exist on spans); `env` is ALSO pushed into the web-vitals metrics WHERE
/// (it lives on `resource_attributes` of both tables). `page`/`browser` cannot
/// scope the metrics-sourced web vitals (those rows have no page/browser
/// attribute), so a `page`/`browser` filter narrows the span-derived blocks
/// only — the vitals reflect the `env` scope.
#[derive(Debug, Clone, Default)]
pub struct RumFilters<'a> {
    /// Case-insensitive substring on `attributes['page.url']` (page / route).
    pub page: Option<&'a str>,
    /// Exact match on `attributes['browser.name']`.
    pub browser: Option<&'a str>,
    /// Exact match on `resource_attributes['deployment.environment']`.
    pub env: Option<&'a str>,
}

impl RumFilters<'_> {
    /// The spans-side predicate fragment (a leading `\n  AND …` chain, empty
    /// when no filter is set). Pushed into the page-views / top-pages /
    /// recent-errors WHERE. `page` is a case-insensitive substring; `browser`
    /// and `env` are exact matches; all values escaped.
    fn spans_predicate(&self) -> String {
        let mut s = String::new();
        if let Some(page) = self.page {
            if !page.is_empty() {
                s.push_str(&format!(
                    "\n  AND lower(attributes['page.url']) LIKE '%{}%'",
                    escape_string(&page.to_ascii_lowercase())
                ));
            }
        }
        if let Some(browser) = self.browser {
            if !browser.is_empty() {
                s.push_str(&format!(
                    "\n  AND attributes['browser.name'] = '{}'",
                    escape_string(browser)
                ));
            }
        }
        if let Some(env) = self.env {
            if !env.is_empty() {
                s.push_str(&format!(
                    "\n  AND resource_attributes['deployment.environment'] = '{}'",
                    escape_string(env)
                ));
            }
        }
        s
    }

    /// The metrics-side predicate fragment — only `env` (web-vital metric rows
    /// carry no page/browser attribute). Leading `\n  AND …`, empty when no env.
    fn metrics_predicate(&self) -> String {
        match self.env {
            Some(env) if !env.is_empty() => format!(
                "\n  AND resource_attributes['deployment.environment'] = '{}'",
                escape_string(env)
            ),
            _ => String::new(),
        }
    }
}

/// A page-view span = one with a non-empty `attributes['page.url']` OR a
/// `span_name` starting `pageview`. Shared predicate so the count, the series,
/// and the top-pages query all agree on what a page view is.
const RUM_PAGEVIEW_PREDICATE: &str =
    "(attributes['page.url'] != '' OR startsWith(span_name, 'pageview'))";

/// A JS-error span = `status_code = 'ERROR'` carrying an `exception.type`
/// attribute (a RUM error report, distinct from a backend 5xx).
const RUM_JS_ERROR_PREDICATE: &str =
    "(status_code = 'ERROR' AND attributes['exception.type'] != '')";

/// SQL for the RUM page-view totals + time series block (NAN-1537), from
/// `otel_spans`. One scalar-ish read bucketed every `step_secs` seconds:
///   - `bucket`      — interval start (glue → `page_views_series[].t`)
///   - `views`       — page-view spans in the bucket (→ `…[].v`; SUM → `page_views`)
///   - `js_errors`   — JS-error spans in the bucket
/// The glue sums `views`/`js_errors` across buckets for the scalar totals and
/// keeps the per-bucket `views` for the series. `step_secs` clamps ≥1. Single
/// time-bound WHERE on `start_time` (partition pruning), GROUP BY bucket.
/// NAN-1543: the optional [`RumFilters`] page/browser/env predicates are pushed
/// into the WHERE so the totals + series reflect the filtered traffic.
pub fn rum_pageviews_series_sql(
    time_range: &TimeRange,
    step_secs: u64,
    filters: &RumFilters,
    is_clustered: bool,
) -> String {
    let step = step_secs.max(1);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT toStartOfInterval(start_time, toIntervalSecond({step})) AS bucket,\n       \
                countIf({pv}) AS views,\n       \
                countIf({err}) AS js_errors\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'{extra}\n\
         GROUP BY bucket\n\
         ORDER BY bucket ASC\n\
         LIMIT 100000",
        pv = RUM_PAGEVIEW_PREDICATE,
        err = RUM_JS_ERROR_PREDICATE,
        extra = filters.spans_predicate(),
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL for the RUM top-pages breakdown (NAN-1537), from `otel_spans`. GROUP BY
/// page (`attributes['page.url']`) over the page-view spans in `[time_range]`,
/// busiest first, capped at `limit` (clamped `[1, 100]`, default 10). Per page:
/// view count + p75 LCP sourced from the page-view spans' `attributes['web.vitals.lcp']`
/// (RUM spans carry their own LCP attribute; `toFloat64OrNull` tolerates a
/// missing/non-numeric value and `quantileTDigestIf` skips the nulls). The glue
/// maps `lcp_ms`'s null/absence to a `null` field. NAN-1543: the optional
/// [`RumFilters`] page/browser/env predicates are pushed into the WHERE.
pub fn rum_top_pages_sql(
    time_range: &TimeRange,
    limit: Option<u32>,
    filters: &RumFilters,
    is_clustered: bool,
) -> String {
    let lim = limit.unwrap_or(10).clamp(1, 100);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT attributes['page.url'] AS page,\n       \
                count() AS views,\n       \
                quantileTDigestIf(0.75)(toFloat64OrNull(attributes['web.vitals.lcp']), toFloat64OrNull(attributes['web.vitals.lcp']) IS NOT NULL) AS lcp_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n  \
           AND attributes['page.url'] != ''{extra}\n\
         GROUP BY page\n\
         ORDER BY views DESC\n\
         LIMIT {lim}",
        extra = filters.spans_predicate(),
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL for the RUM recent-errors sample (NAN-1537), from `otel_spans`. The most
/// recent JS-error spans in `[time_range]`, capped at `limit` (clamped
/// `[1, 200]`, default 20). Surfaces the error message
/// (`attributes['exception.message']` falling back to `status_message`), the
/// page (`attributes['page.url']`), and `start_time` (glue → rfc3339 `ts`). A
/// sampling, not an aggregate — raw rows with a tight LIMIT, most recent first.
/// NAN-1543: the optional [`RumFilters`] page/browser/env predicates are pushed
/// into the WHERE.
pub fn rum_recent_errors_sql(
    time_range: &TimeRange,
    limit: Option<u32>,
    filters: &RumFilters,
    is_clustered: bool,
) -> String {
    let lim = limit.unwrap_or(20).clamp(1, 200);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT if(attributes['exception.message'] != '', attributes['exception.message'], status_message) AS message,\n       \
                attributes['page.url'] AS page,\n       \
                formatDateTime(start_time, '%Y-%m-%dT%H:%i:%S.%fZ') AS ts,\n       \
                src_ip,\n       \
                user,\n       \
                attributes['session.id'] AS session\n\
         FROM {table}\n\
         WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n  \
           AND {err}{extra}\n\
         ORDER BY start_time DESC\n\
         LIMIT {lim}",
        err = RUM_JS_ERROR_PREDICATE,
        extra = filters.spans_predicate(),
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

// ============================================================================
// Observability console — Synthetics check results summary (NAN-1538)
// ============================================================================
//
// Synthetic *definitions* live in PostgreSQL (`observability_synthetic_checks`,
// migration 210); each scheduled run records a row in ClickHouse
// (`synthetic_check_results`, migration 142). The api layer reads the defs from
// PG and joins per-check summaries from these CH queries.

/// SQL for the per-check rollup over the last `window_days` of
/// `synthetic_check_results` (NAN-1538): one row per `check_id` with the total
/// run count, success count (→ glue `uptime_pct = good/total*100`), and p50
/// latency (`quantileTDigest(0.50)(latency_ms)`). `check_id` is the synthetic
/// def's UUID stringified — the api layer passes the exact set it cares about,
/// but the summary scans all checks in the window and the glue keys by id, so no
/// id list is interpolated (no injection surface, and a check with zero runs
/// simply has no row → glue defaults to 0% / null). `window_days` is the rolling
/// window; the time bound stays a plain WHERE on `timestamp` for partition
/// pruning. Bounded `LIMIT 100000` (check cardinality is config-bounded).
pub fn synthetic_summary_sql(time_range: &TimeRange, is_clustered: bool) -> String {
    let table = otel_read_table("synthetic_check_results", is_clustered);
    let table_ref = otel_read_table_ref("synthetic_check_results", is_clustered);
    format!(
        "SELECT check_id,\n       \
                count() AS total,\n       \
                sum(success) AS good,\n       \
                quantileTDigest(0.50)(latency_ms) AS p50_latency_ms\n\
         FROM {table}\n\
         WHERE {table_ref}.timestamp BETWEEN '{start}' AND '{end}'\n\
         GROUP BY check_id\n\
         ORDER BY check_id ASC\n\
         LIMIT 100000",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL for the last-N run history of one synthetic check (NAN-1538), the
/// uptime-bar sparkline. Most-recent `limit` rows (clamped `[1, 365]`, default
/// 90) for `check_id` over `[time_range]`, each `{success, latency_ms, ts}`.
/// `check_id` is escaped. The api glue REVERSES the rows to chronological order
/// for the bar (we order DESC here to take the newest `limit` cheaply). Raw rows
/// (a sampling) with a tight LIMIT, time-bound WHERE on `timestamp`.
pub fn synthetic_history_sql(
    check_id: &str,
    time_range: &TimeRange,
    limit: Option<u32>,
    is_clustered: bool,
) -> String {
    let id = escape_string(check_id);
    let lim = limit.unwrap_or(90).clamp(1, 365);
    let table = otel_read_table("synthetic_check_results", is_clustered);
    let table_ref = otel_read_table_ref("synthetic_check_results", is_clustered);
    format!(
        "SELECT success,\n       \
                latency_ms,\n       \
                formatDateTime(timestamp, '%Y-%m-%dT%H:%i:%S.%fZ') AS ts\n\
         FROM {table}\n\
         WHERE {table_ref}.timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND check_id = '{id}'\n\
         ORDER BY timestamp DESC\n\
         LIMIT {lim}",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

// ============================================================================
// Observability ↔ Security convergence — service security signals (NAN-1542)
// ============================================================================
//
// The service-detail view cross-links to the SECURITY world: "which detections
// fired against the hosts/IPs this service runs on?". Two bounded steps:
//   1. resolve the service's distinct entities (src_ip + host) from `otel_spans`
//      over the window ([`service_entities_sql`]) — a bounded top set;
//   2. find security DETECTION signals whose `risk_entity` is one of those
//      entities, over the same window ([`security_signals_for_entities_sql`]).
// The `signals` table (init.sql) is the cheapest correct ClickHouse source: it
// carries `rule_name`, `severity`, `timestamp`, and the matched `risk_entity`
// (the detection's configured entity field — typically src_ip / dest_ip /
// src_host) WITHOUT a logs join. Every entity is escaped; both reads carry a
// bounded LIMIT and a single time-bound WHERE (NAN-1412).

/// Hard cap on the number of distinct entities (src_ip + host) resolved for a
/// service before they are fed into the signal lookup's `IN (...)` list. Keeps
/// the second query's predicate bounded regardless of service fan-out.
pub const SERVICE_ENTITY_CAP: u32 = 100;

/// SQL for the distinct non-empty entities (src_ip + host) a service touched
/// over `[time_range]`, from `otel_spans` (NAN-1542). One column `entity`,
/// `arrayJoin`ed from the `src_ip` and `host` span columns in a single scan —
/// the previous `UNION ALL` read the same granules twice under an identical
/// predicate (NAN-1632 3.14). The empty filter MUST stay on the OUTER level:
/// a same-level `WHERE entity != ''` gets the `arrayJoin([...])` expression
/// alias-substituted into it, which is a second independent arrayJoin, not a
/// filter on the projected one. Bounded by `SERVICE_ENTITY_CAP` so the
/// downstream signal `IN (...)` stays small. `service` is escaped; single
/// time-bound WHERE on `start_time`.
pub fn service_entities_sql(service: &str, time_range: &TimeRange, is_clustered: bool) -> String {
    let svc = escape_string(service);
    let table = otel_read_table("otel_spans", is_clustered);
    let table_ref = otel_read_table_ref("otel_spans", is_clustered);
    format!(
        "SELECT DISTINCT entity FROM (\n  \
           SELECT arrayJoin([src_ip, host]) AS entity\n  \
           FROM {table}\n  \
           WHERE {table_ref}.start_time BETWEEN '{start}' AND '{end}'\n    \
             AND service_name = '{svc}'\n\
         )\n\
         WHERE entity != ''\n\
         LIMIT {cap}",
        cap = SERVICE_ENTITY_CAP,
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

/// SQL for security DETECTION signals whose matched `risk_entity` is one of the
/// supplied `entities` (the service's hosts/IPs), over `[time_range]` from the
/// `signals` table (NAN-1542). Returns, most recent first:
///   - `ts`          — signal timestamp (rfc3339);
///   - `rule_name`   — the detection rule name;
///   - `risk_entity` — the matched entity (the glue maps it to `src_ip`/`src_host`
///     by testing membership in the ip / host sets it already holds);
///   - `severity`    — the signal severity.
///
/// Every entity is escaped and the list is the `risk_entity IN (...)` predicate
/// (which engages the `idx_risk_entity` bloom). An EMPTY `entities` slice yields
/// a query that matches nothing (`risk_entity IN ('')` would false-positive on a
/// literal-empty entity, so we emit an explicit `0` guard) — the caller should
/// skip the round trip entirely when there are no entities, but the SQL is safe
/// either way. Bounded `LIMIT` (clamped `[1, 1000]`, default 100); single
/// time-bound WHERE on `timestamp`.
pub fn security_signals_for_entities_sql(
    entities: &[String],
    time_range: &TimeRange,
    limit: Option<u32>,
    is_clustered: bool,
) -> String {
    let lim = limit.unwrap_or(100).clamp(1, 1000);
    // `signals` is cluster-distributed (NAN-1721 O1): route the read through the
    // wrapper so the security-convergence panel sees all shards, not just one.
    let signals = otel_read_table("signals", is_clustered);
    let signals_ref = otel_read_table_ref("signals", is_clustered);
    // Build the escaped IN-list. Empty → an unsatisfiable predicate so the
    // statement is still valid SQL and returns no rows.
    let entity_pred = if entities.is_empty() {
        "0".to_string()
    } else {
        let list = entities
            .iter()
            .map(|e| format!("'{}'", escape_string(e)))
            .collect::<Vec<_>>()
            .join(", ");
        format!("risk_entity IN ({list})")
    };
    format!(
        "SELECT formatDateTime(timestamp, '%Y-%m-%dT%H:%i:%S.%fZ') AS ts,\n       \
                rule_name,\n       \
                risk_entity,\n       \
                severity\n\
         FROM {signals}\n\
         WHERE {signals_ref}.timestamp BETWEEN '{start}' AND '{end}'\n  \
           AND ({entity_pred})\n\
         ORDER BY timestamp DESC\n\
         LIMIT {lim}",
        start = crate::sql_hygiene::format_ch_bound_micros(&time_range.start),
        end = crate::sql_hygiene::format_ch_bound_micros(&time_range.end),
    )
}

#[cfg(test)]
mod tests;
