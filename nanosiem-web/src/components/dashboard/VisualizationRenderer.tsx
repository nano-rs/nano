// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * VisualizationRenderer Component
 * 
 * Renders different visualization types based on configuration.
 * Supports bar, line, area, pie charts using Recharts,
 * table visualization with sorting and pagination,
 * single value metric with thresholds, and timeline visualization.
 * 
 * Requirements: 3.1, 3.4, 3.5, 3.6, 3.7, 3.8
 */

import { useEffect, useState, useMemo } from 'react';
import { formatInTimeZone } from 'date-fns-tz';
import {
  BarChart,
  Bar,
  LineChart,
  Line,
  AreaChart,
  Area,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Legend,
} from 'recharts';
import { Button } from '@/components/ui/button';
import { FieldName } from '@/components/ui/field-label';
import { ChevronUp, ChevronDown, ChevronLeft, ChevronRight, TrendingUp, TrendingDown, Minus } from 'lucide-react';
import type { VisualizationType, VisualizationConfig, TableColumnConfig } from '@/lib/api';
import type { DrilldownPayload } from './drilldown';
import { TreeVisualization, type TreeNode } from '@/components/search/TreeVisualization';
import { RankedBarChart } from '@/components/search/RankedBarChart';
import { TransactionCards } from '@/components/search/TransactionCards';
import { FlowVisualization } from '@/components/search/FlowVisualization';
import {
  formatResultCell,
  formatTimeValue,
  formatUtcDateTime,
  isHiddenResultColumn,
  isTimeColumn,
} from '@/components/search/result-cell-format';
import { useIsOcsfOptional, useKnownSchemaFieldsOptional } from '@/hooks/useSchemaFieldMap';
import { parseTimestampAsUTC } from '@/lib/parse-timestamp-utc';
import { formatVendorField, type FormatVendorFieldOptions } from '@/lib/vendor-fields';
import {
  CHART_AXIS_LINE,
  CHART_AXIS_TEXT,
  CHART_OTHER,
  CHART_SERIES,
  CHART_VALUE_TEXT,
} from '@/lib/chart-colors';

// Chart color palette matching the dark theme
// Uses CSS variable colors from index.css for consistency
// Primary colors: blue, green, yellow, red (matching chart-1 through chart-5)
// Extended palette for additional series
const CHART_COLORS = CHART_SERIES;

// Consistent axis styling for dark theme
const AXIS_STYLE = {
  stroke: CHART_AXIS_LINE,
  fontSize: 10,
  fontFamily: 'var(--font-mono)',
  tickLine: false,
  axisLine: false,
};

// Tooltip styling - uses CSS variables for theme awareness
const TOOLTIP_STYLE: React.CSSProperties = {
  backgroundColor: 'var(--popover)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius-md)',
  color: 'var(--popover-foreground)',
  fontFamily: 'var(--font-mono)',
  fontSize: '11px',
};

// Label styling for tooltips
const TOOLTIP_LABEL_STYLE: React.CSSProperties = {
  color: 'var(--muted-foreground)',
  fontFamily: 'var(--font-mono)',
  fontSize: '11px',
};

// Compact format for fixed-size containers (donut center, single-value KPI, Y axes).
// Below 10k stays comma-separated for legibility; above uses 5.5M / 12.3K so the
// digits fit inside axes and KPI cards cleanly.
// eslint-disable-next-line react-refresh/only-export-components -- pure number formatter exported for tests
export function formatCompactNumber(n: number): string {
  if (!Number.isFinite(n)) return String(n);
  if (Math.abs(n) < 10_000) {
    return Number.isInteger(n)
      ? n.toLocaleString()
      : n.toLocaleString(undefined, { maximumFractionDigits: 2 });
  }
  return new Intl.NumberFormat('en-US', {
    notation: 'compact',
    maximumFractionDigits: 1,
  }).format(n);
}

/** Format a chart tooltip numeric value cleanly without raw floating-point noise. */
function formatTooltipValue(value: unknown): string {
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return String(value);
    return Number.isInteger(value)
      ? value.toLocaleString()
      : value.toLocaleString(undefined, { maximumFractionDigits: 2 });
  }
  if (value === null || value === undefined) return '-';
  return String(value);
}

const TOP_N_SERIES = 10;
const MAX_PIE_SLICES = 10;
const MIN_PLAUSIBLE_EPOCH_MS = 946_684_800_000;
const MIN_PLAUSIBLE_EPOCH_S = 946_684_800;

function seriesFillColor(key: string, index: number, syntheticOtherKey?: string): string {
  return syntheticOtherKey !== undefined && key === syntheticOtherKey
    ? CHART_OTHER
    : CHART_COLORS[index % CHART_COLORS.length];
}

function isJsonArrayString(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return false;
  try {
    return Array.isArray(JSON.parse(trimmed));
  } catch {
    return false;
  }
}

/**
 * Format an axis tick value for Bar, Line, Area, and Timeline charts.
 * Epoch-ms / ISO / naive UTC timestamps render cleanly in UTC; categorical
 * labels are formatted via `formatResultCell` and truncated cleanly when `maxLength` is set.
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure axis tick formatter exported for tests
export function formatAxisTick(
  value: unknown,
  opts: {
    isTimeSeries?: boolean;
    spanMs?: number;
    labelKey?: string;
    maxLength?: number;
  } = {},
): string {
  const treatAsTime =
    opts.isTimeSeries === true ||
    (opts.labelKey ? isTimeColumn(opts.labelKey) || isTimeLikeKey(opts.labelKey) : false);
  if (treatAsTime) {
    const ms = parseTimeMs(value);
    if (ms !== null) {
      const pattern =
        opts.spanMs !== undefined && opts.spanMs >= 86_400_000
          ? 'yyyy-MM-dd'
          : opts.spanMs !== undefined && opts.spanMs < 60_000
            ? 'HH:mm:ss'
            : 'MM/dd HH:mm';
      try {
        return formatInTimeZone(new Date(ms), 'UTC', pattern);
      } catch {
        // fall through
      }
    }
  }
  const formatted = formatResultCell(value, opts.labelKey) || String(value ?? '');
  if (opts.maxLength && formatted.length > opts.maxLength) {
    return `${formatted.slice(0, Math.max(1, opts.maxLength - 1))}…`;
  }
  return formatted;
}

/**
 * Format a tooltip heading label (full UTC timestamp for time axes; full
 * untruncated value for categorical axes).
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure tooltip label formatter exported for tests
export function formatTooltipLabel(
  label: unknown,
  opts: { isTimeSeries?: boolean; labelKey?: string } = {},
): string {
  const treatAsTime =
    opts.isTimeSeries === true ||
    (opts.labelKey ? isTimeColumn(opts.labelKey) || isTimeLikeKey(opts.labelKey) : false);
  if (treatAsTime) {
    const ms = parseTimeMs(label);
    if (ms !== null) {
      const utc = formatUtcDateTime(new Date(ms));
      if (utc) return utc;
    }
  }
  return formatResultCell(label, opts.labelKey) || String(label ?? '');
}

// ---------------------------------------------------------------------------
// Column-role classification (DSH6 / DSH30 / DSH31 / DSH32 / DSH53)
//
// Search results arrive as objects with alphabetized keys and JSON-typed values,
// so `typeof` alone cannot tell a numeric GROUP-BY (dest_port, status_code,
// severity_id) from a numeric AGGREGATE (count, sum). When the panel-query
// response carries `column_order` (group-by fields first, aggregates last —
// CONTRACT 1) we use it to pick labels/values deterministically. Absent that we
// fall back to a time-key + aggregate-name heuristic so the common unaliased
// `stats count by <field>` shape is still correct.
// ---------------------------------------------------------------------------

// Aggregate output-column names nPL emits when the aggregation is not aliased.
const AGGREGATE_NAMES = new Set([
  'count', 'sum', 'avg', 'mean', 'min', 'max', 'median', 'mode', 'range',
  'stdev', 'stddev', 'var', 'variance', 'dc', 'estdc', 'distinct_count',
  'values', 'list', 'first', 'last', 'earliest', 'latest',
]);

function isAggregateName(key: string): boolean {
  const k = key.toLowerCase();
  return AGGREGATE_NAMES.has(k) || /^p\d{1,3}$/.test(k) || /^percentile\d*$/.test(k);
}

// A MEASURE is an aggregate output column (it sizes/plots as a value); every
// other column in a stats/timechart result is a DIMENSION (group-by), even when
// numeric (dest_port, status_code, severity_id). Catches unaliased aggregates
// and `<func>_<field>` forms (e.g. sum_bytes, avg_port). Fully-custom aliases
// (`... as foo`) fall through to the numeric fallback the callers apply.
const MEASURE_PREFIX =
  /^(count|sum|avg|mean|min|max|median|mode|range|stdev|stddev|var|variance|dc|estdc|distinct_count|distinct|values|list|first|last|earliest|latest|percentile|p\d{1,3})(_|$)/;
function isMeasureKey(key: string): boolean {
  return isAggregateName(key) || MEASURE_PREFIX.test(key.toLowerCase());
}

/**
 * Whether a chart's series need a legend: several series, or ONE series that
 * is a split-by value (`timechart count by severity` with only `high` in the
 * window). Without it a single split series reads as an unlabeled total
 * (NAN-5612). A single plain aggregate (`count`) stays legend-free.
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure legend predicate exported for tests
export function seriesNeedLegend(valueKeys: string[], splitSeries: boolean): boolean {
  return valueKeys.length > 1 || (splitSeries && valueKeys.length === 1);
}

/**
 * Display name for a chart series key. When `splitSeries` is true, keys are
 * data values from the split-by column (e.g. `ext.partner.io`) rather than
 * field names, so they must never be rewritten by `formatVendorField`.
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure series label helper exported for tests
export function seriesDisplayName(
  key: string,
  splitSeries: boolean,
  opts: FormatVendorFieldOptions = {},
): string {
  return splitSeries ? key : formatVendorField(key, opts).displayName;
}

function isTimeLikeKey(key: string): boolean {
  const k = key.toLowerCase();
  return k.includes('time') || k.includes('bucket') || k === 'ts' || k === '_time';
}

const MONTHS_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;
const MIN_AXIS_EPOCH_MS = 1_000_000_000_000; // 2001-09-09 UTC
const MAX_AXIS_EPOCH_MS = 4_102_444_800_000; // 2100-01-01 UTC
const MIN_AXIS_EPOCH_SEC = 1_000_000_000; // 2001-09-09 UTC (seconds)
const MAX_AXIS_EPOCH_SEC = 4_102_444_800; // 2100-01-01 UTC (seconds)
const ISO_OR_SPACE_UTC_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
const OBVIOUS_NON_TIME_KEY_RE = /(?:^|[._])(id|uid|port|count|bytes|size|code)$/;

function isObviousNonTimeKey(key: string): boolean {
  return OBVIOUS_NON_TIME_KEY_RE.test(key.trim().toLowerCase());
}

function parseEpochMsTick(value: unknown): number | null {
  const n =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d{13}$/.test(value.trim())
        ? Number(value.trim())
        : null;
  if (n === null || !Number.isFinite(n)) return null;
  return n >= MIN_AXIS_EPOCH_MS && n <= MAX_AXIS_EPOCH_MS ? n : null;
}

function parseEpochSecTick(value: unknown): number | null {
  const n =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^\d{10}$/.test(value.trim())
        ? Number(value.trim())
        : null;
  if (n === null || !Number.isFinite(n)) return null;
  return n >= MIN_AXIS_EPOCH_SEC && n <= MAX_AXIS_EPOCH_SEC ? n * 1000 : null;
}

function parseAxisTimestamp(value: unknown, allowEpochSeconds: boolean): Date | null {
  const ms = parseEpochMsTick(value);
  if (ms !== null) return new Date(ms);
  if (allowEpochSeconds) {
    const secMs = parseEpochSecTick(value);
    if (secMs !== null) return new Date(secMs);
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (ISO_OR_SPACE_UTC_RE.test(trimmed)) {
      const d = parseTimestampAsUTC(trimmed);
      if (!Number.isNaN(d.getTime())) return d;
    }
  }
  return null;
}

function formatUtcAxisDate(d: Date, spanMultiDay?: boolean): string {
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  if (spanMultiDay) {
    const mon = MONTHS_SHORT[d.getUTCMonth()];
    const day = String(d.getUTCDate()).padStart(2, '0');
    return `${mon} ${day} ${hh}:${mm}`;
  }
  return `${hh}:${mm}`;
}

/**
 * Format an X-axis tick when it carries an epoch-ms/epoch-s timestamp or an
 * ISO / space-separated UTC timestamp on a time series. Formats cleanly in UTC
 * as `HH:mm` within a day or `MMM DD HH:mm` when spanning multiple days.
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure axis time formatter exported for tests
export function formatAxisTimeValue(
  value: unknown,
  opts: { isTimeAxis?: boolean; spanMultiDay?: boolean } = {},
): string {
  const isTimeAxis = opts.isTimeAxis ?? true;
  if (!isTimeAxis) return String(value ?? '');
  const d = parseAxisTimestamp(value, true);
  if (d) return formatUtcAxisDate(d, opts.spanMultiDay);
  return String(value ?? '');
}

/** Format a chart tooltip header label cleanly in UTC for time axes. */
// eslint-disable-next-line react-refresh/only-export-components -- pure tooltip time formatter exported for tests
export function formatTooltipTimeLabel(value: unknown, isTimeAxis: boolean): string {
  if (!isTimeAxis) return String(value ?? '');
  const d = parseAxisTimestamp(value, true);
  if (d) return formatUtcDateTime(d) ?? String(value ?? '');
  return String(value ?? '');
}

// eslint-disable-next-line react-refresh/only-export-components -- pure time-axis metadata helper exported for tests
export function getTimeAxisMeta(
  rows: Record<string, unknown>[],
  labelKey: string,
  isTimeSeries: boolean,
): { isTimeAxis: boolean; spanMultiDay: boolean } {
  const values = rows
    .map((r) => r[labelKey])
    .filter((v) => v !== null && v !== undefined && v !== '');
  const explicitTimeAxis = isTimeSeries || isTimeColumn(labelKey);
  const allEpochMs =
    !isObviousNonTimeKey(labelKey) &&
    values.length > 0 &&
    values.every((v) => parseEpochMsTick(v) !== null);
  const isTimeAxis = explicitTimeAxis || allEpochMs;
  if (!isTimeAxis) return { isTimeAxis: false, spanMultiDay: false };
  const times = values
    .map((v) => parseAxisTimestamp(v, explicitTimeAxis)?.getTime() ?? null)
    .filter((t): t is number => t !== null && Number.isFinite(t));
  if (times.length < 2) return { isTimeAxis: true, spanMultiDay: false };
  const min = Math.min(...times);
  const max = Math.max(...times);
  const spanMultiDay =
    max - min > 24 * 60 * 60 * 1000 ||
    new Date(min).getUTCDate() !== new Date(max).getUTCDate() ||
    new Date(min).getUTCMonth() !== new Date(max).getUTCMonth() ||
    new Date(min).getUTCFullYear() !== new Date(max).getUTCFullYear();
  return { isTimeAxis: true, spanMultiDay };
}

// Aggregates whose "no rows" value is genuinely 0 (count/sum/distinct-count).
// avg/min/max/median/percentile of zero rows is undefined -> gap (null), so an
// empty bucket must NOT plunge the line to 0 (DSH30).
function isZeroFillAgg(key: string): boolean {
  const k = key.toLowerCase();
  return k === 'count' || k.startsWith('count') || k === 'sum' || k.startsWith('sum_')
    || k === 'dc' || k === 'estdc' || k.startsWith('distinct');
}

// Collect the union of visible columns across all rows (not just data[0]),
// stripping internal helper columns (`_timechart`, `_time_bucket_ms`). Honors
// `column_order` first, then appends any additional keys in discovery order.
function orderedColumnsFromRows(
  rows: Record<string, unknown>[],
  columnOrder?: string[],
): string[] {
  const presentSet = new Set<string>();
  for (const row of rows) {
    if (!row) continue;
    for (const k of Object.keys(row)) {
      if (k === '_timechart' || isHiddenResultColumn(k)) continue;
      presentSet.add(k);
    }
  }
  const present = Array.from(presentSet);
  if (!columnOrder || columnOrder.length === 0) return present;
  const inOrder = columnOrder.filter(k => presentSet.has(k));
  const rest = present.filter(k => !inOrder.includes(k));
  return [...inOrder, ...rest];
}

// Find the first non-null/non-undefined value for `key` across `rows`.
function sampleValueForKey(rows: Record<string, unknown>[], key: string): unknown {
  for (const row of rows) {
    const v = row?.[key];
    if (v !== null && v !== undefined) return v;
  }
  return undefined;
}

// Pick the label / category column: a time bucket always wins; else with
// column_order the first column is the primary group-by (a label even when
// numeric); else the first non-numeric, then the first non-aggregate-named
// column, then the first column.
function pickLabelKey(
  rows: Record<string, unknown>[],
  keys: string[],
  columnOrder?: string[]
): string {
  const isNum = (k: string) => typeof sampleValueForKey(rows, k) === 'number';
  const timeKey = keys.find(isTimeLikeKey);
  if (timeKey) return timeKey;
  if (columnOrder && columnOrder.length) return keys[0];
  return keys.find(k => !isNum(k)) ?? keys.find(k => !isAggregateName(k)) ?? keys[0];
}

/**
 * Parse a timestamp (Date, epoch ms/s number or numeric string, ISO string, or
 * naive UTC database string) into UTC epoch milliseconds (NAN-5699).
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure timestamp parser exported for tests
export function parseTimeMs(v: unknown): number | null {
  if (v instanceof Date) {
    const t = v.getTime();
    return Number.isNaN(t) ? null : t;
  }
  const asNum =
    typeof v === 'number'
      ? v
      : typeof v === 'string' && /^\d+(\.\d+)?$/.test(v.trim())
        ? Number(v.trim())
        : null;
  if (asNum !== null) {
    if (!Number.isFinite(asNum)) return null;
    // Handle Unix epoch milliseconds (2000-01-01..1e15) and seconds (2000-01-01..1e11)
    // without misinterpreting small numeric dimensions (ports, status codes, indices).
    if (asNum >= MIN_PLAUSIBLE_EPOCH_MS && asNum < 1e15) return asNum;
    if (asNum >= MIN_PLAUSIBLE_EPOCH_S && asNum < 1e11) return asNum * 1000;
    return null;
  }
  if (typeof v === 'string') {
    const trimmed = v.trim();
    if (!trimmed) return null;
    const t = parseTimestampAsUTC(trimmed).getTime();
    return Number.isFinite(t) && !Number.isNaN(t) ? t : null;
  }
  return null;
}

// Infer the bucket width (ms) as the smallest positive gap between parseable
// time labels. Returns undefined when labels are not absolute timestamps
// (e.g. "10:00") so callers safely skip anchoring / densification.
function inferSpanMs(labels: unknown[]): number | undefined {
  const times = labels
    .map(parseTimeMs)
    .filter((t): t is number => t != null)
    .sort((a, b) => a - b);
  if (times.length < 2) return undefined;
  let min = Infinity;
  for (let i = 1; i < times.length; i++) {
    const d = times[i] - times[i - 1];
    if (d > 0 && d < min) min = d;
  }
  return Number.isFinite(min) ? min : undefined;
}

interface ColumnRoles {
  keys: string[];
  labelKey: string;
  /** Numeric aggregate / series columns (everything numeric except the label). */
  valueKeys: string[];
  timeKey?: string;
  isTimeSeries: boolean;
  /** Bucket width in ms for a time series with absolute timestamps. */
  spanMs?: number;
}

function inferSingleBucketSpanMs(ms: number): number {
  const d = new Date(ms);
  if (d.getUTCHours() === 0 && d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0 && d.getUTCMilliseconds() === 0) {
    return 86_400_000;
  }
  if (d.getUTCMinutes() === 0 && d.getUTCSeconds() === 0 && d.getUTCMilliseconds() === 0) {
    return 3_600_000;
  }
  if (d.getUTCSeconds() === 0 && d.getUTCMilliseconds() === 0) {
    return 60_000;
  }
  return 60_000;
}

function classifyColumns(
  data: Record<string, unknown>[],
  columnOrder?: string[]
): ColumnRoles {
  const keys = orderedColumnsFromRows(data, columnOrder);
  const isNum = (k: string) => typeof sampleValueForKey(data, k) === 'number';
  const timeKey = keys.find(isTimeLikeKey);
  const labelKey = pickLabelKey(data, keys, columnOrder);
  // Values = numeric MEASURE columns only, so a numeric secondary group-by
  // (dest_port) stays a dimension rather than being plotted/summed as a metric
  // (DSH6). Fall back to all numeric non-label columns when nothing looks like an
  // aggregate (a `| table` projection, or fully-aliased aggregates).
  const measureKeys = keys.filter(k => k !== labelKey && isNum(k) && isMeasureKey(k));
  const valueKeys =
    measureKeys.length > 0 ? measureKeys : keys.filter(k => k !== labelKey && isNum(k));
  const isTimeSeries = !!timeKey && labelKey === timeKey;
  const serverSpanSecs = (
    data.find(r => r._timechart)?._timechart as { span_seconds?: number } | undefined
  )?.span_seconds;
  let spanMs: number | undefined;
  if (isTimeSeries) {
    if (typeof serverSpanSecs === 'number' && serverSpanSecs > 0) {
      spanMs = serverSpanSecs * 1000;
    } else {
      spanMs = inferSpanMs(data.map(r => r[labelKey]));
      if (spanMs === undefined) {
        const uniqueTimes = new Set(
          data
            .map(r => parseTimeMs(r[labelKey]))
            .filter((t): t is number => t != null),
        );
        if (uniqueTimes.size === 1) {
          const [singleMs] = uniqueTimes;
          spanMs = inferSingleBucketSpanMs(singleMs);
        }
      }
    }
  }
  return { keys, labelKey, valueKeys, timeKey, isTimeSeries, spanMs };
}

// Densify a time series so missing WHOLE buckets show as gaps instead of the
// categorical X axis silently collapsing an outage into a continuous line
// (DSH30). Preserves the input label type (epoch ms number, epoch s number, or
// ISO string) so a single axis never mixes numeric and string keys.
function densifyTimeBuckets(
  rows: Record<string, unknown>[],
  labelKey: string,
  spanMs: number,
  fillCols: Array<{ key: string; fill: number | null }>
): Record<string, unknown>[] {
  if (rows.length < 2 || spanMs <= 0) return rows;
  const parsed = rows.map(r => ({ r, ms: parseTimeMs(r[labelKey]) }));
  if (parsed.some(p => p.ms == null)) return rows;
  const sorted = parsed.sort((a, b) => a.ms! - b.ms!);
  const first = sorted[0].ms!;
  const last = sorted[sorted.length - 1].ms!;
  const steps = Math.round((last - first) / spanMs);
  // Guard: bail if the span estimate is degenerate or would explode the axis.
  if (!Number.isFinite(steps) || steps <= 0 || steps > 2000 || steps < sorted.length - 1) {
    return rows;
  }
  const firstRaw = sorted[0].r[labelKey];
  const isNumericKey = typeof firstRaw === 'number';
  const isSecondsKey = isNumericKey && firstRaw < 1e11;

  const slots: Array<Record<string, unknown> | null> = new Array(steps + 1).fill(null);
  for (const { r, ms } of sorted) {
    const idx = Math.round((ms! - first) / spanMs);
    if (idx >= 0 && idx <= steps && slots[idx] === null) slots[idx] = r;
  }
  return slots.map((slot, i) => {
    if (slot) return slot;
    const bucketMs = first + i * spanMs;
    const gapLabel: number | string = isNumericKey
      ? (isSecondsKey ? Math.round(bucketMs / 1000) : bucketMs)
      : new Date(bucketMs).toISOString();
    const gap: Record<string, unknown> = { [labelKey]: gapLabel };
    for (const { key, fill } of fillCols) gap[key] = fill;
    return gap;
  });
}

function extractTimechartByField(query?: string): string | undefined {
  if (!query) return undefined;
  const m = query.match(/\|\s*timechart\b[^|]*?\bby\s+([A-Za-z_](?:[\w.]|~[01]|[-/](?=[A-Za-z0-9_]))*)/i);
  return m?.[1];
}

/**
 * Detect and pivot split-by data format for timechart queries.
 *
 * Input format (row-based, from `| timechart count by action`):
 *   [{ time_bucket: "10:00", action: "cache_miss", count: 45 },
 *    { time_bucket: "10:00", action: "cache_hit", count: 120 }]
 *
 * Output format (columnar, for multi-series charts):
 *   [{ time_bucket: "10:00", cache_miss: 45, cache_hit: 120 }]
 *
 * Label/value roles come from {@link classifyColumns} (column_order-aware), so a
 * numeric group-by is kept as the category axis rather than plotted as a series
 * (DSH6). Absent split combos and missing whole buckets are filled per the
 * aggregate type (DSH30). Client-pivoted split-by charts cap series at TOP_N = 10
 * plus an `"Other"` roll-up (matching TimechartView).
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure split-by pivot helper exported for tests
export function pivotSplitByData(
  data: Record<string, unknown>[],
  columnOrder?: string[],
  query?: string,
): {
  data: Record<string, unknown>[];
  labelKey: string;
  valueKeys: string[];
  wasPivoted: boolean;
  isTimeSeries: boolean;
  timeKey?: string;
  spanMs?: number;
  /** The series are split-by values (`… by severity`), not aggregates. */
  splitSeries: boolean;
  /** Source dimension field name for split-by series (used on chart drilldown). */
  splitField?: string;
  /** Synthetic roll-up series key (TOP_N `"Other"` or server `"OTHER"`), when generated. */
  syntheticOtherKey?: string;
} {
  if (!data.length) {
    return { data: [], labelKey: '', valueKeys: [], wasPivoted: false, isTimeSeries: false, splitSeries: false };
  }

  // NAN-4944: the server already returned a complete wide timechart. Preserve
  // every selected/OTHER column and its effective span instead of treating the
  // metadata object as a dimension and pivoting the rows a second time.
  const serverMetadata = data.find(row => row._timechart)?._timechart as
    | { span_seconds: number; by_field?: string; split_by?: string }
    | undefined;
  if (serverMetadata) {
    const responseKeys = orderedColumnsFromRows(data);
    const serverKeys = responseKeys.filter(key => key !== 'time_bucket');
    const isSplit = serverKeys.some(key => !isMeasureKey(key));
    const splitField = isSplit
      ? (serverMetadata.by_field ?? serverMetadata.split_by ?? extractTimechartByField(query))
      : undefined;
    return {
      data,
      labelKey: 'time_bucket',
      valueKeys: serverKeys,
      // The server's wide timechart names split series by their VALUE and an
      // unsplit one by its aggregate (`count`, `avg_bytes`, …).
      splitSeries: isSplit,
      splitField,
      syntheticOtherKey: isSplit && serverKeys.includes('OTHER') ? 'OTHER' : undefined,
      wasPivoted: false,
      isTimeSeries: true,
      timeKey: 'time_bucket',
      spanMs: serverMetadata.span_seconds * 1000,
    };
  }

  const { keys, labelKey, timeKey, isTimeSeries, spanMs } = classifyColumns(data, columnOrder);
  const isNum = (k: string) => typeof sampleValueForKey(data, k) === 'number';

  const rest = keys.filter(k => k !== labelKey);
  // Measures = aggregate columns; dimensions = everything else (incl. numeric
  // group-bys). This keeps a numeric split-by (e.g. `timechart count by
  // dest_port`) as the series dimension rather than a second plotted metric
  // (DSH6). Fall back to numeric-typed detection when no column looks like an
  // aggregate (fully-aliased result).
  const measureRest = rest.filter(k => isNum(k) && isMeasureKey(k));
  const effectiveMeasures = measureRest.length > 0 ? measureRest : rest.filter(isNum);
  const dimensionRest = rest.filter(k => !effectiveMeasures.includes(k));

  // Split-by (long -> wide): exactly one extra dimension column plus a single
  // value column, e.g. `timechart count by action` or `stats count by host, status`.
  const isSplitByFormat = dimensionRest.length === 1 && effectiveMeasures.length === 1;

  if (!isSplitByFormat) {
    // Already wide (single or multi aggregate). Values = measure columns; fall
    // back to all non-label keys for an all-string result.
    const valueKeys = effectiveMeasures.length > 0 ? effectiveMeasures : rest;
    let out = data;
    if (isTimeSeries && spanMs) {
      const fillCols = valueKeys.map(k => ({ key: k, fill: isZeroFillAgg(k) ? 0 : null }));
      out = densifyTimeBuckets(data, labelKey, spanMs, fillCols);
    }
    return { data: out, labelKey, valueKeys, wasPivoted: false, isTimeSeries, timeKey, spanMs, splitSeries: false };
  }

  const splitField = dimensionRest[0];
  const valueField = effectiveMeasures[0];
  // Absent split/bucket combos: 0 only for count/sum-class aggregates; a gap
  // (null) for avg/percentile so a quiet bucket doesn't read as "0" (DSH30).
  const zeroFill = isZeroFillAgg(valueField);
  const fillValue: number | null = zeroFill ? 0 : null;

  const pivotMap = new Map<string, Record<string, unknown>>();
  const seriesTotals = new Map<string, number>();

  data.forEach((row) => {
    const labelValue = String(row[labelKey] ?? '');
    const splitValue = String(row[splitField] ?? 'unknown');
    const rawVal = row[valueField];
    const numValue = rawVal === null || rawVal === undefined ? null : Number(rawVal);

    if (!seriesTotals.has(splitValue)) {
      seriesTotals.set(splitValue, 0);
    }
    if (numValue !== null && Number.isFinite(numValue)) {
      seriesTotals.set(splitValue, (seriesTotals.get(splitValue) ?? 0) + numValue);
    }

    if (!pivotMap.has(labelValue)) {
      pivotMap.set(labelValue, { [labelKey]: row[labelKey] });
    }

    const dataPoint = pivotMap.get(labelValue)!;
    if (numValue !== null && Number.isFinite(numValue)) {
      dataPoint[splitValue] = numValue;
    } else if (!(splitValue in dataPoint)) {
      dataPoint[splitValue] = fillValue;
    }
  });

  // Sort by descending total (tie-breaking alphabetically) and cap at TOP_N_SERIES + "Other"
  // so high-cardinality split-by queries stay legible (matching TimechartView).
  const rankedSplitKeys = Array.from(seriesTotals.entries())
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([k]) => k);

  let splitValueKeys: string[];
  let otherKeys: string[] = [];
  let otherLabel = 'Other';
  if (rankedSplitKeys.length > TOP_N_SERIES) {
    const topKeys = rankedSplitKeys.slice(0, TOP_N_SERIES);
    otherKeys = rankedSplitKeys.slice(TOP_N_SERIES);
    otherLabel = topKeys.includes('Other') ? 'Other (remaining)' : 'Other';
    splitValueKeys = [...topKeys, otherLabel];
  } else {
    splitValueKeys = rankedSplitKeys;
  }

  let pivotedData = Array.from(pivotMap.values()).map((point) => {
    const nextPoint: Record<string, unknown> = { [labelKey]: point[labelKey] };
    for (const key of splitValueKeys) {
      if (otherKeys.length > 0 && key === otherLabel) continue;
      nextPoint[key] = key in point ? point[key] : fillValue;
    }
    if (otherKeys.length > 0) {
      let sum = 0;
      let count = 0;
      for (const k of otherKeys) {
        const v = point[k];
        if (typeof v === 'number' && Number.isFinite(v)) {
          sum += v;
          count += 1;
        }
      }
      nextPoint[otherLabel] = count === 0 ? fillValue : zeroFill ? sum : sum / count;
    }
    return nextPoint;
  });

  if (isTimeSeries && spanMs) {
    const fillCols = splitValueKeys.map(key => ({ key, fill: fillValue }));
    pivotedData = densifyTimeBuckets(pivotedData, labelKey, spanMs, fillCols);
  }

  return {
    data: pivotedData,
    labelKey,
    valueKeys: splitValueKeys,
    wasPivoted: true,
    splitSeries: true,
    splitField,
    syntheticOtherKey: otherKeys.length > 0 ? otherLabel : undefined,
    isTimeSeries,
    timeKey,
    spanMs,
  };
}

/**
 * Build the CONTRACT 3 drilldown payload from a clicked chart element.
 *
 * `filters` = every group-by field/value pair on the element (numeric group-bys
 * included), i.e. all keys that are not aggregate/series values, the time
 * bucket, arrays/objects (`values(...)`), or internal. When `splitField` and
 * `clickedSeriesKey` are provided (split-by chart clicks), the clicked series
 * value is preserved as a filter too (unless it is the synthetic roll-up
 * `syntheticOtherKey`). For a time-bucketed click we emit an anchored
 * `[start, start+span]` ISO window instead of a synthetic `time_bucket` filter
 * (DSH27).
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure drilldown payload builder exported for tests
export function buildDrilldownPayload(
  entry: Record<string, unknown>,
  meta: {
    valueKeys: string[];
    timeKey?: string;
    isTimeSeries: boolean;
    spanMs?: number;
    splitField?: string;
    clickedSeriesKey?: string;
    syntheticOtherKey?: string;
  }
): DrilldownPayload | null {
  // Defense-in-depth: a chart onClick can hand us an out-of-range/undefined datum
  // (e.g. a recharts handler whose arg shape differs by chart type). Never let
  // Object.entries(undefined) throw — just decline the drilldown.
  if (!entry) return null;
  const { valueKeys, timeKey, isTimeSeries, spanMs, splitField, clickedSeriesKey, syntheticOtherKey } = meta;
  const valueSet = new Set(valueKeys);

  let anchorStart: string | undefined;
  let anchorEnd: string | undefined;
  if (isTimeSeries && timeKey) {
    const startMs = parseTimeMs(entry[timeKey]);
    if (startMs != null && spanMs && spanMs > 0) {
      anchorStart = new Date(startMs).toISOString();
      anchorEnd = new Date(startMs + spanMs).toISOString();
    }
  }

  const filters: Array<{ field: string; value: string }> = [];
  for (const [key, value] of Object.entries(entry)) {
    if (key === timeKey) continue;        // conveyed via the anchor window
    if (valueSet.has(key)) continue;      // aggregate / series value, not a filter
    if (key.startsWith('_')) continue;    // internal field
    if (isHiddenResultColumn(key)) continue;
    if (value === null || value === undefined) continue;
    // Skip arrays/objects (native or DuckDB stringified JSON arrays) and
    // measure/time-summary columns (`values_src_ip`, `list_hosts`, `first_ip`,
    // `latest_host`, `first_seen`, `last_seen`) that are not scalar group-by filters.
    if (Array.isArray(value) || typeof value === 'object') continue;
    if (isJsonArrayString(value)) continue;
    if (isMeasureKey(key) || isTimeColumn(key)) continue;
    filters.push({ field: key, value: String(value) });
  }

  if (
    splitField &&
    clickedSeriesKey !== undefined &&
    clickedSeriesKey !== '' &&
    !(syntheticOtherKey !== undefined && clickedSeriesKey === syntheticOtherKey) &&
    !filters.some(f => f.field === splitField)
  ) {
    filters.push({ field: splitField, value: clickedSeriesKey });
  }

  if (filters.length === 0 && !anchorStart) return null;
  return { filters, anchorStart, anchorEnd };
}

export interface VisualizationRendererProps {
  type: VisualizationType;
  config: VisualizationConfig;
  data: Record<string, unknown>[];
  onDrilldown?: (payload: DrilldownPayload) => void;
  /**
   * Column order from the panel-query response (CONTRACT 1). When present,
   * group-by fields lead and aggregates follow, letting the renderer pick
   * label vs value columns deterministically instead of by `typeof`
   * (DSH6/DSH32/DSH53). Optional — falls back to a name/type heuristic.
   */
  columnOrder?: string[];
  /** Panel query (used for `| rare` vs `| top` detection, transaction headers, and timechart split-by drilldown). */
  query?: string;
}

export function VisualizationRenderer({
  type,
  config,
  data,
  onDrilldown,
  columnOrder,
  query,
}: VisualizationRendererProps) {
  switch (type) {
    case 'bar':
      return <BarVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'line':
      return <LineVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'area':
      return <AreaVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'pie':
      return <PieVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'table':
      return <TableVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'single_value':
      return <SingleValueVisualization data={data} config={config} columnOrder={columnOrder} />;
    case 'timeline':
      return <TimelineVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
    case 'tree':
      return <DashboardTreeVisualization data={data} config={config} onDrilldown={onDrilldown} />;
    case 'ranked_bar':
      return <DashboardRankedBarChart data={data} config={config} query={query} onDrilldown={onDrilldown} />;
    case 'transaction':
      return <DashboardTransactionCards data={data} query={query} onDrilldown={onDrilldown} />;
    case 'flow':
      return <DashboardFlowVisualization data={data} onDrilldown={onDrilldown} />;
    default:
      return <TableVisualization data={data} config={config} onDrilldown={onDrilldown} columnOrder={columnOrder} query={query} />;
  }
}

// Bar Chart Visualization
interface ChartVisualizationProps {
  data: Record<string, unknown>[];
  config: VisualizationConfig;
  onDrilldown?: (payload: DrilldownPayload) => void;
  columnOrder?: string[];
  query?: string;
}

function BarVisualization({ data, config, onDrilldown, columnOrder, query }: ChartVisualizationProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  // Pivot split-by data if needed (e.g., timechart count by action)
  const { data: pivotedData, labelKey, valueKeys, isTimeSeries, timeKey, spanMs, splitSeries, splitField, syntheticOtherKey } = useMemo(
    () => pivotSplitByData(data, columnOrder, query),
    [data, columnOrder, query]
  );

  const isHorizontal = config?.orientation === 'horizontal';

  // Limit data for bar charts - too many bars makes them unreadable
  // Horizontal bars: max 15 (they need vertical space)
  // Vertical bars: max 20 (they need horizontal space)
  const maxBars = isHorizontal ? 15 : 20;
  const isLimited = pivotedData.length > maxBars;
  // Time-bucketed data is ascending by time, so keep the NEWEST maxBars (the
  // current window) rather than silently dropping the most recent buckets;
  // stats bars carry an implicit sort by value, so the leading rows are the
  // genuine top N (DSH29).
  const displayData = !isLimited
    ? pivotedData
    : isTimeSeries
      ? pivotedData.slice(-maxBars)
      : pivotedData.slice(0, maxBars);

  const timeAxisMeta = useMemo(
    () => getTimeAxisMeta(displayData, labelKey, isTimeSeries),
    [displayData, labelKey, isTimeSeries],
  );
  const isTimeAxis = isTimeSeries || timeAxisMeta.isTimeAxis;

  const axisTickFormatter = (value: unknown) =>
    formatAxisTick(value, { isTimeSeries: isTimeAxis, spanMs, labelKey, maxLength: isHorizontal ? 25 : 20 });

  // Calculate dynamic Y-axis width for horizontal charts based on formatted label length
  const maxLabelLength = isHorizontal
    ? Math.max(0, ...displayData.map(d => axisTickFormatter(d[labelKey]).length))
    : 0;
  const yAxisWidth = isHorizontal ? Math.min(Math.max(maxLabelLength * 7, 80), 200) : 60;

  // Handle click on bar - emits the full drilldown payload (all group-by
  // field/value pairs + clicked split series + an anchored window for time buckets).
  const handleBarClick = (entry: Record<string, unknown>, clickedSeriesKey?: string) => {
    if (!onDrilldown) return;
    const payload = buildDrilldownPayload(entry, {
      valueKeys,
      timeKey,
      isTimeSeries,
      spanMs,
      splitField,
      clickedSeriesKey: splitSeries ? clickedSeriesKey : undefined,
      syntheticOtherKey,
    });
    if (payload) onDrilldown(payload);
  };

  return (
    <div className="h-full flex flex-col">
      <div className="flex-1">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={displayData}
            layout={isHorizontal ? 'vertical' : 'horizontal'}
            margin={{ top: 5, right: 20, left: 10, bottom: isHorizontal ? 5 : 20 }}
          >
            {isHorizontal ? (
              <>
                <XAxis
                  type="number"
                  {...AXIS_STYLE}
                  tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
                  tickFormatter={formatCompactNumber}
                />
                <YAxis
                  dataKey={labelKey}
                  type="category"
                  {...AXIS_STYLE}
                  width={yAxisWidth}
                  tick={{ fill: CHART_AXIS_TEXT, fontSize: 10, fontFamily: 'var(--font-mono)' }}
                  tickFormatter={axisTickFormatter}
                />
              </>
            ) : (
              <>
                <XAxis
                  dataKey={labelKey}
                  {...AXIS_STYLE}
                  tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
                  tickFormatter={axisTickFormatter}
                  interval="preserveStartEnd"
                  angle={-30}
                  textAnchor="end"
                  height={56}
                />
                <YAxis
                  {...AXIS_STYLE}
                  tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
                  tickFormatter={formatCompactNumber}
                  width={56}
                />
              </>
            )}
            <Tooltip
              contentStyle={TOOLTIP_STYLE}
              labelStyle={TOOLTIP_LABEL_STYLE}
              cursor={false}
              labelFormatter={(label) => formatTooltipLabel(label, { isTimeSeries: isTimeAxis, labelKey })}
              formatter={(value) => formatTooltipValue(value)}
            />
            {seriesNeedLegend(valueKeys, splitSeries) && <Legend wrapperStyle={{ color: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)', fontSize: '11px' }} />}
            {valueKeys.map((key, i) => (
              <Bar
                key={key}
                dataKey={key}
                name={seriesDisplayName(key, splitSeries, { knownSchemaFields, isOcsf })}
                fill={seriesFillColor(key, i, syntheticOtherKey)}
                radius={isHorizontal ? [0, 4, 4, 0] : [4, 4, 0, 0]}
                stackId={config?.stacked ? 'stack' : undefined}
                cursor={onDrilldown ? 'pointer' : 'default'}
                // recharts v3 dropped `activePayload` from the chart-level onClick,
                // so read the clicked datum element-level via its index (the same
                // pattern the Pie uses, which kept working across the upgrade). This
                // is what actually fires drilldown for Bar charts (DSH27).
                onClick={(_, index) => handleBarClick(displayData[index], key)}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
      {isLimited && (
        <div className="py-1 text-center text-[11px] text-muted-foreground">
          {isTimeSeries
            ? `Showing latest ${maxBars} of ${pivotedData.length} buckets`
            : `Showing top ${maxBars} of ${pivotedData.length} results`}
        </div>
      )}
    </div>
  );
}

// Line Chart Visualization
function LineVisualization({ data, config, onDrilldown, columnOrder, query }: ChartVisualizationProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  // Pivot split-by data if needed (e.g., timechart count by action)
  const { data: chartData, labelKey, valueKeys, isTimeSeries, timeKey, spanMs, splitSeries, splitField, syntheticOtherKey } = useMemo(
    () => pivotSplitByData(data, columnOrder, query),
    [data, columnOrder, query]
  );

  const timeAxisMeta = useMemo(
    () => getTimeAxisMeta(chartData, labelKey, isTimeSeries),
    [chartData, labelKey, isTimeSeries],
  );
  const isTimeAxis = isTimeSeries || timeAxisMeta.isTimeAxis;

  // Handle click on line point - emits the full drilldown payload + clicked series.
  const handlePointClick = (entry: Record<string, unknown>, clickedSeriesKey?: string) => {
    if (!onDrilldown) return;
    const payload = buildDrilldownPayload(entry, {
      valueKeys,
      timeKey,
      isTimeSeries,
      spanMs,
      splitField,
      clickedSeriesKey: splitSeries ? clickedSeriesKey : undefined,
      syntheticOtherKey,
    });
    if (payload) onDrilldown(payload);
  };

  return (
    <ResponsiveContainer width="100%" height="100%">
      <LineChart
        data={chartData}
        margin={{ top: 5, right: 20, left: 10, bottom: 5 }}
      >
        <XAxis
          dataKey={labelKey}
          {...AXIS_STYLE}
          tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
          tickFormatter={(value) => formatAxisTick(value, { isTimeSeries: isTimeAxis, spanMs, labelKey, maxLength: 20 })}
          interval="preserveStartEnd"
          minTickGap={32}
        />
        <YAxis
          {...AXIS_STYLE}
          tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
          tickFormatter={formatCompactNumber}
          width={56}
        />
        <Tooltip
          contentStyle={TOOLTIP_STYLE}
          labelStyle={TOOLTIP_LABEL_STYLE}
          labelFormatter={(label) => formatTooltipLabel(label, { isTimeSeries: isTimeAxis, labelKey })}
          formatter={(value) => formatTooltipValue(value)}
        />
        {seriesNeedLegend(valueKeys, splitSeries) && <Legend wrapperStyle={{ color: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)', fontSize: '11px' }} />}
        {valueKeys.map((key, i) => (
          <Line
            key={key}
            type={config?.smooth ? 'monotone' : 'linear'}
            dataKey={key}
            name={seriesDisplayName(key, splitSeries, { knownSchemaFields, isOcsf })}
            stroke={seriesFillColor(key, i, syntheticOtherKey)}
            strokeWidth={2}
            dot={config?.showPoints !== false}
            activeDot={{
              r: 6,
              cursor: onDrilldown ? 'pointer' : 'default',
              // recharts v3: Line/Area have no element-level item-click dispatch, so
              // the drilldown target is the active dot. Empirically recharts invokes
              // this as (event, dotProps) — the datum index is on the 2nd arg
              // (dotProps.index). Read it robustly (fall back to the 1st arg) and
              // guard so a stray call no-ops (DSH27, verified in-browser).
              onClick: (...args: unknown[]) => {
                // recharts v3's activeDot onClick arg shape is path/version-dependent
                // (empirically the datum index rides on dotProps as the 2nd arg, but
                // some code paths put the props first). Scan the args for the first
                // numeric `.index` so drilldown fires regardless of arg order.
                const idx = args
                  .map((x) => (x as { index?: number } | undefined)?.index)
                  .find((n): n is number => typeof n === 'number');
                if (typeof idx === 'number') handlePointClick(chartData[idx], key);
              },
            }}
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}

// Area Chart Visualization
function AreaVisualization({ data, config, onDrilldown, columnOrder, query }: ChartVisualizationProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  // Pivot split-by data if needed (e.g., timechart count by action)
  const { data: chartData, labelKey, valueKeys, isTimeSeries, timeKey, spanMs, splitSeries, splitField, syntheticOtherKey } = useMemo(
    () => pivotSplitByData(data, columnOrder, query),
    [data, columnOrder, query]
  );

  const timeAxisMeta = useMemo(
    () => getTimeAxisMeta(chartData, labelKey, isTimeSeries),
    [chartData, labelKey, isTimeSeries],
  );
  const isTimeAxis = isTimeSeries || timeAxisMeta.isTimeAxis;

  // Handle click on area point - emits the full drilldown payload + clicked series.
  const handlePointClick = (entry: Record<string, unknown>, clickedSeriesKey?: string) => {
    if (!onDrilldown) return;
    const payload = buildDrilldownPayload(entry, {
      valueKeys,
      timeKey,
      isTimeSeries,
      spanMs,
      splitField,
      clickedSeriesKey: splitSeries ? clickedSeriesKey : undefined,
      syntheticOtherKey,
    });
    if (payload) onDrilldown(payload);
  };

  const safeFillOpacity =
    typeof config?.fillOpacity === 'number' && Number.isFinite(config.fillOpacity)
      ? Math.min(1, Math.max(0, config.fillOpacity))
      : 0.3;

  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart
        data={chartData}
        margin={{ top: 5, right: 20, left: 10, bottom: 5 }}
      >
        <XAxis
          dataKey={labelKey}
          {...AXIS_STYLE}
          tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
          tickFormatter={(value) => formatAxisTick(value, { isTimeSeries: isTimeAxis, spanMs, labelKey, maxLength: 20 })}
          interval="preserveStartEnd"
          minTickGap={32}
        />
        <YAxis
          {...AXIS_STYLE}
          tick={{ fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
          tickFormatter={formatCompactNumber}
          width={56}
        />
        <Tooltip
          contentStyle={TOOLTIP_STYLE}
          labelStyle={TOOLTIP_LABEL_STYLE}
          labelFormatter={(label) => formatTooltipLabel(label, { isTimeSeries: isTimeAxis, labelKey })}
          formatter={(value) => formatTooltipValue(value)}
        />
        {seriesNeedLegend(valueKeys, splitSeries) && <Legend wrapperStyle={{ color: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)', fontSize: '11px' }} />}
        {valueKeys.map((key, i) => (
          <Area
            key={key}
            type={config?.smooth ? 'monotone' : 'linear'}
            dataKey={key}
            name={seriesDisplayName(key, splitSeries, { knownSchemaFields, isOcsf })}
            stroke={seriesFillColor(key, i, syntheticOtherKey)}
            fill={seriesFillColor(key, i, syntheticOtherKey)}
            fillOpacity={safeFillOpacity}
            stackId={config?.stacked ? '1' : undefined}
            activeDot={{
              r: 6,
              cursor: onDrilldown ? 'pointer' : 'default',
              // recharts v3: see LineVisualization — the active-dot onClick is invoked
              // (event, dotProps); the datum index is on the 2nd arg (DSH27).
              onClick: (...args: unknown[]) => {
                // recharts v3's activeDot onClick arg shape is path/version-dependent
                // (empirically the datum index rides on dotProps as the 2nd arg, but
                // some code paths put the props first). Scan the args for the first
                // numeric `.index` so drilldown fires regardless of arg order.
                const idx = args
                  .map((x) => (x as { index?: number } | undefined)?.index)
                  .find((n): n is number => typeof n === 'number');
                if (typeof idx === 'number') handlePointClick(chartData[idx], key);
              },
            }}
          />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}

// Pie Chart Visualization
function PieVisualization({ data, config, onDrilldown, columnOrder }: ChartVisualizationProps) {
  // Label = the group-by category (a label even when numeric, e.g. dest_port),
  // value = the aggregate that sizes the slices. Chosen from column_order/roles,
  // NOT by typeof, so slices aren't sized by the port number and aren't named
  // with an aggregate value (DSH6/DSH32).
  const { keys, labelKey, valueKeys, timeKey, isTimeSeries, spanMs } = useMemo(
    () => classifyColumns(data, columnOrder),
    [data, columnOrder],
  );
  // Prefer an explicit `count` aggregate for slice size (the usual "X by
  // category" pie); otherwise the first aggregate column.
  const valueKey =
    valueKeys.find(k => k.toLowerCase() === 'count') ??
    valueKeys[0] ??
    keys.find(k => k !== labelKey) ??
    keys[0];

  // Roll up >10 slices into "Other" so high-cardinality pies stay legible.
  const pieData = useMemo(() => {
    const normalized = data.map((item) => {
      const rawName = item[labelKey];
      const displayName = formatCellValue(rawName, labelKey);
      return {
        ...item,
        __pieName: displayName === '-' ? 'null' : displayName,
        __pieVal: Number(item[valueKey]) || 0,
      };
    });
    if (normalized.length <= MAX_PIE_SLICES) return normalized;
    const sorted = [...normalized].sort((a, b) => b.__pieVal - a.__pieVal);
    const top = sorted.slice(0, MAX_PIE_SLICES);
    const rest = sorted.slice(MAX_PIE_SLICES);
    const otherTotal = rest.reduce((sum, item) => sum + item.__pieVal, 0);
    const otherName = top.some((item) => item.__pieName === 'Other')
      ? 'Other (remaining)'
      : 'Other';
    return [
      ...top,
      {
        [labelKey]: otherName,
        [valueKey]: otherTotal,
        __pieName: otherName,
        __pieVal: otherTotal,
        __isOther: true,
      },
    ];
  }, [data, labelKey, valueKey]);

  // Calculate total for center display
  const total = pieData.reduce((sum, item) => sum + item.__pieVal, 0);

  // Align defaults with PanelEditor: donut on by default (`config.donut !== false`),
  // outside labels off by default (`config.showLabels === true`) with Legend shown instead.
  const isDonut = config?.donut !== false;
  const showLabels = config?.showLabels === true;

  // Handle click on pie slice - emits the full drilldown payload (skipping rolled-up Other).
  const handleSliceClick = (entry: Record<string, unknown> & { __isOther?: boolean }) => {
    if (!onDrilldown || entry?.__isOther) return;
    const payload = buildDrilldownPayload(entry, { valueKeys, timeKey, isTimeSeries, spanMs });
    if (payload) onDrilldown(payload);
  };

  // Custom label renderer for outside labels
  const renderLabel = showLabels ? (props: {
    cx?: number;
    cy?: number;
    midAngle?: number;
    outerRadius?: number;
    name?: string;
    percent?: number;
  }) => {
    const { cx = 0, cy = 0, midAngle = 0, outerRadius = 0, name = '', percent = 0 } = props;
    const RADIAN = Math.PI / 180;
    const radius = outerRadius * 1.2;
    const x = cx + radius * Math.cos(-midAngle * RADIAN);
    const y = cy + radius * Math.sin(-midAngle * RADIAN);

    return (
      <text
        x={x}
        y={y}
        fill={CHART_VALUE_TEXT}
        textAnchor={x > cx ? 'start' : 'end'}
        dominantBaseline="central"
        style={{ fontSize: '11px' }}
      >
        {`${name || 'null'} (${(percent * 100).toFixed(0)}%)`}
      </text>
    );
  } : false;

  const pieCy = showLabels ? '50%' : '44%';

  return (
    <ResponsiveContainer width="100%" height="100%">
      <PieChart>
        <Pie
          data={pieData}
          dataKey="__pieVal"
          nameKey="__pieName"
          cx="50%"
          cy={pieCy}
          innerRadius={isDonut ? '60%' : 0}
          outerRadius={showLabels ? '68%' : '76%'}
          paddingAngle={0}
          strokeWidth={0}
          label={renderLabel}
          labelLine={showLabels}
          onClick={(_, index) => handleSliceClick(pieData[index])}
        >
          {pieData.map((entry, i) => {
            const isOther = '__isOther' in entry && Boolean(entry.__isOther);
            return (
              <Cell
                key={i}
                fill={isOther ? CHART_OTHER : CHART_COLORS[i % CHART_COLORS.length]}
                stroke="none"
                cursor={onDrilldown && !isOther ? 'pointer' : 'default'}
              />
            );
          })}
        </Pie>
        <Tooltip
          contentStyle={TOOLTIP_STYLE}
          itemStyle={{ color: CHART_VALUE_TEXT, fontFamily: 'var(--font-mono)', fontSize: '11px' }}
          formatter={(value, name) => {
            const coerced = typeof value === 'number' ? value : Number(value);
            const n = Number.isFinite(coerced) ? coerced : 0;
            // Guard against an all-zero pie (total === 0) → n/0 = NaN%.
            const pct = total > 0 ? ((n / total) * 100).toFixed(1) : '0.0';
            return [
              `${n.toLocaleString()} (${pct}%)`,
              (typeof name === 'string' ? name : String(name ?? '')) || 'null',
            ];
          }}
        />
        {!showLabels && (
          <Legend
            wrapperStyle={{ color: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)', fontSize: '11px' }}
          />
        )}
        {/* Center text showing total (donut mode only so solid pies aren't overlaid) */}
        {isDonut && (
          <>
            <text
              x="50%"
              y={showLabels ? '46%' : '40%'}
              textAnchor="middle"
              dominantBaseline="middle"
              style={{ fontSize: '22px', fontWeight: 'bold', fill: CHART_VALUE_TEXT, fontFamily: 'var(--font-mono)' }}
            >
              {formatCompactNumber(total)}
            </text>
            <text
              x="50%"
              y={showLabels ? '56%' : '50%'}
              textAnchor="middle"
              dominantBaseline="middle"
              style={{ fontSize: '11px', fill: CHART_AXIS_TEXT, fontFamily: 'var(--font-mono)' }}
            >
              Total
            </text>
          </>
        )}
      </PieChart>
    </ResponsiveContainer>
  );
}

// Table Visualization with sorting and pagination
function TableVisualization({ data, config, onDrilldown, columnOrder }: ChartVisualizationProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  const [sortField, setSortField] = useState<string | null>(null);
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('asc');
  const [currentPage, setCurrentPage] = useState(0);

  const pageSize = config?.pageSize || 10;

  // Column roles for drilldown (group-by vs aggregate) — column_order-aware.
  const roles = useMemo(() => classifyColumns(data, columnOrder), [data, columnOrder]);

  // Generate columns from config or the union of columns across all rows.
  // Strips internal helper columns (`_timechart`, `_time_bucket_ms`).
  const columns: TableColumnConfig[] = useMemo(() => {
    if (config?.columns && config.columns.length > 0) {
      return config.columns.filter(c => c.field !== '_timechart' && !isHiddenResultColumn(c.field));
    }
    return orderedColumnsFromRows(data, columnOrder).map(key => ({
      field: key,
      label: key,
      sortable: true,
    }));
  }, [config?.columns, data, columnOrder]);

  // Sort data
  const sortedData = useMemo(() => {
    if (!sortField) return data;

    return [...data].sort((a, b) => {
      const aVal = a[sortField];
      const bVal = b[sortField];

      if (aVal === bVal) return 0;
      if (aVal === null || aVal === undefined) return 1;
      if (bVal === null || bVal === undefined) return -1;

      // Numeric-aware: a numeric group-by (e.g. dest_port) can arrive as a JSON
      // number OR a numeric string; raw `<` would sort those lexicographically
      // ("1024" < "22" < "443" < "80"). Compare numerically when both coerce to a
      // finite number, else fall back to locale string compare.
      const aNum = typeof aVal === 'number' ? aVal : Number(aVal);
      const bNum = typeof bVal === 'number' ? bVal : Number(bVal);
      const bothNumeric =
        aVal !== '' && bVal !== '' && Number.isFinite(aNum) && Number.isFinite(bNum);
      const comparison = bothNumeric
        ? aNum - bNum
        : String(aVal).localeCompare(String(bVal));
      return sortDirection === 'asc' ? comparison : -comparison;
    });
  }, [data, sortField, sortDirection]);

  const totalPages = Math.max(1, Math.ceil(data.length / pageSize));
  const safePage = Math.min(currentPage, totalPages - 1);

  // Clamp currentPage whenever data shrinks or pageSize increases so pagination
  // never lands out of bounds (e.g. "Showing 41-3 of 3").
  useEffect(() => {
    if (currentPage >= totalPages) {
      setCurrentPage(Math.max(0, totalPages - 1));
    }
  }, [currentPage, totalPages]);

  // Paginate data
  const paginatedData = useMemo(() => {
    const start = safePage * pageSize;
    return sortedData.slice(start, start + pageSize);
  }, [sortedData, safePage, pageSize]);

  const handleSort = (field: string) => {
    if (sortField === field) {
      setSortDirection(prev => prev === 'asc' ? 'desc' : 'asc');
    } else {
      setSortField(field);
      setSortDirection('asc');
    }
  };

  // Only anchor bucket windows when the table is genuinely time-bucketed
  // (server `_timechart` metadata or a bucket/`_time` column). Raw event tables
  // (`timestamp`, `user.name`, ...) and grouped stats tables with a summary
  // timestamp (`max(timestamp) as latest_time`) must NOT infer tiny windows;
  // fallback to time anchoring only when a non-anchored payload has 0 filters
  // (e.g. a pure `(timestamp, count)` table).
  const isTimeBucketedTable = useMemo(
    () =>
      data.some((r) => Boolean(r._timechart)) ||
      (Boolean(roles.timeKey) &&
        (/bucket/i.test(roles.timeKey!) || roles.timeKey === '_time')),
    [data, roles.timeKey],
  );

  // Handle click on table row - emits ALL scalar group-by field/value pairs
  // (ignoring drag-to-select text copy) and anchors the clicked bucket window
  // only on genuinely time-bucketed tables (or pure time/count tables).
  const handleRowClick = (row: Record<string, unknown>) => {
    if (!onDrilldown) return;
    if (typeof window !== 'undefined' && window.getSelection()?.toString()) return;
    let payload = isTimeBucketedTable
      ? buildDrilldownPayload(row, {
          valueKeys: roles.valueKeys,
          timeKey: roles.timeKey,
          isTimeSeries: roles.isTimeSeries,
          spanMs: roles.spanMs,
        })
      : buildDrilldownPayload(row, {
          valueKeys: roles.valueKeys,
          timeKey: roles.timeKey,
          isTimeSeries: false,
          spanMs: undefined,
        });
    if (!payload && !isTimeBucketedTable && roles.isTimeSeries) {
      payload = buildDrilldownPayload(row, {
        valueKeys: roles.valueKeys,
        timeKey: roles.timeKey,
        isTimeSeries: roles.isTimeSeries,
        spanMs: roles.spanMs,
      });
    }
    if (payload) onDrilldown(payload);
  };

  return (
    <div className="h-full flex flex-col">
      <div className="flex-1 overflow-auto">
        <table className="w-full text-[12px]">
          <thead className="sticky top-0 bg-card">
            <tr className="border-b border-border">
              {columns.map((col) => (
                <th
                  key={col.field}
                  className={`px-2.5 py-1 text-left text-[11px] leading-[18px] text-muted-foreground font-medium ${
                    col.sortable ? 'cursor-pointer hover:text-primary' : ''
                  }`}
                  style={col.width ? { width: col.width } : undefined}
                  onClick={() => col.sortable && handleSort(col.field)}
                >
                  <div className="flex items-center gap-1 min-w-0">
                    {!col.label?.trim() || col.label === col.field ? (
                      <FieldName
                        name={col.field}
                        knownSchemaFields={knownSchemaFields}
                        isOcsf={isOcsf}
                        truncate
                        className="min-w-0"
                      />
                    ) : (
                      col.label
                    )}
                    {col.sortable && sortField === col.field && (
                      sortDirection === 'asc'
                        ? <ChevronUp className="w-3 h-3 shrink-0" />
                        : <ChevronDown className="w-3 h-3 shrink-0" />
                    )}
                  </div>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {paginatedData.map((row, i) => (
              <tr
                key={i}
                className={`border-b border-border hover:bg-accent/50 ${
                  onDrilldown ? 'cursor-pointer' : ''
                }`}
                onClick={() => handleRowClick(row)}
              >
                {columns.map((col) => (
                  <td key={col.field} className="px-2.5 py-1 font-mono text-[12px] leading-[18px] text-foreground">
                    {formatCellValue(row[col.field], col.field)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {data.length > pageSize && (
        <div className="flex items-center justify-between pt-1.5 border-t border-border mt-1.5">
          <span className="text-[11px] text-muted-foreground tabular-nums">
            Showing {safePage * pageSize + 1}-{Math.min((safePage + 1) * pageSize, data.length)} of {data.length}
          </span>
          <div className="flex items-center gap-1">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setCurrentPage(Math.max(0, safePage - 1))}
              disabled={safePage === 0}
              className="h-6 w-6 p-0 text-muted-foreground"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </Button>
            <span className="px-2 text-[11px] text-muted-foreground tabular-nums">
              {safePage + 1} / {totalPages}
            </span>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setCurrentPage(Math.min(totalPages - 1, safePage + 1))}
              disabled={safePage >= totalPages - 1}
              className="h-6 w-6 p-0 text-muted-foreground"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

// Static Tailwind semantic threshold color map (avoids Tailwind v4 JIT purging
// dynamic `text-${color}-500` classes and never interpolates raw hex into className).
const SEMANTIC_THRESHOLD_CLASSES: Record<string, string> = {
  red: 'text-destructive',
  destructive: 'text-destructive',
  danger: 'text-destructive',
  critical: 'text-destructive',
  yellow: 'text-warning',
  amber: 'text-warning',
  orange: 'text-warning',
  warning: 'text-warning',
  warn: 'text-warning',
  green: 'text-success',
  emerald: 'text-success',
  success: 'text-success',
  ok: 'text-success',
  blue: 'text-primary',
  cyan: 'text-primary',
  primary: 'text-primary',
  info: 'text-primary',
  gray: 'text-muted-foreground',
  slate: 'text-muted-foreground',
  muted: 'text-muted-foreground',
  foreground: 'text-foreground',
  default: 'text-foreground',
};

const VALID_HEX_COLOR_RE = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/;
const VALID_CSS_VAR_RE = /^var\(--[a-zA-Z0-9-]+\)$/;

// eslint-disable-next-line react-refresh/only-export-components -- pure threshold color resolver exported for tests
export function resolveThresholdColor(color: string | undefined): {
  className: string;
  style?: React.CSSProperties;
} {
  if (!color) return { className: 'text-foreground' };
  const trimmed = color.trim();
  const lower = trimmed.toLowerCase();

  if (SEMANTIC_THRESHOLD_CLASSES[lower]) {
    return { className: SEMANTIC_THRESHOLD_CLASSES[lower] };
  }
  if (lower.startsWith('text-')) {
    const token = lower.slice(5).split('-')[0];
    if (SEMANTIC_THRESHOLD_CLASSES[token]) {
      return { className: SEMANTIC_THRESHOLD_CLASSES[token] };
    }
    return { className: 'text-foreground' };
  }
  if (VALID_HEX_COLOR_RE.test(trimmed) || VALID_CSS_VAR_RE.test(trimmed)) {
    return { className: '', style: { color: trimmed } };
  }
  return { className: 'text-foreground' };
}

// Single Value Metric Visualization
interface SingleValueProps {
  data: Record<string, unknown>[];
  config: VisualizationConfig;
  columnOrder?: string[];
}

function SingleValueVisualization({ data, config, columnOrder }: SingleValueProps) {
  const { keys, valueKeys } = classifyColumns(data, columnOrder);
  const valueKey =
    valueKeys[0] ?? keys.find(k => typeof sampleValueForKey(data, k) === 'number') ?? keys[0];

  // For an ascending time series the newest bucket is LAST, so the current value
  // is the last row and the previous is the second-to-last — not data[0] (the
  // oldest bucket) trended against data[1] with an inverted arrow (DSH31).
  const isTimeSeries = keys.some(isTimeLikeKey) && data.length > 1;
  const currentIdx = isTimeSeries ? data.length - 1 : 0;
  const previousIdx = isTimeSeries ? data.length - 2 : 1;
  const value = data[currentIdx]?.[valueKey];

  const isTimeValue =
    Boolean(valueKey) && (isTimeColumn(valueKey) || isTimeLikeKey(valueKey));
  const formattedTime = isTimeValue ? formatTimeValue(value) : null;

  // Calculate trend if we have multiple data points (never trend formatted timestamps)
  const trend = useMemo(() => {
    if (!config?.showTrend || formattedTime || data.length < 2) return null;

    const current = Number(data[currentIdx]?.[valueKey]) || 0;
    const previous = Number(data[previousIdx]?.[valueKey]) || 0;

    if (previous === 0) return null;

    const percentChange = ((current - previous) / previous) * 100;
    return {
      direction: percentChange > 0 ? 'up' : percentChange < 0 ? 'down' : 'flat',
      value: Math.abs(percentChange).toFixed(1),
    };
  }, [data, valueKey, config?.showTrend, formattedTime, currentIdx, previousIdx]);

  // Determine threshold presentation safely (static Tailwind classes or validated inline color)
  const thresholdColor = useMemo((): { className: string; style?: React.CSSProperties } => {
    if (!config?.thresholds || typeof value !== 'number' || formattedTime) {
      return { className: 'text-foreground' };
    }
    const sortedThresholds = [...config.thresholds].sort((a, b) => b.value - a.value);
    for (const threshold of sortedThresholds) {
      if (value >= threshold.value) {
        return resolveThresholdColor(threshold.color);
      }
    }
    return { className: 'text-foreground' };
  }, [config?.thresholds, value, formattedTime]);

  const displayValue = useMemo(() => {
    if (value === null || value === undefined) return '-';
    if (formattedTime) return formattedTime;
    if (typeof value === 'number') return formatCompactNumber(value);
    const formatted = formatResultCell(value, valueKey);
    return formatted || '-';
  }, [value, valueKey, formattedTime]);

  // Trend coloring defaults to neutral (`text-muted-foreground`) because in a
  // SIEM an upward spike in failed logins or alerts is not "green / success".
  const trendColorClass = useMemo(() => {
    if (!trend || trend.direction === 'flat') return 'text-muted-foreground';
    const mode = config?.trendColorMode ?? 'neutral';
    if (mode === 'positive_up') {
      return trend.direction === 'up' ? 'text-success' : 'text-destructive';
    }
    if (mode === 'negative_up') {
      return trend.direction === 'up' ? 'text-destructive' : 'text-success';
    }
    return 'text-muted-foreground';
  }, [trend, config?.trendColorMode]);

  return (
    <div className="h-full flex flex-col items-center justify-center px-2 text-center">
      <div
        data-testid="viz-single-value"
        data-value={typeof value === 'number' ? value : String(value ?? '')}
        className={`font-mono font-bold ${formattedTime ? 'text-xl' : 'text-4xl'} ${thresholdColor.className}`}
        style={thresholdColor.style}
      >
        {displayValue}
        {config?.unit && !formattedTime && (
          <span className="ml-1 text-lg text-muted-foreground">{config.unit}</span>
        )}
      </div>

      {trend && (
        <div className={`mt-2 flex items-center gap-1 text-[12px] tabular-nums ${trendColorClass}`}>
          {trend.direction === 'up' && <TrendingUp className="w-4 h-4" />}
          {trend.direction === 'down' && <TrendingDown className="w-4 h-4" />}
          {trend.direction === 'flat' && <Minus className="w-4 h-4" />}
          <span>{trend.value}%</span>
        </div>
      )}
    </div>
  );
}

// Timeline Visualization (essentially an area chart with time on X axis)
function TimelineVisualization({ data, config, onDrilldown, columnOrder, query }: ChartVisualizationProps) {
  // Timeline is an area chart with specific styling for time-based data
  return (
    <AreaVisualization
      data={data}
      config={{
        ...config,
        fillOpacity: config?.fillOpacity ?? 0.5,
        smooth: config?.smooth ?? true,
      }}
      onDrilldown={onDrilldown}
      columnOrder={columnOrder}
      query={query}
    />
  );
}

// Shared table cell formatter backed by `formatResultCell`: comma-joins scalar
// arrays (including DuckDB JSON-encoded scalar arrays), renders booleans as
// `true`/`false`, formats time columns (`last_seen`, `first_seen`, `time_bucket`,
// `timestamp`, …) in UTC, and leaves numeric IDs / ports unformatted.
// eslint-disable-next-line react-refresh/only-export-components -- pure table cell formatter exported for tests
export function formatCellValue(value: unknown, columnName?: string): string {
  if (value === null || value === undefined) {
    return '-';
  }
  if (columnName && (isTimeColumn(columnName) || isTimeLikeKey(columnName))) {
    const formatted = formatTimeValue(value);
    if (formatted) return formatted;
  }
  if (value instanceof Date) {
    return formatUtcDateTime(value) ?? '-';
  }
  const formatted = formatResultCell(value, columnName);
  return formatted === '' ? '-' : formatted;
}

// Dashboard wrapper for TreeVisualization
// Adapts the search tree component to work with dashboard data format
interface DashboardTreeProps {
  data: Record<string, unknown>[];
  config: VisualizationConfig;
  onDrilldown?: (payload: DrilldownPayload) => void;
}

function DashboardTreeVisualization({ data, config, onDrilldown }: DashboardTreeProps) {
  // Tree config from visualization config (TreeConfig uses snake_case)
  const treeConfig = useMemo(() => ({
    parent_field: config?.parentField || 'parent_id',
    child_field: config?.childField || 'id',
    label_field: config?.labelField || 'name',
  }), [config?.parentField, config?.childField, config?.labelField]);

  // Build tree nodes from flat data
  const nodes = useMemo((): TreeNode[] => {
    if (!data.length) return [];

    const { parent_field, child_field, label_field } = treeConfig;

    const nodeMap = new Map<string, TreeNode>();
    const rootNodes: TreeNode[] = [];

    // First pass: create all nodes
    for (const row of data) {
      const id = String(row[child_field] ?? '');
      const label = String(row[label_field] ?? id);

      nodeMap.set(id, {
        id,
        label,
        _data: row,
        children: [],
      });
    }

    // Second pass: build tree structure
    for (const row of data) {
      const id = String(row[child_field] ?? '');
      const parentId = row[parent_field] != null ? String(row[parent_field]) : null;
      const node = nodeMap.get(id);

      if (!node) continue;

      if (parentId && nodeMap.has(parentId)) {
        const parent = nodeMap.get(parentId)!;
        parent.children = parent.children || [];
        parent.children.push(node);
      } else {
        // No parent or parent not in data = root node
        rootNodes.push(node);
      }
    }

    return rootNodes;
  }, [data, treeConfig]);

  const handleFilter = onDrilldown
    ? (field: string, value: string) => {
        onDrilldown({ filters: [{ field, value }] });
      }
    : undefined;

  return (
    <div className="h-full overflow-auto">
      <TreeVisualization
        nodes={nodes}
        config={treeConfig}
        onFilter={handleFilter}
      />
    </div>
  );
}

// Dashboard wrapper for RankedBarChart
interface DashboardRankedBarProps {
  data: Record<string, unknown>[];
  config: VisualizationConfig;
  query?: string;
  onDrilldown?: (payload: DrilldownPayload) => void;
}

function DashboardRankedBarChart({ data, config, query, onDrilldown }: DashboardRankedBarProps) {
  // Convert dashboard data format to search result format
  const searchResults = data.map((row, idx) => ({
    id: String(idx),
    timestamp: new Date(),
    source: 'dashboard',
    fields: row,
  }));

  const handleDrilldown = onDrilldown
    ? (filters: Record<string, unknown>) => {
        // Emit ALL field/value pairs (not just the first), skipping internal
        // keys and nulls, so grouped drilldowns keep every dimension (DSH27).
        const pairs = Object.entries(filters)
          .filter(([k, v]) => !k.startsWith('_') && v !== null && v !== undefined)
          .map(([field, value]) => ({ field, value: String(value) }));
        if (pairs.length > 0) onDrilldown({ filters: pairs });
      }
    : undefined;

  return (
    <div className="h-full overflow-hidden">
      <RankedBarChart
        results={searchResults}
        query={query}
        orientation={config?.orientation}
        showPercent={config?.showPercent !== false}
        defaultTableOpen={false}
        onDrilldown={handleDrilldown}
      />
    </div>
  );
}

// Dashboard wrapper for TransactionCards
interface DashboardTransactionProps {
  data: Record<string, unknown>[];
  query?: string;
  onDrilldown?: (payload: DrilldownPayload) => void;
}

function DashboardTransactionCards({ data, query, onDrilldown }: DashboardTransactionProps) {
  // Convert dashboard data format to search result format
  const searchResults = data.map((row, idx) => ({
    id: String(idx),
    timestamp: new Date(),
    source: 'dashboard',
    fields: row,
  }));

  const handleDrilldown = onDrilldown
    ? (filters: Record<string, unknown>) => {
        // Emit ALL field/value pairs (not just the first), skipping internal
        // keys and nulls, so grouped drilldowns keep every dimension (DSH27).
        const pairs = Object.entries(filters)
          .filter(([k, v]) => !k.startsWith('_') && v !== null && v !== undefined)
          .map(([field, value]) => ({ field, value: String(value) }));
        if (pairs.length > 0) onDrilldown({ filters: pairs });
      }
    : undefined;

  return (
    <div className="h-full overflow-auto">
      <TransactionCards
        results={searchResults}
        query={query}
        onDrilldown={handleDrilldown}
      />
    </div>
  );
}

// Dashboard wrapper for FlowVisualization
interface DashboardFlowProps {
  data: Record<string, unknown>[];
  onDrilldown?: (payload: DrilldownPayload) => void;
}

function DashboardFlowVisualization({ data, onDrilldown }: DashboardFlowProps) {
  // Convert dashboard data format to search result format
  const searchResults = data.map((row, idx) => ({
    id: String(idx),
    timestamp: new Date(),
    source: 'dashboard',
    fields: row,
  }));

  const handleDrilldown = onDrilldown
    ? (filters: Record<string, unknown>) => {
        // Emit ALL field/value pairs (not just the first), skipping internal
        // keys and nulls, so grouped drilldowns keep every dimension (DSH27).
        const pairs = Object.entries(filters)
          .filter(([k, v]) => !k.startsWith('_') && v !== null && v !== undefined)
          .map(([field, value]) => ({ field, value: String(value) }));
        if (pairs.length > 0) onDrilldown({ filters: pairs });
      }
    : undefined;

  return (
    <div className="h-full overflow-auto">
      <FlowVisualization results={searchResults} onDrilldown={handleDrilldown} />
    </div>
  );
}

export default VisualizationRenderer;
