// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * ObsMetricWidget (NAN-1540)
 *
 * Renderer for the `obs_metric` dashboard widget type. It does NOT fetch — the
 * dashboard's panel loader fetches the metrics-v2 timeseries (api.observability
 * .queryMetricsV2) and stashes the returned `series[]` into the panel data
 * state; this component reconstructs those series and renders them via the
 * observability charts module (REDChart) or as a top-list / single value.
 *
 * Series are passed through `PanelDataState.data` as one row per series:
 *   { key: string, points: [{ t, v }] }
 * which keeps metric widgets inside the existing Map<panelId, PanelDataState>
 * plumbing without a parallel state channel.
 */

import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import { REDChart, type RedSeries } from '@/components/observability/charts';
import { CHART_SERIES } from '@/lib/chart-colors';
import type {
  MetricWidgetConfig,
  MetricSeries,
  MetricSeriesPoint,
} from '@/lib/api';

// Same palette the dashboard VisualizationRenderer uses, so multi-series metric
// widgets read consistently against nPL/SQL panels on the same board.
const SERIES_COLORS = CHART_SERIES;

/** Coerce the loosely-typed panel-data rows back into MetricSeries[]. */
// eslint-disable-next-line react-refresh/only-export-components -- pure adapter exported alongside ObsMetricWidget
export function rowsToMetricSeries(rows: Record<string, unknown>[]): MetricSeries[] {
  return rows.map((row) => {
    const rawPoints = Array.isArray(row.points) ? row.points : [];
    const points: MetricSeriesPoint[] = [];
    for (const p of rawPoints) {
      const pt = p as { t?: unknown; v?: unknown };
      if (pt.v === null || pt.v === undefined || pt.v === '') continue;
      const num = Number(pt.v);
      if (!Number.isFinite(num)) continue;
      points.push({ t: String(pt.t ?? ''), v: num });
    }
    return { key: typeof row.key === 'string' ? row.key : String(row.key ?? ''), points };
  });
}

/** MetricSeries[] -> the row shape stored in PanelDataState.data. */
// eslint-disable-next-line react-refresh/only-export-components -- pure adapter shared by DashboardView & DashboardEditor
export function metricSeriesToRows(series: MetricSeries[]): Record<string, unknown>[] {
  return series.map((s) => ({ key: s.key, points: s.points }));
}

// Chronological comparator for bucket timestamps. metrics-v2 emits absolute
// timestamps, so parse to epoch when possible; fall back to string order.
function compareBucket(a: string, b: string): number {
  const ta = Date.parse(a);
  const tb = Date.parse(b);
  if (!Number.isNaN(ta) && !Number.isNaN(tb)) return ta - tb;
  return a < b ? -1 : a > b ? 1 : 0;
}

// The union of every series' point timestamps, sorted chronologically. The
// backend buckets all series on the same step but does NOT gap-fill, so a quiet
// series simply omits buckets; the union axis lets us place each point by its
// own `t` instead of by array index (DSH7).
function unionBuckets(series: MetricSeries[]): string[] {
  const set = new Set<string>();
  for (const s of series) for (const p of s.points) set.add(p.t);
  return Array.from(set).sort(compareBucket);
}

function fmtValue(v: number, unit?: string): string {
  const n =
    Math.abs(v) >= 10_000
      ? new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 }).format(v)
      : Number.isInteger(v)
        ? v.toLocaleString()
        : Math.abs(v) > 0 && Math.abs(v) < 0.01
          ? Number(v.toPrecision(2)).toString()
          : v.toFixed(2);
  return unit ? `${n}${unit.startsWith('%') ? '' : ' '}${unit}` : n;
}

export interface ObsMetricWidgetProps {
  config: MetricWidgetConfig;
  /** Series rows as stored in PanelDataState.data (see module doc). */
  data: Record<string, unknown>[];
}

export function ObsMetricWidget({ config, data }: ObsMetricWidgetProps) {
  const series = useMemo(() => rowsToMetricSeries(data), [data]);
  const viz = config.viz ?? 'timeseries';

  if (series.length === 0 || series.every((s) => s.points.length === 0)) {
    return (
      <div className="h-full flex items-center justify-center text-[12px] text-muted-foreground">
        No metric data in range.
      </div>
    );
  }

  if (viz === 'query_value') {
    // Single scalar: latest point of the first non-empty series (series[0] may
    // have no points in the selected window even when later series do).
    const firstNonEmpty = series.find((s) => s.points.length > 0);
    const sortedPts = firstNonEmpty
      ? [...firstNonEmpty.points].sort((a, b) => compareBucket(a.t, b.t))
      : [];
    const value = sortedPts.length ? sortedPts[sortedPts.length - 1].v : 0;
    return (
      <div className="h-full flex flex-col items-center justify-center">
        <div className="font-mono text-4xl font-bold text-foreground">
          {fmtValue(value, config.unit)}
        </div>
        <div className="mt-1.5 text-[11px] text-muted-foreground">
          {config.agg} of {config.metric_name}
        </div>
      </div>
    );
  }

  if (viz === 'toplist') {
    // Rank series by their value at the latest completed shared bucket. When
    // the newest bucket is still open/partial (fewer series have flushed into
    // it than into the previous bucket), fall back to the previous bucket so
    // active series aren't zeroed out mid-scrape.
    const buckets = unionBuckets(series);
    let targetBucket = buckets.at(-1);
    if (buckets.length >= 2) {
      const newest = buckets[buckets.length - 1];
      const prev = buckets[buckets.length - 2];
      const newestCount = series.filter((s) => s.points.some((p) => p.t === newest)).length;
      const prevCount = series.filter((s) => s.points.some((p) => p.t === prev)).length;
      if (newestCount < prevCount && newestCount < series.length) {
        targetBucket = prev;
      }
    }
    const ranked = [...series]
      .map((s) => {
        const pt = targetBucket != null ? s.points.find((p) => p.t === targetBucket) : undefined;
        return { key: s.key, value: pt ? pt.v : null };
      })
      .sort((a, b) => {
        if (a.value === null && b.value === null) return 0;
        if (a.value === null) return 1;
        if (b.value === null) return -1;
        return b.value - a.value;
      })
      .slice(0, 20);
    const positiveValues = ranked
      .map((r) => r.value)
      .filter((v): v is number => v !== null && v > 0);
    const max = positiveValues.length > 0 ? Math.max(...positiveValues) : 1;
    return (
      <div className="h-full overflow-auto flex flex-col gap-1 py-1">
        {ranked.map((r, i) => {
          const widthPct =
            r.value !== null && r.value > 0 ? Math.min(100, (r.value / max) * 100) : 0;
          return (
            <div key={r.key || `__${i}`} className="flex items-center gap-2">
              <span className="w-2 h-2 rounded-sm shrink-0" style={{ background: SERIES_COLORS[i % SERIES_COLORS.length] }} />
              <span className="text-[11.5px] text-foreground truncate flex-1 font-mono">
                {r.key || config.metric_name}
              </span>
              <div className="relative w-24 h-1.5 rounded-full bg-foreground/10 overflow-hidden shrink-0">
                <div
                  className="absolute inset-y-0 left-0 rounded-full"
                  style={{ width: `${widthPct}%`, background: SERIES_COLORS[i % SERIES_COLORS.length] }}
                />
              </div>
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums w-16 text-right shrink-0">
                {r.value === null ? '–' : fmtValue(r.value, config.unit)}
              </span>
            </div>
          );
        })}
      </div>
    );
  }

  // Default: timeseries via the observability REDChart. Resample each series
  // onto the union of all bucket timestamps, preserving `null` for missing
  // buckets so REDChart breaks lines/fills at gaps instead of plunging to 0.
  const buckets = unionBuckets(series);
  const bucketIndex = new Map<string, number>(buckets.map((t, i): [string, number] => [t, i]));
  const redSeries: RedSeries[] = series.map((s, i) => {
    const points = new Array<number | null>(buckets.length).fill(null);
    for (const p of s.points) {
      const idx = bucketIndex.get(p.t);
      if (idx !== undefined) points[idx] = p.v;
    }
    return {
      points,
      color: SERIES_COLORS[i % SERIES_COLORS.length],
      label: s.key || config.metric_name,
      fill: series.length === 1,
    };
  });

  return (
    <ResponsiveRedChart
      series={redSeries}
      buckets={buckets}
      unit={config.unit ? ` ${config.unit}` : ''}
      yFmt={(v) => fmtValue(v, undefined)}
    />
  );
}

// REDChart takes a fixed pixel height; the panel content box is flexible, so we
// measure it and feed the height through. Width is REDChart's own concern (it
// uses an internal ResizeObserver).
function ResponsiveRedChart({
  series,
  buckets,
  unit,
  yFmt,
}: {
  series: RedSeries[];
  buckets: Array<number | string>;
  unit: string;
  yFmt: (v: number) => string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [h, setH] = useState(220);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const ch = entries[0]?.contentRect.height;
      if (ch && ch > 40) setH(Math.round(ch));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return (
    <div ref={ref} className="h-full w-full">
      <REDChart series={series} buckets={buckets} height={h} unit={unit} yFmt={yFmt} />
    </div>
  );
}

export default ObsMetricWidget;
