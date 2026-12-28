// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * NAN-3207: per-log-source health — hourly volume against the seasonal
 * expected band (same hour, previous 7 days), a status, and per-segment
 * (class / product / region / account / service) drill-down so a drop in one
 * slice of a source is visible even when the source total still looks fine.
 *
 * Chart mechanics mirror IngestionActivityChart (NAN-3194): the SVG is drawn
 * at measured pixels (never a stretched viewBox, so axis text stays crisp),
 * with a crosshair + tooltip snapped to the nearest hour. Clicking an hour
 * opens Search scoped to the source (and segment) for that hour.
 *
 * Surfaces:
 *   - `LogSourceHealthList`  — SIEM Health page: one compact row per source,
 *     attention states first, click to expand its segments.
 *   - `LogSourceHealthPanel` — Log Source detail: full chart + segment list;
 *     honours `?segment=<dimension>:<value>` (notification deep links).
 */
import { useLayoutEffect, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent, MouseEvent } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { ChevronDown, ChevronRight, Search } from 'lucide-react';

import { useLogSourceHealthSeries, useLogSourcesHealthSeries } from '@/hooks/use-log-source-health';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import type {
  BucketAssessment,
  HealthSeriesPoint,
  LogSourceHealthSeries,
  SegmentHealthSeries,
  SourceHealthState,
} from '@/lib/api';
import { formatCompactNumber, formatUTCCompact } from '@/lib/date-utils';
import {
  healthSearchHref,
  healthStateRank,
  hourWindow,
  learningProgress,
  parseSegmentParam,
  segmentKey,
  sortHealthSeries,
} from '@/lib/log-source-health';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';

/* ============================================================================
   STATE TOKENS
   ============================================================================ */

const C_ERROR = 'var(--destructive)';
const C_WARN = 'var(--warning)';
const C_VOLUME = 'var(--primary)';

type StateMeta = { label: string; tone: StatusTone };

const HEALTH_STATE_META: Record<SourceHealthState, StateMeta> = {
  segment_drop: { label: 'Segment drop', tone: 'danger' },
  stale: { label: 'Stale', tone: 'danger' },
  degraded: { label: 'Degraded', tone: 'warning' },
  healthy: { label: 'Healthy', tone: 'success' },
  learning: { label: 'Learning', tone: 'info' },
  unknown: { label: 'Unknown', tone: 'neutral' },
  disabled: { label: 'Disabled', tone: 'neutral' },
};

const ASSESSMENT_LABEL: Record<BucketAssessment, string> = {
  no_baseline: 'no baseline',
  source_silent: 'source silent',
  dropped: 'dropped',
  low: 'below band',
  normal: 'in band',
};

function stateMeta(state: SourceHealthState): StateMeta {
  return HEALTH_STATE_META[state] ?? HEALTH_STATE_META.unknown;
}

/* ============================================================================
   PIECES
   ============================================================================ */

type PillSubject = Pick<LogSourceHealthSeries, 'state' | 'baseline_days' | 'baseline_days_required'>;

/** `subject`: the source or segment (state + baseline progress). */
export function HealthStatePill({ subject }: { subject: PillSubject }) {
  const { state } = subject;
  const m = stateMeta(state);
  // NAN-3246: a no-baseline-yet state reads as learning, with progress.
  const learning = learningProgress(subject);
  return (
    <StatusText
      tone={m.tone}
      data-testid="health-state-pill"
      data-state={state}
      title={learning?.long}
      aria-label={learning?.long}
    >
      {m.label}
      {learning?.short && <span className="ml-1.5 font-normal tabular-nums opacity-80">{learning.short}</span>}
    </StatusText>
  );
}

function useMeasuredWidth(fallback: number): [React.RefObject<HTMLDivElement | null>, number] {
  const ref = useRef<HTMLDivElement>(null);
  const [w, setW] = useState(fallback);
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const initial = el.getBoundingClientRect().width;
    if (initial > 0) setW(Math.round(initial));
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      const cw = entries[0]?.contentRect.width;
      if (cw && cw > 0) setW(Math.round(cw));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, w];
}

/** Contiguous runs of indices where `ok(i)` holds (null gaps break lines/bands). */
function runs(n: number, ok: (i: number) => boolean): number[][] {
  const out: number[][] = [];
  let cur: number[] = [];
  for (let i = 0; i < n; i++) {
    if (ok(i)) cur.push(i);
    else if (cur.length) {
      out.push(cur);
      cur = [];
    }
  }
  if (cur.length) out.push(cur);
  return out;
}

const TOOLTIP_W = 188;

/**
 * Volume against the expected band.
 * - `variant="line"` (default): line + area + dashed median (used by SIEM Health list and expanded segment drill-downs).
 * - `variant="bars"`: Screen 5 vertical rounded bars overlaid on a smooth shaded normal-volume band, with clean 24h/12h/now footer labels.
 */
export function HealthBandChart({
  points,
  height,
  compact = false,
  variant = 'line',
  label,
  onBucketClick,
}: {
  points: HealthSeriesPoint[];
  height: number;
  compact?: boolean;
  variant?: 'line' | 'bars';
  label: string;
  onBucketClick?: (idx: number) => void;
}) {
  const [wrapRef, W] = useMeasuredWidth(compact ? 320 : 960);
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const isBars = variant === 'bars' && !compact;
  const PAD_L = compact ? 2 : isBars ? 0 : 44;
  const PAD_R = compact ? 2 : isBars ? 0 : 12;
  const PAD_T = compact ? 2 : isBars ? 8 : 6;
  const PAD_B = compact ? 2 : isBars ? 4 : 22;
  const N = points.length;
  const innerW = Math.max(1, W - PAD_L - PAD_R);
  const innerH = Math.max(1, height - PAD_T - PAD_B);
  const maxY = useMemo(
    () => Math.max(1, ...points.map((p) => Math.max(p.events, p.high ?? 0, p.expected ?? 0))),
    [points],
  );
  const barSlot = N > 0 ? innerW / N : innerW;
  const xAt = (i: number) =>
    isBars
      ? PAD_L + (i + 0.5) * barSlot
      : N <= 1
        ? PAD_L + innerW / 2
        : PAD_L + (i / (N - 1)) * innerW;
  const yAt = (v: number) => PAD_T + innerH - (v / maxY) * innerH;
  const f = (n: number) => n.toFixed(1);

  const barW = isBars ? Math.max(4, Math.min(26, barSlot * 0.66)) : 0;
  const bandPaths = runs(N, (i) => points[i].low != null && points[i].high != null).map((run) => {
    const xLeft = (i: number, pos: number) =>
      isBars && pos === 0 ? Math.max(PAD_L, xAt(i) - barW / 2) : xAt(i);
    const xRight = (i: number, pos: number) =>
      isBars && pos === run.length - 1 ? Math.min(W - PAD_R, xAt(i) + barW / 2) : xAt(i);
    if (isBars && run.length === 1) {
      const idx = run[0];
      const lx = Math.max(PAD_L, xAt(idx) - barW / 2);
      const rx = Math.min(W - PAD_R, xAt(idx) + barW / 2);
      const yHi = yAt(points[idx].high as number);
      const yLo = yAt(points[idx].low as number);
      return `M${f(lx)},${f(yHi)} L${f(rx)},${f(yHi)} L${f(rx)},${f(yLo)} L${f(lx)},${f(yLo)} Z`;
    }
    const top = run
      .map((i, k) => `${k === 0 ? 'M' : 'L'}${f(k === 0 ? xLeft(i, k) : k === run.length - 1 ? xRight(i, k) : xAt(i))},${f(yAt(points[i].high as number))}`)
      .join(' ');
    const bot = [...run]
      .reverse()
      .map((i, k) => {
        const origPos = run.length - 1 - k;
        const x = origPos === 0 ? xLeft(i, origPos) : origPos === run.length - 1 ? xRight(i, origPos) : xAt(i);
        return `L${f(x)},${f(yAt(points[i].low as number))}`;
      })
      .join(' ');
    return `${top} ${bot} Z`;
  });
  const expectedPaths = runs(N, (i) => points[i].expected != null).map((run) =>
    run.map((i, k) => `${k === 0 ? 'M' : 'L'}${f(xAt(i))},${f(yAt(points[i].expected as number))}`).join(' '),
  );
  const volumePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'}${f(xAt(i))},${f(yAt(p.events))}`).join(' ');
  const volumeArea = N > 0 ? `${volumePath} L${f(xAt(N - 1))},${f(yAt(0))} L${f(xAt(0))},${f(yAt(0))} Z` : '';
  const slot = isBars ? barSlot : N > 1 ? innerW / (N - 1) : innerW;

  const onMouseMove = (e: MouseEvent<HTMLDivElement>) => {
    if (N === 0) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const idx = isBars
      ? Math.floor(((x - PAD_L) / innerW) * N)
      : N <= 1
        ? 0
        : Math.round(((x - PAD_L) / innerW) * (N - 1));
    setHoverIdx(Math.min(N - 1, Math.max(0, idx)));
  };
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (N === 0) return;
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      const d = e.key === 'ArrowLeft' ? -1 : 1;
      setHoverIdx((cur) => Math.min(N - 1, Math.max(0, (cur ?? (d > 0 ? -1 : N)) + d)));
    } else if (e.key === 'Enter' && hoverIdx != null && onBucketClick) {
      onBucketClick(hoverIdx);
    } else if (e.key === 'Escape') {
      setHoverIdx(null);
    }
  };

  if (N === 0) {
    return (
      <div
        className="flex items-center justify-center font-mono text-[11px] text-muted-foreground"
        style={{ height }}
      >
        no data
      </div>
    );
  }

  const hoverX = hoverIdx != null ? xAt(hoverIdx) : 0;
  const tooltipLeft =
    hoverIdx == null ? 0 : hoverX + 10 + TOOLTIP_W > W ? Math.max(0, hoverX - 10 - TOOLTIP_W) : hoverX + 10;
  const hp = hoverIdx != null ? points[hoverIdx] : null;
  const hoursBack = Math.max(0, N - 1);

  return (
    <div
      ref={wrapRef}
      data-testid="health-band-chart"
      className={cn(
        'relative w-full min-w-0 outline-none focus-visible:ring-1 focus-visible:ring-ring rounded-sm',
        onBucketClick && 'cursor-pointer',
      )}
      style={{ height }}
      tabIndex={0}
      role="group"
      aria-label={`${label}. Use left and right arrow keys to inspect hours${onBucketClick ? ', Enter to search that hour' : ''}.`}
      onMouseMove={onMouseMove}
      onMouseLeave={() => setHoverIdx(null)}
      onBlur={() => setHoverIdx(null)}
      onKeyDown={onKeyDown}
      onClick={(e) => {
        e.stopPropagation();
        if (onBucketClick && hoverIdx != null) onBucketClick(hoverIdx);
      }}
    >
      <svg width={W} height={height} viewBox={`0 0 ${W} ${height}`} className="block" aria-hidden="true">
        {!compact && !isBars &&
          [0, 0.5, 1].map((t, i) => {
            const y = PAD_T + innerH - t * innerH;
            return (
              <g key={i}>
                <line x1={PAD_L} x2={W - PAD_R} y1={y} y2={y} stroke="var(--border)" strokeWidth="1" strokeDasharray={i === 0 ? '' : '2,3'} />
                <text
                  data-testid="health-chart-axis-label"
                  x={PAD_L - 6}
                  y={y + 3}
                  textAnchor="end"
                  fontFamily="var(--font-mono, ui-monospace)"
                  fontSize="10.5"
                  fill="var(--muted-foreground)"
                >
                  {formatCompactNumber(Math.round(t * maxY))}
                </text>
              </g>
            );
          })}
        {!compact && !isBars &&
          [0, 0.25, 0.5, 0.75, 1].map((t, i) => {
            const h = Math.round(hoursBack - t * hoursBack);
            return (
              <text
                key={`x${i}`}
                data-testid="health-chart-axis-label"
                x={PAD_L + t * innerW}
                y={height - 6}
                textAnchor={t === 1 ? 'end' : t === 0 ? 'start' : 'middle'}
                fontFamily="var(--font-mono, ui-monospace)"
                fontSize="10.5"
                fill="var(--muted-foreground)"
              >
                {h === 0 ? 'now' : `-${h}h`}
              </text>
            );
          })}
        {/* Dropped / silent hours: visible red wash behind the bucket in both line and bars variants. */}
        {points.map((p, i) =>
          p.assessment === 'dropped' || p.assessment === 'source_silent' ? (
            <rect
              key={`d${i}`}
              data-testid="health-chart-dropped"
              x={Math.max(PAD_L, xAt(i) - slot / 2)}
              y={PAD_T}
              width={Math.max(1, Math.min(slot, W - PAD_R - Math.max(PAD_L, xAt(i) - slot / 2)))}
              height={innerH}
              fill={C_ERROR}
              fillOpacity={isBars ? '0.16' : '0.14'}
            />
          ) : isBars && p.assessment === 'low' ? (
            <rect
              key={`l${i}`}
              x={Math.max(PAD_L, xAt(i) - slot / 2)}
              y={PAD_T}
              width={Math.max(1, Math.min(slot, W - PAD_R - Math.max(PAD_L, xAt(i) - slot / 2)))}
              height={innerH}
              fill={C_WARN}
              fillOpacity="0.1"
            />
          ) : null,
        )}
        {bandPaths.map((d, i) => (
          <path
            key={`b${i}`}
            data-testid="health-chart-band"
            d={d}
            fill="var(--muted-foreground)"
            fillOpacity={isBars ? '0.2' : '0.16'}
            stroke="none"
          />
        ))}
        {isBars ? (
          points.map((p, i) => {
            const barW = Math.max(4, Math.min(26, barSlot * 0.66));
            const isDropped = p.assessment === 'dropped' || p.assessment === 'source_silent';
            const isLow = p.assessment === 'low';
            const rawH = p.events > 0 ? Math.max(3, (p.events / maxY) * innerH) : isDropped ? 4 : 2;
            const bx = xAt(i) - barW / 2;
            const by = PAD_T + innerH - rawH;
            const fill = isDropped ? C_ERROR : isLow ? C_WARN : C_VOLUME;
            return (
              <g key={`bar${i}`}>
                <rect
                  data-testid="health-chart-bar"
                  x={bx}
                  y={by}
                  width={barW}
                  height={rawH}
                  rx={3}
                  fill={fill}
                  fillOpacity={hoverIdx === i ? 1 : isDropped ? 0.92 : p.events > 0 ? 0.82 : 0.22}
                />
                {(isDropped || isLow) && (
                  <circle
                    cx={xAt(i)}
                    cy={Math.max(PAD_T + 4, by - 5)}
                    r={2.25}
                    fill={isDropped ? C_ERROR : C_WARN}
                  />
                )}
              </g>
            );
          })
        ) : (
          <>
            {expectedPaths.map((d, i) => (
              <path
                key={`e${i}`}
                data-testid="health-chart-expected"
                d={d}
                fill="none"
                stroke="var(--muted-foreground)"
                strokeWidth="1"
                strokeDasharray="3,3"
              />
            ))}
            <path d={volumeArea} fill={C_VOLUME} fillOpacity="0.12" stroke="none" />
            <path data-testid="health-chart-volume" d={volumePath} fill="none" stroke={C_VOLUME} strokeWidth="1.5" strokeLinejoin="round" />
            {points.map((p, i) =>
              p.assessment === 'dropped' || p.assessment === 'low' ? (
                <circle
                  key={`m${i}`}
                  cx={xAt(i)}
                  cy={yAt(p.events)}
                  r={compact ? 1.75 : 2.5}
                  fill={p.assessment === 'dropped' ? C_ERROR : C_WARN}
                />
              ) : null,
            )}
          </>
        )}
        {hoverIdx != null && (
          <line
            x1={hoverX}
            x2={hoverX}
            y1={PAD_T}
            y2={PAD_T + innerH}
            stroke="var(--foreground)"
            strokeOpacity="0.45"
            strokeWidth="1"
            pointerEvents="none"
          />
        )}
      </svg>
      {hp && (
        <div
          role="tooltip"
          data-testid="health-chart-tooltip"
          className="pointer-events-none absolute top-0 z-10 rounded-md border border-border bg-popover text-popover-foreground shadow-md px-2.5 py-1.5"
          style={{ left: tooltipLeft, width: TOOLTIP_W }}
        >
          <div className="font-mono text-[11px] text-muted-foreground tabular-nums pb-1 mb-1 border-b border-border">
            {formatUTCCompact(hp.hour)}
            {hoverIdx === N - 1 && ' (partial)'}
          </div>
          <TooltipRow k="Events" v={hp.events.toLocaleString()} />
          <TooltipRow k="Expected" v={hp.expected != null ? hp.expected.toLocaleString() : '-'} />
          <TooltipRow
            k="Band"
            v={hp.low != null && hp.high != null ? `${formatCompactNumber(hp.low)}–${formatCompactNumber(hp.high)}` : '-'}
          />
          <TooltipRow
            k="Status"
            v={hp.assessment ? ASSESSMENT_LABEL[hp.assessment] ?? hp.assessment : 'unsettled'}
            tone={hp.assessment === 'dropped' || hp.assessment === 'source_silent' ? 'text-destructive' : hp.assessment === 'low' ? 'text-warning' : undefined}
          />
        </div>
      )}
    </div>
  );
}

function TooltipRow({ k, v, tone }: { k: string; v: string; tone?: string }) {
  return (
    <div className="flex items-center gap-1.5 h-[18px]">
      <span className="text-[11px] text-muted-foreground flex-1">{k}</span>
      <span className={cn('font-mono text-[11px] tabular-nums text-foreground', tone)}>{v}</span>
    </div>
  );
}

function Legend() {
  return (
    <div className="flex items-center gap-4 text-[11px] text-muted-foreground">
      <span className="flex items-center gap-1">
        <span className="inline-block h-[2px] w-3" style={{ background: C_VOLUME }} /> events
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block h-2 w-3 bg-muted-foreground/20" /> expected band
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block w-3 border-t border-dashed border-muted-foreground" /> median
      </span>
      <span className="flex items-center gap-1">
        <span className="inline-block h-1.5 w-1.5 rounded-full" style={{ background: C_ERROR }} /> dropped
      </span>
    </div>
  );
}

const DIMENSION_LABEL: Record<string, string> = {
  class: 'class',
  product: 'product',
  region: 'region',
  account: 'account',
  service: 'service',
};

/* ============================================================================
   SEGMENTS
   ============================================================================ */

function SegmentRow({
  source,
  segment,
  expanded,
  highlighted,
  onToggle,
}: {
  source: LogSourceHealthSeries;
  segment: SegmentHealthSeries;
  expanded: boolean;
  highlighted: boolean;
  onToggle: () => void;
}) {
  const navigate = useNavigate();
  const sourceField = useSchemaFieldMap().field('logSource');
  const key = segmentKey(segment);
  // The out-of-top-K bucket has no single value to filter on.
  const searchable = !segment.other;
  const hrefFor = (idx?: number) =>
    healthSearchHref(source.source_slugs, {
      sourceField,
      field: segment.search_field,
      value: segment.value,
      ...hourWindow(segment.points, idx),
    });

  const rowRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    if (highlighted) rowRef.current?.scrollIntoView?.({ block: 'nearest' });
  }, [highlighted]);

  return (
    <div
      ref={rowRef}
      data-testid="health-segment-row"
      data-segment={key}
      data-highlighted={highlighted || undefined}
      data-expanded={expanded || undefined}
      className={cn('border-b border-border/60 last:border-b-0', highlighted && 'bg-accent/40')}
    >
      <div className="flex h-8 items-center gap-2">
        <button
          type="button"
          onClick={onToggle}
          aria-expanded={expanded}
          aria-label={`${expanded ? 'Collapse' : 'Expand'} ${segment.dimension} ${segment.value}`}
          className="flex min-w-0 shrink-0 items-center gap-1.5 text-left hover:text-foreground"
          style={{ width: 280 }}
        >
          {expanded ? (
            <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
          ) : (
            <ChevronRight className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
          )}
          <span className="w-[56px] shrink-0 text-[11px] text-muted-foreground">
            {DIMENSION_LABEL[segment.dimension] ?? segment.dimension}
          </span>
          <span className={cn('truncate font-mono text-[11px] text-foreground', segment.other && 'text-muted-foreground italic')}>
            {segment.value}
          </span>
        </button>
        <span className="w-[124px] shrink-0">
          {segment.other ? (
            <span className="text-[11px] text-muted-foreground">not judged</span>
          ) : (
            <HealthStatePill subject={segment} />
          )}
        </span>
        <div className="min-w-0 flex-1">
          {!expanded && (
            <HealthBandChart
              points={segment.points}
              height={22}
              compact
              label={`${segment.dimension} ${segment.value} volume`}
              onBucketClick={searchable ? (i) => navigate(hrefFor(i)) : undefined}
            />
          )}
        </div>
        <span className="w-[64px] shrink-0 text-right font-mono text-[11px] tabular-nums text-foreground">
          {formatCompactNumber(segment.window_events)}
        </span>
        <span className="w-[120px] shrink-0 truncate text-right font-mono text-[11px] tabular-nums text-destructive">
          {segment.dropped_since ? `since ${formatUTCCompact(segment.dropped_since)}` : ''}
        </span>
        <span className="flex w-5 shrink-0 justify-end">
          {searchable && (
            <Link
              to={hrefFor()}
              title={`Search ${segment.search_field}="${segment.value}"`}
              aria-label={`Search ${segment.search_field} ${segment.value}`}
              data-testid="health-segment-search"
              className="text-muted-foreground hover:text-foreground"
            >
              <Search className="h-3 w-3" strokeWidth={1.5} />
            </Link>
          )}
        </span>
      </div>
      {expanded && (
        <div className="pb-2">
          <HealthBandChart
            points={segment.points}
            height={120}
            label={`${segment.dimension} ${segment.value} volume against expected band`}
            onBucketClick={searchable ? (i) => navigate(hrefFor(i)) : undefined}
          />
        </div>
      )}
    </div>
  );
}

function SegmentList({
  source,
  highlightKey,
  expandedKeys,
  onToggle,
}: {
  source: LogSourceHealthSeries;
  highlightKey?: string | null;
  expandedKeys: Set<string>;
  onToggle: (key: string) => void;
}) {
  if (!source.segments_available) {
    return (
      <div data-testid="health-segments-unavailable" className="py-2 text-[11px] text-muted-foreground">
        Segment counts are unavailable for this source right now; totals above are still current.
      </div>
    );
  }
  if (!source.segments.length) {
    return <div className="py-2 text-[11px] text-muted-foreground">No segments observed in this window.</div>;
  }
  return (
    <div data-testid="health-segment-list">
      {source.segments.map((seg) => {
        const key = segmentKey(seg);
        return (
          <SegmentRow
            key={key}
            source={source}
            segment={seg}
            expanded={expandedKeys.has(key)}
            highlighted={highlightKey === key}
            onToggle={() => onToggle(key)}
          />
        );
      })}
    </div>
  );
}

function toggled(set: Set<string>, key: string): Set<string> {
  const next = new Set(set);
  if (next.has(key)) next.delete(key);
  else next.add(key);
  return next;
}

/* ============================================================================
   SIEM HEALTH: ALL SOURCES
   ============================================================================ */

function SourceRow({
  source,
  expanded,
  onToggle,
}: {
  source: LogSourceHealthSeries;
  expanded: boolean;
  onToggle: () => void;
}) {
  const navigate = useNavigate();
  const sourceField = useSchemaFieldMap().field('logSource');
  const [expandedSegs, setExpandedSegs] = useState<Set<string>>(() => new Set());
  const total = source.points.reduce((a, p) => a + p.events, 0);
  const drops = source.segments.filter((s) => !s.other && s.state === 'segment_drop').length;

  return (
    <div
      data-testid="health-source-row"
      data-source={source.log_source_id}
      data-state={source.state}
      className="border-b border-border/60 last:border-b-0"
    >
      <div
        role="button"
        tabIndex={0}
        aria-expanded={expanded}
        onClick={onToggle}
        onKeyDown={(e) => {
          if (e.target !== e.currentTarget) return;
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            onToggle();
          }
        }}
        className="flex h-8 cursor-pointer items-center gap-2 hover:bg-card/50 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
      >
        {expanded ? (
          <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        ) : (
          <ChevronRight className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        )}
        <div className="flex min-w-0 shrink-0 items-baseline gap-1.5" style={{ width: 260 }}>
          <Link
            to={`/ingestion/log-sources/${encodeURIComponent(source.log_source_id)}`}
            onClick={(e) => e.stopPropagation()}
            className="truncate text-[12.5px] font-medium text-foreground hover:underline"
          >
            {source.log_source_name}
          </Link>
          {source.source_slugs[0] && (
            <span className="truncate font-mono text-[11px] text-muted-foreground">{source.source_slugs.join(', ')}</span>
          )}
        </div>
        <span className="w-[124px] shrink-0">
          <HealthStatePill subject={source} />
        </span>
        <div className="min-w-0 flex-1">
          <HealthBandChart
            points={source.points}
            height={22}
            compact
            label={`${source.log_source_name} volume`}
            onBucketClick={(i) => navigate(healthSearchHref(source.source_slugs, { sourceField, ...hourWindow(source.points, i) }))}
          />
        </div>
        <span className="w-[64px] shrink-0 text-right font-mono text-[11px] tabular-nums text-foreground">
          {formatCompactNumber(total)}
        </span>
        <span className="w-[120px] shrink-0 truncate text-right font-mono text-[11px] tabular-nums text-muted-foreground">
          {drops > 0 ? (
            <span className="text-destructive">
              {drops} segment{drops === 1 ? '' : 's'} down
            </span>
          ) : source.last_event_at ? (
            formatUTCCompact(source.last_event_at)
          ) : (
            '-'
          )}
        </span>
      </div>
      {expanded && (
        <div className="ml-5 border-t border-border/60">
          <SegmentList
            source={source}
            expandedKeys={expandedSegs}
            onToggle={(k) => setExpandedSegs((s) => toggled(s, k))}
          />
        </div>
      )}
    </div>
  );
}

/** Presentational list (exported for tests and for callers that already have the data). */
export function LogSourceHealthRows({ series }: { series: LogSourceHealthSeries[] }) {
  const sorted = useMemo(() => sortHealthSeries(series), [series]);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  if (!sorted.length) {
    return <div className="py-4 text-[11.5px] text-muted-foreground">No log sources to show.</div>;
  }
  return (
    <div data-testid="health-source-list">
      {sorted.map((s) => (
        <SourceRow
          key={s.log_source_id}
          source={s}
          expanded={expanded.has(s.log_source_id)}
          onToggle={() => setExpanded((cur) => toggled(cur, s.log_source_id))}
        />
      ))}
    </div>
  );
}

export function LogSourceHealthList({ hours = 24 }: { hours?: number }) {
  const { data, error, isLoading } = useLogSourcesHealthSeries(hours);
  const counts = useMemo(() => {
    const c = { attention: 0, total: data?.length ?? 0 };
    for (const s of data ?? []) if (healthStateRank(s.state) <= 2) c.attention += 1;
    return c;
  }, [data]);

  return (
    <section
      data-testid="log-source-health-section"
      aria-label="Log source health"
      className="min-w-0"
    >
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b border-border pb-1.5">
        <h2 className="text-[12.5px] font-semibold leading-5 text-foreground">Log source health</h2>
        <span className="text-[11.5px] text-muted-foreground">Last {hours}h, volume against the expected band</span>
        {data && (
          <span className="flex gap-x-4 text-[11.5px] tabular-nums text-muted-foreground">
            <span>
              <span className={counts.attention ? 'text-destructive' : 'text-foreground'}>{counts.attention}</span> need attention
            </span>
            <span>
              <span className="text-foreground">{counts.total}</span> sources
            </span>
          </span>
        )}
      </div>
      {isLoading ? (
        <div className="py-4 text-[11.5px] text-muted-foreground">Loading…</div>
      ) : error ? (
        <div className="py-4 text-[11.5px] text-muted-foreground">Log source health is unavailable.</div>
      ) : (
        <>
          <LogSourceHealthRows series={data ?? []} />
          <div className="border-t border-border/60 py-1.5">
            <Legend />
          </div>
        </>
      )}
    </section>
  );
}

/* ============================================================================
   LOG SOURCE DETAIL: ONE SOURCE
   ============================================================================ */

/** Presentational panel (exported for tests). */
export function LogSourceHealthView({
  source,
  highlightSegment,
  firstDeployedAt,
  normalRangeReady,
  baselineDaysObserved,
}: {
  source: LogSourceHealthSeries;
  highlightSegment?: string | null;
  firstDeployedAt?: string | null;
  normalRangeReady?: boolean;
  baselineDaysObserved?: number;
}) {
  const navigate = useNavigate();
  const sourceField = useSchemaFieldMap().field('logSource');
  const [expandedSegs, setExpandedSegs] = useState<Set<string>>(() =>
    highlightSegment ? new Set([highlightSegment]) : new Set(),
  );
  // A notification link can land after the panel mounted (same page, new param).
  const [seenHighlight, setSeenHighlight] = useState(highlightSegment);
  if (highlightSegment !== seenHighlight) {
    setSeenHighlight(highlightSegment);
    if (highlightSegment && !expandedSegs.has(highlightSegment)) {
      setExpandedSegs(new Set([...expandedSegs, highlightSegment]));
    }
  }
  const total = source.points.reduce((a, p) => a + p.events, 0);
  const requiredDays =
    typeof source.baseline_days_required === 'number' && source.baseline_days_required > 0
      ? source.baseline_days_required
      : 3;
  const observedDays = Math.min(
    requiredDays,
    Math.max(0, baselineDaysObserved ?? source.baseline_days ?? 0),
  );
  const isLearningNormal =
    source.state === 'learning' ||
    (normalRangeReady === false && observedDays < requiredDays);

  const showSegments =
    (source.segments_available && source.segments.length > 0) || Boolean(highlightSegment);
  const windowHours = source.window_hours || 24;
  const midHours = Math.max(1, Math.round(windowHours / 2));
  const baselineWindowDays = Math.max(source.baseline_days ?? 0, requiredDays);

  return (
    <section
      data-testid="log-source-health-panel"
      aria-label={`Events, last ${windowHours} hours`}
      className="min-w-0 space-y-2.5"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h2 className="text-[14px] font-semibold text-foreground">
            Events, last {windowHours} hours
          </h2>
          {isLearningNormal ? (
            <span
              data-testid="health-learning-normal-volume"
              className="text-[12.5px] text-muted-foreground"
            >
              Learning normal volume ({observedDays} of {requiredDays} day{requiredDays === 1 ? '' : 's'}).
              {firstDeployedAt ? ` First deployed ${formatUTCCompact(firstDeployedAt)}.` : ''}
            </span>
          ) : (
            <span className="text-[12.5px] text-muted-foreground">
              The shaded band is normal for this hour, learned from {baselineWindowDays} baseline day{baselineWindowDays === 1 ? '' : 's'}.
            </span>
          )}
        </div>
        <span className="font-mono text-[12px] tabular-nums text-muted-foreground">
          {total.toLocaleString()} events
        </span>
      </div>

      <div className="pt-1">
        <HealthBandChart
          variant="bars"
          points={source.points}
          height={150}
          label={`${source.log_source_name} events over the last ${windowHours} hours`}
          onBucketClick={(i) => navigate(healthSearchHref(source.source_slugs, { sourceField, ...hourWindow(source.points, i) }))}
        />
        <div className="mt-1.5 flex items-center justify-between font-mono text-[12px] text-muted-foreground tabular-nums">
          <span>{windowHours}h ago</span>
          <span>{midHours}h ago</span>
          <span>now</span>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2 rounded-[2px]" style={{ background: C_VOLUME }} />
            Events
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2 w-3 bg-muted-foreground/20" />
            Expected band
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rounded-full" style={{ background: C_WARN }} />
            Below band
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block h-2 w-2 rounded-full" style={{ background: C_ERROR }} />
            Silent / dropped
          </span>
        </div>
      </div>

      {showSegments && (
        <div className="pt-4">
          <div className="flex items-baseline gap-1.5 border-b border-border pb-1.5 text-[12px] text-muted-foreground">
            <span className="font-medium text-foreground">Segments</span>
            {source.segments_available && <span className="tabular-nums">{source.segments.length}</span>}
          </div>
          <SegmentList
            source={source}
            highlightKey={highlightSegment}
            expandedKeys={expandedSegs}
            onToggle={(k) => setExpandedSegs((s) => toggled(s, k))}
          />
        </div>
      )}
    </section>
  );
}

export function LogSourceHealthPanel({
  logSourceId,
  hours = 24,
  firstDeployedAt,
  normalRangeReady,
  baselineDaysObserved,
}: {
  logSourceId: string;
  hours?: number;
  firstDeployedAt?: string | null;
  normalRangeReady?: boolean;
  baselineDaysObserved?: number;
}) {
  const [params] = useSearchParams();
  const highlight = parseSegmentParam(params.get('segment'));
  const { data, error, isLoading } = useLogSourceHealthSeries(logSourceId, hours);

  if (isLoading) {
    return (
      <div className="py-2 text-[11.5px] text-muted-foreground">
        Loading health…
      </div>
    );
  }
  if (error || !data) {
    return (
      <div
        data-testid="log-source-health-unavailable"
        className="py-2 text-[11.5px] text-muted-foreground"
      >
        Source health is unavailable for this source.
      </div>
    );
  }
  return (
    <LogSourceHealthView
      source={data}
      highlightSegment={highlight}
      firstDeployedAt={firstDeployedAt}
      normalRangeReady={normalRangeReady}
      baselineDaysObserved={baselineDaysObserved}
    />
  );
}
