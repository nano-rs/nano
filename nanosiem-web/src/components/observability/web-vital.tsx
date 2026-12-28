// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * WebVital — Core Web Vitals gauge (NAN-1538)
 *
 * Ported from the design handoff's obs-charts2.jsx (WebVital). A single metric
 * column: label + rating, the p75 value, and a good/needs-work/poor scale
 * with a marker at the current position. Lives outside charts.tsx because the
 * shared charts module is owned by the foundation slice — this is RUM-specific.
 *
 * `value == null` (metric unreported over the window) renders a muted "no data"
 * state rather than faking a zero reading.
 */

import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';

interface WebVitalProps {
  /** Short metric label, e.g. `LCP`. */
  label: string;
  /** The p75 value over the window, in the gauge's native unit, or null. */
  value: number | null;
  /** Unit suffix shown beside the value (`s`, `ms`, or `''`). */
  unit: string;
  /** Upper bound of the "good" zone (≤ good ⇒ good). */
  good: number;
  /** Upper bound of the "needs improvement" zone (≤ poor ⇒ needs-work). */
  poor: number;
  /** Value → display string (defaults to identity). */
  fmt?: (v: number) => string;
}

export function WebVital({ label, value, unit, good, poor, fmt = (v) => String(v) }: WebVitalProps) {
  const max = poor * 1.6;

  const rating = value == null ? null : value <= good ? 'good' : value <= poor ? 'ni' : 'poor';
  const tone: StatusTone = rating == null ? 'neutral' : ({ good: 'success', ni: 'warning', poor: 'danger' } as const)[rating];
  const ratingLabel = rating == null ? 'No data' : { good: 'Good', ni: 'Needs work', poor: 'Poor' }[rating];
  const goodPct = (good / max) * 100;
  const poorPct = (poor / max) * 100;

  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between text-[11.5px] leading-4">
        <span className="text-muted-foreground">{label}</span>
        <StatusText tone={tone} dot={false} className="text-[11px]">{ratingLabel}</StatusText>
      </div>
      <div className="flex items-baseline gap-1">
        <span className={cn('text-[18px] font-semibold leading-[24px] tabular-nums', value == null ? 'text-muted-foreground' : 'text-foreground')}>
          {value == null ? '–' : fmt(value)}
        </span>
        {unit && <span className="text-[12px] text-muted-foreground">{unit}</span>}
      </div>
      {/* Threshold scale: good, needs work, poor. The tick marks this value. */}
      <div className="relative h-1.5">
        {value == null ? (
          <div className="h-full rounded-full bg-foreground/8" />
        ) : (
          <>
            <div className="flex h-full overflow-hidden rounded-full">
              <span className="bg-success" style={{ width: `${goodPct}%` }} />
              <span className="bg-warning" style={{ width: `${poorPct - goodPct}%` }} />
              <span className="flex-1 bg-destructive" />
            </div>
            <span
              className="absolute -top-[2px] h-2.5 w-[2px] -translate-x-1/2 rounded-full bg-foreground"
              style={{ left: `${Math.min(100, (value / max) * 100)}%` }}
            />
          </>
        )}
      </div>
    </div>
  );
}

export default WebVital;
