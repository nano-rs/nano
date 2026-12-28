// SPDX-License-Identifier: AGPL-3.0-or-later

import type { SmartSourceHealthState, SourceHourlyBucket } from '@/lib/api/log-source-connect';
import { cn } from '@/lib/utils';

export interface SourceSparklineProps {
  buckets?: SourceHourlyBucket[] | null;
  healthState?: SmartSourceHealthState | 'paused' | null;
  width?: number;
  height?: number;
  className?: string;
  label?: string;
}

/**
 * Compact 24-hour inline SVG trend sparkline for Sources home rows.
 * Renders a crisp horizontal trend line in the primary accent for active sources
 * and a calm muted baseline for quiet or zero-event sources.
 */
export function SourceSparkline({
  buckets,
  healthState,
  width = 116,
  height = 22,
  className,
  label = '24 hour event trend',
}: SourceSparklineProps) {
  const safeBuckets = buckets ?? [];
  const total = safeBuckets.reduce((sum, b) => sum + (b.events || 0), 0);
  const maxVal = Math.max(1, ...safeBuckets.map((b) => b.events || 0));
  const padX = 1;
  const padY = 3;
  const innerW = Math.max(1, width - padX * 2);
  const innerH = Math.max(1, height - padY * 2);
  const n = safeBuckets.length;

  const xAt = (i: number) => (n <= 1 ? padX + innerW / 2 : padX + (i / (n - 1)) * innerW);
  const yAt = (v: number) => padY + innerH - (Math.max(0, v) / maxVal) * innerH;

  const hasData = n > 0 && total > 0;
  const isPaused = healthState === 'paused';
  const linePath = hasData
    ? safeBuckets
        .map((b, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(b.events || 0).toFixed(1)}`)
        .join(' ')
    : '';

  return (
    <svg
      width={width}
      height={height}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={`${label}: ${total.toLocaleString()} events`}
      data-testid="source-sparkline"
      className={cn('block shrink-0 overflow-visible', className)}
    >
      {hasData ? (
        n === 1 ? (
          <circle
            cx={xAt(0)}
            cy={yAt(safeBuckets[0].events || 0)}
            r="2"
            fill={isPaused ? 'var(--muted-foreground)' : 'var(--primary)'}
            fillOpacity={isPaused ? 0.55 : 1}
          />
        ) : (
          <path
            d={linePath}
            fill="none"
            stroke={isPaused ? 'var(--muted-foreground)' : 'var(--primary)'}
            strokeOpacity={isPaused ? 0.55 : 1}
            strokeWidth="1.5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        )
      ) : (
        <line
          x1={padX}
          x2={width - padX}
          y1={height - padY}
          y2={height - padY}
          stroke="var(--muted-foreground)"
          strokeOpacity="0.45"
          strokeWidth="1.35"
        />
      )}
    </svg>
  );
}
