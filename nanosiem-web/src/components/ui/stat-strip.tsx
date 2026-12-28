// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * StatStrip: the open KPI strip (label, 18px value, optional subline).
 *
 * Replaces rows of bordered KPI cards. Cells sit in a wrapping flex row with no
 * boxes. A cell with `onClick` is a button; `pressed` shows it as the active
 * filter with a background fill and `aria-pressed`.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export function StatStrip({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      data-slot="stat-strip"
      className={cn('flex flex-wrap gap-x-10 gap-y-4', className)}
      {...props}
    />
  );
}

export interface StatProps {
  label: React.ReactNode;
  value: React.ReactNode;
  /** Short text beside the value, such as "open" or "GB". */
  unit?: React.ReactNode;
  /** One quiet line under the value. */
  sub?: React.ReactNode;
  /** Token class for a value that needs attention, e.g. `text-warning`. */
  valueClassName?: string;
  onClick?: () => void;
  pressed?: boolean;
  disabled?: boolean;
  className?: string;
  title?: string;
  'aria-label'?: string;
  'data-testid'?: string;
}

export function Stat({
  label,
  value,
  unit,
  sub,
  valueClassName,
  onClick,
  pressed,
  disabled,
  className,
  ...rest
}: StatProps) {
  const content = (
    <>
      <span className="block text-[11.5px] leading-4 text-muted-foreground">{label}</span>
      <span className="mt-0.5 flex items-baseline gap-1.5">
        <span
          className={cn(
            'text-[18px] font-semibold leading-[24px] tracking-tight tabular-nums text-foreground',
            valueClassName,
          )}
        >
          {value}
        </span>
        {unit != null && <span className="text-[12px] leading-4 text-foreground">{unit}</span>}
      </span>
      {sub != null && (
        <span className="mt-0.5 block text-[11.5px] leading-4 text-muted-foreground">{sub}</span>
      )}
    </>
  );

  if (!onClick) {
    return (
      <div data-slot="stat" className={cn('min-w-[120px]', className)} {...rest}>
        {content}
      </div>
    );
  }
  return (
    <button
      type="button"
      data-slot="stat"
      onClick={onClick}
      disabled={disabled}
      aria-pressed={pressed}
      className={cn(
        '-mx-2 -my-1 min-w-[120px] rounded-md px-2 py-1 text-left transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50',
        pressed && 'bg-muted',
        className,
      )}
      {...rest}
    >
      {content}
    </button>
  );
}
