// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * FilterTabs: a flat row of filter choices, each with an optional count beside
 * its label. Selection is a background fill. Renders as a group of toggle
 * buttons by default; pass `role="tablist"` when it switches panels.
 */

import * as React from 'react';
import { cn } from '@/lib/utils';

export interface FilterTabOption<T extends string> {
  value: T;
  label: React.ReactNode;
  count?: React.ReactNode;
  disabled?: boolean;
  title?: string;
  'aria-label'?: string;
  'data-testid'?: string;
}

export interface FilterTabsProps<T extends string> {
  value: T;
  onValueChange: (value: T) => void;
  options: readonly FilterTabOption<T>[];
  role?: 'group' | 'tablist';
  className?: string;
  'aria-label'?: string;
  'data-testid'?: string;
}

export function FilterTabs<T extends string>({
  value,
  onValueChange,
  options,
  role = 'group',
  className,
  ...rest
}: FilterTabsProps<T>) {
  return (
    <div role={role} className={cn('flex flex-wrap items-center gap-1', className)} {...rest}>
      {options.map(({ value: v, label, count, ...opt }) => {
        const active = v === value;
        return (
          <button
            key={v}
            type="button"
            {...(role === 'tablist'
              ? { role: 'tab', 'aria-selected': active }
              : { 'aria-pressed': active })}
            onClick={() => onValueChange(v)}
            className={cn(
              'inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-md px-2.5 text-[12px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50',
              active
                ? 'bg-muted font-medium text-foreground'
                : 'text-muted-foreground hover:bg-muted/50 hover:text-foreground',
            )}
            {...opt}
          >
            {label}
            {count != null && (
              <span className="text-[11px] tabular-nums text-muted-foreground">{count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
