// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * SortHeader — canonical accessible sortable table column header.
 *
 * Replaces duplicated local `SortHeader` copies in Alerts and Cases:
 *   - Sentence-case 11px Geist sans (no uppercase tracking, no font-mono).
 *   - Keyboard-accessible `<button type="button">` inside `<TableHead>`.
 *   - Proper `aria-sort` (`ascending` | `descending` | `none`) on the `<th>`.
 *   - Constant `font-medium` and fixed 12px chevron slot so toggling sort
 *     direction never causes horizontal layout shift.
 */

import * as React from 'react';
import { ChevronDown, ChevronsUpDown, ChevronUp } from 'lucide-react';
import { TableHead } from '@/components/ui/table';
import { cn } from '@/lib/utils';

export type SortDirection = 'asc' | 'desc';

export interface SortHeaderProps<TField extends string = string>
  extends Omit<React.ThHTMLAttributes<HTMLTableCellElement>, 'children'> {
  field: TField;
  current: TField | null | undefined;
  dir: SortDirection;
  onSort: (field: TField) => void;
  /** Horizontal alignment of the column header button. Defaults to `'left'`. */
  align?: 'left' | 'right';
  children: React.ReactNode;
}

export function SortHeader<TField extends string = string>({
  field,
  current,
  dir,
  onSort,
  align = 'left',
  children,
  className,
  ...props
}: SortHeaderProps<TField>) {
  const active = current === field;
  const ariaSort: 'ascending' | 'descending' | 'none' = active
    ? dir === 'asc'
      ? 'ascending'
      : 'descending'
    : 'none';

  return (
    <TableHead
      aria-sort={ariaSort}
      className={cn('select-none', align === 'right' && 'text-right', className)}
      {...props}
    >
      <button
        type="button"
        onClick={() => onSort(field)}
        className={cn(
          'group inline-flex items-center gap-1 rounded-sm text-[11px] font-medium leading-4 transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
          align === 'right' && 'ml-auto flex-row-reverse',
          active
            ? 'text-foreground'
            : 'text-muted-foreground hover:text-foreground',
        )}
      >
        <span>{children}</span>
        {active ? (
          dir === 'asc' ? (
            <ChevronUp
              aria-hidden="true"
              strokeWidth={1.5}
              className="h-3 w-3 shrink-0"
            />
          ) : (
            <ChevronDown
              aria-hidden="true"
              strokeWidth={1.5}
              className="h-3 w-3 shrink-0"
            />
          )
        ) : (
          <ChevronsUpDown
            aria-hidden="true"
            strokeWidth={1.5}
            className="h-3 w-3 shrink-0 opacity-40 transition-opacity group-hover:opacity-75"
          />
        )}
      </button>
    </TableHead>
  );
}
