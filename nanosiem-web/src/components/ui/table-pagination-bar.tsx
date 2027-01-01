// SPDX-License-Identifier: AGPL-3.0-or-later

import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { cn } from '@/lib/utils';

export interface TablePaginationBarProps<TSize extends number = number> {
  /** 0-indexed current page. */
  page: number;
  offset: number;
  pageSize: TSize;
  pageSizeOptions?: readonly TSize[];
  onPageSizeChange?: (size: TSize) => void;
  onPrev: () => void;
  onNext: () => void;
  hasPrev: boolean;
  hasNext: boolean;
  isTransitioning: boolean;
  hasError?: boolean;
  pageRowCount: number;
  filteredRowCount?: number;
  hasClientFilter?: boolean;
  knownTotal: number | null;
  /** Plural item noun for empty-page copy (e.g. "cases", "approvals"). */
  itemNoun: string;
  /** Accessible nav landmark label (e.g. "Cases pagination"). */
  ariaLabel: string;
  /** Accessible page-size select label (e.g. "Cases per page"). */
  pageSizeAriaLabel?: string;
  /** Prefix for data-testid hooks (e.g. "cases" -> "cases-pagination"). */
  testIdPrefix: string;
  compact?: boolean;
  className?: string;
}

export function TablePaginationBar<TSize extends number = number>({
  page,
  offset,
  pageSize,
  pageSizeOptions,
  onPageSizeChange,
  onPrev,
  onNext,
  hasPrev,
  hasNext,
  isTransitioning,
  hasError = false,
  pageRowCount,
  filteredRowCount,
  hasClientFilter = false,
  knownTotal,
  itemNoun,
  ariaLabel,
  pageSizeAriaLabel = 'Rows per page',
  testIdPrefix,
  compact = false,
  className,
}: TablePaginationBarProps<TSize>) {
  const rangeStart = offset + 1;
  const rangeEnd = offset + pageRowCount;
  const totalPages = knownTotal != null ? Math.max(1, Math.ceil(knownTotal / pageSize)) : null;
  const shownFiltered = filteredRowCount ?? pageRowCount;

  let rangeText: string;
  if (isTransitioning) {
    rangeText = compact ? 'Loading…' : `Loading page ${page + 1}…`;
  } else if (hasError) {
    rangeText = compact ? 'Load failed' : 'Could not load page';
  } else if (pageRowCount === 0) {
    rangeText = `0 ${itemNoun}`;
  } else if (hasClientFilter) {
    rangeText = compact
      ? `${shownFiltered.toLocaleString()} of ${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()}`
      : `Showing ${shownFiltered.toLocaleString()} of ${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()}`;
  } else if (knownTotal != null) {
    rangeText = compact
      ? `${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()} of ${knownTotal.toLocaleString()}`
      : `Showing ${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()} of ${knownTotal.toLocaleString()}`;
  } else {
    rangeText = compact
      ? `${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()}`
      : `Showing ${rangeStart.toLocaleString()}–${rangeEnd.toLocaleString()}`;
  }

  const pageText =
    totalPages != null && page + 1 <= totalPages
      ? `Page ${(page + 1).toLocaleString()} of ${totalPages.toLocaleString()}`
      : `Page ${(page + 1).toLocaleString()}`;

  return (
    <nav
      aria-label={ariaLabel}
      data-testid={`${testIdPrefix}-pagination`}
      className={cn(
        'flex shrink-0 items-center justify-between gap-2 border-t border-border bg-card',
        compact ? 'flex-nowrap px-3 py-2' : 'flex-wrap px-4 py-2',
        className,
      )}
    >
      <div
        data-testid={`${testIdPrefix}-page-status`}
        className={cn(
          'flex min-w-0 items-center gap-2 text-[11px] tabular-nums text-muted-foreground',
          compact && 'flex-1',
        )}
      >
        <span className="truncate">{rangeText}</span>
        <span className="shrink-0 font-medium text-foreground/90">{pageText}</span>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {!compact && onPageSizeChange && pageSizeOptions && pageSizeOptions.length > 0 && (
          <div className="flex items-center gap-1.5">
            <span className="text-[11px] text-muted-foreground">Rows</span>
            <Select
              value={String(pageSize)}
              disabled={isTransitioning}
              onValueChange={(v) => onPageSizeChange(Number(v) as TSize)}
            >
              <SelectTrigger
                aria-label={pageSizeAriaLabel}
                data-testid={`${testIdPrefix}-page-size`}
                className="h-7 w-auto gap-1.5 bg-background px-2 font-mono text-[11px] tabular-nums shadow-none"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent className="min-w-[4.5rem]">
                {pageSizeOptions.map((n) => (
                  <SelectItem
                    key={n}
                    value={String(n)}
                    className="font-mono text-[11.5px] tabular-nums"
                  >
                    {n}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        )}

        <div className="flex items-center gap-1">
          {compact ? (
            <>
              <Button
                type="button"
                variant="outline"
                size="icon-compact"
                className="shadow-none"
                disabled={!hasPrev || isTransitioning}
                onClick={onPrev}
                aria-label="Previous page"
                data-testid={`${testIdPrefix}-page-prev`}
              >
                <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              </Button>
              <Button
                type="button"
                variant="outline"
                size="icon-compact"
                className="shadow-none"
                disabled={!hasNext || isTransitioning}
                onClick={onNext}
                aria-label="Next page"
                data-testid={`${testIdPrefix}-page-next`}
              >
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              </Button>
            </>
          ) : (
            <>
              <Button
                type="button"
                variant="outline"
                size="compact"
                className="shadow-none"
                disabled={!hasPrev || isTransitioning}
                onClick={onPrev}
                data-testid={`${testIdPrefix}-page-prev`}
              >
                <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
                Previous
              </Button>
              <Button
                type="button"
                variant="outline"
                size="compact"
                className="shadow-none"
                disabled={!hasNext || isTransitioning}
                onClick={onNext}
                data-testid={`${testIdPrefix}-page-next`}
              >
                Next
                <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} aria-hidden="true" />
              </Button>
            </>
          )}
        </div>
      </div>
    </nav>
  );
}
