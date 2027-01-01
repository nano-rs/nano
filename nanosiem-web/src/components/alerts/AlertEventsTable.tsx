// SPDX-License-Identifier: AGPL-3.0-or-later

// Horizontally scrollable, analyst-first Events table for Alert Detail.
//
// Auto-derives ordered columns across populated non-internal event fields
// (hiding `_hunt_*`, `_match_*`, `_nano_*`, and other internal bookkeeping keys),
// provides subtle accessible copy buttons on every cell and expanded field,
// expands rows inline to show all populated fields plus on-demand collapsible
// syntax-highlighted Raw JSON, and offers instant filtering + lazy copy-all JSON.

import { Fragment, useCallback, useMemo, useState, type MouseEvent, type ReactNode } from 'react';
import { ChevronRight, Search as SearchIcon, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { CodeBlock } from '@/components/ui/code-block';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { safeFormatJson } from '@/lib/code-highlight';
import { cn } from '@/lib/utils';
import {
  deriveEventTableColumnsFromRows,
  prepareEventRows,
  resolveEventCellValue,
} from './alertEventsColumns';
import { CopyInlineButton, CopyTextActionButton } from './CopyInlineButton';

export interface AlertEventsTableProps {
  events: readonly Record<string, unknown>[];
  matchedEventCount: number;
  fallbackDate: Date;
  /** Optional retro-match strip rendered between the section header and table. */
  retroBanner?: ReactNode;
}

export function AlertEventsTable({
  events,
  matchedEventCount,
  fallbackDate,
  retroBanner,
}: AlertEventsTableProps) {
  const [filterText, setFilterText] = useState('');
  const [expandedRows, setExpandedRows] = useState<Set<number>>(() => new Set());
  const [rawJsonRows, setRawJsonRows] = useState<Set<number>>(() => new Set());

  const preparedRows = useMemo(
    () => prepareEventRows(events, fallbackDate),
    [events, fallbackDate],
  );
  const columns = useMemo(
    () => deriveEventTableColumnsFromRows(preparedRows),
    [preparedRows],
  );

  const normalizedFilter = filterText.trim().toLowerCase();
  const visibleRows = useMemo(() => {
    if (!normalizedFilter) return preparedRows;
    return preparedRows.filter((row) => row.searchHaystack.includes(normalizedFilter));
  }, [preparedRows, normalizedFilter]);

  const getAllEventsJson = useCallback(
    () => (preparedRows.length > 0 ? safeFormatJson(preparedRows.map((r) => r.raw)) : ''),
    [preparedRows],
  );

  const toggleRow = (rowIndex: number) => {
    setExpandedRows((prev) => {
      const next = new Set(prev);
      if (next.has(rowIndex)) next.delete(rowIndex);
      else next.add(rowIndex);
      return next;
    });
  };

  const toggleRawJson = (rowIndex: number) => {
    setRawJsonRows((prev) => {
      const next = new Set(prev);
      if (next.has(rowIndex)) next.delete(rowIndex);
      else next.add(rowIndex);
      return next;
    });
  };

  const handleRowClick = (event: MouseEvent<HTMLTableRowElement>, rowIndex: number) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest('button, a, input, select, textarea, [role="button"]')) return;
    if (typeof window !== 'undefined' && window.getSelection()?.toString()) return;
    toggleRow(rowIndex);
  };

  return (
    <section className="mt-7" aria-labelledby="alert-events-heading">
      <div className="border-b border-border pb-2 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-baseline gap-3 min-w-0">
          <h2 id="alert-events-heading" className="text-[13.5px] font-semibold text-foreground">
            Events
          </h2>
          <span data-testid="alert-events-summary" className="text-[12px] text-muted-foreground">
            {preparedRows.length > 0
              ? `${matchedEventCount.toLocaleString()} matched, ${preparedRows.length.toLocaleString()} kept as a sample`
              : `${matchedEventCount.toLocaleString()} matched`}
          </span>
          {normalizedFilter && (
            <span
              data-testid="alert-events-filter-count"
              className="font-mono text-[11px] text-muted-foreground tabular-nums"
            >
              {visibleRows.length} of {preparedRows.length} shown
            </span>
          )}
        </div>

        {preparedRows.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            {preparedRows.length > 1 && (
              <div className="relative flex items-center">
                <SearchIcon
                  className="pointer-events-none absolute left-2 h-3.5 w-3.5 text-muted-foreground"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <Input
                  type="search"
                  value={filterText}
                  onChange={(e) => setFilterText(e.target.value)}
                  placeholder="Filter events…"
                  aria-label="Filter matched events"
                  data-testid="alert-events-filter"
                  className="h-7 w-[210px] pl-7 pr-7 text-[12px]"
                />
                {filterText && (
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => setFilterText('')}
                    aria-label="Clear event filter"
                    className="absolute right-0.5 h-6 w-6 text-muted-foreground hover:text-foreground"
                  >
                    <X className="h-3 w-3" strokeWidth={1.5} aria-hidden="true" />
                  </Button>
                )}
              </div>
            )}

            <CopyTextActionButton
              getValue={getAllEventsJson}
              label="Copy all events (JSON)"
              copiedLabel="Copied JSON"
              variant="outline"
              size="xs"
              data-testid="copy-all-events-json"
            />
          </div>
        )}
      </div>

      {retroBanner && <div className="mt-2.5">{retroBanner}</div>}

      {preparedRows.length === 0 ? (
        <p className="py-4 text-[12.5px] text-muted-foreground">
          No sample events were kept for this alert.
        </p>
      ) : visibleRows.length === 0 ? (
        <div
          data-testid="alert-events-no-matches"
          className="mt-3 rounded-md border border-border bg-card/40 px-4 py-6 text-center text-[12px] text-muted-foreground"
        >
          No sample events match &ldquo;{filterText.trim()}&rdquo;.
        </div>
      ) : (
        <div className="mt-3">
          <Table
            density="compact"
            containerQuery
            testId="alert-events-table"
            wrapperClassName="rounded-md border border-border bg-card/30 max-h-[540px] overflow-auto"
            wrapperProps={{
              tabIndex: 0,
              role: 'region',
              'aria-labelledby': 'alert-events-heading',
            }}
            tableClassName="w-max min-w-full border-separate border-spacing-0"
          >
            <TableHeader>
              <TableRow className="border-b border-border hover:bg-transparent">
                <TableHead
                  scope="col"
                  className="sticky top-0 left-0 z-30 w-9 min-w-9 bg-card px-1.5 text-center border-b border-border"
                >
                  <span className="sr-only">Inspect</span>
                </TableHead>
                {columns.map((col) => (
                  <TableHead
                    key={col.id}
                    scope="col"
                    className={cn(
                      'sticky top-0 z-20 border-b border-border bg-card font-medium text-muted-foreground',
                      col.minWidthClass,
                    )}
                  >
                    {col.label}
                  </TableHead>
                ))}
              </TableRow>
            </TableHeader>

            <TableBody>
              {visibleRows.map((row) => {
                const isOpen = expandedRows.has(row.index);
                const showRaw = rawJsonRows.has(row.index);

                return (
                  <Fragment key={row.index}>
                    <TableRow
                      interactive
                      selected={isOpen}
                      data-testid="alert-event-row"
                      onClick={(e) => handleRowClick(e, row.index)}
                      className="group/row"
                    >
                      <TableCell
                        className={cn(
                          'sticky left-0 z-10 w-9 min-w-9 border-b border-border/60 px-1.5 text-center transition-colors',
                          isOpen
                            ? 'bg-card'
                            : 'bg-background group-hover/row:bg-card',
                        )}
                      >
                        <Button
                          type="button"
                          variant="ghost"
                          size="icon-xs"
                          aria-expanded={isOpen}
                          aria-label={
                            isOpen
                              ? `Collapse event ${row.index + 1}`
                              : `Inspect event ${row.index + 1}`
                          }
                          onClick={() => toggleRow(row.index)}
                          className="h-6 w-6 text-muted-foreground hover:text-foreground"
                        >
                          <ChevronRight
                            aria-hidden="true"
                            strokeWidth={1.5}
                            className={cn(
                              'h-3.5 w-3.5 transition-transform',
                              isOpen && 'rotate-90 text-foreground',
                            )}
                          />
                        </Button>
                      </TableCell>

                      {columns.map((col) => {
                        const cell = resolveEventCellValue(row, col);
                        return (
                          <TableCell
                            key={col.id}
                            mono={col.mono}
                            className={cn(
                              'group/cell align-middle border-b border-border/60',
                              col.isTimestamp ? 'text-muted-foreground' : 'text-foreground',
                              col.minWidthClass,
                            )}
                          >
                            {cell.display ? (
                              <div className="inline-flex items-center gap-1.5">
                                <span title={cell.title} className="select-text">
                                  {cell.display}
                                </span>
                                <CopyInlineButton
                                  value={cell.copyValue}
                                  label={`${col.label} (row ${row.index + 1})`}
                                  revealClassName="group-hover/cell:opacity-100 group-focus-within/cell:opacity-100"
                                />
                              </div>
                            ) : (
                              <span className="text-muted-foreground/45">—</span>
                            )}
                          </TableCell>
                        );
                      })}
                    </TableRow>

                    {isOpen && (
                      <TableRow className="bg-background/60 hover:bg-background/60">
                        <TableCell
                          colSpan={columns.length + 1}
                          wrap
                          className="p-0 first:pl-0 last:pr-0 whitespace-normal border-b border-border"
                        >
                          <div
                            data-testid="alert-event-expanded"
                            className="sticky left-0 w-[100cqi] max-w-full px-4 py-3 space-y-3"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[11.5px] font-medium text-muted-foreground">
                                Event {row.index + 1} fields ({row.fields.length})
                              </span>
                              <Button
                                type="button"
                                variant="ghost"
                                size="xs"
                                aria-expanded={showRaw}
                                onClick={() => toggleRawJson(row.index)}
                                className="text-primary hover:text-primary"
                              >
                                {showRaw ? 'Hide raw JSON' : 'Raw JSON'}
                              </Button>
                            </div>

                            {row.fields.length === 0 ? (
                              <p className="text-[12px] text-muted-foreground">
                                No non-internal fields present on this event.
                              </p>
                            ) : (
                              <dl className="grid grid-cols-1 lg:grid-cols-2 gap-x-8 rounded-md border border-border/80 bg-card/40 px-3 py-1.5">
                                {row.fields.map(([key, val]) => (
                                  <div
                                    key={key}
                                    className="group/field grid grid-cols-[152px_minmax(0,1fr)] items-baseline gap-x-3 py-1.5 border-b border-border/40 last:border-b-0 lg:[&:nth-last-child(2):nth-child(odd)]:border-b-0 min-w-0"
                                  >
                                    <dt
                                      className="font-mono text-[11px] leading-5 text-muted-foreground truncate"
                                      title={key}
                                    >
                                      {key}
                                    </dt>
                                    <dd className="min-w-0 flex items-baseline justify-between gap-1.5 font-mono text-[11.5px] leading-5 text-foreground">
                                      <span className="min-w-0 flex-1 break-words whitespace-pre-wrap select-text">
                                        {val}
                                      </span>
                                      <span className="inline-flex shrink-0 self-start">
                                        <CopyInlineButton
                                          value={val}
                                          label={key}
                                          revealClassName="group-hover/field:opacity-100 group-focus-within/field:opacity-100"
                                        />
                                      </span>
                                    </dd>
                                  </div>
                                ))}
                              </dl>
                            )}

                            {showRaw && (
                              <CodeBlock
                                value={row.raw}
                                language="json"
                                copyable
                                copyLabel="Copy raw event JSON"
                                maxHeightClassName="max-h-72"
                                data-testid="alert-event-raw-json"
                              />
                            )}
                          </div>
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </section>
  );
}
