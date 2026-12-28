// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { ArrowUp, ArrowDown, ArrowUpDown, ChartColumn, Check, ChevronRight, Copy, Download, Table as TableIcon } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import { CHART_AXIS_LINE, CHART_AXIS_TEXT } from '@/lib/chart-colors';
import { FieldValueMenu } from './SearchResults';
import { FieldName } from '@/components/ui/field-label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { formatVendorField } from '@/lib/vendor-fields';
import { useIsOcsfOptional, useKnownSchemaFieldsOptional } from '@/hooks/useSchemaFieldMap';
import { completeColumnOrder } from './column-order';
import { formatResultCell, isHiddenResultColumn, isTimeColumn, parseTimeValue } from './result-cell-format';

interface SearchResultLike {
  fields?: Record<string, unknown>;
}

interface StatsViewProps {
  results: SearchResultLike[];
  query?: string;
  columnOrder?: string[];
  fieldsCollapsed?: boolean;
  fieldsCount?: number;
  onExpandFields?: () => void;
  onDownload?: () => void;
  // NAN-955 F-1: wire GROUP BY cells (`process_name`, `src_ip`, etc.) into
  // the shared FieldValueMenu so they expose the same Add to filter /
  // Exclude / Copy / Open entity page actions as raw-event chips.
  onAddToQuery?: (field: string, value: string, exclude: boolean) => void;
  onSetQuery?: (query: string) => void;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  /**
   * NAN-5701: how many rows the query produced in total. The first page holds
   * only the results page size, so a larger total must be said, never hidden.
   */
  totalCount?: number;
  /** Fetch every row (up to STATS_LOAD_ALL_CAP) in one page. */
  onLoadAll?: (count: number) => void;
}

/** Most grouped rows the Stats view loads into the browser at once. */
export const STATS_LOAD_ALL_CAP = 10_000;

interface ParsedStats {
  agg: string;
  aggField: string | null;
  by: string[];
  headerLabel: string;
}

/**
 * Parse the first `| stats <agg>[(<field>)] [as <alias>] [, ...] by <field>[, ...]` command.
 *
 * Why: StatsView needs to distinguish by-columns (shown as text) from aggregation
 * columns (shown with a bar) and to render a human-readable header like
 * `count by user` or `avg(bytes) by src_ip, user`. The backend doesn't return
 * this metadata, so we re-derive it from the query string.
 */
export function parseStatsCommand(query: string): ParsedStats | null {
  const m = query.match(/\|\s*stats\s+(.+?)(?:\s+by\s+([^|]+?))?\s*(?:\||$)/i);
  if (!m) return null;
  const aggPart = m[1].trim();
  const byPart = (m[2] ?? '').trim();
  const firstAgg = aggPart.split(',')[0].trim();
  const aggMatch = firstAgg.match(/^(\w+)(?:\(\s*([^)]*)\s*\))?/);
  if (!aggMatch) return null;
  const agg = aggMatch[1].toLowerCase();
  const aggField = aggMatch[2]?.trim() || null;
  const by = byPart ? byPart.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const aggLabel = aggField ? `${agg}(${aggField})` : agg;
  const headerLabel = by.length ? `${aggLabel} by ${by.join(', ')}` : aggLabel;
  return { agg, aggField, by, headerLabel };
}

type SortDir = 'asc' | 'desc';

// NAN-6140: scalar arrays comma-joined, time columns as UTC date-times.
function formatCell(value: unknown, col?: string): string {
  return formatResultCell(value, col);
}

function asNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value !== '' && !isNaN(Number(value))) return Number(value);
  return null;
}

function PageBtn({ disabled, onClick, label, title }: { disabled: boolean; onClick: () => void; label: string; title?: string }) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      title={title}
      className={cn(
        'w-6 h-6 inline-flex items-center justify-center rounded text-[12px] select-none',
        disabled
          ? 'text-muted-foreground/40 cursor-not-allowed'
          : 'text-muted-foreground hover:text-foreground hover:bg-foreground/5 cursor-pointer',
      )}
    >
      {label}
    </button>
  );
}

function SortIcon({ active, dir }: { active: boolean; dir: SortDir }) {
  if (!active) return <ArrowUpDown className="w-[10px] h-[10px] opacity-40" />;
  return dir === 'asc' ? <ArrowUp className="w-[10px] h-[10px]" /> : <ArrowDown className="w-[10px] h-[10px]" />;
}

export function StatsView({
  results,
  query = '',
  columnOrder,
  fieldsCollapsed,
  fieldsCount,
  onExpandFields,
  onDownload,
  onAddToQuery,
  onSetQuery,
  notebookActive,
  onAddToNotebook,
  totalCount,
  onLoadAll,
}: StatsViewProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  const parsed = React.useMemo(() => parseStatsCommand(query), [query]);

  // Derive columns from results: by-fields first (preserving query order, then columnOrder),
  // then the remaining keys as aggregation columns.
  const { byCols, aggCols, numericCols, timeCols } = React.useMemo(() => {
    const rowsFields = results.map((r) => r.fields as Record<string, unknown> | undefined);
    // NAN-5702: every output column, including ones added after `stats`
    // (a `join`'s fields, a `rename`), not only the ones `column_order` names.
    const ordered = completeColumnOrder(columnOrder, rowsFields).filter((k) => !isHiddenResultColumn(k));
    const present = new Set(ordered);
    // NAN-6140 / NAN-6251: epoch-ms time columns (first_seen, latest, ...) are
    // points in time, not magnitudes: no bars, rendered as UTC date-times.
    // Defense-in-depth: only treat a column as time if at least one non-empty
    // value actually parses as a timestamp so numeric counts/durations stay numeric.
    const timeCols = new Set(
      ordered.filter((k) => {
        if (!isTimeColumn(k)) return false;
        return rowsFields.some((f) => {
          const v = f?.[k];
          return v !== null && v !== undefined && v !== '' && parseTimeValue(v) !== null;
        });
      }),
    );
    // A column is numeric when every value it has is a number (sort + bars).
    const numericCols = new Set(
      ordered.filter((k) => {
        if (timeCols.has(k)) return false;
        let seen = false;
        for (const f of rowsFields) {
          const v = f?.[k];
          if (v === null || v === undefined || v === '') continue;
          if (asNumber(v) === null) return false;
          seen = true;
        }
        return seen;
      }),
    );
    const declaredBy = (parsed?.by ?? []).filter((k) => present.has(k));
    // Review P2: when the declared `by` fields are gone (renamed after
    // `stats`), the text columns are the group keys; never guess by position,
    // which put `count` into the keys and the renamed key into the bars.
    const textCols = ordered.filter((k) => !numericCols.has(k) && !timeCols.has(k));
    const byCols = declaredBy.length ? declaredBy : textCols.length ? textCols : ordered.slice(0, 1);
    const aggCols = ordered.filter((k) => !byCols.includes(k));
    return { byCols, aggCols, numericCols, timeCols };
  }, [results, parsed, columnOrder]);

  const primaryAgg = aggCols.find((c) => numericCols.has(c)) ?? aggCols[0] ?? '__count';

  const [sortCol, setSortCol] = React.useState<string>(primaryAgg);
  const [sortDir, setSortDir] = React.useState<SortDir>('desc');
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(20);
  const [copiedCellKey, setCopiedCellKey] = React.useState<string | null>(null);
  const [viewMode, setViewMode] = React.useState<'table' | 'chart'>('table');

  // Reset sort column if results/columns change and current column disappears.
  React.useEffect(() => {
    if (!byCols.includes(sortCol) && !aggCols.includes(sortCol)) {
      setSortCol(primaryAgg);
      setSortDir('desc');
    }
  }, [byCols, aggCols, sortCol, primaryAgg]);

  const rows = React.useMemo(() => {
    const raw = results.map((r) => (r.fields ?? {}) as Record<string, unknown>);
    if (!sortCol) return raw;
    // Numeric order only for a numeric column: a text column surfaced after
    // `stats` (a join's `dept`) sorts as text instead of all-NaN (no-op).
    const isNumericSort = numericCols.has(sortCol);
    const isTimeSort = timeCols.has(sortCol);
    const out = [...raw];
    out.sort((a, b) => {
      const av = a[sortCol];
      const bv = b[sortCol];
      if (isNumericSort) {
        const an = asNumber(av) ?? -Infinity;
        const bn = asNumber(bv) ?? -Infinity;
        return sortDir === 'asc' ? an - bn : bn - an;
      }
      if (isTimeSort) {
        const at = parseTimeValue(av)?.getTime() ?? -Infinity;
        const bt = parseTimeValue(bv)?.getTime() ?? -Infinity;
        return sortDir === 'asc' ? at - bt : bt - at;
      }
      const as = formatCell(av, sortCol).toLowerCase();
      const bs = formatCell(bv, sortCol).toLowerCase();
      const r = as < bs ? -1 : as > bs ? 1 : 0;
      return sortDir === 'asc' ? r : -r;
    });
    return out;
  }, [results, sortCol, sortDir, numericCols, timeCols]);

  const total = rows.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(page, totalPages);
  const start = (safePage - 1) * pageSize;
  const end = Math.min(start + pageSize, total);
  const slice = rows.slice(start, end);

  // Max per aggregation column for bar scaling
  const maxByAgg = React.useMemo(() => {
    const m: Record<string, number> = {};
    for (const col of aggCols) {
      if (!numericCols.has(col)) continue;
      let max = 0;
      for (const r of rows) {
        const n = asNumber(r[col]);
        if (n != null && n > max) max = n;
      }
      m[col] = max;
    }
    return m;
  }, [rows, aggCols, numericCols]);

  const toggleSort = (col: string) => {
    if (sortCol === col) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortCol(col);
      setSortDir(numericCols.has(col) ? 'desc' : 'asc');
    }
  };

  const copyCell = (key: string, text: string, e: React.MouseEvent) => {
    e.stopPropagation();
    if (!text) return;
    void copyText(text).then((ok) => {
      if (ok) {
        setCopiedCellKey(key);
        setTimeout(() => setCopiedCellKey((k) => (k === key ? null : k)), 1200);
      }
    });
  };

  const canRenderChart = rows.length > 0 && byCols.length > 0 && numericCols.has(primaryAgg);
  const chartRows = React.useMemo(() => {
    if (!canRenderChart) return [];
    return rows.slice(0, 25).map((r) => {
      const label = byCols.map((c) => formatCell(r[c], c) || '(empty)').join(' · ');
      return {
        label: label.length > 28 ? `${label.slice(0, 27)}…` : label,
        fullLabel: label,
        value: asNumber(r[primaryAgg]) ?? 0,
      };
    });
  }, [canRenderChart, rows, byCols, primaryAgg]);

  const formatField = (field: string) =>
    formatVendorField(field, { knownSchemaFields, isOcsf }).displayName;
  const formatAggArg = (raw: string) => {
    const commaIdx = raw.indexOf(',');
    if (commaIdx === -1) return formatField(raw);
    return `${formatField(raw.slice(0, commaIdx).trim())}${raw.slice(commaIdx)}`;
  };
  const headerLabel = parsed
    ? (() => {
        const aggText = parsed.aggField
          ? `${parsed.agg}(${formatAggArg(parsed.aggField)})`
          : parsed.agg;
        return parsed.by.length
          ? `${aggText} by ${parsed.by.map(formatField).join(', ')}`
          : aggText;
      })()
    : byCols.length
      ? `${aggCols.map(formatField).join(', ')} by ${byCols.map(formatField).join(', ')}`
      : aggCols.map(formatField).join(', ');

  return (
    <div className="flex flex-col min-h-0 min-w-0 overflow-hidden">
      {/* Header row */}
      <div className="py-2 px-3 border-b border-border flex flex-wrap items-center gap-2 text-[11px] font-medium text-muted-foreground">
        <span className="flex items-center gap-2 shrink-0">
          <TableIcon className="w-3 h-3 text-primary" strokeWidth={1.5} />
          <span>Stats</span>
          <span className="font-mono text-foreground">{headerLabel}</span>
        </span>
        {fieldsCollapsed && onExpandFields && (
          <button
            type="button"
            onClick={onExpandFields}
            className="inline-flex items-center gap-1.5 py-0.5 px-2 rounded-sm border border-border text-[11px] font-medium text-foreground cursor-pointer hover:bg-foreground/5 transition-colors shrink-0"
            title="Show field index"
          >
            <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full bg-primary" />
            <span>Fields</span>
            {fieldsCount !== undefined && (
              <span className="font-mono text-[10.5px] text-muted-foreground tabular-nums">{fieldsCount}</span>
            )}
            <ChevronRight className="w-3 h-3 text-muted-foreground" strokeWidth={1.5} />
          </button>
        )}
        <span className="flex-1" aria-hidden />
        {canRenderChart && (
          <div
            role="group"
            aria-label="Stats display mode"
            className="inline-flex items-center rounded-md border border-border bg-foreground/[0.03] p-0.5 normal-case tracking-normal"
          >
            <button
              type="button"
              onClick={() => setViewMode('table')}
              aria-pressed={viewMode === 'table'}
              className={cn(
                'inline-flex items-center gap-1 h-[22px] px-2 rounded-sm text-[10.5px] font-medium transition-colors cursor-pointer',
                viewMode === 'table'
                  ? 'bg-primary/12 text-primary'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <TableIcon className="w-[11px] h-[11px]" />
              <span>Table</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('chart')}
              aria-pressed={viewMode === 'chart'}
              className={cn(
                'inline-flex items-center gap-1 h-[22px] px-2 rounded-sm text-[10.5px] font-medium transition-colors cursor-pointer',
                viewMode === 'chart'
                  ? 'bg-primary/12 text-primary'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <ChartColumn className="w-[11px] h-[11px]" />
              <span>Chart</span>
            </button>
          </div>
        )}
        <span className="text-foreground/70 text-[11px] font-medium tracking-wide">
          {total === 0
            ? '0 of 0'
            : viewMode === 'chart' && canRenderChart
              ? `1\u2013${Math.min(25, total)} of ${total}`
              : `${start + 1}\u2013${end} of ${total}`}
        </span>
        {onDownload && (
          <button
            type="button"
            onClick={onDownload}
            title="Export"
            className="text-muted-foreground hover:text-primary p-1 cursor-pointer"
          >
            <Download className="w-[12px] h-[12px]" />
          </button>
        )}
      </div>

      {totalCount !== undefined && totalCount > results.length && (
        <div
          role="status"
          data-testid="stats-partial-notice"
          className="px-3 py-1.5 border-b border-border flex items-center gap-2 text-[11.5px] text-foreground/80"
        >
          <span>
            Showing the first <span className="font-mono tabular-nums">{results.length.toLocaleString()}</span> of{' '}
            <span className="font-mono tabular-nums">{totalCount.toLocaleString()}</span> rows; sort and totals cover loaded rows only.
          </span>
          {onLoadAll && totalCount <= STATS_LOAD_ALL_CAP ? (
            <button
              type="button"
              onClick={() => onLoadAll(totalCount)}
              className="text-primary hover:underline cursor-pointer"
            >
              Load all {totalCount.toLocaleString()}
            </button>
          ) : (
            <span className="text-muted-foreground">
              Too many to load here; narrow the search or keep the top rows with <span className="font-mono">| sort -count | head N</span>.
            </span>
          )}
        </div>
      )}

      {viewMode === 'chart' && canRenderChart ? (
        <div className="p-4">
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={chartRows} barCategoryGap="14%" margin={{ top: 8, right: 16, left: 4, bottom: 36 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" strokeOpacity={0.5} vertical={false} />
              <XAxis
                dataKey="label"
                stroke={CHART_AXIS_LINE}
                fontSize={10.5}
                tickLine={false}
                axisLine={false}
                interval={0}
                angle={chartRows.length > 6 ? -25 : 0}
                textAnchor={chartRows.length > 6 ? 'end' : 'middle'}
                tick={{ fill: CHART_AXIS_TEXT }}
              />
              <YAxis
                stroke={CHART_AXIS_LINE}
                fontSize={10.5}
                tickLine={false}
                axisLine={false}
                width={52}
                tick={{ fill: CHART_AXIS_TEXT }}
              />
              <Tooltip
                cursor={{ fill: 'color-mix(in srgb, var(--primary) 8%, transparent)' }}
                content={({ active, payload }) => {
                  if (!active || !payload || !payload.length) return null;
                  const item = payload[0].payload as { fullLabel: string; value: number };
                  return (
                    <div className="bg-popover border border-border rounded-md px-2.5 py-1.5 shadow-md font-mono text-[11px]">
                      <div className="text-muted-foreground">{item.fullLabel}</div>
                      <div className="text-primary font-semibold tabular-nums mt-0.5">
                        {formatField(primaryAgg)}: {item.value.toLocaleString()}
                      </div>
                    </div>
                  );
                }}
              />
              <Bar dataKey="value" fill="var(--primary)" radius={[2, 2, 0, 0]} maxBarSize={56} />
            </BarChart>
          </ResponsiveContainer>
          {rows.length > 25 && (
            <p className="text-[11px] font-mono text-muted-foreground text-right mt-1">
              Showing top 25 of {rows.length.toLocaleString()} groups
            </p>
          )}
        </div>
      ) : (
      <>
      {/* Table */}
      <div className="flex-1 overflow-auto min-h-0">
        <table className="w-full font-mono text-[11.5px] border-collapse">
          <thead className="sticky top-0 z-10 bg-card">
            <tr className="border-b border-border">
              {byCols.map((col) => (
                <StatsHeaderCell
                  key={col}
                  col={col}
                  active={sortCol === col}
                  dir={sortDir}
                  onClick={() => toggleSort(col)}
                  isOcsf={isOcsf}
                  knownSchemaFields={knownSchemaFields}
                />
              ))}
              {aggCols.map((col) => (
                <StatsHeaderCell
                  key={col}
                  col={col}
                  numeric
                  active={sortCol === col}
                  dir={sortDir}
                  onClick={() => toggleSort(col)}
                  isOcsf={isOcsf}
                  knownSchemaFields={knownSchemaFields}
                />
              ))}
            </tr>
          </thead>
          <tbody>
            {slice.map((row, i) => {
              const gi = start + i;
              const rowKey = byCols.length
                ? byCols.map((c) => formatCell(row[c], c)).join('\u241F') + '|' + gi
                : String(gi);
              return (
                <tr key={rowKey} className="group border-b border-border/50 transition-colors hover:bg-foreground/[0.03]">
                  {byCols.map((col, ci) => {
                    const cellValue = row[col];
                    const cellDisplay = formatCell(cellValue, col);
                    const cellCopyKey = `${rowKey}::${col}`;
                    const isCellCopied = copiedCellKey === cellCopyKey;
                    return (
                      <td
                        key={col}
                        className={cn(
                          'group/cell py-1.5 pr-3 align-top text-foreground break-all',
                          ci === 0 ? 'pl-3' : '',
                        )}
                      >
                        <div className="flex items-start gap-1.5">
                          <span className="min-w-0 flex-1">
                            {onAddToQuery && cellValue != null && cellDisplay !== '' ? (
                              <FieldValueMenu
                                fieldName={col}
                                value={cellValue}
                                displayValue={cellDisplay}
                                onAddToQuery={onAddToQuery}
                                onSetQuery={onSetQuery}
                                query={query}
                                notebookActive={notebookActive}
                                onAddToNotebook={onAddToNotebook}
                              />
                            ) : (
                              cellDisplay
                            )}
                          </span>
                          {cellDisplay !== '' && (
                            <button
                              type="button"
                              onClick={(e) => copyCell(cellCopyKey, cellDisplay, e)}
                              title={isCellCopied ? 'Copied' : 'Copy value'}
                              aria-label={`Copy ${col}`}
                              className={cn(
                                'shrink-0 inline-flex items-center justify-center rounded p-0.5 hover:bg-foreground/10 transition-opacity cursor-pointer',
                                isCellCopied
                                  ? 'opacity-100 text-success'
                                  : 'opacity-0 group-hover/cell:opacity-70 hover:!opacity-100 text-muted-foreground hover:text-foreground',
                              )}
                            >
                              {isCellCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                            </button>
                          )}
                        </div>
                      </td>
                    );
                  })}
                  {aggCols.map((col) => {
                    // NAN-6140: only numeric aggregates get a bar and a
                    // locale number; a time column shows its UTC date-time.
                    const n = numericCols.has(col) ? asNumber(row[col]) : null;
                    const max = maxByAgg[col] ?? 0;
                    const pct = n != null && max > 0 ? (n / max) * 100 : 0;
                    const label = n != null ? n.toLocaleString() : formatCell(row[col], col);
                    const copyVal = n != null ? String(n) : formatCell(row[col], col);
                    const cellCopyKey = `${rowKey}::${col}`;
                    const isCellCopied = copiedCellKey === cellCopyKey;
                    return (
                      <td key={col} className="group/cell py-1.5 pr-3 align-top w-[200px]">
                        <div className="relative flex items-center gap-1.5">
                          <div
                            className="absolute inset-y-0 left-0 bg-primary/12 rounded-sm"
                            style={{ width: `${pct}%` }}
                          />
                          <div className="relative px-1.5 tabular-nums text-foreground flex-1">{label}</div>
                          {copyVal !== '' && (
                            <button
                              type="button"
                              onClick={(e) => copyCell(cellCopyKey, copyVal, e)}
                              title={isCellCopied ? 'Copied' : 'Copy value'}
                              aria-label={`Copy ${col}`}
                              className={cn(
                                'relative shrink-0 inline-flex items-center justify-center rounded p-0.5 hover:bg-foreground/10 transition-opacity cursor-pointer',
                                isCellCopied
                                  ? 'opacity-100 text-success'
                                  : 'opacity-0 group-hover/cell:opacity-70 hover:!opacity-100 text-muted-foreground hover:text-foreground',
                              )}
                            >
                              {isCellCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                            </button>
                          )}
                        </div>
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Footer */}
      <div className="border-t border-border px-3 py-2 flex items-center gap-3 font-mono text-[10.5px] text-muted-foreground tracking-wide">
        <span className="flex items-center gap-2">
          <span className="font-sans text-[11px] font-medium text-muted-foreground">Rows</span>
          <Select
            value={String(pageSize)}
            onValueChange={(v) => {
              setPageSize(Number(v));
              setPage(1);
            }}
          >
            <SelectTrigger
              aria-label="Rows per page"
              className="h-7 w-auto gap-1.5 px-2 text-[11px] font-mono tabular-nums"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent className="min-w-[5rem]">
              {[10, 20, 50, 100].map((n) => (
                <SelectItem
                  key={n}
                  value={String(n)}
                  className="font-mono tabular-nums text-[12px]"
                >
                  {n}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </span>
        <span className="flex-1" aria-hidden />
        <span className="text-foreground text-[11px] normal-case tracking-normal font-medium">
          Page {safePage} of {totalPages}
        </span>
        <div className="flex items-center gap-0.5">
          <PageBtn disabled={safePage === 1} onClick={() => setPage(1)} label="«" title="First page" />
          <PageBtn disabled={safePage === 1} onClick={() => setPage((p) => Math.max(1, p - 1))} label="‹" title="Previous page" />
          <PageBtn disabled={safePage === totalPages} onClick={() => setPage((p) => Math.min(totalPages, p + 1))} label="›" title="Next page" />
          <PageBtn disabled={safePage === totalPages} onClick={() => setPage(totalPages)} label="»" title="Last page" />
        </div>
      </div>
      </>
      )}
    </div>
  );
}

function StatsHeaderCell({
  col,
  numeric,
  active,
  dir,
  onClick,
  isOcsf,
  knownSchemaFields,
}: {
  col: string;
  numeric?: boolean;
  active: boolean;
  dir: SortDir;
  onClick: () => void;
  isOcsf: boolean;
  knownSchemaFields?: ReadonlySet<string>;
}) {
  return (
    <th
      className={cn(
        'py-2 px-3 text-left select-none cursor-pointer',
        'font-mono text-[10px] tracking-[0.12em] uppercase font-semibold',
        active ? 'text-foreground' : 'text-muted-foreground hover:text-foreground',
      )}
      onClick={onClick}
    >
      <span className={cn('inline-flex items-center gap-1', numeric && 'pl-1.5')}>
        <FieldName name={col} isOcsf={isOcsf} knownSchemaFields={knownSchemaFields} />
        <SortIcon active={active} dir={dir} />
      </span>
    </th>
  );
}

export default StatsView;
