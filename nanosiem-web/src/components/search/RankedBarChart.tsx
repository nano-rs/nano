// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { BarChart3, ChevronRight, Download, Grid3x3, TrendingDown } from 'lucide-react';
import { cn } from '@/lib/utils';
import { csvExportFilename, csvFromRows, downloadCsv } from '@/lib/csv-download';
import { FieldName } from '@/components/ui/field-label';
import { useIsOcsfOptional, useKnownSchemaFieldsOptional } from '@/hooks/useSchemaFieldMap';

interface SearchResult {
  id: string;
  timestamp: Date;
  source: string;
  fields: Record<string, unknown>;
}

interface RankedBarChartProps {
  results: SearchResult[];
  query?: string;
  onDrilldown?: (filters: Record<string, unknown>) => void;
  fieldsCollapsed?: boolean;
  fieldsCount?: number;
  onExpandFields?: () => void;
  /** Bar orientation (default: 'horizontal'). */
  orientation?: 'horizontal' | 'vertical';
  /** Whether to show percentage readouts (default: true). */
  showPercent?: boolean;
  /** Initial expanded state for the backing table (default: true on Search, false in compact dashboard panels). */
  defaultTableOpen?: boolean;
}

// ───────────────────────────── helpers ─────────────────────────────

function formatNum(v: number): string {
  if (v >= 1_000_000) return (v / 1_000_000).toFixed(1) + 'M';
  if (v >= 10_000) return (v / 1_000).toFixed(1) + 'k';
  if (v >= 1_000) return v.toLocaleString();
  return String(Math.round(v));
}

function niceStep(v: number): number {
  if (!isFinite(v) || v <= 0) return 1;
  const mag = Math.pow(10, Math.floor(Math.log10(v)));
  const f = v / mag;
  let n: number;
  if (f < 1.5) n = 1;
  else if (f < 3) n = 2;
  else if (f < 7) n = 5;
  else n = 10;
  return n * mag;
}

/** Theme-aware ramp: brightest brand accent at rank 0, stepping down toward muted. */
function topColor(rank: number, n: number): string {
  const denom = Math.max(1, n - 1);
  const t = rank / denom;
  const weight = Math.round(100 - t * 48);
  return `color-mix(in srgb, var(--primary) ${weight}%, var(--muted-foreground))`;
}
/** Theme-aware rare signal ramp: strongest destructive accent at rank 0, fading toward muted. */
function rareColor(rank: number, n: number): string {
  const denom = Math.max(1, n - 1);
  const t = rank / denom;
  const weight = Math.round(100 - t * 48);
  return `color-mix(in srgb, var(--destructive) ${weight}%, var(--muted-foreground))`;
}

const RARE_ACCENT = 'var(--destructive)';

type Kind = 'top' | 'rare';

function detectKind(query: string | undefined): Kind {
  return /\|\s*rare\b/i.test(query ?? '') ? 'rare' : 'top';
}

function parseLimit(query: string | undefined): number | null {
  const m = query?.match(/\|\s*(?:top|rare)\s+(\d+)\b/i);
  return m ? parseInt(m[1], 10) : null;
}

// ─────────────────────────── data transform ─────────────────────────

interface Row {
  rank: number;
  parts: string[];
  composite: string;
  count: number;
  pct: number;
}

interface Transformed {
  rows: Row[];
  labelKeys: string[];
  max: number;
  /** The result column the counts came from (`count`, `total`, …). */
  countKey: string | null;
}

// eslint-disable-next-line react-refresh/only-export-components -- pure transform exported for CSV & unit tests
export function transform(results: SearchResult[]): Transformed {
  if (!results.length) return { rows: [], labelKeys: [], max: 0, countKey: null };

  const sample = results[0]?.fields ?? {};
  const fieldNames = Object.keys(sample);

  // count column: `count` / `total` / `count_*` / else first numeric
  let countKey: string | null = null;
  for (const k of fieldNames) {
    const lower = k.toLowerCase();
    if ((lower === 'count' || lower === 'total' || lower.startsWith('count_'))
        && typeof sample[k] === 'number') {
      countKey = k;
      break;
    }
  }
  if (!countKey) {
    for (const k of fieldNames) {
      if (typeof sample[k] === 'number') { countKey = k; break; }
    }
  }

  // pre-supplied percent column if any; we recompute over the top-N anyway
  const percentKey = fieldNames.find((k) =>
    k.toLowerCase().includes('percent') && typeof sample[k] === 'number',
  );

  const labelKeys = fieldNames.filter((k) => k !== countKey && k !== percentKey);

  const raw = results.map((r) => {
    const f = r.fields ?? {};
    const parts = labelKeys.map((k) => String(f[k] ?? ''));
    const count = countKey ? Number(f[countKey] ?? 0) : 0;
    return { parts, count };
  });

  const total = raw.reduce((s, x) => s + x.count, 0);
  const max = raw.reduce((m, x) => Math.max(m, x.count), 0);

  const rows: Row[] = raw.map((x, i) => ({
    rank: i,
    parts: x.parts,
    composite: x.parts.join(' › '),
    count: x.count,
    pct: total > 0 ? (x.count / total) * 100 : 0,
  }));

  return { rows, labelKeys, max, countKey };
}

/**
 * The top/rare table as CSV (NAN-5699): the label column(s), the count, and
 * the percent the table shows (of the values returned), in ranked order.
 */
// eslint-disable-next-line react-refresh/only-export-components -- pure CSV serializer exported for tests
export function rankedCsv({ rows, labelKeys, countKey }: Pick<Transformed, 'rows' | 'labelKeys' | 'countKey'>): string {
  const header = [...labelKeys, countKey ?? 'count', 'percent'];
  const body = rows.map((r) => [...r.parts, r.count, Number(r.pct.toFixed(2))]);
  return csvFromRows(header, body);
}

// ───────────────────────────── bars ─────────────────────────────────

function buildRowFilters(labelKeys: string[], parts: string[]): Record<string, unknown> {
  const filters: Record<string, unknown> = {};
  labelKeys.forEach((k, i) => {
    filters[k] = parts[i];
  });
  return filters;
}

function BarChart({
  rows,
  labelKeys,
  kind,
  hoverRank,
  setHoverRank,
  colorFor,
  orientation,
  showPercent,
  onDrilldown,
}: {
  rows: Row[];
  labelKeys: string[];
  kind: Kind;
  hoverRank: number | null;
  setHoverRank: (r: number | null) => void;
  colorFor: (rank: number) => string;
  orientation: 'horizontal' | 'vertical';
  showPercent: boolean;
  onDrilldown?: (filters: Record<string, unknown>) => void;
}) {
  const max = rows.reduce((m, r) => Math.max(m, r.count), 0);
  const tickStep = niceStep(max / 4);
  const ticks: number[] = [];
  for (let v = 0; v <= max; v += tickStep) ticks.push(v);
  if (ticks.length && ticks[ticks.length - 1] < max) ticks.push(max);

  const handleRowActivate = (r: Row) => {
    if (!onDrilldown || !labelKeys.length) return;
    if (typeof window !== 'undefined' && window.getSelection()?.toString()) return;
    onDrilldown(buildRowFilters(labelKeys, r.parts));
  };

  if (orientation === 'vertical') {
    return (
      <div className="min-h-0 overflow-auto">
        <div className="px-3 py-2.5 h-full flex flex-col justify-end min-h-[150px]">
          <div className="flex-1 flex items-end gap-2 min-h-[110px]">
            {rows.map((r) => {
              const isHover = hoverRank === r.rank;
              const clr = colorFor(r.rank);
              const pctHeight = max > 0 ? Math.max(2, (r.count / max) * 100) : 0;
              return (
                <div
                  key={r.rank}
                  role={onDrilldown ? 'button' : undefined}
                  tabIndex={onDrilldown ? 0 : undefined}
                  data-testid={`ranked-bar-item-${r.rank}`}
                  onMouseEnter={() => setHoverRank(r.rank)}
                  onMouseLeave={() => setHoverRank(null)}
                  onClick={() => handleRowActivate(r)}
                  onKeyDown={(e) => {
                    if (onDrilldown && (e.key === 'Enter' || e.key === ' ')) {
                      e.preventDefault();
                      handleRowActivate(r);
                    }
                  }}
                  className={cn(
                    'flex-1 min-w-[44px] h-full flex flex-col items-center justify-end gap-1 rounded-sm px-1 py-0.5 transition-colors',
                    onDrilldown && 'cursor-pointer',
                    isHover ? 'bg-primary/8' : hoverRank !== null && 'opacity-60',
                  )}
                  title={`${r.composite}: ${r.count.toLocaleString()}${showPercent ? ` (${r.pct < 0.1 ? '<0.1%' : `${r.pct.toFixed(1)}%`})` : ''}`}
                >
                  <span
                    className="font-mono text-[10.5px] tabular-nums font-semibold whitespace-nowrap"
                    style={{ color: isHover ? 'var(--primary)' : 'var(--foreground)' }}
                  >
                    {formatNum(r.count)}
                  </span>
                  {showPercent && (
                    <span className="font-mono text-[9.5px] text-muted-foreground tabular-nums whitespace-nowrap">
                      {r.pct < 0.1 ? '<0.1%' : `${r.pct.toFixed(1)}%`}
                    </span>
                  )}
                  <div className="w-full flex-1 flex items-end justify-center min-h-[40px]">
                    <div
                      className="w-full max-w-[36px] rounded-t-[3px] transition-[height]"
                      style={{ height: `${pctHeight}%`, background: clr, minHeight: 2 }}
                    />
                  </div>
                  <span className="w-full font-mono text-[10.5px] text-foreground text-center truncate">
                    {r.composite}
                  </span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    );
  }

  // Dedicated 4th column for count + optional % ensures a 100%-width rank-0 bar
  // never pushes the numeric readout past the panel edge, even on narrow w=4 cards.
  const gridCols = showPercent
    ? '22px minmax(80px, 200px) minmax(50px, 1fr) 92px'
    : '22px minmax(80px, 200px) minmax(50px, 1fr) 52px';

  return (
    <div className="min-h-0 overflow-auto">
      <div className="px-3 py-2">
        <div className="flex flex-col">
          {rows.map((r) => {
            const isHover = hoverRank === r.rank;
            const clr = colorFor(r.rank);
            const pctWidth = max > 0 ? Math.max(0.8, (r.count / max) * 100) : 0;
            return (
              <div
                key={r.rank}
                role={onDrilldown ? 'button' : undefined}
                tabIndex={onDrilldown ? 0 : undefined}
                data-testid={`ranked-bar-item-${r.rank}`}
                onMouseEnter={() => setHoverRank(r.rank)}
                onMouseLeave={() => setHoverRank(null)}
                onClick={() => handleRowActivate(r)}
                onKeyDown={(e) => {
                  if (onDrilldown && (e.key === 'Enter' || e.key === ' ')) {
                    e.preventDefault();
                    handleRowActivate(r);
                  }
                }}
                className={cn(
                  'grid items-center gap-2.5 h-[24px] rounded-sm px-1 transition-colors',
                  onDrilldown && 'cursor-pointer',
                  isHover ? 'bg-primary/8' : hoverRank !== null && 'opacity-60',
                )}
                style={{ gridTemplateColumns: gridCols }}
              >
                <span className="font-mono text-[10px] text-muted-foreground tabular-nums text-right">
                  {String(r.rank + 1).padStart(2, '0')}
                </span>
                <span
                  className="font-mono text-[11.5px] text-foreground text-left truncate"
                  title={r.composite}
                >
                  {r.composite}
                </span>
                <div className="relative h-full min-w-0 flex items-center">
                  <div
                    className="h-[11px] rounded-[3px] transition-[width]"
                    style={{ width: `${pctWidth}%`, background: clr, minWidth: 2 }}
                  />
                </div>
                <div className="flex items-center justify-end gap-1.5 min-w-0">
                  <span
                    className="font-mono text-[11px] tabular-nums font-semibold whitespace-nowrap"
                    style={{ color: isHover ? 'var(--primary)' : 'var(--foreground)' }}
                  >
                    {formatNum(r.count)}
                  </span>
                  {showPercent && (
                    <span className="font-mono text-[10px] text-muted-foreground tabular-nums whitespace-nowrap">
                      {r.pct < 0.1 ? '<0.1%' : `${r.pct.toFixed(1)}%`}
                    </span>
                  )}
                </div>
              </div>
            );
          })}
        </div>

        {/* X axis aligned directly with the bar track column */}
        <div
          className="grid items-center gap-2.5 mt-1.5 pt-1.5 border-t border-border/60 px-1"
          style={{ gridTemplateColumns: gridCols }}
        >
          <span />
          <span className="font-mono text-[10px] text-muted-foreground text-left">
            {kind === 'rare' ? '← rarer' : 'count →'}
          </span>
          <div className="relative h-[14px] min-w-0">
            {ticks.map((t, i) => (
              <span
                key={i}
                className="absolute -translate-x-1/2 font-mono text-[9.5px] text-muted-foreground tabular-nums top-0"
                style={{ left: `${max > 0 ? (t / max) * 100 : 0}%`, display: t === 0 ? 'none' : undefined }}
              >
                {formatNum(t)}
              </span>
            ))}
          </div>
          <span />
        </div>
      </div>
    </div>
  );
}

// ───────────────────────────── table ─────────────────────────────────

function RankedTable({
  rows,
  labelKeys,
  hoverRank,
  setHoverRank,
  colorFor,
  onDrilldown,
  knownSchemaFields,
  isOcsf,
  showPercent,
  compact,
}: {
  rows: Row[];
  labelKeys: string[];
  hoverRank: number | null;
  setHoverRank: (r: number | null) => void;
  colorFor: (rank: number) => string;
  onDrilldown?: (filters: Record<string, unknown>) => void;
  knownSchemaFields?: ReadonlySet<string>;
  isOcsf: boolean;
  showPercent: boolean;
  compact: boolean;
}) {
  const max = rows.reduce((m, r) => Math.max(m, r.count), 0);
  return (
    <div
      className={cn(
        'border-t border-border overflow-auto bg-muted/20',
        compact ? 'max-h-[45%] min-h-[80px]' : 'max-h-[60vh] min-h-[160px]',
      )}
    >
      <table className="w-full font-mono text-[11px] border-collapse">
        <thead className="sticky top-0 z-10 bg-card">
          <tr className="border-b border-border text-muted-foreground">
            <th className="py-1.5 px-2.5 text-right font-medium text-[11px] w-[40px]">#</th>
            {labelKeys.map((f) => (
              <th key={f} className="py-1.5 px-2.5 text-left font-medium text-[11px]">
                <div className="flex items-center min-w-0">
                  <FieldName
                    name={f}
                    knownSchemaFields={knownSchemaFields}
                    isOcsf={isOcsf}
                    truncate
                    className="min-w-0"
                  />
                </div>
              </th>
            ))}
            <th className="py-1.5 px-2.5 text-right font-medium text-[11px] w-[76px]">Count</th>
            {showPercent && (
              <th className="py-1.5 px-2.5 text-right font-medium text-[11px] w-[60px]">%</th>
            )}
            <th className="py-1.5 px-2.5 text-left font-medium text-[11px] w-[26%]">Share</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const isHover = hoverRank === r.rank;
            const clr = colorFor(r.rank);
            return (
              <tr
                key={r.rank}
                onMouseEnter={() => setHoverRank(r.rank)}
                onMouseLeave={() => setHoverRank(null)}
                onClick={() => {
                  if (typeof window !== 'undefined' && window.getSelection()?.toString()) return;
                  if (onDrilldown && labelKeys.length) {
                    onDrilldown(buildRowFilters(labelKeys, r.parts));
                  }
                }}
                className={cn(
                  'border-b border-border/50 transition-colors',
                  onDrilldown ? 'cursor-pointer' : 'cursor-default',
                  isHover ? 'bg-primary/8' : 'hover:bg-foreground/[0.03]',
                )}
              >
                <td className="py-1 px-2.5 text-right text-muted-foreground tabular-nums">
                  {String(r.rank + 1).padStart(2, '0')}
                </td>
                {r.parts.map((p, i) => (
                  <td key={i} className="py-1 px-2.5 text-foreground truncate max-w-[220px]">
                    {i === 0 && (
                      <span
                        className="inline-block w-1.5 h-1.5 rounded-full mr-2 align-middle"
                        style={{ background: clr }}
                      />
                    )}
                    {p}
                  </td>
                ))}
                <td className="py-1 px-2.5 text-right text-foreground tabular-nums font-semibold">
                  {formatNum(r.count)}
                </td>
                {showPercent && (
                  <td className="py-1 px-2.5 text-right text-foreground/85 tabular-nums">
                    {r.pct < 0.1 ? '<0.1%' : r.pct.toFixed(1) + '%'}
                  </td>
                )}
                <td className="py-1 px-2.5">
                  <div className="h-1.5 rounded-full bg-foreground/10 overflow-hidden">
                    <div
                      className="h-full rounded-full"
                      style={{ width: `${max > 0 ? (r.count / max) * 100 : 0}%`, background: clr }}
                    />
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// ───────────────────────────── root ─────────────────────────────────

export function RankedBarChart({
  results,
  query,
  onDrilldown,
  fieldsCollapsed,
  fieldsCount,
  onExpandFields,
  orientation = 'horizontal',
  showPercent = true,
  defaultTableOpen = true,
}: RankedBarChartProps) {
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  const transformed = React.useMemo(() => transform(results), [results]);
  const { rows, labelKeys } = transformed;

  const kind = detectKind(query);
  const isRare = kind === 'rare';
  const limit = parseLimit(query);

  const [hoverRank, setHoverRank] = React.useState<number | null>(null);
  const [tableOpen, setTableOpen] = React.useState(defaultTableOpen);

  const colorFor = React.useCallback(
    (rank: number) => (isRare ? rareColor(rank, rows.length) : topColor(rank, rows.length)),
    [isRare, rows.length],
  );

  if (!rows.length) {
    return (
      <div className="flex flex-col min-h-0 min-w-0 overflow-hidden">
        <div className="py-1.5 px-3 border-b border-border flex items-center gap-2 font-mono text-[11px] text-muted-foreground font-medium">
          {isRare ? (
            <TrendingDown className="w-[12px] h-[12px]" style={{ color: RARE_ACCENT }} />
          ) : (
            <BarChart3 className="w-[12px] h-[12px] text-primary" />
          )}
          <span>{isRare ? 'Rare' : 'Top'}</span>
        </div>
        <div className="p-8 text-center text-muted-foreground text-sm">
          No values. Widen the time range or check the field name.
        </div>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col min-h-0 overflow-hidden">
      {/* header */}
      <div className="py-1.5 px-3 border-b border-border flex flex-wrap items-center gap-2 text-[11px] font-medium text-muted-foreground shrink-0">
        <span className="flex items-center gap-2 shrink-0">
          {isRare ? (
            <TrendingDown className="w-3 h-3" style={{ color: RARE_ACCENT }} strokeWidth={1.5} />
          ) : (
            <BarChart3 className="w-3 h-3 text-primary" strokeWidth={1.5} />
          )}
          <span>{isRare ? 'Rare' : 'Top'}</span>
          <span className="inline-flex items-center gap-1.5 flex-wrap text-foreground">
            {labelKeys.length > 0 ? (
              labelKeys.map((k, idx) => (
                <span key={k} className="inline-flex items-center">
                  <FieldName
                    name={k}
                    knownSchemaFields={knownSchemaFields}
                    isOcsf={isOcsf}
                  />
                  {idx < labelKeys.length - 1 && (
                    <span className="text-muted-foreground/60">,</span>
                  )}
                </span>
              ))
            ) : (
              '(field)'
            )}
          </span>
        </span>
        {isRare && (
          <span className="inline-flex items-center px-1.5 py-[1px] rounded-sm text-[10px] font-medium bg-destructive/10 text-destructive border border-destructive/30">
            Low-freq signal
          </span>
        )}
        {limit !== null && (
          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-border text-[10px] normal-case tracking-normal font-semibold text-foreground">
            <span className="text-muted-foreground">limit</span>
            <span className="text-primary font-mono">{limit}</span>
          </span>
        )}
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
        <span className="text-muted-foreground font-mono normal-case tracking-normal">
          {rows.length} values
        </span>
        <button
          type="button"
          onClick={() => setTableOpen((v) => !v)}
          className="flex items-center gap-1 text-muted-foreground hover:text-primary transition-colors normal-case tracking-normal"
        >
          <Grid3x3 className="w-[11px] h-[11px]" />
          <span>{tableOpen ? 'Hide table' : 'Show table'}</span>
        </button>
        <button
          type="button"
          title="Export"
          aria-label={`Export ${kind} values as CSV`}
          onClick={() => downloadCsv(rankedCsv(transformed), csvExportFilename(kind))}
          className="text-muted-foreground hover:text-primary p-1 cursor-pointer"
        >
          <Download className="w-[12px] h-[12px]" />
        </button>
      </div>

      {/* body: bars (+ optional table) */}
      <div className="flex-1 min-h-0 grid grid-rows-[minmax(0,1fr)_auto] overflow-hidden">
        <BarChart
          rows={rows}
          labelKeys={labelKeys}
          kind={kind}
          hoverRank={hoverRank}
          setHoverRank={setHoverRank}
          colorFor={colorFor}
          orientation={orientation}
          showPercent={showPercent}
          onDrilldown={onDrilldown}
        />
        {tableOpen && (
          <RankedTable
            rows={rows}
            labelKeys={labelKeys}
            hoverRank={hoverRank}
            setHoverRank={setHoverRank}
            colorFor={colorFor}
            onDrilldown={onDrilldown}
            knownSchemaFields={knownSchemaFields}
            isOcsf={isOcsf}
            showPercent={showPercent}
            compact={!defaultTableOpen}
          />
        )}
      </div>
    </div>
  );
}
