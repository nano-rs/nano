// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { Table as UITable, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import { InfoTip } from '@/components/ui/info-tip';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight, BookOpen, ArrowUp, ArrowDown, ArrowUpDown, Copy, Check, Table, Download } from 'lucide-react';
import { IpIdentityPopover } from './IpIdentityPopover';
import {
  IdentityCandidatesDisclosure,
  IdentityConfidenceGuard,
} from './IdentityConfidenceGuard';
import { parseIdentityCandidates } from './identity-confidence';
import type { IdentityConfidenceLevel } from '@/lib/api/types';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import { useIsOcsfOptional, useKnownSchemaFieldsOptional } from '@/hooks/useSchemaFieldMap';
import { SEMANTIC_FIELDS, semanticFieldsFor } from '@/lib/schema-fields';
import { cn, isClickHouseDefault } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import { isPrevalenceSentinelField, prevalenceSentinelLabel } from '@/lib/prevalence-sentinels';
import { completeColumnOrder } from './column-order';
import { formatResultCell, isHiddenResultColumn, isTimeColumn } from './result-cell-format';
import { FieldName } from '@/components/ui/field-label';
import { vendorFieldQueryName } from '@/lib/vendor-fields';

/** Try to coerce a value into a numeric array for sparkline rendering.
 *  Handles: native arrays, JSON-encoded strings like "[1,2,3]", and
 *  ClickHouse Array(UInt8) which may arrive as a string. */
function tryParseSparklineArray(value: unknown): number[] | null {
  // Already a native array
  if (Array.isArray(value)) {
    if (value.length === 0) return null;
    if (value.every(v => typeof v === 'number')) return value;
    // Array of numeric strings (ClickHouse sometimes serializes this way)
    if (value.every(v => typeof v === 'string' && !isNaN(Number(v)))) {
      return value.map(Number);
    }
    return null;
  }
  // String-encoded JSON array
  if (typeof value === 'string' && value.startsWith('[')) {
    try {
      const parsed = JSON.parse(value);
      if (Array.isArray(parsed) && parsed.length > 0 && parsed.every((v: unknown) => typeof v === 'number')) {
        return parsed;
      }
    } catch { /* not valid JSON */ }
  }
  return null;
}

/** Detect if a cell value is a sparkline (array of numbers) */
function isSparklineValue(value: unknown, columnName: string): number[] | null {
  const arr = tryParseSparklineArray(value);
  if (!arr) return null;
  // Column named "sparkline" is always treated as one
  if (columnName.toLowerCase().includes('sparkline')) return arr;
  // Otherwise, only render as sparkline if 3+ points
  return arr.length >= 3 ? arr : null;
}

/** Downsample a large array into `targetBins` buckets by summing adjacent values */
function downsample(values: number[], targetBins: number): number[] {
  if (values.length <= targetBins) return values;
  const binSize = values.length / targetBins;
  const bins: number[] = [];
  for (let i = 0; i < targetBins; i++) {
    const start = Math.floor(i * binSize);
    const end = Math.floor((i + 1) * binSize);
    let sum = 0;
    for (let j = start; j < end; j++) sum += values[j];
    bins.push(sum);
  }
  return bins;
}

const MAX_BARS = 40;

const SVG_W = 140;
const SVG_H = 18;
const SVG_PAD = 1; // vertical padding so the line doesn't clip at edges

function flattenForDisplay(obj: Record<string, unknown>, prefix = ''): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      Object.assign(result, flattenForDisplay(value as Record<string, unknown>, fullKey));
    } else {
      result[fullKey] = value;
    }
  }
  return result;
}

/** Inline sparkline rendered as SVG polyline. */
function SparklineCell({ values }: { values: number[] }) {
  const pts = downsample(values, MAX_BARS);
  const max = Math.max(...pts, 1);
  const usableH = SVG_H - SVG_PAD * 2;

  // Build polyline points: evenly spaced x, y mapped from value
  const points = pts.map((v, i) => {
    const x = pts.length === 1 ? SVG_W / 2 : (i / (pts.length - 1)) * SVG_W;
    const y = SVG_PAD + usableH - (v / max) * usableH;
    return `${x},${y}`;
  }).join(' ');

  // Closed path for the fill area (line + bottom edge)
  const fillPath = pts.length > 1
    ? `M0,${SVG_PAD + usableH} ` +
      pts.map((v, i) => {
        const x = (i / (pts.length - 1)) * SVG_W;
        const y = SVG_PAD + usableH - (v / max) * usableH;
        return `L${x},${y}`;
      }).join(' ') +
      ` L${SVG_W},${SVG_PAD + usableH} Z`
    : '';

  return (
    <TooltipProvider>
      <Tooltip>
        <TooltipTrigger asChild>
          <svg
            width={SVG_W}
            height={SVG_H}
            viewBox={`0 0 ${SVG_W} ${SVG_H}`}
            className="inline-block align-middle"
          >
            {fillPath && (
              <path d={fillPath} fill="#38bdf8" opacity={0.15} />
            )}
            <polyline
              points={points}
              fill="none"
              stroke="#38bdf8"
              strokeWidth={1.5}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          </svg>
        </TooltipTrigger>
        <TooltipContent side="top" className="text-xs">
          {values.length} buckets, peak {max}
        </TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}

function CopyCellButton({ value }: { value: string }) {
  const [copied, setCopied] = React.useState(false);

  const handleCopy = React.useCallback((e: React.MouseEvent) => {
    e.stopPropagation();
    void copyText(value).then((ok) => {
      if (ok) {
        setCopied(true);
        setTimeout(() => setCopied(false), 1200);
      }
    });
  }, [value]);

  if (!value) return null;

  return (
    <button
      type="button"
      className={cn(
        'ml-auto shrink-0 inline-flex items-center justify-center rounded p-0.5 transition-opacity hover:bg-foreground/10 cursor-pointer',
        copied
          ? 'opacity-100 text-success'
          : 'opacity-0 group-hover/cell:opacity-70 hover:!opacity-100 text-muted-foreground hover:text-foreground',
      )}
      onClick={handleCopy}
      title={copied ? 'Copied' : 'Copy value'}
      aria-label="Copy cell value"
    >
      {copied
        ? <Check className="h-3 w-3" />
        : <Copy className="h-3 w-3" />
      }
    </button>
  );
}

type SortDirection = 'asc' | 'desc' | null;
const MIN_COLUMN_WIDTH = 120;

interface SearchResult {
  id: string;
  timestamp: Date;
  source: string;
  fields: Record<string, unknown>;
}

// Field to entity type mapping for notebook. UDM fallback for the schema-aware
// resolver (useSchemaEntityMap); host normalized to this surface's `hostname`
// vocabulary so UDM output stays byte-identical (NAN-1241).
const FIELD_TO_ENTITY_TYPE: Record<string, string> = {
  src_ip: 'ip', dest_ip: 'ip', dst_ip: 'ip', source_ip: 'ip', client_ip: 'ip', server_ip: 'ip', dvc_ip: 'ip',
  dest_host: 'domain', dst_host: 'domain', url_domain: 'domain', domain: 'domain',
  src_host: 'hostname', hostname: 'hostname', dvc: 'hostname',
  user: 'user', user_name: 'user', username: 'user', src_user: 'user', dest_user: 'user',
  file_hash: 'hash', process_hash: 'hash', hash: 'hash', md5: 'hash', sha1: 'hash', sha256: 'hash',
  url: 'url', http_referrer: 'url',
};

interface AiVerdictDisplay {
  raw: string;
  tone: StatusTone;
  dot: boolean;
  highConfidence: boolean;
  confidence: number | null;
  rowBgClass: string;
}

/** Map ai_verdict + ai_confidence to calm text-verdict semantics (no left-border accents). */
function resolveAiVerdict(fields: Record<string, unknown>): AiVerdictDisplay | null {
  const raw = typeof fields.ai_verdict === 'string' ? fields.ai_verdict.trim() : '';
  if (!raw) return null;

  const verdict = raw.toUpperCase();
  const confidence = typeof fields.ai_confidence === 'number' ? fields.ai_confidence : null;
  const highConfidence = confidence !== null && confidence >= 0.7;

  // Confirmed bad verdicts
  if (['TP', 'MALICIOUS', 'EXFILTRATION', 'CRITICAL', 'HIGH'].includes(verdict)) {
    return {
      raw,
      tone: 'danger',
      dot: true,
      highConfidence,
      confidence,
      rowBgClass: highConfidence ? 'bg-destructive/5' : '',
    };
  }

  // Suspicious / needs attention
  if (['SUSPICIOUS', 'ANOMALOUS', 'MEDIUM'].includes(verdict)) {
    return {
      raw,
      tone: 'warning',
      dot: true,
      highConfidence,
      confidence,
      rowBgClass: highConfidence ? 'bg-warning/5' : '',
    };
  }

  // Error states
  if (['ERROR', 'PARSE_ERROR', 'MISMATCH_ERROR', 'INSUFFICIENT_DATA'].includes(verdict)) {
    return {
      raw,
      tone: 'neutral',
      dot: true,
      highConfidence: false,
      confidence,
      rowBgClass: '',
    };
  }

  // Benign / FP / NORMAL / SKIPPED: plain neutral text, no dot or tint
  return {
    raw,
    tone: 'neutral',
    dot: false,
    highConfidence: false,
    confidence,
    rowBgClass: '',
  };
}

function isUdmColumn(k: string): boolean {
  return semanticFieldsFor(k).some((c) => (SEMANTIC_FIELDS[c].udm as readonly string[]).includes(k));
}

/** Classify a field name into a color category. The mapping is by name (or
 *  suffix) rather than value type, so `event.action` colors the same as `action`
 *  and `dest_user` colors the same as `user`. One "hero" (verb) + muted time +
 *  entity tints (ip/hash/user) + mono default. Numbers get mono default too so
 *  raw counters like bytes_out don't pretend to be hero fields. */
function getFieldColorClass(columnKey: string): string {
  const k = columnKey.toLowerCase();
  // Strip common prefixes: "event.action", "metadata.file_hash" → "action", "file_hash"
  const tail = k.split('.').pop() || k;

  // Time — always muted; the eye shouldn't anchor here.
  if (/^(_?time|timestamp|_?received|first_seen|last_seen|event_time|occurred_at)$/.test(tail)) {
    return 'text-muted-foreground/70';
  }
  // NAN-4903: OCSF dotted columns whose tail is generic (`actor.user.name`,
  // `file.hashes.value`, `activity_name`) classify through the field map.
  // UDM column names (and names shared with UDM, like `status`) keep the
  // name-based rules below, so UDM coloring is unchanged.
  const concepts = isUdmColumn(k) ? [] : semanticFieldsFor(k);
  if (concepts.some((c) => c === 'eventType' || c === 'authResult')) return 'text-primary';
  if (concepts.some((c) => c === 'srcIp' || c === 'destIp' || c === 'deviceIp')) return 'text-[var(--chart-2)]';
  if (concepts.some((c) => c === 'fileHash' || c === 'processHash')) return 'text-[var(--chart-3)]';
  if (concepts.some((c) => c === 'user' || c === 'srcUser' || c === 'destUser')) return 'text-[var(--chart-4)]';
  // Enum verbs — the single "hero" column that anchors the scan.
  if (/^(event_type|action|verb|method|method_detail|auth_result|result|outcome)$/.test(tail)) {
    return 'text-primary';
  }
  // Entity tints — recognizable at a glance, consistent with field-stats panel.
  if (/_ip$|^ip$|ipv4|ipv6/.test(tail)) return 'text-[var(--chart-2)]';
  if (/_hash$|^hash$|^md5$|^sha1$|^sha256$|^sha512$/.test(tail)) return 'text-[var(--chart-3)]';
  if (/^user(name|_id)?$|^dest_user$|^src_user$|^principal$|^actor$/.test(tail)) return 'text-[var(--chart-4)]';
  // Default for non-classified fields — keeps the mono rhythm, avoids rainbow.
  return 'text-str';
}

interface PaginatedTableProps {
  results: SearchResult[];
  totalCount: number;
  currentPage: number;
  pageSize: number;
  onPageChange?: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  onDrilldown?: (filters: Record<string, unknown>) => void;
  expandAll?: boolean;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  /** Column order from backend (preserves user-specified order from | table command) */
  columnOrder?: string[];
  /** Optional tooltips for column headers (e.g. explaining why a field may be empty) */
  columnTooltips?: Record<string, string>;
  /** Optional download handler — renders a download icon in the header when set. */
  onDownload?: () => void;
  /**
   * Global 0-based offset of `results[0]`. 0 when every row is loaded
   * (client-side pagination); `page * pageSize` when the caller fetched just
   * one page from the server. Without it a server-fetched page 2 would be
   * sliced at 50..100 of a 50-row array and render blank.
   */
  resultsOffset?: number;
}

const PAGE_SIZE_OPTIONS = [10, 20, 50, 100, 250];

/** Four-button pager: « ‹ › » matching the mockup density (6x6, mono). */
function PageBtn({
  disabled,
  onClick,
  label,
  title,
}: {
  disabled?: boolean;
  onClick?: () => void;
  label: React.ReactNode;
  title?: string;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      title={title}
      className={cn(
        'w-6 h-6 rounded flex items-center justify-center font-mono text-[12px] transition-colors',
        disabled
          ? 'text-muted-foreground/40 cursor-not-allowed'
          : 'text-muted-foreground hover:text-primary hover:bg-primary/10 cursor-pointer'
      )}
    >
      {label}
    </button>
  );
}

export function PaginatedTable({
  results,
  totalCount,
  currentPage,
  pageSize,
  onPageChange,
  onPageSizeChange,
  onDrilldown,
  expandAll = false,
  notebookActive,
  onAddToNotebook,
  columnOrder,
  columnTooltips,
  onDownload,
  resultsOffset = 0,
}: PaginatedTableProps) {
  // Schema-aware entity resolution (OCSF dotted columns); falls back to the UDM
  // map, normalizing the backend `host` type to this surface's `hostname`.
  const { resolveEntityType } = useSchemaEntityMap({
    fallback: FIELD_TO_ENTITY_TYPE,
    normalize: { host: 'hostname' },
  });
  const [expandedCells, setExpandedCells] = React.useState<Set<string>>(new Set());
  const [sortColumn, setSortColumn] = React.useState<string | null>(null);
  const [sortDirection, setSortDirection] = React.useState<SortDirection>(null);
  const [columnWidths, setColumnWidths] = React.useState<Record<string, number>>({});
  const headerRefs = React.useRef<Record<string, HTMLTableCellElement | null>>({});
  const suppressSortRef = React.useRef(false);

  const handleSort = (column: string) => {
    if (sortColumn === column) {
      // Cycle: asc -> desc -> null
      if (sortDirection === 'asc') {
        setSortDirection('desc');
      } else if (sortDirection === 'desc') {
        setSortColumn(null);
        setSortDirection(null);
      }
    } else {
      setSortColumn(column);
      setSortDirection('asc');
    }
  };

  const toggleCell = (cellKey: string) => {
    setExpandedCells(prev => {
      const next = new Set(prev);
      if (next.has(cellKey)) {
        next.delete(cellKey);
      } else {
        next.add(cellKey);
      }
      return next;
    });
  };

  // Flatten all results to handle nested objects like _prevalence
  const flattenedResultsUnsorted = React.useMemo(() => results.map(result => ({
    ...result,
    fields: result.fields ? flattenForDisplay(result.fields) : {}
  })), [results]);

  // Sort results client-side
  const flattenedResults = React.useMemo(() => {
    if (!sortColumn || !sortDirection) {
      return flattenedResultsUnsorted;
    }

    return [...flattenedResultsUnsorted].sort((a, b) => {
      const aVal = a.fields?.[sortColumn];
      const bVal = b.fields?.[sortColumn];

      // Handle nulls/undefined - push to end
      if (aVal == null && bVal == null) return 0;
      if (aVal == null) return 1;
      if (bVal == null) return -1;

      // Numeric comparison
      if (typeof aVal === 'number' && typeof bVal === 'number') {
        return sortDirection === 'asc' ? aVal - bVal : bVal - aVal;
      }

      // String comparison (case-insensitive)
      const aStr = String(aVal).toLowerCase();
      const bStr = String(bVal).toLowerCase();
      const cmp = aStr.localeCompare(bStr);
      return sortDirection === 'asc' ? cmp : -cmp;
    });
  }, [flattenedResultsUnsorted, sortColumn, sortDirection]);

  // Determine column order:
  // - If columnOrder is provided (from | table command), use that order
  // - Otherwise, extract from data and filter empty/default columns
  const columnsAll = React.useMemo(() => {
    // Get all unique columns from flattened results
    const allColumnsSet = new Set<string>();
    flattenedResults.forEach(result => {
      if (result.fields) {
        Object.keys(result.fields).forEach(key => allColumnsSet.add(key));
      }
    });

    if (columnOrder && columnOrder.length > 0) {
      // Backend-specified order first. NAN-5702: then any column a later
      // command added that `column_order` does not name (a `join`'s fields,
      // a `rename`), when it carries a value — never silently dropped.
      const named = new Set(columnOrder);
      return completeColumnOrder(columnOrder, flattenedResults.map(r => r.fields)).filter(col =>
        named.has(col) || flattenedResults.some(result => !isClickHouseDefault(result.fields?.[col], col)),
      );
    }

    // Fallback: extract from data, filter out empty columns
    return Array.from(allColumnsSet).filter(col => {
      // Check if this column has any non-default values across all results
      return flattenedResults.some(result => {
        const value = result.fields?.[col];
        return !isClickHouseDefault(value, col);
      });
    });
  }, [columnOrder, flattenedResults]);
  // NAN-6140: internal helper columns (`_time_bucket_ms`) never render.
  const columns = React.useMemo(
    () => columnsAll.filter(col => !isHiddenResultColumn(col)),
    [columnsAll],
  );

  // A new query (different columns) starts unsorted: a sort on a column the
  // new result doesn't have, or carried over from another query, misleads.
  const sortResetKey = (columnOrder && columnOrder.length > 0 ? columnOrder : columns).join('\u0000');
  React.useEffect(() => {
    setSortColumn(null);
    setSortDirection(null);
  }, [sortResetKey]);

  React.useEffect(() => {
    setColumnWidths((prev) => {
      const next = Object.fromEntries(
        Object.entries(prev).filter(([key]) => columns.includes(key))
      );

      return Object.keys(next).length === Object.keys(prev).length ? prev : next;
    });
  }, [columns]);

  // Identify which columns are aggregation results (count, sum, avg, etc.) vs grouping fields
  // These columns cannot be used to filter raw logs since they're computed values
  const aggregateColumns = new Set(
    columns.filter(col => {
      const lowerCol = col.toLowerCase();
      // Match common aggregate function patterns and their aliases
      if (lowerCol === 'count' ||
          lowerCol === 'attempts' ||  // common alias for count
          lowerCol === 'total' ||     // common alias
          lowerCol.startsWith('count(') ||
          lowerCol.startsWith('count_') ||
          lowerCol.startsWith('sum(') ||
          lowerCol.startsWith('sum_') ||
          lowerCol.startsWith('avg(') ||
          lowerCol.startsWith('avg_') ||
          lowerCol.startsWith('min(') ||
          lowerCol.startsWith('min_') ||
          lowerCol.startsWith('max(') ||
          lowerCol.startsWith('max_') ||
          // values() aggregation - returns array of distinct values
          lowerCol.startsWith('values(') ||
          lowerCol.startsWith('values_') ||
          // earliest/latest aggregation - returns first/last value by time
          lowerCol.startsWith('earliest(') ||
          lowerCol.startsWith('earliest_') ||
          lowerCol.startsWith('latest(') ||
          lowerCol.startsWith('latest_') ||
          // first/last aliases
          lowerCol.startsWith('first_') ||
          lowerCol.startsWith('last_') ||
          // unique/distinct count variations
          lowerCol.startsWith('unique_') ||
          lowerCol.startsWith('distinct_') ||
          lowerCol.startsWith('uniq_') ||
          lowerCol.startsWith('dc_')) {
        return true;
      }

      // Detect array-valued columns as aggregates (values() returns arrays even when aliased)
      const hasArrayValue = flattenedResults.some(result =>
        result.fields && Array.isArray(result.fields[col])
      );
      if (hasArrayValue) {
        return true;
      }

      return false;
    })
  );

  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  // Get grouping fields (non-aggregate columns)
  const groupingFields = columns.filter(col => !aggregateColumns.has(col));

  const handleCellClick = (columnKey: string, value: unknown) => {
    if (!onDrilldown) return;

    // Only filter on the specific column that was clicked
    const filters: Record<string, unknown> = {};
    if (value !== null && value !== undefined) {
      filters[vendorFieldQueryName(columnKey, { knownSchemaFields, isOcsf })] = value;
    }

    onDrilldown(filters);
  };

  // Format cell value for display
  const formatCellValue = (value: unknown, fieldName?: string): string => {
    if (value === null || value === undefined) return '';
    // Prevalence sentinels: render "common" (9999) as a label — it's real signal
    // — and hide N/A (65535). See lib/prevalence-sentinels (NAN-1689).
    if (fieldName && isPrevalenceSentinelField(fieldName, value)) {
      return prevalenceSentinelLabel(fieldName, value) ?? '-';
    }
    // NAN-6140: scalar arrays comma-joined; time columns as UTC date-times.
    return formatResultCell(value, fieldName);
  };

  // Pagination — `results` is either every row (client-side pagination,
  // resultsOffset = 0) or one server-fetched page starting at resultsOffset.
  // Use the local count too so client-side pagination works when the backend
  // streams all rows (aggregation queries).
  const safeOffset = Math.max(0, resultsOffset);
  const loadedCount = flattenedResults.length;
  const effectiveTotal = Math.max(totalCount, safeOffset + loadedCount);
  const totalPages = Math.ceil(effectiveTotal / pageSize);
  // Defensive: if the requested page isn't inside the loaded slice (a page /
  // size that doesn't match the rows yet), show the loaded rows labelled with
  // their REAL positions instead of clamping to the slice start and calling
  // rows 51-60 "11-20".
  const requestedStart = currentPage * pageSize;
  const inWindow =
    loadedCount === 0 || (requestedStart >= safeOffset && requestedStart < safeOffset + loadedCount);
  const displayStart = inWindow ? requestedStart : safeOffset;
  const displayPage = inWindow ? currentPage : Math.floor(safeOffset / pageSize);
  const startRow = displayStart + 1;
  const endRow = Math.min(displayStart + pageSize, effectiveTotal);
  const canGoPrev = displayPage > 0;
  const canGoNext = displayPage < totalPages - 1;
  /** Only part of the result is loaded, so a header sort orders this page only. */
  const sortsPageOnly = loadedCount < effectiveTotal;

  // Only render the current page's rows — avoids dumping thousands of DOM nodes
  // Translate the global page window into an index into the loaded slice.
  const localStart = displayStart - safeOffset;
  const pageRows = flattenedResults.slice(localStart, localStart + pageSize);

  const handleResizeStart = (columnKey: string, event: React.PointerEvent<HTMLSpanElement>) => {
    event.preventDefault();
    event.stopPropagation();

    const header = headerRefs.current[columnKey];
    if (!header) return;

    const startX = event.clientX;
    const startWidth = Math.max(header.getBoundingClientRect().width, MIN_COLUMN_WIDTH);
    suppressSortRef.current = false;

    const handlePointerMove = (moveEvent: PointerEvent) => {
      const delta = moveEvent.clientX - startX;
      const nextWidth = Math.max(MIN_COLUMN_WIDTH, Math.round(startWidth + delta));
      suppressSortRef.current = true;
      setColumnWidths((prev) => {
        if (prev[columnKey] === nextWidth) return prev;
        return { ...prev, [columnKey]: nextWidth };
      });
    };

    const handlePointerUp = () => {
      window.removeEventListener('pointermove', handlePointerMove);
      window.removeEventListener('pointerup', handlePointerUp);
      window.setTimeout(() => {
        suppressSortRef.current = false;
      }, 0);
    };

    window.addEventListener('pointermove', handlePointerMove);
    window.addEventListener('pointerup', handlePointerUp, { once: true });
  };

  const totalColumnWidth = columns.reduce(
    (sum, column) => sum + (columnWidths[column] ?? MIN_COLUMN_WIDTH),
    0
  );

  if (!results[0]?.fields) return null;

  return (
    <TooltipProvider>
      <div className="w-full min-w-0">
        <div className="overflow-hidden rounded-md border border-border bg-card flex flex-col">
          <div className="py-2 px-3 border-b border-border flex items-center gap-1.5 text-[11px] font-medium text-muted-foreground">
            <span className="mr-1 inline-flex items-center gap-1.5 text-foreground/85">
              <Table className="w-3 h-3 text-primary" strokeWidth={1.5} />
              Table
            </span>
            <span className="flex-1"/>
            <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
              {startRow.toLocaleString()}–{endRow.toLocaleString()} of {effectiveTotal.toLocaleString()}
            </span>
            {onDownload && (
              <button
                type="button"
                onClick={onDownload}
                title="Download results"
                className="ml-1 p-1 rounded text-muted-foreground hover:text-primary hover:bg-primary/10 transition-colors"
              >
                <Download className="w-3 h-3" strokeWidth={1.5} />
              </button>
            )}
          </div>
          <div className="overflow-x-auto">
          <UITable
            className="min-w-full"
            style={{ minWidth: `${totalColumnWidth}px` }}
          >
            <colgroup>
              {columns.map((key) => (
                <col
                  key={key}
                  style={{ width: `${columnWidths[key] ?? MIN_COLUMN_WIDTH}px` }}
                />
              ))}
            </colgroup>
            <TableHeader className="bg-card sticky top-0 z-[1]">
              <TableRow className="border-b border-border hover:bg-transparent">
                {columns.map(key => {
                  const isSorted = sortColumn === key;
                  return (
                    <TableHead
                      key={key}
                      ref={(node) => {
                        headerRefs.current[key] = node;
                      }}
                      className="group relative px-3 py-2 text-[11px] font-medium text-muted-foreground cursor-pointer hover:text-foreground select-none"
                      title={sortsPageOnly ? 'Sorting current page' : undefined}
                      onClick={() => {
                        if (suppressSortRef.current) return;
                        handleSort(key);
                      }}
                    >
                      <div className="flex items-center gap-1.5 pr-3">
                        <FieldName name={key} isOcsf={isOcsf} knownSchemaFields={knownSchemaFields} truncate className="min-w-0" />
                        {columnTooltips?.[key] && (
                          <InfoTip label={`About ${key}`} side="bottom">
                            {columnTooltips[key]}
                          </InfoTip>
                        )}
                        <span className="flex-shrink-0">
                          {isSorted ? (
                            sortDirection === 'asc' ? (
                              <ArrowUp className="w-3 h-3 text-primary" />
                            ) : (
                              <ArrowDown className="w-3 h-3 text-primary" />
                            )
                          ) : (
                            <ArrowUpDown className="w-3 h-3 opacity-0 group-hover:opacity-40" />
                          )}
                        </span>
                      </div>
                      <span
                        role="separator"
                        aria-orientation="vertical"
                        aria-label={`Resize ${key} column`}
                        onPointerDown={(event) => handleResizeStart(key, event)}
                        onClick={(event) => event.stopPropagation()}
                        className="absolute right-0 top-0 h-full w-3 cursor-col-resize touch-none select-none"
                      >
                        <span className="absolute inset-y-2 right-1 w-px bg-border/80 transition-colors group-hover:bg-primary/50" />
                      </span>
                    </TableHead>
                  );
                })}
              </TableRow>
            </TableHeader>
            <TableBody>
              {pageRows.map((result) => {
                const aiVerdict = result.fields ? resolveAiVerdict(result.fields) : null;
                return (
                <TableRow key={result.id} className={cn('group border-b border-border/50 transition-colors hover:bg-foreground/[0.03]', aiVerdict?.rowBgClass)}>
                  {result.fields && columns.map((key) => {
                    const value = result.fields[key];
                    const isAggregate = aggregateColumns.has(key);
                    // Only make string grouping fields clickable
                    const isClickable = onDrilldown && groupingFields.includes(key) && typeof value === 'string';
                    const displayValue = formatCellValue(value, key);
                    const cellKey = `${result.id}-${key}`;
                    // Character-based truncation threshold
                    const truncateAt = 80;
                    const isLongValue = displayValue.length > truncateAt;
                    // Cell is expanded if: individually toggled OR (expandAll is on AND it's a long value)
                    const isExpanded = expandedCells.has(cellKey) || (expandAll && isLongValue);
                    // Truncate display value if not expanded
                    const shownValue = isExpanded || !isLongValue
                      ? displayValue
                      : displayValue.substring(0, truncateAt);

                    // AI verdict cell: clear semantic text indicator instead of colored left-border bars
                    if (key === 'ai_verdict' && aiVerdict) {
                      const confidenceTip =
                        aiVerdict.confidence !== null
                          ? `Confidence ${Math.round(aiVerdict.confidence * 100)}%`
                          : undefined;
                      return (
                        <TableCell
                          key={key}
                          className={cn(
                            'group/cell px-3 py-1.5 align-top',
                            isClickable && 'cursor-pointer hover:bg-primary/15',
                          )}
                          onClick={isClickable ? () => handleCellClick(key, value) : undefined}
                          title={isClickable ? 'Click to see matching events' : confidenceTip}
                        >
                          <div className="flex items-center gap-1.5">
                            <StatusText
                              tone={aiVerdict.tone}
                              dot={aiVerdict.dot}
                              className={cn(aiVerdict.highConfidence && 'font-semibold')}
                              title={confidenceTip}
                            >
                              {aiVerdict.raw}
                            </StatusText>
                            <CopyCellButton value={displayValue} />
                          </div>
                        </TableCell>
                      );
                    }

                    // Sparkline: render inline bar chart instead of raw array
                    const isTime = isTimeColumn(key);
                    const sparklineData = isTime ? null : isSparklineValue(value, key);
                    if (sparklineData) {
                      return (
                        <TableCell key={key} className="px-3 py-1.5 align-top">
                          <SparklineCell values={sparklineData} />
                        </TableCell>
                      );
                    }

                    // Non-DHCP IP reassignment confidence guard cells from `| resolve_identity`
                    const isIdentityConfidenceCol =
                      key === 'identity_confidence' || key.endsWith('_identity_confidence');
                    if (isIdentityConfidenceCol && typeof value === 'string' && value.trim()) {
                      const prefix = key.slice(0, key.length - 'identity_confidence'.length);
                      const rowFields = result.fields;
                      const suspected =
                        rowFields[`${prefix}reassignment_suspected`] === true ||
                        rowFields[`${prefix}identity_reassignment_suspected`] === true ||
                        rowFields.reassignment_suspected === true;
                      const srcProv = rowFields[`${prefix}identity_source`] ?? rowFields.identity_source;
                      const gapVal = rowFields[`${prefix}identity_gap_secs`] ?? rowFields.identity_gap_secs;
                      const cands = parseIdentityCandidates(
                        rowFields[`${prefix}identity_candidates`] ?? rowFields.identity_candidates,
                      );
                      return (
                        <TableCell key={key} className="px-3 py-1.5 align-top">
                          <IdentityConfidenceGuard
                            compact
                            guard={{
                              identity_confidence: value as IdentityConfidenceLevel,
                              identity_source: typeof srcProv === 'string' ? srcProv : null,
                              reassignment_suspected: suspected,
                              identity_gap_secs: typeof gapVal === 'number' ? gapVal : null,
                              identity_candidates: cands,
                            }}
                          />
                        </TableCell>
                      );
                    }

                    const isIdentityCandidatesCol =
                      key === 'identity_candidates' || key.endsWith('_identity_candidates');
                    if (isIdentityCandidatesCol) {
                      const cands = parseIdentityCandidates(value);
                      if (cands.length > 0) {
                        return (
                          <TableCell key={key} className="px-3 py-1.5 align-top">
                            <IdentityCandidatesDisclosure candidates={cands} compact />
                          </TableCell>
                        );
                      }
                    }

                    const formattedNumber = typeof value === 'number' && !isTime
                      ? (Number.isInteger(value) ? String(value) : value.toFixed(2))
                      : null;
                    const rowTimestampIso =
                      result.timestamp instanceof Date && !Number.isNaN(result.timestamp.getTime())
                        ? result.timestamp.toISOString()
                        : undefined;

                    return (
                      <TableCell
                        key={key}
                        className={`group/cell px-3 py-1.5 align-top font-mono text-[11.5px] leading-snug ${isClickable ? 'cursor-pointer hover:bg-primary/15' : ''}`}
                        onClick={isClickable ? () => handleCellClick(key, value) : undefined}
                        title={isClickable ? 'Click to see matching events' : undefined}
                      >
                        {formattedNumber !== null ? (
                          // Aggregate columns (count, sum, etc.) are the hero of a
                          // stats query — cyan with a dotted underline signals
                          // "click to drill down". Raw numeric fields (bytes_out,
                          // dest_port, …) fall through to the field-type color
                          // map, which defaults them to mono neutral.
                          <div className="flex items-center gap-1.5">
                            <span className={isAggregate ? 'text-primary underline decoration-dotted underline-offset-2' : getFieldColorClass(key)}>
                              {formattedNumber}
                            </span>
                            <CopyCellButton value={formattedNumber} />
                          </div>
                        ) : (
                          <div className="flex items-start gap-1">
                            <span
                              className={`${isExpanded ? 'whitespace-pre-wrap break-all cursor-pointer' : ''} ${isClickable ? `${getFieldColorClass(key)} hover:text-primary` : getFieldColorClass(key)}`}
                              onClick={isExpanded && isLongValue ? (e) => { e.stopPropagation(); toggleCell(cellKey); } : undefined}
                            >
                              {shownValue}
                            </span>
                            {isLongValue && !isExpanded && (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  toggleCell(cellKey);
                                }}
                                className="text-foreground hover:text-primary text-xs shrink-0"
                              >
                                ...
                              </button>
                            )}
                            {/* IP identity popover for IP fields */}
                            {resolveEntityType(key) === 'ip' && typeof value === 'string' && value.trim() && (
                              <IpIdentityPopover ip={value} timestamp={rowTimestampIso} />
                            )}
                            {/* Add to notebook button for entity fields */}
                            {(() => {
                              const cellEntityType = resolveEntityType(key);
                              return notebookActive && onAddToNotebook && cellEntityType && typeof value === 'string' && value.trim() && (
                              <Tooltip>
                                <TooltipTrigger asChild>
                                  <button
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      onAddToNotebook(cellEntityType, value);
                                    }}
                                    className="ml-1 text-warning hover:text-warning/80 shrink-0 opacity-0 group-hover:opacity-100 focus-visible:opacity-100 transition-opacity"
                                    title={`Add ${cellEntityType} to notebook`}
                                  >
                                    <BookOpen className="w-3.5 h-3.5" strokeWidth={1.5} />
                                  </button>
                                </TooltipTrigger>
                                <TooltipContent side="top" className="bg-card border-border text-xs">
                                  <p>Add {cellEntityType} to notebook</p>
                                </TooltipContent>
                              </Tooltip>
                              );
                            })()}
                            <CopyCellButton value={displayValue} />
                          </div>
                        )}
                      </TableCell>
                    );
                  })}
                </TableRow>
                );
              })}
            </TableBody>
          </UITable>
          </div>

          {/* Pagination controls — Rows select left, Page X of Y + « ‹ › » right. */}
          <div className="border-t border-border px-3 py-2 flex items-center gap-3 text-[11px] text-muted-foreground">
            {onPageSizeChange && (
              <span className="flex items-center gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">Rows</span>
                <Select
                  value={String(pageSize)}
                  onValueChange={(v) => onPageSizeChange(Number(v))}
                >
                  <SelectTrigger
                    aria-label="Rows per page"
                    className="h-7 w-auto gap-1.5 px-2 text-[11px] font-mono tabular-nums"
                  >
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent className="min-w-[5rem]">
                    {(PAGE_SIZE_OPTIONS.includes(pageSize)
                      ? PAGE_SIZE_OPTIONS
                      : [...PAGE_SIZE_OPTIONS, pageSize].sort((a, b) => a - b)
                    ).map((n) => (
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
            )}
            <span className="flex-1"/>
            <span className="text-foreground/90 text-[11px] font-medium tabular-nums">
              Page {displayPage + 1} of {totalPages}
            </span>
            <div className="flex items-center gap-0.5">
              <PageBtn
                disabled={!canGoPrev}
                onClick={() => onPageChange?.(0)}
                label={<ChevronsLeft className="w-3.5 h-3.5" />}
                title="First page"
              />
              <PageBtn
                disabled={!canGoPrev}
                onClick={() => onPageChange?.(displayPage - 1)}
                label={<ChevronLeft className="w-3.5 h-3.5" />}
                title="Previous page"
              />
              <PageBtn
                disabled={!canGoNext}
                onClick={() => onPageChange?.(displayPage + 1)}
                label={<ChevronRight className="w-3.5 h-3.5" />}
                title="Next page"
              />
              <PageBtn
                disabled={!canGoNext}
                onClick={() => onPageChange?.(totalPages - 1)}
                label={<ChevronsRight className="w-3.5 h-3.5" />}
                title="Last page"
              />
            </div>
          </div>
        </div>

      </div>
    </TooltipProvider>
  );
}
