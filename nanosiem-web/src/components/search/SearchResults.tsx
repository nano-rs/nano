// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { lazy, Suspense } from 'react';
import { useIsMobile } from '@/hooks/use-mobile';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import {
  useIsOcsfOptional,
  useKnownSchemaFieldsOptional,
} from '@/hooks/useSchemaFieldMap';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import {
  ChevronDown,
  ChevronRight,
  Search as SearchIcon,
  Download,
  BookOpen,
  GitBranch,
  PanelRight,
  Rows3,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { cn } from '@/lib/utils';
import { EventInspectorPanel } from './EventInspectorPanel';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { Clock } from 'lucide-react';
import { formatCompactNumber } from '@/lib/date-utils';
// Types needed synchronously for casting (type-only imports don't affect bundling)
import type { TreeNode, TreeConfig } from './TreeVisualization';
import { Term } from '@/components/ui/term';

// Heavy visualization components — lazy-loaded since only one renders at a time
const TreeVisualization = lazy(() => import('./PagedTreeView').then(m => ({ default: m.PagedTreeView })));
const PaginatedTable = lazy(() => import('./PaginatedTable').then(m => ({ default: m.PaginatedTable })));
const TimechartView = lazy(() => import('./TimechartView').then(m => ({ default: m.TimechartView })));
const RankedBarChart = lazy(() => import('./RankedBarChart').then(m => ({ default: m.RankedBarChart })));
const TransactionCards = lazy(() => import('./TransactionCards').then(m => ({ default: m.TransactionCards })));
const FlowVisualization = lazy(() => import('./FlowVisualization').then(m => ({ default: m.FlowVisualization })));
const SequenceView = lazy(() => import('./SequenceView').then(m => ({ default: m.SequenceView })));
const FunnelView = lazy(() => import('./FunnelView').then(m => ({ default: m.FunnelView })));
const AssetView = lazy(() => import('./asset').then(m => ({ default: m.AssetView })));
const CloudOverviewView = lazy(() => import('./cloud-overview').then(m => ({ default: m.CloudOverviewView })));
const CloudPrincipalDossier = lazy(() => import('./cloud-dossier').then(m => ({ default: m.CloudPrincipalDossier })));
const LateralView = lazy(() => import('./lateral').then(m => ({ default: m.LateralView })));
const RetroView = lazy(() => import('./retro').then(m => ({ default: m.RetroView })));
const BaselineView = lazy(() => import('./baseline').then(m => ({ default: m.BaselineView })));
const StatsView = lazy(() => import('./StatsView').then(m => ({ default: m.StatsView })));
// Command-page views (NAN-1560) — reuse the curated observability surfaces.
const ServicePageView = lazy(() => import('./service-page').then(m => ({ default: m.ServicePageView })));
const ServicesPageView = lazy(() => import('./services-page-view').then(m => ({ default: m.ServicesPageView })));
const TracePageView = lazy(() => import('./trace-page-view').then(m => ({ default: m.TracePageView })));
const MetricPageView = lazy(() => import('./metric-page-view').then(m => ({ default: m.MetricPageView })));
import { vendorFieldQueryName } from '@/lib/vendor-fields';

// ============================================================================
// Detail view mode — persisted to localStorage
// ============================================================================

type DetailViewMode = 'inline' | 'panel';

const DETAIL_VIEW_MODE_KEY = 'nanosiem-detail-view-mode';

function getDetailViewMode(): DetailViewMode {
  try {
    const saved = localStorage.getItem(DETAIL_VIEW_MODE_KEY);
    if (saved === 'inline' || saved === 'panel') return saved;
  } catch {
    // Ignore localStorage access failures in restricted environments.
  }
  return 'inline';
}

// Field flattening + categorization for the inline expand view lives in
// ./event-flatten, shared verbatim with the Event Inspector panel so the two
// can't drift (the inline copy previously never expanded the OCSF `unmapped`
// spill — that's exactly what sharing prevents).

import { extractHighlightTerms } from './keyword-highlight';
import { FieldValueMenu, FIELD_TO_ENTITY_TYPE } from './FieldValueMenu';
import { RawEventsView } from './RawEventsView';
import type { RawEvent } from './RawEventRow';

// StatsView's GROUP BY cells use the same menu.
export { FieldValueMenu };

type SearchResult = RawEvent;

import type {
  CloudDossierResponse,
  CloudOverviewResponse,
  DisplayType,
  QueryWarning,
} from '@/lib/api/types';
import type { DeepScanController } from './deep-scan';
import { toast } from 'sonner';
import { nplExactEquals } from '@/lib/npl-quote';
// NAN-2209: the single regex-aware base-search extractor. SearchResults
// previously carried a quote-only copy that split inside `field=/re|gex/`.
import { appendBaseSearchFilter, getBaseSearch, nplSearchFieldRef, unsearchableFieldMessage } from '@/lib/npl-pipeline';
import { csvCell } from '@/lib/csv-safe';
import { csvExportFilename, downloadCsv } from '@/lib/csv-download';

function formatCacheAge(timestamp: number): string {
  const seconds = Math.floor((Date.now() - timestamp) / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m`;
}

interface SearchResultsProps {
  results: SearchResult[];
  totalCount: number;
  isSearching: boolean;
  hasSearched: boolean;
  /** @deprecated Use displayType instead */
  isAggregateQuery: boolean;
  /** Display type from backend for visualization routing */
  displayType?: DisplayType;
  histogramHasData?: boolean;
  /** NAN-5328: the viewer's data scope hides some sources (empty-state note). */
  dataScopeRestricted?: boolean;
  query?: string;
  executedQuery?: string; // The query that was actually executed (for highlighting)
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  /** Replace the running query AND jump the time window in one search (retro entity drill-down). */
  onSetQueryWithTime?: (query: string, startIso: string, endIso: string) => void;
  onLoadMore: () => void;
  onDrilldown?: (filters: Record<string, unknown>) => void;
  // Pagination for tabular views
  currentPage?: number;
  pageSize?: number;
  /** Global 0-based offset of `results[0]` when the table holds one server-fetched page. */
  resultsOffset?: number;
  onPageChange?: (page: number) => void;
  /** NAN-5701: load `count` rows as one page (aggregate views that render every row). */
  onLoadAllRows?: (count: number) => void;
  onPageSizeChange?: (size: number) => void;
  // Notebook integration
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  onAddAllEntitiesToNotebook?: (entities: Array<{ type: string; value: string }>) => void;
  // Table view mode - fetch full log on row expand
  onFetchLog?: (id: string, timestamp: Date, sourceType?: string) => Promise<Record<string, unknown> | null>;
  // Column order from backend (for | table command)
  columnOrder?: string[];
  // Asset prevalence filter (for filtering asset timeline by prevalence artifacts)
  assetPrevalenceFilter?: {
    artifacts: string[];
    filterType: 'include' | 'rare';
    timestamp?: number;
  } | null;
  // Time range for pagination requests (asset view)
  timeRange?: { start: string; end: string };
  // AI Analysis
  melodEnabled?: boolean;
  onSummarize?: () => void;
  // Async job state
  asyncJobId?: string | null;
  asyncJobStatus?: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | null;
  asyncJobProgress?: { rows_scanned: number; rows_total: number; percent: number; elapsed_ms: number } | null;
  /** NAN-4915: durable background-job detail for the attached job */
  asyncJobInfo?: import('@/lib/api/types').DurableJobInfo | null;
  queuePosition?: number | null;
  estimatedWait?: number | null;
  onCancelAsyncJob?: () => void;
  // SSE streaming state (results arriving incrementally)
  isStreamingResults?: boolean;
  // Cached results indicator
  cachedAt?: number | null;
  onRefreshCache?: () => void;
  // Fields panel collapse state — shows a "Fields" beacon pill in the Results
  // header when the Field Index is hidden, so the user can restore it.
  fieldsCollapsed?: boolean;
  fieldsCount?: number;
  onExpandFields?: () => void;
  /** NAN-6162: notifies the Search page when an event row is selected/deselected
      so pivt can display "Looking at the event at HH:MM:SS". */
  onSelectedEventChange?: (event: SearchResult | null) => void;
  /** Structured backend warnings for the active search response (NAN-6510). */
  warnings?: QueryWarning[];
  /** True when the active results came from an opt-in async deep_scan job (NAN-6510). */
  resultDeepScanned?: boolean;
  /** Opt-in async full-scan controller for interactive view truncation banners (NAN-6510). */
  deepScan?: DeepScanController;
}

// Flatten object for CSV export
function flattenForCSV(obj: Record<string, unknown>, prefix = ''): Record<string, string> {
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value === null || value === undefined) {
      result[fullKey] = '';
    } else if (typeof value === 'object' && !Array.isArray(value)) {
      Object.assign(result, flattenForCSV(value as Record<string, unknown>, fullKey));
    } else if (Array.isArray(value)) {
      result[fullKey] = JSON.stringify(value);
    } else {
      result[fullKey] = String(value);
    }
  }
  return result;
}

// Escape CSV value (handle commas, quotes, newlines)
// NAN-3793: neutralize spreadsheet formulas (=, +, -, @, leading tab/CR/LF),
// then RFC 4180-quote. Search rows carry attacker-controlled log text.
function escapeCSV(value: string): string {
  return csvCell(value);
}

// Export results to CSV (merges any hydrated full log fields when available)
function exportToCSV(
  results: SearchResult[],
  isAggregate: boolean,
  fullLogData?: Map<string, Record<string, unknown>>,
) {
  if (results.length === 0) return;

  // Flatten all results
  const flattenedResults = results.map(r => {
    const base: Record<string, string> = {};
    if (!isAggregate) {
      base['id'] = r.id;
      base['timestamp'] = r.timestamp instanceof Date ? r.timestamp.toISOString() : String(r.timestamp);
      base['source'] = r.source;
    }
    const hydrated = !isAggregate ? fullLogData?.get(r.id) : undefined;
    const mergedFields = hydrated ? { ...r.fields, ...hydrated } : r.fields;
    const flattened = mergedFields ? flattenForCSV(mergedFields) : {};
    return { ...base, ...flattened };
  });

  // Get all unique columns
  const columns = new Set<string>();
  flattenedResults.forEach(row => {
    Object.keys(row).forEach(key => {
      columns.add(key);
    });
  });

  // Sort columns: id, timestamp, source first, then alphabetically
  const sortedColumns = Array.from(columns).sort((a, b) => {
    const order: Record<string, number> = { id: 0, timestamp: 1, source: 2 };
    const orderA = order[a] ?? 100;
    const orderB = order[b] ?? 100;
    if (orderA !== orderB) return orderA - orderB;
    return a.localeCompare(b);
  });

  // Build CSV
  const header = sortedColumns.map(escapeCSV).join(',');
  const rows = flattenedResults.map(row =>
    sortedColumns.map(col => escapeCSV(row[col] || '')).join(',')
  );
  const csv = [header, ...rows].join('\n');

  downloadCsv(csv, csvExportFilename());
}

// Extract entities from search results. `resolveEntityType` is the schema-aware
// resolver from useSchemaEntityMap (falls back to the UDM FIELD_TO_ENTITY_TYPE),
// so OCSF dotted columns extract entities too (NAN-1241).
function extractEntitiesFromResults(
  results: SearchResult[],
  resolveEntityType: (field: string) => string | undefined,
): Array<{ type: string; value: string }> {
  const entities = new Map<string, { type: string; value: string }>();

  for (const result of results.slice(0, 100)) { // Limit to first 100 results
    if (!result.fields) continue;

    for (const [field, value] of Object.entries(result.fields)) {
      if (typeof value !== 'string' || !value.trim()) continue;

      const entityType = resolveEntityType(field);

      if (entityType) {
        const key = `${entityType}:${value}`;
        if (!entities.has(key)) {
          entities.set(key, { type: entityType, value });
        }
      }
    }
  }

  return Array.from(entities.values()).slice(0, 50); // Limit to 50 unique entities
}

export function SearchResults({
  results,
  totalCount,
  isSearching,
  hasSearched,
  isAggregateQuery,
  displayType,
  histogramHasData,
  dataScopeRestricted = false,
  query,
  executedQuery,
  onAddToQuery,
  onSetQuery,
  onSetQueryWithTime,
  onLoadMore,
  onDrilldown,
  currentPage,
  pageSize,
  resultsOffset,
  onPageChange,
  onLoadAllRows,
  onPageSizeChange,
  notebookActive,
  onAddToNotebook,
  onAddAllEntitiesToNotebook,
  onFetchLog,
  columnOrder,
  assetPrevalenceFilter,
  timeRange,
  melodEnabled,
  onSummarize,
  asyncJobId,
  asyncJobStatus,
  asyncJobProgress,
  asyncJobInfo,
  queuePosition,
  estimatedWait,
  onCancelAsyncJob,
  cachedAt,
  onRefreshCache,
  fieldsCollapsed,
  fieldsCount,
  onExpandFields,
  onSelectedEventChange,
  warnings,
  resultDeepScanned = false,
  deepScan,
}: SearchResultsProps) {
  // NAN-5328: free-text terms vs field-scoped terms, parsed once per query.
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  const highlightTerms = React.useMemo(() => extractHighlightTerms(executedQuery), [executedQuery]);
  // Determine effective display type - prefer backend hint, fall back to isAggregateQuery
  const effectiveDisplayType: DisplayType = displayType ?? (isAggregateQuery ? 'table' : 'events');

  // NAN-1602: two-phase modes render their own CachedNotice for the real data,
  // so the results-header "cached … ago" badge (which reflects the throwaway
  // marker query) is redundant — suppress it for those modes so cache status
  // shows in exactly one place.
  // NAN-1602: trace is excluded — TracePageView has no CachedNotice of its own,
  // so the results-header badge is trace's only staleness indicator (keep it).
  const SELF_CACHE_NOTICE_MODES = new Set<string>(['retro', 'cloud', 'asset', 'metric', 'service', 'services']);
  const markerDisplayType = (results[0]?.fields?._display_type as string | undefined) ?? '';
  const hasOwnCacheNotice =
    SELF_CACHE_NOTICE_MODES.has(effectiveDisplayType) || SELF_CACHE_NOTICE_MODES.has(markerDisplayType);

  // Stats queries get a dedicated view (sortable bar-in-cell table) that owns its
  // own chrome — so when this is true we skip the outer card header and padding.
  const isStatsView =
    effectiveDisplayType === 'table' && /\|\s*stats\s+/i.test(executedQuery ?? query ?? '');

  // Views that render their own header chrome (per the redesign mockups)
  // suppress the outer card header so we don't stack two headers.
  const embeddedHeaderView =
    isStatsView ||
    effectiveDisplayType === 'timechart' ||
    effectiveDisplayType === 'ranked_bar' ||
    effectiveDisplayType === 'transaction' ||
    // Command-page directives (NAN-1560) render their own curated chrome
    // (ServiceDetail / TraceWaterfall / MetricsExplorer / ServicesTab) and
    // carry only a synthetic marker row — suppress the outer Results header so
    // the marker isn't offered as a junk CSV export.
    effectiveDisplayType === 'services' ||
    effectiveDisplayType === 'service' ||
    effectiveDisplayType === 'trace' ||
    effectiveDisplayType === 'metric';

  // ── Detail view mode (inline default, panel secondary) ────────────────
  const isMobile = useIsMobile();
  const [detailViewModeRaw, setDetailViewModeRaw] = React.useState<DetailViewMode>(getDetailViewMode);
  // Force inline mode on mobile — side panel doesn't fit
  const detailViewMode = isMobile ? 'inline' : detailViewModeRaw;
  const setDetailViewMode = React.useCallback((next: DetailViewMode) => {
    setDetailViewModeRaw(next);
    try {
      localStorage.setItem(DETAIL_VIEW_MODE_KEY, next);
    } catch {
    // Ignore localStorage access failures in restricted environments.
  }
    // Clear inspector selection when switching modes
    setSelectedEvent(null);
  }, []);

  // ── Inspector panel state ──────────────────────────────────────────────
  const [selectedEvent, setSelectedEvent] = React.useState<SearchResult | null>(null);
  const [selectedEventIndex, setSelectedEventIndex] = React.useState<number>(0);

  React.useEffect(() => {
    onSelectedEventChange?.(selectedEvent);
  }, [selectedEvent, onSelectedEventChange]);
  // Shared full log data cache — populated by RawView hover-prefetch, consumed by inspector
  const [sharedFullLogData, setSharedFullLogData] = React.useState<Map<string, Record<string, unknown>>>(new Map());
  const [sharedLoadingLogs, setSharedLoadingLogs] = React.useState<Set<string>>(new Set());
  const sharedFullLogDataRef = React.useRef(sharedFullLogData);
  sharedFullLogDataRef.current = sharedFullLogData;
  const sharedLoadingLogsRef = React.useRef(sharedLoadingLogs);
  sharedLoadingLogsRef.current = sharedLoadingLogs;

  // Prefetch full log data — called by RawView on hover and by inspector on selection.
  // sourceType (NAN-1032) lets the backend use the (source_type, timestamp, ...) PK
  // for a tight range read on S3-backed historical partitions.
  const sharedPrefetchLog = React.useCallback((id: string, logId?: string, timestamp?: Date, sourceType?: string) => {
    if (!onFetchLog || !logId || !timestamp || sharedFullLogDataRef.current.has(id) || sharedLoadingLogsRef.current.has(id)) return;
    setSharedLoadingLogs(prev => new Set(prev).add(id));
    onFetchLog(logId, timestamp, sourceType)
      .then(fullData => {
        if (fullData) {
          setSharedFullLogData(prev => new Map(prev).set(id, fullData));
        }
      })
      .catch(error => {
        console.error('Failed to fetch full log:', error);
      })
      .finally(() => {
        setSharedLoadingLogs(prev => {
          const next = new Set(prev);
          next.delete(id);
          return next;
        });
      });
  }, [onFetchLog]);

  const handleSelectEvent = React.useCallback((event: SearchResult, index: number) => {
    setSelectedEvent(event);
    setSelectedEventIndex(index);
    // Trigger full data fetch for the selected event
    sharedPrefetchLog(event.id, event.fields?.id as string, event.timestamp, event.fields?.source_type as string | undefined);
  }, [sharedPrefetchLog]);

  const handleCloseInspector = React.useCallback(() => {
    setSelectedEvent(null);
  }, []);

  const handleInspectorNavigate = React.useCallback((direction: 'prev' | 'next') => {
    const newIndex = direction === 'prev'
      ? Math.max(0, selectedEventIndex - 1)
      : Math.min(results.length - 1, selectedEventIndex + 1);
    if (newIndex !== selectedEventIndex && results[newIndex]) {
      const event = results[newIndex];
      setSelectedEvent(event);
      setSelectedEventIndex(newIndex);
      sharedPrefetchLog(event.id, event.fields?.id as string, event.timestamp, event.fields?.source_type as string | undefined);
    }
  }, [selectedEventIndex, results, sharedPrefetchLog]);

  // Preserve the inspector across incremental result appends.
  // Only clear selection/cache when the selected event is no longer present,
  // which indicates a genuinely new result set rather than infinite-scroll growth.
  React.useEffect(() => {
    if (!selectedEvent) {
      setSharedFullLogData(new Map());
      setSharedLoadingLogs(new Set());
      return;
    }

    const nextIndex = results.findIndex(result => result.id === selectedEvent.id);
    if (nextIndex >= 0) {
      setSelectedEvent(results[nextIndex]);
      setSelectedEventIndex(nextIndex);
      return;
    }

    setSelectedEvent(null);
    setSharedFullLogData(new Map());
    setSharedLoadingLogs(new Set());
  }, [results, selectedEvent]);

  const [expandAllCells, setExpandAllCells] = React.useState(true);

  // Extract entities for bulk add (schema-aware: OCSF dotted columns included)
  const { resolveEntityType: resolveBulkEntityType } = useSchemaEntityMap({ fallback: FIELD_TO_ENTITY_TYPE });
  const extractedEntities = React.useMemo(() => {
    if (!notebookActive || !onAddAllEntitiesToNotebook) return [];
    return extractEntitiesFromResults(results, resolveBulkEntityType);
  }, [results, notebookActive, onAddAllEntitiesToNotebook, resolveBulkEntityType]);

  // Check if aggregate results have any long values (for showing expand toggle)
  const hasExpandableCells = React.useMemo(() => {
    if (effectiveDisplayType === 'events' || results.length === 0) return false;
    return results.some(result =>
      result.fields && Object.values(result.fields).some(value => {
        const displayValue = value === null || value === undefined ? '' :
          typeof value === 'object' ? JSON.stringify(value) : String(value);
        return displayValue.length > 20;
      })
    );
  }, [effectiveDisplayType, results]);

  const isInspectorOpen = selectedEvent !== null && effectiveDisplayType === 'events' && detailViewMode === 'panel';

  return (
    <div className={`flex w-full min-w-0 ${isInspectorOpen ? 'items-start' : ''}`}>
    <Card className={`search-workspace-section bg-card border border-border min-w-0 overflow-hidden flex flex-col ${
      isInspectorOpen ? 'flex-1 rounded-l-md rounded-r-none border-r-0' : 'w-full rounded-md'
    }`}>
      <CardContent className="p-0 w-full min-w-0 flex flex-col min-h-0">
        {!embeddedHeaderView && (
        <div className="py-2 px-3 border-b border-border flex flex-wrap items-center gap-2 text-[11px] font-medium text-muted-foreground">
          <span className="mr-1 text-foreground/85">Results</span>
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
          <div className="contents">
            {/* Cached results indicator (suppressed for modes with their own CachedNotice — NAN-1602) */}
            {cachedAt && onRefreshCache && !hasOwnCacheNotice && (
              <button
                type="button"
                onClick={onRefreshCache}
                className="inline-flex items-center gap-1.5 text-warning text-[11px] hover:underline cursor-pointer"
                title="These results were saved from an earlier run. Click to run the search again."
              >
                <span>Cached {formatCacheAge(cachedAt)} ago</span>
                <span className="underline">Refresh</span>
              </button>
            )}
            {/* AI Analysis button */}
            {melodEnabled && onSummarize && results.length > 0 && (
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={onSummarize}
                      className="h-7 px-2 gap-1.5 text-foreground/70 hover:text-foreground hover:bg-accent/50"
                    >
                      <PivtIcon className="w-3.5 h-3.5" />
                      <span className="text-xs hidden md:inline">Analyze</span>
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent side="bottom" className="bg-card border-border text-xs">
                    <p>Generate pivt analysis of these results</p>
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            )}
            {/* Inline (default) / Panel (secondary) toggle - hidden on mobile (forced to inline) */}
            {effectiveDisplayType === 'events' && !isMobile && (
              <div
                role="group"
                aria-label="Event detail view"
                className="inline-flex items-center rounded-md border border-border bg-foreground/[0.03] p-0.5 normal-case tracking-normal"
              >
                <button
                  type="button"
                  onClick={() => setDetailViewMode('inline')}
                  aria-pressed={detailViewMode === 'inline'}
                  title="Expand event fields inline"
                  className={cn(
                    'inline-flex items-center gap-1 h-[22px] px-2 rounded-sm text-[11px] font-medium transition-colors cursor-pointer',
                    detailViewMode === 'inline'
                      ? 'bg-primary/12 text-primary'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  <Rows3 className="w-3 h-3" />
                  <span>Inline</span>
                </button>
                <button
                  type="button"
                  onClick={() => setDetailViewMode('panel')}
                  aria-pressed={detailViewMode === 'panel'}
                  title="Open event fields in side panel"
                  className={cn(
                    'inline-flex items-center gap-1 h-[22px] px-2 rounded-sm text-[11px] font-medium transition-colors cursor-pointer',
                    detailViewMode === 'panel'
                      ? 'bg-primary/12 text-primary'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  <PanelRight className="w-3 h-3" />
                  <span>Panel</span>
                </button>
              </div>
            )}
            {/* Expand all toggle for tabular views with long values */}
            {effectiveDisplayType === 'table' && hasExpandableCells && (
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <div className="flex items-center gap-1.5 mr-1">
                      <ChevronDown className={`w-3.5 h-3.5 ${expandAllCells ? 'text-primary' : 'text-muted-foreground'}`} />
                      <Switch
                        checked={expandAllCells}
                        onCheckedChange={setExpandAllCells}
                        className="data-[state=checked]:bg-primary h-4 w-7"
                      />
                    </div>
                  </TooltipTrigger>
                  <TooltipContent side="bottom" className="bg-card border-border text-xs">
                    <p>{expandAllCells ? 'Collapse' : 'Expand'} long cell values</p>
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            )}
            <span className="flex-1" aria-hidden />
            {effectiveDisplayType === 'tree' || results[0]?.fields?._display_type === 'tree' ? (
              <span className="inline-flex items-center gap-1 text-success text-[11px] font-medium">
                <GitBranch className="w-3 h-3" strokeWidth={1.5} />
                Temporal analysis
              </span>
            ) : (
              <span data-testid="results-count" data-shown={results.length} data-total={totalCount ?? results.length} data-display-type={effectiveDisplayType} className="font-mono text-[11px] text-muted-foreground tabular-nums">
                {results.length}{totalCount > results.length ? ` of ${totalCount}` : ''} {effectiveDisplayType !== 'events' ? 'rows' : 'events'}
              </span>
            )}
            {results.length > 0 && (() => {
              const csvExportLabel =
                totalCount > results.length
                  ? `Export ${results.length.toLocaleString()} loaded rows to CSV`
                  : 'Export to CSV';
              return (
              <>
                <TooltipProvider>
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        data-testid="export-csv"
                        aria-label={csvExportLabel}
                        variant="ghost"
                        size="sm"
                        onClick={() => exportToCSV(results, isAggregateQuery, sharedFullLogData)}
                        className="h-7 w-7 p-0 text-muted-foreground hover:text-primary hover:bg-accent"
                      >
                        <Download className="w-4 h-4" />
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent side="bottom" className="bg-card border-border text-xs">
                      <p>{csvExportLabel}</p>
                    </TooltipContent>
                  </Tooltip>
                </TooltipProvider>
                {/* Add entities to notebook button - only visible when notebook is active */}
                {notebookActive && onAddAllEntitiesToNotebook && extractedEntities.length > 0 && (
                  <TooltipProvider>
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button
                          variant="ghost"
                          size="sm"
                          data-notebook-action
                          onClick={() => onAddAllEntitiesToNotebook(extractedEntities)}
                          className="h-7 w-7 p-0 text-warning hover:text-warning hover:bg-warning/10"
                        >
                          <BookOpen className="w-4 h-4" />
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent side="bottom" className="bg-card border-border text-xs">
                        <p>Add {extractedEntities.length} entities to notebook</p>
                      </TooltipContent>
                    </Tooltip>
                  </TooltipProvider>
                )}
              </>
              );
            })()}
          </div>
        </div>
        )}

        <div className={cn(
          'flex-1 min-w-0',
          embeddedHeaderView
            ? 'flex flex-col min-h-0 overflow-hidden'
            : 'p-3 space-y-0 overflow-x-auto md:overflow-x-hidden',
        )}>
          {((isSearching || asyncJobId) && results.length === 0) ? (
            // Loading state while searching (includes async job progress and queue status)
            <div className="text-center py-16 bg-muted/50 rounded-md border border-border">
              {asyncJobStatus === 'queued' ? (
                <>
                  <Clock className="w-12 h-12 text-warning/70 mx-auto mb-3" strokeWidth={1.5} />
                  <p className="text-foreground text-base font-medium">Search queued</p>
                  <p className="text-muted-foreground text-sm mt-2">
                    {queuePosition ? (
                      <>Position {queuePosition} in queue</>
                    ) : (
                      <>Waiting for available slot...</>
                    )}
                  </p>
                  {estimatedWait != null && estimatedWait > 0 && (
                    <p className="text-xs text-muted-foreground mt-1">
                      ~{estimatedWait}s estimated wait
                    </p>
                  )}
                </>
              ) : (
                <>
                  <LoadingIcon variant="tail" className="w-12 h-12 text-primary/50 mx-auto mb-3" />
                  <p className="text-foreground text-base font-medium">
                    {asyncJobInfo ? 'Running as a background search' : 'Processing query...'}
                  </p>
                  {asyncJobInfo && (
                    <p className="text-[11px] text-muted-foreground mt-1 max-w-md mx-auto leading-relaxed">
                      {asyncJobInfo.origin === 'escalated'
                        ? 'It took too long to wait for, so it moved to the background. '
                        : ''}
                      Reopen it from <Term id="search-job">Search jobs</Term>; results are kept for 24 hours.
                      <span className="mt-1 inline-flex items-center justify-center gap-2 font-mono text-[10.5px]">
                        <span>{asyncJobId}</span>
                        {asyncJobInfo.attempt > 1 && (
                          <span>attempt {asyncJobInfo.attempt}/{asyncJobInfo.max_attempts} (resumed after a service restart)</span>
                        )}
                      </span>
                    </p>
                  )}
                  <p className="text-muted-foreground text-sm mt-2">
                    {asyncJobProgress ? (
                      asyncJobProgress.rows_total > 0 ? (
                        <>{formatCompactNumber(asyncJobProgress.rows_scanned)} of {formatCompactNumber(asyncJobProgress.rows_total)} rows scanned</>
                      ) : (
                        <>Scanning rows...</>
                      )
                    ) : query?.includes('| tree') ? (
                      <>Building tree visualization...</>
                    ) : (
                      <>Starting search...</>
                    )}
                  </p>
                  {asyncJobProgress && (
                    <div className="mt-4 flex flex-col items-center gap-2">
                      <div className="w-64 h-2 bg-muted rounded-full overflow-hidden">
                        <div
                          className="h-full bg-primary transition-all duration-300"
                          style={{ width: `${asyncJobProgress.percent}%` }}
                        />
                      </div>
                      <p className="inline-flex items-center gap-3 text-xs text-muted-foreground tabular-nums">
                        <span>{asyncJobProgress.percent}% complete</span>
                        <span>{(asyncJobProgress.elapsed_ms / 1000).toFixed(1)}s elapsed</span>
                      </p>
                    </div>
                  )}
                  {/* NAN-1695: prevalence filter/enrich scans the full window via a
                      dictGet lookup (not skip-indexable) — can take a while at scale,
                      so reassure the user it hasn't hung. */}
                  {query && /\|\s*prevalence\b/i.test(query) && (
                    <p className="text-xs text-muted-foreground/80 mt-4 max-w-sm mx-auto leading-relaxed">
                      <Term id="prevalence">Prevalence</Term> checks every event in the time range, so this can take a while.
                    </p>
                  )}
                </>
              )}
              {asyncJobId && onCancelAsyncJob && (
                <button
                  onClick={onCancelAsyncJob}
                  className="mt-4 px-3 py-1.5 text-sm border border-border rounded-md hover:bg-muted transition-colors"
                >
                  Cancel
                </button>
              )}
            </div>
          ) : results.length === 0 ? (
            <EmptyState
              hasSearched={hasSearched}
              isAggregateQuery={isAggregateQuery}
              histogramHasData={histogramHasData}
              query={query}
              scopeRestricted={dataScopeRestricted}
            />
          ) : (
            <Suspense fallback={<div className="flex items-center justify-center py-12"><LoadingIcon variant="tail" className="w-5 h-5 text-muted-foreground" /></div>}>
            {effectiveDisplayType === 'tree' || results[0]?.fields?._display_type === 'tree' ? (
            // Tree visualization mode
            <TreeVisualization
              marker={results[0]?.fields ?? {}}
              nodes={(results[0]?.fields?._tree_nodes as TreeNode[]) || []}
              config={(results[0]?.fields?._tree_config as TreeConfig) || { parent_field: '', child_field: '', label_field: '' }}
              onFilter={(field, value) => {
                // Tree clicks: keep base search, add exact filter, drop pipe commands
                const queryField = vendorFieldQueryName(field, { knownSchemaFields, isOcsf });
                const fieldRef = nplSearchFieldRef(queryField);
                if (!fieldRef) {
                  toast.warning(unsearchableFieldMessage(field));
                  return;
                }
                const newFilter = nplExactEquals(fieldRef, value);
                // Extract base search (before pipes) from current query
                const baseSearch = query ? getBaseSearch(query) : '';
                const newQuery = appendBaseSearchFilter(baseSearch, newFilter);
                if (onSetQuery) {
                  onSetQuery(newQuery);
                } else {
                  onAddToQuery(queryField, value, false);
                }
              }}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
            />
          ) : effectiveDisplayType === 'timechart' ? (
            // Timechart: stacked area with cyan ramp, legend sidebar, span chip, pivot table
            <TimechartView
              results={results}
              query={executedQuery ?? query}
              onSetQuery={onSetQuery}
              onDrilldown={onDrilldown}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
            />
          ) : effectiveDisplayType === 'ranked_bar' ? (
            // Ranked bar chart for | top / | rare commands
            <RankedBarChart
              results={results}
              query={executedQuery ?? query}
              onDrilldown={onDrilldown}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
            />
          ) : effectiveDisplayType === 'transaction' ? (
            // Transaction cards for | transaction <fields> queries
            <TransactionCards
              results={results}
              query={executedQuery ?? query}
              onDrilldown={onDrilldown}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
            />
          ) : effectiveDisplayType === 'flow' ? (
            // Sequence and Funnel both produce the "flow" display type; route
            // by the distinguishing metadata field each one emits.
            results[0]?.fields && 'sequence_count' in results[0].fields ? (
              <SequenceView
                results={results}
                query={executedQuery ?? query}
                fieldsCollapsed={fieldsCollapsed}
                fieldsCount={fieldsCount}
                onExpandFields={onExpandFields}
              />
            ) : results[0]?.fields && 'funnel_level' in results[0].fields ? (
              <FunnelView
                results={results}
                query={executedQuery ?? query}
                fieldsCollapsed={fieldsCollapsed}
                fieldsCount={fieldsCount}
                onExpandFields={onExpandFields}
              />
            ) : (
              <FlowVisualization
                results={results}
                onDrilldown={onDrilldown}
              />
            )
          ) : effectiveDisplayType === 'asset' || results[0]?.fields?._display_type === 'asset' ? (
            // Asset view for asset command
            <AssetView
              results={results}
              onDrilldown={onDrilldown}
              onAddToQuery={onAddToQuery}
              prevalenceFilter={assetPrevalenceFilter}
              timeRange={timeRange}
              onFetchLog={onFetchLog}
              warnings={warnings}
              deepScan={deepScan}
              deepScanned={resultDeepScanned}
            />
          ) : effectiveDisplayType === 'cloud' || results[0]?.fields?._display_type === 'cloud' ? (
            // Cloud: overview (NAN-394) when no principal is scoped, otherwise
            // the principal dossier (NAN-395). The backend emits
            // `_cloud_principal` (and `_cloud_account`) onto the marker result
            // from `| cloud principal=X` so the dispatch is data-driven.
            typeof results[0]?.fields?._cloud_principal === 'string' &&
            (results[0].fields._cloud_principal as string).trim().length > 0 ? (
              <CloudPrincipalDossier
                principal={results[0].fields._cloud_principal as string}
                account={(results[0].fields._cloud_account as string | null) ?? null}
                provider={(results[0].fields._cloud_provider as string | null) ?? null}
                timeRange={timeRange}
                query={executedQuery ?? query}
                fieldsCount={fieldsCollapsed ? fieldsCount : undefined}
                onExpandFields={onExpandFields}
                onAddToQuery={onAddToQuery}
                onSetQuery={onSetQuery}
                initialDossier={(results[0]?.fields?._cloud_dossier as CloudDossierResponse | undefined) ?? null}
                warnings={warnings}
                deepScan={deepScan}
                deepScanned={resultDeepScanned}
              />
            ) : (
              <CloudOverviewView
                account={(results[0]?.fields?._cloud_account as string | null) ?? null}
                provider={(results[0]?.fields?._cloud_provider as string | null) ?? null}
                timeRange={timeRange}
                query={executedQuery ?? query}
                fieldsCount={fieldsCollapsed ? fieldsCount : undefined}
                onExpandFields={onExpandFields}
                onAddToQuery={onAddToQuery}
                onSetQuery={onSetQuery}
                initialOverview={(results[0]?.fields?._cloud_overview as CloudOverviewResponse | undefined) ?? null}
                warnings={warnings}
                deepScan={deepScan}
                deepScanned={resultDeepScanned}
              />
            )
          ) : effectiveDisplayType === 'lateral' || results[0]?.fields?._display_type === 'lateral' ? (
            <LateralView
              results={results}
              query={executedQuery ?? query}
              onSetQuery={onSetQuery}
              onAddToQuery={onAddToQuery}
              fieldsCount={fieldsCollapsed ? fieldsCount : undefined}
              onExpandFields={onExpandFields}
              warnings={warnings}
              deepScan={deepScan}
              deepScanned={resultDeepScanned}
            />
          ) : effectiveDisplayType === 'retro' || results[0]?.fields?._display_type === 'retro' ? (
            // IOC retro-hunt for `ioc=… | retro` (NAN-1580). The marker row carries
            // `_retro_submode` / `_retro_axis` / `_retro_indicator` / `_retro_feed`;
            // RetroView fetches the actual summary / campaign / pivot payload from
            // POST /api/search/retro and rewrites the query for view switches.
            <RetroView
              results={results}
              query={executedQuery ?? query}
              timeRange={timeRange}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
              onSetQuery={onSetQuery}
              onSetQueryWithTime={onSetQueryWithTime}
              onAddToQuery={onAddToQuery}
              deepScan={deepScan}
              deepScanned={resultDeepScanned}
            />
          ) : effectiveDisplayType === 'baseline' || results[0]?.fields?._display_type === 'baseline' ? (
            // Entity baseline for `… | baseline` (NAN-1868/1873). Unlike the marker
            // views above, build_baseline_view returns the new-to-entity rows
            // inline, so BaselineView renders `results` directly (grouped by
            // dimension, coverage-flagged, with a clean empty state).
            <BaselineView
              results={results}
              query={executedQuery ?? query}
              onAddToQuery={onAddToQuery}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
              warnings={warnings}
              deepScan={deepScan}
              deepScanned={resultDeepScanned}
            />
          ) : effectiveDisplayType === 'services' || results[0]?.fields?._display_type === 'services' ? (
            // Observability services overview for `| services`. Marker row carries
            // only `_display_type`; reuse the console's ServicesTab grid/list.
            <ServicesPageView timeRange={timeRange} />
          ) : effectiveDisplayType === 'service' || results[0]?.fields?._display_type === 'service' ? (
            // Service RED drill-in for `| service <name>`. Marker row carries
            // `_service`; reuse the Observability console's ServiceDetail. The
            // `key` remounts on a new entity so a second `| service x` (or the
            // reused stateful child) can't render the previous entity's data.
            <ServicePageView
              key={`svc:${String(results[0]?.fields?._service ?? '')}`}
              service={String(results[0]?.fields?._service ?? '')}
              timeRange={timeRange}
            />
          ) : effectiveDisplayType === 'trace' || results[0]?.fields?._display_type === 'trace' ? (
            // Distributed-trace waterfall for `| trace <id>`. Marker row carries
            // `_trace_id`; reuse the console's TraceWaterfall (TracePageView wraps
            // the fetch since the page-level TracePage is router-param-coupled).
            <TracePageView
              key={`trace:${String(results[0]?.fields?._trace_id ?? '')}`}
              traceId={String(results[0]?.fields?._trace_id ?? '')}
            />
          ) : effectiveDisplayType === 'metric' || results[0]?.fields?._display_type === 'metric' ? (
            // Metrics explorer for `| metric <name> [service=<svc>]`. Marker row
            // carries `_metric` (may be empty ⇒ unscoped explorer) and
            // `_metric_service` (the promoted service_name scope, NAN-1564).
            // `key` includes both so `| metric a` → `| metric b` AND changing the
            // service scope force a remount that re-seeds MetricsExplorer's
            // `initialMetric` / `initialService` (they're useState inits).
            <MetricPageView
              key={`metric:${String(results[0]?.fields?._metric ?? '')}:${String(results[0]?.fields?._metric_service ?? '')}`}
              metric={String(results[0]?.fields?._metric ?? '')}
              service={String(results[0]?.fields?._metric_service ?? '')}
              timeRange={timeRange}
            />
          ) : isStatsView ? (
            <StatsView
              results={results}
              query={executedQuery ?? query}
              columnOrder={columnOrder}
              totalCount={totalCount}
              onLoadAll={onLoadAllRows}
              fieldsCollapsed={fieldsCollapsed}
              fieldsCount={fieldsCount}
              onExpandFields={onExpandFields}
              onDownload={results.length > 0 ? () => exportToCSV(results, isAggregateQuery, sharedFullLogData) : undefined}
              onAddToQuery={onAddToQuery}
              onSetQuery={onSetQuery}
              notebookActive={notebookActive}
              onAddToNotebook={onAddToNotebook}
            />
          ) : effectiveDisplayType === 'table' ? (
            // Paginated table for non-stats aggregations (| table, | top, etc.)
            <PaginatedTable
              results={results}
              totalCount={totalCount}
              currentPage={currentPage ?? 0}
              pageSize={pageSize ?? 50}
              resultsOffset={resultsOffset ?? 0}
              onPageChange={onPageChange}
              onPageSizeChange={onPageSizeChange}
              onDrilldown={onDrilldown}
              expandAll={expandAllCells}
              notebookActive={notebookActive}
              onAddToNotebook={onAddToNotebook}
              columnOrder={columnOrder}
            />
          ) : (
            // Events view - raw log display with infinite scroll
            <RawEventsView
              results={results}
              onAddToQuery={onAddToQuery}
              onSetQuery={onSetQuery}
              query={query}
              highlightTerms={highlightTerms}
              notebookActive={notebookActive}
              onAddToNotebook={onAddToNotebook}
              totalCount={totalCount}
              isSearching={isSearching}
              onLoadMore={onLoadMore}
              selectedEventId={selectedEvent?.id}
              onSelectEvent={handleSelectEvent}
              fullLogData={sharedFullLogData}
              loadingLogs={sharedLoadingLogs}
              onPrefetchLog={sharedPrefetchLog}
              detailViewMode={detailViewMode}
            />
          )}
            </Suspense>
          )}
        </div>

      </CardContent>
    </Card>
    {/* Event Inspector Panel - slides in from right when an event is selected */}
    {isInspectorOpen && selectedEvent && (
      <EventInspectorPanel
        event={selectedEvent}
        fullLogData={sharedFullLogData.get(selectedEvent.id)}
        isLoadingFullData={sharedLoadingLogs.has(selectedEvent.id)}
        onClose={handleCloseInspector}
        onNavigate={handleInspectorNavigate}
        onAddToQuery={onAddToQuery}
        onSetQuery={onSetQuery}
        query={query}
        highlightTerms={highlightTerms}
        notebookActive={notebookActive}
        onAddToNotebook={onAddToNotebook}
        eventIndex={selectedEventIndex}
        totalCount={totalCount}
        FieldValueMenu={FieldValueMenu}
      />
    )}
    </div>
  );
}

interface EmptyStateProps {
  hasSearched: boolean;
  isAggregateQuery?: boolean;
  histogramHasData?: boolean;
  query?: string;
  scopeRestricted?: boolean;
}

// NAN-5328: a role whose data scope hides sources (per-source RBAC, or the
// audit source without audit:view) gets an empty result for events it cannot
// see. `scopeRestricted` makes the empty state say so instead of only
// suggesting a wider time range.
export function EmptyState({ hasSearched, isAggregateQuery, histogramHasData, query, scopeRestricted }: EmptyStateProps) {
  // Detect if query has a threshold (where clause with comparison)
  const hasThreshold = query?.toLowerCase().includes('| where') &&
    (query.includes('>') || query.includes('<') || query.includes('>=') || query.includes('<='));

  // Detect if query uses prevalence filtering
  const hasPrevalence = query?.toLowerCase().includes('| prevalence');

  return (
    <div className="text-center py-16 bg-muted/50 rounded-md border border-border">
      {hasSearched ? (
        (isAggregateQuery || hasPrevalence) && histogramHasData ? (
          // Aggregation/prevalence query with data but no results above threshold
          <>
            <SearchIcon className="w-12 h-12 text-warning/50 mx-auto mb-3" strokeWidth={1.5} />
            <p className="text-foreground text-base font-medium">No results matched your criteria</p>
            <p className="text-muted-foreground text-sm mt-2 max-w-md mx-auto">
              {hasPrevalence && hasThreshold ? (
                <>The base query found events (see histogram), but after prevalence enrichment, none matched your filter. Try adjusting the threshold or checking the prevalence field values.</>
              ) : hasPrevalence ? (
                <>The base query found events (see histogram), but prevalence enrichment filtered all results. This can happen when no matching prevalence data exists for the time window.</>
              ) : hasThreshold ? (
                <>The base query found events (see histogram), but none exceeded your threshold. Try lowering the threshold or checking if the aggregated field has values.</>
              ) : (
                <>The aggregation returned no rows. This can happen if the field you're aggregating on is empty or null for all events.</>
              )}
            </p>
            <div className="mt-4 text-xs text-muted-foreground">
              {hasThreshold ? (
                <>Tip: Remove the <code className="bg-muted/30 px-1.5 py-0.5 rounded">| where</code> clause to see all results</>
              ) : hasPrevalence ? (
                <>Tip: Try <code className="bg-muted/30 px-1.5 py-0.5 rounded">enrich=true</code> without a where clause to see all prevalence data</>
              ) : null}
            </div>
          </>
        ) : (
          // Regular empty results
          <>
            <SearchIcon className="w-12 h-12 text-muted-foreground mx-auto mb-3" />
            <p className="text-foreground text-base font-medium">No results found</p>
            <p className="text-muted-foreground text-sm mt-2">Try adjusting your query or expanding the time range</p>
            {scopeRestricted && (
              <p className="text-muted-foreground text-xs mt-1" data-testid="empty-scope-note">
                Your data scope hides some sources; matching events may be hidden.
              </p>
            )}
          </>
        )
      ) : (
        <>
          <SearchIcon className="w-12 h-12 text-gray-700 mx-auto mb-3" />
          <p className="text-muted-foreground text-sm">Run a search to see results</p>
        </>
      )}
    </div>
  );
}
