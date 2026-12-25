// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useRef, useCallback, useEffect, useState, lazy, Suspense } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { api } from '@/lib/api';
import { useScrollContainer } from '@/contexts/ScrollContainerContext';
import { useIsMobile } from '@/hooks/use-mobile';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import {
  useIsOcsfOptional,
  useKnownSchemaFieldsOptional,
  useSchemaFieldMap,
} from '@/hooks/useSchemaFieldMap';
import { keyChipSpecs, readKeyChip } from './key-chips';
import { SEMANTIC_FIELDS, isSchemaField, semanticFieldsFor, type SemanticField } from '@/lib/schema-fields';
import { Card, CardContent } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import {
  ChevronDown,
  ChevronRight,
  Search as SearchIcon,
  Plus,
  Minus,
  Copy,
  Check,
  Download,
  BookOpen,
  GitBranch,
  Network,
  ChartColumn,
  PanelRight,
  Rows3,
  ExternalLink,
  Group as GroupIcon,
  ScanSearch,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { enrichTypeFor, openEnrich } from '@/enterprise/components/threat-intel/enrich-event';
import { useEnrichEnabled } from '@/enterprise/components/threat-intel/use-threat-intel';
import { useCapabilitiesOptional } from '@/hooks/use-capabilities';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import { EventInspectorPanel } from './EventInspectorPanel';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { Clock } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { formatUTCShort, formatCompactNumber } from '@/lib/date-utils';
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
import {
  flattenEventFields,
  buildFieldCategories,
  extractDistinctPrimitiveArrayValues,
} from './event-flatten';
import { extractRowEventTimestamp } from '@/lib/time-range';
import { FieldName } from '@/components/ui/field-label';
import { formatVendorField, vendorFieldQueryName } from '@/lib/vendor-fields';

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

import { extractHighlightTerms, highlightEventRowLine, renderThemeEventRowLine, highlightText, keywordsForField, EMPTY_HIGHLIGHT_TERMS, type HighlightTerms } from './keyword-highlight';
import { buildEventRowLine } from './event-row-line';

interface SearchResult {
  id: string;
  timestamp: Date;
  hasEventTimestamp?: boolean;
  source: string;
  fields: Record<string, unknown>;
}

import type { DisplayType } from '@/lib/api/types';
import { canNplExactExclude, nplExactEquals, nplRegexBody } from '@/lib/npl-quote';
// NAN-2209: the single regex-aware base-search extractor. SearchResults
// previously carried a quote-only copy that split inside `field=/re|gex/`.
import { appendBaseSearchFilter, getBaseSearch, buildGroupByQuery, nplFilterFieldRef } from '@/lib/npl-pipeline';
import { csvCell } from '@/lib/csv-safe';
import { csvExportFilename, downloadCsv } from '@/lib/csv-download';
import { grantSearchAutoRun } from '@/lib/search-auto-run';
import { assetPivotField } from '@/lib/asset-pivot';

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

// Field to entity type mapping for notebook. Schema-aware resolution (OCSF
// dotted columns) is layered on top via useSchemaEntityMap; this const is the
// UDM fallback that keeps UDM output byte-identical (NAN-1241).
const FIELD_TO_ENTITY_TYPE: Record<string, string> = {
  src_ip: 'ip', dest_ip: 'ip', dst_ip: 'ip', source_ip: 'ip', client_ip: 'ip', server_ip: 'ip', dvc_ip: 'ip',
  dest_host: 'domain', dst_host: 'domain', url_domain: 'domain', domain: 'domain',
  src_host: 'host', hostname: 'host', dvc: 'host',
  user: 'user', user_name: 'user', username: 'user', src_user: 'user', dest_user: 'user',
  file_hash: 'hash', process_hash: 'hash', hash: 'hash', md5: 'hash', sha1: 'hash', sha256: 'hash',
  url: 'url', http_referrer: 'url',
};

/** Every column (both profiles) of the given concepts, lowercased. */
function conceptColumns(keys: SemanticField[]): string[] {
  const out: string[] = [];
  for (const k of keys) {
    for (const col of [...SEMANTIC_FIELDS[k].udm, ...SEMANTIC_FIELDS[k].ocsf]) {
      const c = col.toLowerCase();
      if (!out.includes(c)) out.push(c);
    }
  }
  return out;
}

// Query fields that scope a tree to one machine / one session. Time and source
// scoping is kept as well. `hostname` / `dvc` are legacy UDM host aliases.
const HOST_SCOPE_FIELDS = [
  ...conceptColumns(['host', 'srcHost', 'logSource']),
  'hostname', 'dvc', 'sourcetype', 'earliest', 'latest',
];
const SESSION_SCOPE_FIELDS = [
  ...conceptColumns(['user', 'srcUser', 'srcIp', 'srcHost', 'host', 'logSource']),
  'sourcetype', 'earliest', 'latest',
];

/** Field names used as `field<op>value` filters in a query's base search. */
function queryFilterFields(q: string): string[] {
  const out: string[] = [];
  const re = /(?:^|[\s(])([\w.]+)\s*!?=/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(q.toLowerCase())) !== null) out.push(m[1]);
  return out;
}

// ============================================================================
// Field Value Menu - Click-to-open dropdown with contextual actions
// ============================================================================

type FieldType = 'ip' | 'hostname' | 'user' | 'hash' | 'domain' | 'process' | 'url' | 'generic';

// NAN-4903: concepts → field type, resolved through the profile-aware map so
// OCSF dotted columns (`dst_endpoint.hostname`, `actor.user.name`, …) classify
// like their UDM counterparts instead of falling through the name heuristics.
const CONCEPT_FIELD_TYPE: Partial<Record<SemanticField, FieldType>> = {
  srcIp: 'ip', destIp: 'ip', deviceIp: 'ip',
  host: 'hostname', srcHost: 'hostname', destHost: 'hostname',
  user: 'user', srcUser: 'user', destUser: 'user',
  fileHash: 'hash', processHash: 'hash',
  domain: 'domain',
  processName: 'process', processPath: 'process',
  parentProcessName: 'process', parentProcessPath: 'process',
  url: 'url',
  // A command line is not a tree root; identifiers carry no entity actions
  // (mirrors the UDM `command_line` / `_id` / `_guid` behavior).
  commandLine: 'generic', parentCommandLine: 'generic', processId: 'generic', processGuid: 'generic', parentProcessId: 'generic',
  parentProcessGuid: 'generic', userId: 'generic', sessionId: 'generic',
};

// Detect field type based on field name
function getFieldType(fieldName: string): FieldType {
  const lower = fieldName.toLowerCase();

  for (const concept of semanticFieldsFor(lower)) {
    const t = CONCEPT_FIELD_TYPE[concept];
    if (t) return t;
  }

  // IDs are generic - no special actions (process_id, parent_process_id, session_id, etc.)
  if (lower.endsWith('_id') || lower === 'id' || lower.endsWith('_guid')) return 'generic';

  // IP addresses
  if (lower.includes('_ip') || lower === 'ip' || lower.endsWith('ip')) return 'ip';

  // Hostnames
  if (lower.includes('_host') || lower === 'hostname' || lower === 'dvc' || lower === 'computer_name' || lower === 'device_name') return 'hostname';

  // Users
  if (lower.includes('user') || lower === 'account' || lower === 'principal') return 'user';

  // Hashes
  if (lower.includes('hash') || lower === 'md5' || lower === 'sha1' || lower === 'sha256' || lower === 'sha512') return 'hash';

  // Domains
  if (lower === 'domain' || lower.includes('_domain') || lower === 'fqdn') return 'domain';

  // Processes (process_name, process_path, command_line, etc. - but not process_id)
  if (lower.includes('process') || lower === 'image' || lower === 'parent_image') return 'process';

  // URLs
  if (lower === 'url' || lower.includes('_url') || lower === 'http_referrer' || lower === 'uri') return 'url';

  return 'generic';
}

// Field value menu component
interface FieldValueMenuProps {
  fieldName: string;
  value: unknown;
  displayValue: string;
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  highlightKeywords?: string[];
  className?: string;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  /**
   * Timestamp of the event row this value came from. The "Open asset view"
   * drilldown centers its (≤6h) window on this so it shows activity AROUND the
   * clicked event — anchoring to "now" would render an empty asset view when
   * drilling from older events. Absent for aggregated stats cells, which fall
   * back to a recent now-anchored window. NAN-1451.
   */
  eventTimestamp?: Date;
  /** Active schema's known promoted column set (prevents stripping colliding vendor keys). */
  knownSchemaFields?: ReadonlySet<string>;
  /** Override whether the active schema is OCSF (defaults to React Query cache via `useIsOcsfOptional`). */
  isOcsf?: boolean;
}

// NAN-1450: entity types the search-native asset view (`| asset`) handles —
// ip / host / user. We gate the "Open asset view" action on these (the broader
// FIELD_TO_ENTITY_TYPE also covers domain/hash/url for the notebook surface,
// which `| asset` doesn't model). The legacy dedicated EntityPage was retired in
// favor of redirecting into `<field>="<value>" | asset` on the Search page.
const ASSET_VIEW_ENTITY_TYPES = new Set(['ip', 'host', 'user']);

// "Open asset view" field choice lives in `assetPivotField` (lib/asset-pivot):
// UDM maps onto the canonical identifier (NAN-1452); OCSF keeps the clicked
// path, which `| asset field=` resolves (NAN-5277), and drops fields it cannot
// seed from such as `device.uid` (NAN-5312).

// Fallback window for the asset-view drilldown when there's no event timestamp
// to anchor to (aggregated stats cells). Largest relative preset (see
// DateTimeRangePicker) under the `| asset` 6h cap (MAX_ASSET_VIEW_HOURS in
// nanosiem-core asset.rs); the next preset up (12h) would trip it. NAN-1450.
const ASSET_VIEW_TIME_PRESET = 'Last 4 hours';

// Half-width of the asset-view window centered on a clicked event's timestamp:
// ±3h = a 6h span, exactly the `| asset` cap (the backend rejects only > 6h).
// Centering keeps the asset view populated around the event the analyst clicked
// instead of an empty now-anchored window. NAN-1451.
const ASSET_VIEW_EVENT_HALF_WINDOW_MS = 3 * 60 * 60 * 1000;

// NAN-3220: a click that ends a text selection must not act like a click.
// Analysts drag, double-click or triple-click raw event text to copy values,
// and the browser fires `click` at the end of each of those gestures.
const DRAG_THRESHOLD_PX = 4;
let lastPointerDown: { x: number; y: number } | null = null;

function recordPointerDown(e: React.MouseEvent) {
  lastPointerDown = { x: e.clientX, y: e.clientY };
}

/** True when this click finished a selection gesture rather than a plain click. */
function isTextSelectionGesture(e: React.MouseEvent): boolean {
  // Keyboard activation (Enter/Space on a button) reports detail 0.
  if (e.detail === 0) return false;
  // The second and third clicks of a double/triple click select a word/line.
  if (e.detail > 1) return true;
  if (lastPointerDown) {
    const dx = Math.abs(e.clientX - lastPointerDown.x);
    const dy = Math.abs(e.clientY - lastPointerDown.y);
    if (dx > DRAG_THRESHOLD_PX || dy > DRAG_THRESHOLD_PX) return true;
  }
  const selection = typeof window !== 'undefined' ? window.getSelection() : null;
  return !!selection && !selection.isCollapsed && selection.toString().length > 0;
}

// NAN-955: exported so StatsView (sibling component) can reuse the same
// popover on aggregated GROUP BY cells. Same affordances (Add to filter /
// Exclude / Copy value / Open entity page) regardless of whether the
// value comes from a raw event or a stats row.
export function FieldValueMenu({
  fieldName,
  value,
  displayValue,
  onAddToQuery,
  onSetQuery,
  query,
  highlightKeywords = [],
  className = '',
  notebookActive,
  onAddToNotebook,
  eventTimestamp,
  knownSchemaFields: knownSchemaFieldsProp,
  isOcsf: isOcsfProp,
}: FieldValueMenuProps) {
  const navigate = useNavigate();
  const { resolveEntityType } = useSchemaEntityMap({ fallback: FIELD_TO_ENTITY_TYPE });
  const schemaMap = useSchemaFieldMap();
  const isOcsf = useIsOcsfOptional(isOcsfProp);
  const knownSchemaFields = useKnownSchemaFieldsOptional(knownSchemaFieldsProp);
  const vendorInfo = formatVendorField(fieldName, { isOcsf, knownSchemaFields });
  const queryFieldName = vendorInfo.queryName;
  // NAN-1466 / RC3 P0-2: Array(String) columns (url.categories, tags, *_tags)
  // must filter on an ELEMENT — never JSON.stringify of the whole array.
  // Collect EVERY distinct primitive element so multi-element arrays expose
  // filter/exclude actions for every value (not only index 0). Unflattened
  // plain objects / object arrays must never emit broken JSON.stringify
  // exact-equals predicates.
  const extractedArrayValues = extractDistinctPrimitiveArrayValues(value);
  const scalarArray = extractedArrayValues !== null;
  const distinctArrayValues = extractedArrayValues ?? [];
  const isMultiElementScalarArray = scalarArray && distinctArrayValues.length > 1;
  const isComplexObject = value !== null && typeof value === 'object' && !scalarArray;
  const canFilterScalar = !isComplexObject && (!scalarArray || distinctArrayValues.length > 0);
  const stringValue = scalarArray
    ? (distinctArrayValues[0] ?? '')
    : isComplexObject
      ? JSON.stringify(value)
      : String(value ?? '');
  const canExcludeScalar = canFilterScalar && canNplExactExclude(stringValue);
  const copyableValue = isMultiElementScalarArray ? distinctArrayValues.join(', ') : stringValue;
  const triggerAddToQuery = (val: string, exclude: boolean) => {
    if (eventTimestamp !== undefined) {
      onAddToQuery(queryFieldName, val, exclude, eventTimestamp);
    } else {
      onAddToQuery(queryFieldName, val, exclude);
    }
  };
  const fieldType = getFieldType(queryFieldName);
  // On-demand threat-intel enrichment for external IPs, hashes, domains and
  // URLs: the enterprise Enrich flyout, gated on the `threatIntel` capability
  // so an open build never renders an inert Enrich item (NAN-2356 rule).
  const threatIntelCapability = !!useCapabilitiesOptional()?.capabilities.threatIntel;
  const enrichAllowed = useEnrichEnabled();
  const threatIntel = threatIntelCapability && enrichAllowed;
  const enrichType =
    threatIntel && canFilterScalar && !isMultiElementScalarArray
      ? enrichTypeFor(fieldType === 'generic' ? null : fieldType, stringValue)
      : null;
  const entityType = resolveEntityType(fieldName);
  const assetField =
    entityType && ASSET_VIEW_ENTITY_TYPES.has(entityType)
      ? assetPivotField(fieldName, entityType, schemaMap.profile)
      : null;
  const canOpenAssetView =
    !!assetField &&
    typeof value === 'string' &&
    value.trim().length > 0;

  // Build prevalence query: base search + exact field filter + prevalence command
  const buildPrevalenceQuery = (field: string, val: string) => {
    const baseSearch = query ? getBaseSearch(query) : '';
    const filter = nplExactEquals(nplFilterFieldRef(field), val);
    const searchClause =
      baseSearch && baseSearch !== '*' ? appendBaseSearchFilter(baseSearch, filter) : filter;
    return `${searchClause} | prevalence enrich=true window=24h`;
  };

  // Check if query has host-level scoping (for process trees). Either profile's
  // spelling counts (NAN-4903: OCSF queries scope on `device.hostname=` etc.).
  const hasHostScope = (q: string | undefined): boolean =>
    !!q && queryFilterFields(q).some((f) => HOST_SCOPE_FIELDS.includes(f));

  // Check if query has session-level scoping (for web trees)
  const hasSessionScope = (q: string | undefined): boolean =>
    !!q && queryFilterFields(q).some((f) => SESSION_SCOPE_FIELDS.includes(f));

  // Extract only scope-relevant filters for tree queries
  // This prevents filtering out parent/child events needed for tree context
  const extractScopeFilters = (q: string | undefined, treeType: 'process' | 'web'): string => {
    if (!q) return '*';
    const base = getBaseSearch(q);
    if (!base || base === '*') return '*';

    // Fields to keep for each tree type, in either profile's spelling
    // (NAN-4903 profile-aware field map; was UDM names + an entity_type scan).
    const keepFields = treeType === 'process' ? HOST_SCOPE_FIELDS : SESSION_SCOPE_FIELDS;

    // Extract field=value patterns from query
    // Match: field="value", field='value', field=value, field=/regex/
    const filterRegex = /([\w.]+)\s*([!=<>]+)\s*(?:"[^"]*"|'[^']*'|\/[^/]*\/|\S+)/g;
    const filters: string[] = [];
    let match;

    while ((match = filterRegex.exec(base)) !== null) {
      const fieldName = match[0];
      const field = match[1].toLowerCase();
      if (keepFields.some(k => field === k || field.startsWith(k))) {
        filters.push(fieldName);
      }
    }

    return filters.length > 0 ? filters.join(' ') : '*';
  };

  // Contextual actions based on field type
  const getContextualActions = () => {
    const actions: Array<{
      label: string;
      icon: React.ReactNode;
      onClick: () => void;
    }> = [];

    switch (fieldType) {
      case 'ip':
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            if (onSetQuery) {
              onSetQuery(buildPrevalenceQuery(queryFieldName, stringValue));
            }
          },
        });
        break;

      case 'hostname':
        // Destination hosts / URL domains are remote servers - show web tree
        if (isSchemaField(fieldName, 'destHost') || isSchemaField(fieldName, 'domain')) {
          if (hasSessionScope(query)) {
            actions.push({
              label: 'Open as web tree',
              icon: <Network className="w-4 h-4" />,
              onClick: () => {
                if (onSetQuery) {
                  const scopeFilters = extractScopeFilters(query, 'web');
                  onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
                }
              },
            });
          }
          actions.push({
            label: 'Check prevalence',
            icon: <ChartColumn className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                onSetQuery(buildPrevalenceQuery(queryFieldName, stringValue));
              }
            },
          });
        } else {
          // src_host or other hostnames - local machine, show process tree
          if (hasHostScope(query)) {
            actions.push({
              label: 'Open as process tree',
              icon: <GitBranch className="w-4 h-4" />,
              onClick: () => {
                if (onSetQuery) {
                  const scopeFilters = extractScopeFilters(query, 'process');
                  onSetQuery(`${scopeFilters} | tree process`);
                }
              },
            });
          }
        }
        break;

      case 'user':
        actions.push({
          label: 'Find all events',
          icon: <SearchIcon className="w-4 h-4" />,
          // NAN-4903: refused with an error toast until the profile is known.
          onClick: schemaMap.guard(() => {
            if (onSetQuery) {
              onSetQuery(schemaMap.filter('user', stringValue));
            }
          }),
        });
        break;

      case 'hash':
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            if (onSetQuery) {
              onSetQuery(buildPrevalenceQuery(queryFieldName, stringValue));
            }
          },
        });
        break;

      case 'domain':
        if (hasSessionScope(query)) {
          actions.push({
            label: 'Open as web tree',
            icon: <Network className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'web');
                onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            if (onSetQuery) {
              onSetQuery(buildPrevalenceQuery(queryFieldName, stringValue));
            }
          },
        });
        break;

      case 'process':
        if (hasHostScope(query)) {
          actions.push({
            label: 'Open as process tree',
            icon: <GitBranch className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'process');
                onSetQuery(`${scopeFilters} | tree process root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        actions.push({
          label: 'Check prevalence',
          icon: <ChartColumn className="w-4 h-4" />,
          onClick: () => {
            if (onSetQuery) {
              onSetQuery(buildPrevalenceQuery(queryFieldName, stringValue));
            }
          },
        });
        break;

      case 'url':
        if (hasSessionScope(query)) {
          actions.push({
            label: 'Open as web tree',
            icon: <Network className="w-4 h-4" />,
            onClick: () => {
              if (onSetQuery) {
                const scopeFilters = extractScopeFilters(query, 'web');
                onSetQuery(`${scopeFilters} | tree web root=/${nplRegexBody(stringValue)}/`);
              }
            },
          });
        }
        break;
    }

    return actions;
  };

  const contextualActions = canFilterScalar && !isMultiElementScalarArray ? getContextualActions() : [];
  const showContextualActions = contextualActions.length > 0 && onSetQuery;
  const [menuOpen, setMenuOpen] = React.useState(false);
  const valueRef = useRef<HTMLSpanElement>(null);

  return (
    <DropdownMenu open={menuOpen} onOpenChange={setMenuOpen}>
      {/* NAN-3220: Radix opens a trigger on pointerdown and cancels it, which
          blocks text selection. The trigger is a zero-width anchor that only
          positions the menu; the visible value opens it on a plain click, so a
          drag or double-click selects the text instead. */}
      <DropdownMenuTrigger asChild>
        <span aria-hidden="true" tabIndex={-1} className="inline-block w-0 overflow-hidden align-baseline" />
      </DropdownMenuTrigger>
      <span
        ref={valueRef}
        role="button"
        data-testid="field-value"
        data-field={fieldName}
        tabIndex={0}
        aria-haspopup="menu"
        aria-expanded={menuOpen}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            e.stopPropagation();
            setMenuOpen(true);
          }
        }}
        data-stop-row-toggle
        className={`cursor-pointer hover:underline ${className}`}
        onMouseDown={recordPointerDown}
        onClick={(e) => {
          if (isTextSelectionGesture(e)) return;
          setMenuOpen(true);
        }}
        onContextMenu={(e) => {
          e.preventDefault();
          setMenuOpen(true);
        }}
      >
        {highlightKeywords.length > 0 ? highlightText(displayValue, highlightKeywords) : displayValue}
      </span>
      <DropdownMenuContent align="start" className="min-w-[200px] p-1" onCloseAutoFocus={(e) => {
        e.preventDefault();
        valueRef.current?.focus();
      }}>
        <DropdownMenuLabel className="px-2 py-1 text-[11px] tracking-normal normal-case text-muted-foreground font-normal break-all">
          {vendorInfo.displayName}
          {isMultiElementScalarArray ? (
            <span className="text-primary font-medium"> ({distinctArrayValues.length} values)</span>
          ) : (
            <>
              {' '}= <span className="text-primary font-medium">{stringValue}</span>
            </>
          )}
        </DropdownMenuLabel>
        <DropdownMenuSeparator className="-mx-1 my-1 h-px bg-border" />
        {isMultiElementScalarArray ? (
          <div className="max-h-60 overflow-y-auto">
            {distinctArrayValues.map((elem) => {
              const canExcludeElem = canNplExactExclude(elem);
              return (
                <React.Fragment key={elem}>
                  <DropdownMenuItem
                    onClick={() => triggerAddToQuery(elem, false)}
                    className="gap-1.5 px-2 py-1 text-[12px]"
                  >
                    <Plus className="w-[13px] h-[13px] shrink-0" />
                    <span className="truncate">Add {elem} to filter</span>
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    disabled={!canExcludeElem}
                    onClick={canExcludeElem ? () => triggerAddToQuery(elem, true) : undefined}
                    className="gap-1.5 px-2 py-1 text-[12px]"
                    title={canExcludeElem ? undefined : 'Exact exclusion unavailable for >1024-byte multiline or mixed-quote values'}
                  >
                    <Minus className="w-[13px] h-[13px] shrink-0" />
                    <span className="truncate">
                      {canExcludeElem ? `Exclude ${elem}` : 'Exclude unavailable (>1024B)'}
                    </span>
                  </DropdownMenuItem>
                </React.Fragment>
              );
            })}
          </div>
        ) : canFilterScalar ? (
          <>
            <DropdownMenuItem
              onClick={() => triggerAddToQuery(stringValue, false)}
              className="gap-1.5 px-2 py-1 text-[12px]"
            >
              <Plus className="w-[13px] h-[13px]" />
              <span>Add to filter</span>
              <DropdownMenuShortcut className="text-[10.5px]">⏎</DropdownMenuShortcut>
            </DropdownMenuItem>
            <DropdownMenuItem
              disabled={!canExcludeScalar}
              onClick={canExcludeScalar ? () => triggerAddToQuery(stringValue, true) : undefined}
              className="gap-1.5 px-2 py-1 text-[12px]"
              title={canExcludeScalar ? undefined : 'Exact exclusion unavailable for >1024-byte multiline or mixed-quote values'}
            >
              <Minus className="w-[13px] h-[13px]" />
              <span>{canExcludeScalar ? 'Exclude' : 'Exclude unavailable (>1024B)'}</span>
              {canExcludeScalar && (
                <DropdownMenuShortcut className="text-[10.5px]">⇧⏎</DropdownMenuShortcut>
              )}
            </DropdownMenuItem>
          </>
        ) : (
          <DropdownMenuItem disabled className="px-2 py-1 text-[11px] text-muted-foreground">
            Expand nested fields to filter
          </DropdownMenuItem>
        )}
        {/* NAN-2209: grouping by a single field is the most common triage move
            and previously required hand-writing the pipeline. Field-scoped, not
            value-scoped — it keeps the base filters and ignores the clicked
            value. Hidden without `onSetQuery` (the stats-cell embedding in
            StatsView has no query to rewrite). */}
        {onSetQuery && (
          <DropdownMenuItem
            onClick={() => onSetQuery(buildGroupByQuery(query, queryFieldName))}
            className="gap-1.5 px-2 py-1 text-[12px]"
          >
            <GroupIcon className="w-[13px] h-[13px]" />
            <span>Group by {vendorInfo.displayName}</span>
          </DropdownMenuItem>
        )}
        <DropdownMenuItem
          onClick={() => { void copyText(copyableValue); }}
          className="gap-1.5 px-2 py-1 text-[12px]"
        >
          <Copy className="w-[13px] h-[13px]" />
          <span>Copy value</span>
          <DropdownMenuShortcut className="text-[10.5px]">⌘C</DropdownMenuShortcut>
        </DropdownMenuItem>

        {/* NAN-1450/1452: drill into the search-native asset view for entity
            fields (ip / host / user). The legacy EntityPage was retired — we run
            `<field>="<value>" | asset field=<field>` on the Search page (field
            from `assetPivotField`: UDM canonical, or the clicked OCSF path),
            over a window centered on the clicked event (≤6h cap). */}
        {canOpenAssetView && (
          <DropdownMenuItem
            onClick={() => {
              const assetQuery = `${nplExactEquals(nplFilterFieldRef(assetField), stringValue)} | asset field=${assetField}`;
              const params = new URLSearchParams({
                q: assetQuery,
                run: grantSearchAutoRun(assetQuery),
              });
              // Center the (≤6h) asset window on the clicked event so it isn't
              // empty when drilling from older events; fall back to a recent
              // window for stats cells with no event timestamp. NAN-1451.
              if (eventTimestamp && !Number.isNaN(eventTimestamp.getTime())) {
                const t = eventTimestamp.getTime();
                params.set('start', new Date(t - ASSET_VIEW_EVENT_HALF_WINDOW_MS).toISOString());
                params.set('end', new Date(t + ASSET_VIEW_EVENT_HALF_WINDOW_MS).toISOString());
              } else {
                params.set('time', ASSET_VIEW_TIME_PRESET);
              }
              // Hunt queries ride the URL fragment so they never reach server
              // or proxy logs (Search reads it via readSearchFragment).
              navigate(`/search#${params.toString()}`);
            }}
            className="gap-1.5 px-2 py-1 text-[12px]"
          >
            <ExternalLink className="w-[13px] h-[13px]" />
            <span>Open asset view</span>
          </DropdownMenuItem>
        )}

        {enrichType && (
          <DropdownMenuItem
            data-enrich-action
            onClick={() => openEnrich({ artifact: stringValue, artifactType: enrichType, origin: 'analyst' })}
            className="gap-1.5 px-2 py-1 text-[12px]"
          >
            <ScanSearch className="w-[13px] h-[13px]" />
            <span>Enrich</span>
          </DropdownMenuItem>
        )}

        {/* Add to notebook if available */}
        {notebookActive && onAddToNotebook && entityType && typeof value === 'string' && value.trim() && (
          <DropdownMenuItem
            data-notebook-action
            onClick={() => onAddToNotebook(entityType, value)}
            className="gap-1.5 px-2 py-1 text-[12px]"
          >
            <BookOpen className="w-[13px] h-[13px]" />
            <span>Add to notebook</span>
          </DropdownMenuItem>
        )}

        {/* Contextual actions */}
        {showContextualActions && (
          <>
            <DropdownMenuSeparator className="-mx-1 my-1 h-px bg-border" />
            {contextualActions.map((action, idx) => (
              <DropdownMenuItem
                key={idx}
                onClick={action.onClick}
                className="gap-1.5 px-2 py-1 text-[12px]"
              >
                {action.icon}
                {action.label}
              </DropdownMenuItem>
            ))}
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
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
                    <p>Generate AI analysis of these results</p>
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
                  <LoadingIcon className="w-12 h-12 text-primary/50 mx-auto mb-3" />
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
            <Suspense fallback={<div className="flex items-center justify-center py-12"><LoadingIcon className="w-5 h-5 text-muted-foreground" /></div>}>
            {effectiveDisplayType === 'tree' || results[0]?.fields?._display_type === 'tree' ? (
            // Tree visualization mode
            <TreeVisualization
              marker={results[0]?.fields ?? {}}
              nodes={(results[0]?.fields?._tree_nodes as TreeNode[]) || []}
              config={(results[0]?.fields?._tree_config as TreeConfig) || { parent_field: '', child_field: '', label_field: '' }}
              onFilter={(field, value) => {
                // Tree clicks: keep base search, add exact filter, drop pipe commands
                const queryField = vendorFieldQueryName(field, { knownSchemaFields, isOcsf });
                const newFilter = nplExactEquals(nplFilterFieldRef(queryField), value);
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
                timeRange={timeRange}
                query={executedQuery ?? query}
                fieldsCount={fieldsCollapsed ? fieldsCount : undefined}
                onExpandFields={onExpandFields}
                onAddToQuery={onAddToQuery}
                onSetQuery={onSetQuery}
              />
            ) : (
              <CloudOverviewView
                timeRange={timeRange}
                query={executedQuery ?? query}
                fieldsCount={fieldsCollapsed ? fieldsCount : undefined}
                onExpandFields={onExpandFields}
                onAddToQuery={onAddToQuery}
                onSetQuery={onSetQuery}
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
            <RawView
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
              onFetchLog={onFetchLog}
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


// Format value for display - handle objects, arrays, etc.
function formatValue(value: unknown): string {
  if (value === null || value === undefined) return '';
  // NAN-1466: Array(String) columns render as a comma-join, not a JSON blob;
  // nested arrays/objects still fall through to JSON.
  if (Array.isArray(value)) {
    if (value.every((v) => v === null || typeof v !== 'object')) {
      return value.filter((v) => v !== null && v !== undefined).map(String).join(', ');
    }
    return JSON.stringify(value, null, 2);
  }
  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2);
  }
  return String(value);
}

function RawView({
  results,
  onAddToQuery,
  onSetQuery,
  query,
  highlightTerms = EMPTY_HIGHLIGHT_TERMS,
  notebookActive,
  onAddToNotebook,
  totalCount,
  isSearching,
  onLoadMore,
  selectedEventId,
  onSelectEvent,
  fullLogData,
  loadingLogs,
  onPrefetchLog,
  detailViewMode,
}: {
  results: SearchResult[];
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  highlightTerms?: HighlightTerms;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  totalCount?: number;
  isSearching?: boolean;
  onLoadMore?: () => void;
  onFetchLog?: (id: string, timestamp: Date, sourceType?: string) => Promise<Record<string, unknown> | null>;
  /** Currently selected event ID (for inspector panel highlighting) */
  selectedEventId?: string;
  /** Callback when an event row is clicked to open inspector */
  onSelectEvent?: (event: SearchResult, index: number) => void;
  /** Shared full log data cache (lifted to SearchResults for inspector access) */
  fullLogData?: Map<string, Record<string, unknown>>;
  /** Shared loading state for full log fetches */
  loadingLogs?: Set<string>;
  /** Shared prefetch function (lifted to SearchResults) */
  onPrefetchLog?: (id: string, logId?: string, timestamp?: Date, sourceType?: string) => void;
  /** Detail view mode - panel (side drawer) or inline (expand in place) */
  detailViewMode?: DetailViewMode;
}) {
  const [expandedMessages, setExpandedMessages] = React.useState<Set<string>>(new Set());
  // Inline expand state (only used when detailViewMode === 'inline')
  const [expandedFields, setExpandedFields] = React.useState<Set<string>>(new Set());
  const [expandedDetailValues, setExpandedDetailValues] = React.useState<Set<string>>(new Set());
  const [copiedInlineField, setCopiedInlineField] = React.useState<string | null>(null);
  // Set when Enter/Space on a row chevron already toggled, so the browser's
  // synthesized click for that key press does not toggle it back.
  const keyActivatedRef = useRef(false);
  const isInlineMode = detailViewMode === 'inline';

  // Active schema profile drives the per-event "key fields" summary chips
  // (OCSF Phase 7, NAN-1241; NAN-4903 profile-aware field map). `label` is the
  // chip's display tag; `apiField` is the real column key the value came from,
  // used to filter on click (FieldValueMenu).
  const { data: schemaFields } = useQuery({
    queryKey: ['schema-fields'],
    queryFn: () => api.getSchemaFields(),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const keyChipSchemaMap = useSchemaFieldMap();
  const chipSpecs = React.useMemo(() => keyChipSpecs(keyChipSchemaMap), [keyChipSchemaMap]);

  // Use shared data from parent, or fallback empty collections
  const fullLogDataMap = fullLogData ?? new Map<string, Record<string, unknown>>();
  const loadingLogsSet = loadingLogs ?? new Set<string>();
  const fullLogDataRef = useRef(fullLogDataMap);
  fullLogDataRef.current = fullLogDataMap;
  const loadingLogsRef = useRef(loadingLogsSet);
  loadingLogsRef.current = loadingLogsSet;

  // Expand / collapse a long message (the "…" / "less" control).
  const toggleMessage = (id: string) => {
    setExpandedMessages(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  // Prefetch: delegate to shared parent handler.
  // sourceType (NAN-1032) lets the backend use the (source_type, timestamp, ...) PK
  // for a tight range read on S3-backed historical partitions.
  const prefetchLog = useCallback((id: string, logId?: string, timestamp?: Date, sourceType?: string) => {
    if (onPrefetchLog) {
      onPrefetchLog(id, logId, timestamp, sourceType);
    }
  }, [onPrefetchLog]);

  // Hover prefetch with debounce + scroll suppression to avoid firing during scroll
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const isScrollingRef = useRef(false);
  const scrollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handleRowMouseEnter = useCallback((id: string, logId?: string, timestamp?: Date, sourceType?: string) => {
    if (fullLogDataRef.current?.has(id) || loadingLogsRef.current?.has(id) || isScrollingRef.current) return;
    hoverTimerRef.current = setTimeout(() => {
      if (!isScrollingRef.current) {
        prefetchLog(id, logId, timestamp, sourceType);
      }
    }, 400);
  }, [prefetchLog]);

  const handleRowMouseLeave = useCallback(() => {
    if (hoverTimerRef.current) {
      clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  }, []);

  // Toggle inline expand for a row
  const toggleFields = useCallback((id: string, logId?: string, timestamp?: Date, sourceType?: string) => {
    const isExpanding = !expandedFields.has(id);
    setExpandedFields(prev => {
      const next = new Set(prev);
      if (next.has(id)) {
        next.delete(id);
      } else {
        next.add(id);
      }
      return next;
    });
    if (isExpanding) {
      prefetchLog(id, logId, timestamp, sourceType);
    }
  }, [expandedFields, prefetchLog]);

  // Handle row click - select event for inspector panel or toggle inline expand
  const handleRowClick = useCallback((result: SearchResult, index: number) => {
    const sourceType = result.fields?.source_type as string | undefined;
    if (isInlineMode) {
      toggleFields(result.id, result.fields?.id as string, result.timestamp, sourceType);
    } else if (onSelectEvent) {
      onSelectEvent(result, index);
      prefetchLog(result.id, result.fields?.id as string, result.timestamp, sourceType);
    }
  }, [isInlineMode, toggleFields, onSelectEvent, prefetchLog]);


  // Virtualization setup - uses AppLayout's scroll container for free page scrolling
  const scrollContainerRef = useScrollContainer();
  const listRef = useRef<HTMLDivElement>(null);
  const [scrollMargin, setScrollMargin] = useState(0);

  // Track scroll activity to suppress prefetch during scrolling
  useEffect(() => {
    const el = scrollContainerRef?.current;
    if (!el) return;
    const onScroll = () => {
      isScrollingRef.current = true;
      if (hoverTimerRef.current) {
        clearTimeout(hoverTimerRef.current);
        hoverTimerRef.current = null;
      }
      if (scrollTimerRef.current) clearTimeout(scrollTimerRef.current);
      scrollTimerRef.current = setTimeout(() => { isScrollingRef.current = false; }, 200);
    };
    el.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      el.removeEventListener('scroll', onScroll);
      if (scrollTimerRef.current) clearTimeout(scrollTimerRef.current);
    };
  }, [scrollContainerRef]);

  // Calculate offset from scroll container to the list
  useEffect(() => {
    const updateScrollMargin = () => {
      if (listRef.current && scrollContainerRef?.current) {
        const listRect = listRef.current.getBoundingClientRect();
        const containerRect = scrollContainerRef.current.getBoundingClientRect();
        setScrollMargin(listRect.top - containerRect.top + scrollContainerRef.current.scrollTop);
      }
    };
    updateScrollMargin();
    window.addEventListener('resize', updateScrollMargin);
    return () => window.removeEventListener('resize', updateScrollMargin);
  }, [scrollContainerRef, results.length]);

  const virtualizer = useVirtualizer({
    count: results.length,
    getScrollElement: () => scrollContainerRef?.current ?? null,
    estimateSize: () => 120, // Estimate collapsed row height
    overscan: 5, // Render 5 extra items above/below viewport
    scrollMargin,
  });

  const virtualItems = virtualizer.getVirtualItems();

  // Infinite scroll - load more when near bottom
  const hasMore = totalCount !== undefined && results.length < totalCount;
  useEffect(() => {
    if (!hasMore || isSearching || !onLoadMore) return;

    const scrollElement = scrollContainerRef?.current;
    if (!scrollElement) return;

    const handleScroll = () => {
      const { scrollTop, scrollHeight, clientHeight } = scrollElement;
      // Load more when within 300px of bottom
      if (scrollHeight - scrollTop - clientHeight < 300) {
        onLoadMore();
      }
    };

    scrollElement.addEventListener('scroll', handleScroll);
    return () => scrollElement.removeEventListener('scroll', handleScroll);
  }, [hasMore, isSearching, onLoadMore, scrollContainerRef]);

  // Per-event field filter inside the inline expanded Field | Value table
  const [inlineFieldFilters, setInlineFieldFilters] = useState<Record<string, string>>({});
  const [copiedEventJsonId, setCopiedEventJsonId] = useState<string | null>(null);

  // Format date & time cleanly into two stacked monospace lines for classic inline view
  const formatInlineDateTime = (ts: Date) => {
    const d = ts instanceof Date ? ts : new Date(ts);
    if (Number.isNaN(d.getTime())) return { date: formatUTCShort(ts), time: '' };
    const month = d.getUTCMonth() + 1;
    const day = d.getUTCDate();
    const yr = String(d.getUTCFullYear()).slice(-2);
    const hh = String(d.getUTCHours()).padStart(2, '0');
    const mm = String(d.getUTCMinutes()).padStart(2, '0');
    const ss = String(d.getUTCSeconds()).padStart(2, '0');
    const ms = String(d.getUTCMilliseconds()).padStart(3, '0');
    return { date: `${month}/${day}/${yr}`, time: `${hh}:${mm}:${ss}.${ms} UTC` };
  };

  const severityToneClass = (val: string) => {
    const low = val.toLowerCase();
    if (low === 'critical' || low === 'fatal' || low === 'high') return 'text-destructive font-medium';
    if (low === 'medium' || low === 'warning' || low === 'warn') return 'text-warning font-medium';
    if (low === 'low') return 'text-fg-2';
    return 'text-str';
  };

  return (
    <TooltipProvider>
      <div
        ref={listRef}
      >
        {isInlineMode && results.length > 0 && (
          <div className="hidden sm:grid sm:grid-cols-[28px_142px_minmax(0,1fr)] text-[11px] font-medium text-muted-foreground bg-card-2/80 border-b border-border select-none">
            <div className="px-2 py-1.5 text-center">i</div>
            <div className="px-2 py-1.5">Time</div>
            <div className="px-2.5 py-1.5">Event</div>
          </div>
        )}
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: '100%',
            position: 'relative',
          }}
        >
          {virtualItems.map(virtualRow => {
            const result = results[virtualRow.index];
            // Merge: start with query result fields (includes computed fields from
            // commands like prevalence), then overlay full ClickHouse data on expand
            const fullData = fullLogDataMap.get(result.id);
            const displayFields = fullData
              ? { ...result.fields, ...fullData }
              : result.fields;
        // Extract the active schema's key fields for the summary chip row.
        const keyChips = chipSpecs.map((spec) => {
          const chip = readKeyChip(spec, displayFields);
          return {
            label: chip.label,
            apiField: chip.field,
            // NAN-6140: chip values can be arrays/objects (`[object Object]`
            // via a cast); keep the raw value for filters, format for display.
            value: chip.value,
            accent: spec.accent,
          };
        });
        const hasKeyFields = keyChips.some((c) => c.value !== undefined && c.value !== null && c.value !== '');
        const isRowOpen = isInlineMode ? expandedFields.has(result.id) : selectedEventId === result.id;
        // RC3 P1-1: only pass an event timestamp when the row actually carries
        // a parseable timestamp (e.g. never fabricate "now" for `| fields` rows).
        const rowEventTimestamp =
          extractRowEventTimestamp(displayFields) ??
          (result.hasEventTimestamp === true ? result.timestamp : undefined);

        return (
          <div
            key={virtualRow.key}
            data-index={virtualRow.index}
            ref={virtualizer.measureElement}
            style={{
              position: 'absolute',
              top: 0,
              left: 0,
              width: '100%',
              transform: `translateY(${virtualRow.start - scrollMargin}px)`,
            }}
          >
            <div
              data-testid="event-row"
              className={`border-b border-border cursor-pointer transition-colors ${
                isRowOpen
                  ? (isInlineMode
                      ? 'bg-[color-mix(in_srgb,var(--primary)_7%,var(--card-2))] shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--primary)_22%,var(--border))]'
                      : 'bg-primary/10')
                  : (isInlineMode
                      ? 'hover:bg-[color-mix(in_srgb,var(--primary)_4%,var(--card-2))]'
                      : 'hover:bg-muted/20')
              }`}
              onMouseEnter={() => handleRowMouseEnter(result.id, result.fields?.id as string, result.timestamp, result.fields?.source_type as string | undefined)}
              onMouseLeave={handleRowMouseLeave}
              onMouseDown={recordPointerDown}
              onClick={(e) => {
                // Don't toggle/select the row when the click came from an
                // interactive child — the message "…" expander, value chips
                // (Radix menu triggers), copy buttons, etc. Those handle their
                // own action; without this guard they also fall through to the
                // row and (in inline mode) toggle the parsed-field breakdown.
                // NAN-3220: the raw text body and the expanded field table
                // ([data-row-text]) never toggle, so they stay selectable; the
                // timestamp/gutter toggles only on a plain click, never at the
                // end of a drag, double-click or while text is selected.
                if ((e.target as HTMLElement).closest('button, a, input, [aria-haspopup], [role="menuitem"], [data-stop-row-toggle], [data-row-text]')) {
                  return;
                }
                if (isTextSelectionGesture(e)) return;
                handleRowClick(result, virtualRow.index);
              }}
            >
            {isInlineMode ? (() => {
              const dt = formatInlineDateTime(result.timestamp);
              const isOcsf = schemaFields?.schema === 'ocsf';
              // Build compact Splunk-classic key = value strip: include class_name & severity alongside key chips
              const classicSummary: Array<{ label: string; apiField: string; rawValue: unknown; displayValue: string; tone?: string }> = [];
              const seenSummary = new Set<string>();
              const pushSummary = (label: string, apiField: string, rawVal: unknown, tone?: string) => {
                if (rawVal === undefined || rawVal === null || rawVal === '') return;
                const strVal = formatValue(rawVal);
                if (!strVal) return;
                if (seenSummary.has(apiField)) return;
                seenSummary.add(apiField);
                classicSummary.push({ label, apiField, rawValue: rawVal, displayValue: strVal, tone });
              };
              const srcVal = displayFields?.['metadata.log_source'] ?? displayFields?.source_type;
              if (srcVal) pushSummary('log_source', isOcsf ? 'metadata.log_source' : 'source_type', srcVal);
              if (displayFields?.severity) pushSummary('severity', 'severity', displayFields.severity, severityToneClass(String(displayFields.severity)));
              if (displayFields?.status) pushSummary('status', 'status', displayFields.status);
              for (const chip of keyChips) {
                if (chip.value !== undefined && chip.value !== null && chip.value !== '') {
                  const shortLabel = chip.label === 'metadata.log_source' ? 'log_source' : chip.label;
                  pushSummary(shortLabel, chip.apiField, chip.value);
                }
              }
              if (displayFields?.class_name) pushSummary('class_name', 'class_name', displayFields.class_name);

              return (
                <div className="grid grid-cols-[28px_minmax(0,1fr)] sm:grid-cols-[28px_142px_minmax(0,1fr)] items-start">
                  {/* Col 1: disclosure chevron */}
                  <button
                    type="button"
                    aria-expanded={isRowOpen}
                    aria-label={isRowOpen ? 'Collapse event' : 'Expand event'}
                    className="mt-2 ml-1.5 inline-flex h-5 w-5 flex-shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
                    onClick={(e) => {
                      e.stopPropagation();
                      if (e.detail === 0 && keyActivatedRef.current) {
                        keyActivatedRef.current = false;
                        return;
                      }
                      handleRowClick(result, virtualRow.index);
                    }}
                    onKeyDown={(e) => {
                      if (e.key !== 'Enter' && e.key !== ' ') return;
                      e.preventDefault();
                      e.stopPropagation();
                      if (e.repeat) return;
                      keyActivatedRef.current = true;
                      handleRowClick(result, virtualRow.index);
                    }}
                    onKeyUp={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        setTimeout(() => { keyActivatedRef.current = false; }, 0);
                      }
                    }}
                    onBlur={() => { keyActivatedRef.current = false; }}
                  >
                    <ChevronRight className={`w-3.5 h-3.5 transition-transform duration-150 ${isRowOpen ? 'rotate-90 text-foreground' : ''}`} />
                  </button>

                  {/* Col 2: stacked Date + Time (direct nextElementSibling of chevron) */}
                  <div className="px-2 pt-2 pb-1 sm:py-2 text-[11.5px] font-mono leading-[1.45] text-muted-foreground">
                    <div className="text-foreground/85">{dt.date}</div>
                    <div className="text-muted-foreground text-[11px]">{dt.time}</div>
                  </div>

                  {/* Col 3: Event body, inline key = value strip, and Field | Value expansion */}
                  <div className="col-span-2 sm:col-span-1 px-2.5 pt-0.5 pb-2.5 sm:py-2 min-w-0">
                    {(() => {
                      const displayValue = buildEventRowLine(displayFields, false, isOcsf);
                      if (!displayValue) return null;
                      const isMessageExpanded = expandedMessages.has(result.id);
                      const isLongMessage = displayValue.length > 500;
                      const shouldTruncate = !isMessageExpanded && isLongMessage;
                      return (
                        <div data-row-text className="text-foreground font-mono text-[12px] leading-[1.6] break-words whitespace-pre-wrap cursor-text select-text">
                          {renderThemeEventRowLine(displayFields, highlightTerms, shouldTruncate ? 500 : Infinity, isOcsf)}
                          {isLongMessage && (
                            <button
                              type="button"
                              onClick={(e) => { e.stopPropagation(); toggleMessage(result.id); }}
                              className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer select-none"
                              aria-expanded={isMessageExpanded}
                              aria-label={isMessageExpanded ? 'Collapse message' : 'Expand message'}
                              title={isMessageExpanded ? 'Collapse' : 'Expand'}
                            >
                              {isMessageExpanded ? 'less' : '…'}
                            </button>
                          )}
                        </div>
                      );
                    })()}

                    {/* Splunk-classic compact key = value strip (always visible below event line) */}
                    {classicSummary.length > 0 && (
                      <div className="flex flex-wrap gap-x-4 gap-y-1 mt-1.5 text-[11.5px] font-sans">
                        {classicSummary.slice(0, 9).map((item) => (
                          <span key={item.apiField} className="inline-flex items-baseline gap-1">
                            <span className="text-muted-foreground">{item.label} =</span>
                            <FieldValueMenu
                              fieldName={item.apiField}
                              value={item.rawValue}
                              displayValue={item.displayValue}
                              onAddToQuery={onAddToQuery}
                              onSetQuery={onSetQuery}
                              query={query}
                              highlightKeywords={[]}
                              className={item.tone ?? 'text-str'}
                              notebookActive={notebookActive}
                              onAddToNotebook={onAddToNotebook}
                              eventTimestamp={rowEventTimestamp}
                            />
                          </span>
                        ))}
                      </div>
                    )}

                    {/* Splunk-classic bordered Field | Value inline expansion table */}
                    {expandedFields.has(result.id) && (() => {
                      const isLoadingFullData = loadingLogsSet.has(result.id);
                      const knownSchemaFields = new Set((schemaFields?.fields ?? []).map((f) => f.name));
                      const flattenedFields = displayFields ? flattenEventFields(displayFields, isOcsf, '', knownSchemaFields) : [];
                      const categories = buildFieldCategories(flattenedFields, knownSchemaFields, isOcsf);
                      const presentKeys = new Set(flattenedFields.map(([fk]) => fk));
                      const fieldFilter = (inlineFieldFilters[result.id] ?? '').trim().toLowerCase();

                      let totalDisplayFields = 0;
                      const rows: Array<{
                        key: string;
                        value: unknown;
                        displayValue: string;
                      }> = [];
                      for (const cat of categories) {
                        for (const [k, v] of cat.fields) {
                          if (Array.isArray(v) && v.length === 0) continue;
                          totalDisplayFields += 1;
                          const dv = formatValue(v);
                          const displayKey = formatVendorField(k, { knownSchemaFields, isOcsf }).displayName;
                          if (
                            fieldFilter &&
                            !k.toLowerCase().includes(fieldFilter) &&
                            !displayKey.toLowerCase().includes(fieldFilter) &&
                            !dv.toLowerCase().includes(fieldFilter)
                          ) {
                            continue;
                          }
                          rows.push({
                            key: k,
                            value: v,
                            displayValue: dv,
                          });
                        }
                      }

                      return (
                        <div
                          data-row-text
                          className="mt-2.5 rounded-lg border border-border-2 bg-card dark:bg-inspector overflow-hidden cursor-auto"
                        >
                          {/* Action/filter toolbar */}
                          <div className="flex flex-wrap items-center justify-between gap-2 px-2.5 py-1.5 bg-card-2/80 border-b border-border text-[11px]">
                            <div className="flex items-center gap-2 min-w-0">
                              <span className="text-muted-foreground font-medium">
                                {rows.length}{fieldFilter ? ` / ${totalDisplayFields}` : ''} fields
                              </span>
                              <input
                                type="text"
                                value={inlineFieldFilters[result.id] ?? ''}
                                onChange={(e) =>
                                  setInlineFieldFilters((prev) => ({ ...prev, [result.id]: e.target.value }))
                                }
                                placeholder="Filter fields..."
                                aria-label="Filter expanded fields"
                                className="h-5 w-36 sm:w-48 rounded-sm border border-input-border bg-input px-1.5 text-[11px] text-foreground placeholder:text-muted-foreground/70 focus:outline-none focus:ring-1 focus:ring-primary"
                              />
                            </div>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                void copyText(JSON.stringify(displayFields ?? {}, null, 2)).then((ok) => {
                                  if (ok) {
                                    setCopiedEventJsonId(result.id);
                                    setTimeout(() => setCopiedEventJsonId((prev) => (prev === result.id ? null : prev)), 1500);
                                  }
                                });
                              }}
                              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-sm text-[11px] text-muted-foreground hover:text-foreground hover:bg-foreground/10 transition-colors"
                              title="Copy event JSON"
                            >
                              {copiedEventJsonId === result.id ? (
                                <>
                                  <Check className="w-3 h-3 text-success" />
                                  <span>Copied</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="w-3 h-3" />
                                  <span>Copy JSON</span>
                                </>
                              )}
                            </button>
                          </div>

                          {isLoadingFullData && !fullData ? (
                            <div className="flex items-center gap-2 px-3 py-2.5 text-xs text-muted-foreground">
                              <div className="w-3 h-3 border-2 border-muted-foreground/30 border-t-muted-foreground rounded-full animate-spin" />
                              Loading fields...
                            </div>
                          ) : (
                            <>
                              {isLoadingFullData && (
                                <div className="flex items-center gap-2 px-3 py-1.5 text-xs text-muted-foreground border-b border-border/50">
                                  <div className="w-3 h-3 border-2 border-muted-foreground/30 border-t-muted-foreground rounded-full animate-spin" />
                                  Loading remaining fields...
                                </div>
                              )}
                              {/* Field | Value column headers */}
                              <div className="hidden md:grid md:grid-cols-[240px_minmax(0,1fr)] text-[11px] font-medium text-muted-foreground px-2.5 py-1.5 border-b border-border/80 bg-panel">
                                <span>Field</span>
                                <span>Value</span>
                              </div>
                              {rows.length === 0 ? (
                                <div className="px-3 py-2 text-xs text-muted-foreground">
                                  No fields matching "{inlineFieldFilters[result.id]}"
                                </div>
                              ) : (
                                <div className="divide-y divide-border/45">
                                  {rows.map((row) => {
                                    const detailKey = `${result.id}:${row.key}`;
                                    const isValueExpanded = expandedDetailValues.has(detailKey);
                                    const shouldTruncate = !isValueExpanded && row.displayValue.length > 220;
                                    const truncatedValue = shouldTruncate
                                      ? row.displayValue.substring(0, 220)
                                      : row.displayValue;
                                    return (
                                      <div
                                        key={row.key}
                                        className="group/irow hover:bg-[color-mix(in_srgb,var(--primary)_6%,transparent)] px-2.5 py-1 grid grid-cols-1 md:grid-cols-[240px_minmax(0,1fr)] gap-0.5 md:gap-2 items-baseline text-[12px]"
                                      >
                                        <div className="flex items-start gap-1 text-foreground/90 min-w-0 pr-2">
                                          <FieldName
                                            name={row.key}
                                            knownSchemaFields={knownSchemaFields}
                                            isOcsf={isOcsf}
                                            splitNamespace
                                            namespaceClassName="text-muted-foreground/75"
                                            nameClassName="break-all leading-snug"
                                          />
                                          <button
                                            type="button"
                                            onClick={(e) => {
                                              e.stopPropagation();
                                              void copyText(row.displayValue).then((ok) => {
                                                if (ok) {
                                                  setCopiedInlineField(detailKey);
                                                  setTimeout(() => setCopiedInlineField((prev) => (prev === detailKey ? null : prev)), 1500);
                                                }
                                              });
                                            }}
                                            className="opacity-0 group-hover/irow:opacity-100 transition-opacity flex-shrink-0 mt-0.5"
                                            title="Copy value"
                                          >
                                            {copiedInlineField === detailKey ? (
                                              <Check className="w-3 h-3 text-success" />
                                            ) : (
                                              <Copy className="w-3 h-3 text-muted-foreground hover:text-foreground" />
                                            )}
                                          </button>
                                        </div>
                                        <div className="min-w-0 font-mono text-[12px] break-all whitespace-pre-wrap">
                                          {(() => {
                                            const distinctItems = extractDistinctPrimitiveArrayValues(row.value) ?? [];

                                            if (distinctItems.length > 1) {
                                              return (
                                                <span className="inline-flex flex-wrap items-baseline gap-x-1 gap-y-0.5">
                                                  {distinctItems.map((item, idx) => (
                                                    <React.Fragment key={`${detailKey}:${idx}:${item}`}>
                                                      <FieldValueMenu
                                                        fieldName={row.key}
                                                        knownSchemaFields={knownSchemaFields}
                                                        isOcsf={isOcsf}
                                                        value={item}
                                                        displayValue={item}
                                                        onAddToQuery={onAddToQuery}
                                                        onSetQuery={onSetQuery}
                                                        query={query}
                                                        highlightKeywords={keywordsForField(highlightTerms, row.key, presentKeys)}
                                                        className="text-str"
                                                        notebookActive={notebookActive}
                                                        onAddToNotebook={onAddToNotebook}
                                                        eventTimestamp={rowEventTimestamp}
                                                      />
                                                      {idx < distinctItems.length - 1 && (
                                                        <span className="text-muted-foreground/60 select-none">,</span>
                                                      )}
                                                    </React.Fragment>
                                                  ))}
                                                </span>
                                              );
                                            }

                                            return (
                                              <>
                                                <FieldValueMenu
                                                  fieldName={row.key}
                                                  knownSchemaFields={knownSchemaFields}
                                                  isOcsf={isOcsf}
                                                  value={row.value}
                                                  displayValue={truncatedValue}
                                                  onAddToQuery={onAddToQuery}
                                                  onSetQuery={onSetQuery}
                                                  query={query}
                                                  highlightKeywords={keywordsForField(highlightTerms, row.key, presentKeys)}
                                                  className="text-str"
                                                  notebookActive={notebookActive}
                                                  onAddToNotebook={onAddToNotebook}
                                                  eventTimestamp={rowEventTimestamp}
                                                />
                                                {shouldTruncate && (
                                                  <button
                                                    type="button"
                                                    onClick={(e) => {
                                                      e.stopPropagation();
                                                      setExpandedDetailValues((prev) => new Set(prev).add(detailKey));
                                                    }}
                                                    className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer"
                                                    title="Show full value"
                                                  >
                                                    …
                                                  </button>
                                                )}
                                              </>
                                            );
                                          })()}
                                        </div>
                                      </div>
                                    );
                                  })}
                                </div>
                              )}
                            </>
                          )}
                        </div>
                      );
                    })()}
                  </div>
                </div>
              );
            })() : (
            <div className="px-3 py-2">
                {/* Timestamp row on top — expand chevron + date */}
                <div className="text-muted-foreground text-[11.5px] font-mono mb-1 flex items-center gap-1">
                  <button
                    type="button"
                    aria-expanded={isRowOpen}
                    aria-label="Open event in inspector"
                    className="-ml-0.5 inline-flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:bg-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
                    onClick={(e) => {
                      e.stopPropagation();
                      if (e.detail === 0 && keyActivatedRef.current) {
                        keyActivatedRef.current = false;
                        return;
                      }
                      handleRowClick(result, virtualRow.index);
                    }}
                    onKeyDown={(e) => {
                      if (e.key !== 'Enter' && e.key !== ' ') return;
                      e.preventDefault();
                      e.stopPropagation();
                      if (e.repeat) return;
                      keyActivatedRef.current = true;
                      handleRowClick(result, virtualRow.index);
                    }}
                    onKeyUp={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        setTimeout(() => { keyActivatedRef.current = false; }, 0);
                      }
                    }}
                    onBlur={() => { keyActivatedRef.current = false; }}
                  >
                    <ChevronRight className={`w-3 h-3 transition-transform ${isRowOpen ? 'rotate-90 text-primary' : ''}`} />
                  </button>
                  <span>{formatUTCShort(result.timestamp)}</span>
                </div>
                {/* Event body below */}
                {(() => {
                  const displayValue = buildEventRowLine(displayFields, false, schemaFields?.schema === 'ocsf');
                  if (!displayValue) return null;
                  const isMessageExpanded = expandedMessages.has(result.id);
                  const isLongMessage = displayValue.length > 500;
                  const shouldTruncate = !isMessageExpanded && isLongMessage;
                  const messageDisplayValue = shouldTruncate
                    ? displayValue.substring(0, 500)
                    : displayValue;
                  const hasTerms = highlightTerms.free.length > 0 || highlightTerms.scoped.length > 0;
                  return (
                    <div data-row-text className="text-foreground font-mono text-[12px] leading-[1.55] break-words whitespace-pre-wrap cursor-text select-text">
                      {hasTerms
                        ? highlightEventRowLine(displayFields, highlightTerms, shouldTruncate ? 500 : Infinity, schemaFields?.schema === 'ocsf')
                        : messageDisplayValue}
                      {isLongMessage && (
                        <button
                          type="button"
                          onClick={(e) => { e.stopPropagation(); toggleMessage(result.id); }}
                          className="ml-1 inline-flex items-center px-1 rounded-sm align-baseline whitespace-nowrap text-muted-foreground hover:text-primary hover:bg-foreground/10 cursor-pointer select-none"
                          aria-expanded={isMessageExpanded}
                          aria-label={isMessageExpanded ? 'Collapse message' : 'Expand message'}
                          title={isMessageExpanded ? 'Collapse' : 'Expand'}
                        >
                          {isMessageExpanded ? 'less' : '…'}
                        </button>
                      )}
                    </div>
                  );
                })()}
                {/* Key fields summary row (profile-aware) */}
                {hasKeyFields && (() => {
                  return (
                    <div className="flex flex-wrap gap-1 mt-3 font-mono text-[10.5px]">
                      {keyChips.map(({ label: field, apiField, value, accent }) => {
                        if (!value || formatValue(value) === '') return null;
                        return (
                          <span
                            key={field}
                            className={cn(
                              'inline-flex rounded-sm overflow-hidden border transition-colors',
                              accent ? 'border-primary/25 hover:border-primary/50' : 'border-border hover:border-border/80',
                            )}
                          >
                            <span
                              className={cn(
                                'px-1.5 py-0 border-r',
                                accent
                                  ? 'bg-primary/15 text-primary border-primary/25'
                                  : 'text-muted-foreground bg-foreground/[0.03] border-border',
                              )}
                            >
                              {field}
                            </span>
                            <span className={cn('px-1.5 py-0', accent ? 'text-primary font-semibold' : 'text-str')}>
                              <FieldValueMenu
                                fieldName={apiField}
                                value={value}
                                displayValue={formatValue(value)}
                                onAddToQuery={onAddToQuery}
                                onSetQuery={onSetQuery}
                                query={query}
                                highlightKeywords={[]}
                                className={accent ? 'text-primary font-semibold' : 'text-str'}
                                notebookActive={notebookActive}
                                onAddToNotebook={onAddToNotebook}
                                eventTimestamp={rowEventTimestamp}
                              />
                            </span>
                          </span>
                        );
                      })}
                    </div>
                  );
                })()}
            </div>
            )}
          </div>
          </div>
        );
      })}
        </div>
        {/* Infinite scroll loading indicator */}
        {hasMore && (
          <div data-testid="results-load-more" className="flex items-center justify-center py-4 text-sm text-muted-foreground">
            {isSearching ? (
              <>
                <LoadingIcon className="w-4 h-4 mr-2" />
                Loading more...
              </>
            ) : (
              <span>Scroll for more ({results.length} of {totalCount})</span>
            )}
          </div>
        )}
        {!hasMore && results.length > 0 && totalCount !== undefined && (
          <div data-testid="results-all-loaded" className="flex items-center justify-center py-4 text-sm text-muted-foreground">
            All {totalCount} results loaded
          </div>
        )}
      </div>
    </TooltipProvider>
  );
}
