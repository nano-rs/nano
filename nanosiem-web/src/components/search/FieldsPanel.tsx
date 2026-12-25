// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState, useEffect, useCallback, useMemo, useRef } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import type { DynamicFieldInventory } from '@/lib/api/search';
import { useAuth } from '@/contexts/AuthContext';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { ChevronDown, Plus, Minus, Copy, Search, X, Filter, ChevronLeft, BarChart2, EyeOff, Group as GroupIcon } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import { schemaFieldCandidates, type SemanticField } from '@/lib/schema-fields';
import {
  FIELD_BUCKET_LABELS,
  FIELD_BUCKET_TOOLTIPS,
  buildOnDemandFields,
  extendedTooltip,
  partialInventoryNote,
  statsGapNote,
  type FieldStatsGap,
  type OnDemandBucket,
} from './field-buckets';
import { Term } from '@/components/ui/term';
import { FieldName } from '@/components/ui/field-label';
import { formatVendorField, isInternalBookkeepingField } from '@/lib/vendor-fields';

interface FieldValueInfo {
  value: string;
  count: number;
  percentage: number;
}

export interface FieldStat {
  field: string;
  count: number;
  uniqueCount: number;  // Total unique values (cardinality) for this field
  topValues: FieldValueInfo[];  // Client-side stats from visible results
  // NAN-1503: synthetic entry for an `ext.*` / OCSF-unmapped JSON key. Field
  // stats never enumerate JSON sub-keys (too costly across hundreds of keys),
  // so these carry no precomputed counts — cardinality and values are fetched
  // on demand when the row is expanded (the get_field_values path resolves
  // `ext.{field}` correctly via field_access_expr).
  onDemand?: boolean;
  // NAN-5265: which on-demand section the entry renders under — the same
  // bucket the event inspector files it in.
  bucket?: OnDemandBucket;
}

// Server-side field values (fetched on-demand)
interface ServerFieldValues {
  values: FieldValueInfo[];
  loading: boolean;
  error?: string;
}

// Format cardinality display - just show the unique count.
function formatCardinality(uniqueCount: number): string {
  return uniqueCount.toLocaleString();
}

interface FieldsPanelProps {
  fieldStats: FieldStat[];
  baseFieldStats: FieldStat[];
  isAggregateQuery: boolean;
  showBaseFields: boolean;
  onToggleShowBaseFields: () => void;
  expandedFields: Set<string>;
  onToggleField: (field: string) => void;
  onAddToQuery: (field: string, value: string, exclude: boolean) => void;
  /**
   * Replace the query with a one-click group-by on `field` (NAN-2209). Optional
   * so embeddings that cannot rewrite the query simply omit the action.
   */
  onGroupBy?: (field: string) => void;
  isExpanded: boolean;
  onToggleExpanded: () => void;
  isLoading?: boolean;
  isLoadingMore?: boolean;  // Field stats still loading in background (fields already visible)
  // For on-demand field value fetching
  query?: string;
  timeRange?: { start: string; end: string };
  onFetchFieldValues?: (field: string, query: string, start: string, end: string) => Promise<{ values: FieldValueInfo[]; total_count: number }>;
  // NAN-1427: the server stats were computed over a reduced column set
  // (visible + pinned columns); offer "Index all fields" to fetch the rest.
  isReducedFieldSet?: boolean;
  // NAN-5485: how the server field stats fall short (sampled, failed, partial).
  statsGap?: FieldStatsGap | null;
  // NAN-5485: the search's dataset: the inventories answer for logs only.
  dataset?: string;
  // NAN-5485: the search's request id: the inventories run (and cancel) with it.
  requestId?: string;
  onLoadAllFields?: () => void;
}

// OCSF free-form JSON payload bags (`json_t`) whose nested sub-keys are arbitrary
// per-call/per-event payloads (e.g., hunt retention config dumps under `api.request.data.*`,
// CloudTrail request/response blobs, Kubernetes pod labels). Grouping their leaves under a
// collapsible prefix row keeps the `Available` rail focused on canonical schema fields while
// keeping every nested leaf one click (or a `Filter…` keystroke) away.
const FREEFORM_JSON_PREFIXES = [
  'api.request.data.',
  'api.response.data.',
  'enrichment.data.',
  'enrichments.data.',
  'metadata.labels.',
  'metadata.extensions.',
  'resource.data.',
  'resources.data.',
  'http_request.http_headers.',
  'http_response.http_headers.',
] as const;

function freeformGroupRoot(field: string): string | null {
  for (const prefix of FREEFORM_JSON_PREFIXES) {
    if (field.startsWith(prefix)) return prefix.slice(0, -1);
  }
  return null;
}

const INITIAL_VALUES_SHOWN = 10;
// Per-field on-demand value fetch cap. MUST match the `limit` the parent passes
// to `onFetchFieldValues` (Search.tsx) — when a loaded value list hits this many
// entries the distinct count is "N+", not exact (NAN-1506).
const ON_DEMAND_VALUE_LIMIT = 100;

// Key fields pinned to a "Selected" section at the top of the field index — the
// ones analysts land on for most searches. Any field in this list that the
// current result set produced gets surfaced first; the rest fall under
// "Available". The set is profile-aware (OCSF Phase 7, NAN-1241): under OCSF a
// row carries `src_endpoint.ip`/`user.name`/`class_uid`/`activity`, so the UDM
// set would leave only `source_type`+`timestamp` pinned.
//
// NAN-4903: both sets come from the profile-aware field map — the same concepts
// in each profile's columns (every class-dependent OCSF column included), plus
// the per-profile taxonomy / time columns that have no cross-profile concept.
const SELECTED_CONCEPTS: SemanticField[] = [
  'logSource', 'srcIp', 'srcHost', 'destIp', 'destHost', 'destPort', 'protocol',
  'user', 'eventType', 'processName', 'commandLine', 'authResult',
];
const conceptCols = (profile: 'udm' | 'ocsf', keys: SemanticField[]) =>
  keys.flatMap((k) => [...schemaFieldCandidates(profile, k)]);
const SELECTED_FIELDS_UDM = new Set([
  ...conceptCols('udm', SELECTED_CONCEPTS),
  'sourcetype',
  'timestamp',
  '_time',
]);
const SELECTED_FIELDS_OCSF = new Set([
  ...conceptCols('ocsf', [...SELECTED_CONCEPTS, 'host', 'parentProcessName', 'parentCommandLine']),
  // Rows carry the routing key under its operational column.
  'source_type',
  'timestamp',
  'time_dt',
  'class_uid',
  'activity',
  'severity',
  'status',
]);

const SELECTED_FIELDS_BY_DATASET: Record<string, Set<string>> = {
  spans: new Set([
    'service_name', 'span_name', 'trace_id', 'span_id', 'parent_span_id',
    'status_code', 'span_kind', 'duration_ns', 'timestamp',
  ]),
  metrics: new Set([
    'metric_name', 'service_name', 'metric_type', 'value', 'unit', 'timestamp',
  ]),
  risk: new Set([
    'entity_value', 'entity_type', 'risk_score', 'risk_level',
    'risk_score_24h', 'risk_score_7d', 'signal_count_24h', 'timestamp',
  ]),
  signals: new Set([
    'rule_name', 'rule_id', 'severity', 'entity_value', 'entity_type',
    'risk_score', 'class_uid', 'metadata.log_source', 'timestamp',
  ]),
  deviations: new Set([
    'deviation.subject',
    'deviation.subject_kind',
    'deviation.relation',
    'deviation.object',
    'deviation.family',
    'deviation.surprise_bits',
    'deviation.observed',
    'deviation.expected',
    'deviation.peer_expected',
    'deviation.active_days',
    'deviation.coverage',
    'deviation.privileged',
    'deviation.shadow',
    'deviation.origin_source_type',
    'deviation.definition_id',
    'deviation.definition_version',
    'deviation.baseline_version',
    'metadata.log_source',
    'timestamp',
  ]),
};

// NAN-1427: pinned columns always included in the reduced field-stats request
// for logs so the "Selected" section stays complete (OCSF 1.10.0 canonical set).
export const FIELD_STATS_PINNED_COLUMNS: string[] = Array.from(SELECTED_FIELDS_OCSF);

/** Pinned columns for a given dataset; non-log datasets have compact schemas so
 *  we let the backend enumerate all fields rather than hardcoding log columns. */
export function pinnedColumnsForDataset(dataset?: string): string[] | undefined {
  if (!dataset || dataset === 'logs') return FIELD_STATS_PINNED_COLUMNS;
  return undefined;
}

function SectionHdr({
  label,
  count,
  tooltip,
  collapsible,
  open,
  onToggle,
}: {
  label: string;
  count: number;
  tooltip: string;
  collapsible?: boolean;
  open?: boolean;
  onToggle?: () => void;
}) {
  const cls =
    'pt-2 pb-1 px-1 font-mono text-[9.5px] tracking-[0.12em] uppercase text-muted-foreground/60 font-semibold flex items-center gap-1.5';
  const inner = (
    <>
      {collapsible && (
        <ChevronDown
          className={cn('w-3 h-3 transition-transform', open ? '' : '-rotate-90')}
        />
      )}
      {label}
      <span className="ml-auto tabular-nums">{count}</span>
    </>
  );
  return collapsible ? (
    <button
      type="button"
      onClick={onToggle}
      title={tooltip}
      aria-expanded={open}
      className={cn(cls, 'w-full hover:text-muted-foreground transition-colors')}
    >
      {inner}
    </button>
  ) : (
    <div className={cls} title={tooltip}>{inner}</div>
  );
}

export function FieldsPanel({
  fieldStats,
  baseFieldStats,
  isAggregateQuery,
  showBaseFields,
  onToggleShowBaseFields,
  expandedFields,
  onToggleField,
  onAddToQuery,
  onGroupBy,
  isExpanded,
  onToggleExpanded,
  isLoading = false,
  isLoadingMore = false,
  query,
  timeRange,
  onFetchFieldValues,
  isReducedFieldSet = false,
  statsGap,
  dataset,
  requestId,
  onLoadAllFields,
}: FieldsPanelProps) {
  const [searchTerm, setSearchTerm] = useState('');
  // Extended/Unmapped (on-demand JSON fields) collapse to a single header by
  // default — there can be dozens and they'd swamp the rail. A filter term
  // force-opens the section so matches always surface.
  const [openOnDemand, setOpenOnDemand] = useState<Set<OnDemandBucket>>(() => new Set());
  const toggleOnDemand = useCallback((bucket: OnDemandBucket) => {
    setOpenOnDemand(prev => {
      const next = new Set(prev);
      if (next.has(bucket)) next.delete(bucket);
      else next.add(bucket);
      return next;
    });
  }, []);
  const [openFreeformGroups, setOpenFreeformGroups] = useState<Set<string>>(() => new Set());
  const toggleFreeformGroup = useCallback((root: string) => {
    setOpenFreeformGroups(prev => {
      const next = new Set(prev);
      if (next.has(root)) next.delete(root);
      else next.add(root);
      return next;
    });
  }, []);
  const [openMenuKey, setOpenMenuKey] = useState<string | null>(null);
  // Whether the open value-menu's label shows the full (un-clamped) value.
  // Resets whenever a different menu opens — only one menu is open at a time.
  const [labelValueExpanded, setLabelValueExpanded] = useState(false);
  const [expandedValueFields, setExpandedValueFields] = useState<Set<string>>(new Set());
  // Pin the active schema's key fields under "Selected" (NAN-1241). Cached app-wide.
  const { data: schemaFields } = useQuery({
    queryKey: ['schema-fields'],
    queryFn: () => api.getSchemaFields(),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const normalizedDataset = dataset === 'deviation' ? 'deviations' : dataset;
  const selectedFieldSet =
    normalizedDataset && normalizedDataset !== 'logs' && SELECTED_FIELDS_BY_DATASET[normalizedDataset]
      ? SELECTED_FIELDS_BY_DATASET[normalizedDataset]
      : schemaFields?.schema === 'udm'
        ? SELECTED_FIELDS_UDM
        : SELECTED_FIELDS_OCSF;
  // Per-source RBAC scoping (NAN-1802): mark restricted source_type values in
  // the field-value picker so analysts see which sources are visibility-scoped.
  // Only fetched for admins with `source_scopes:view` — others get an empty set
  // (and no 403). An empty restricted registry = allow-all.
  const { hasPermission } = useAuth();
  const { data: restrictedResp } = useQuery({
    queryKey: ['source-scopes-restricted'],
    queryFn: () => api.sourceScopes.listRestricted(),
    enabled: hasPermission('source_scopes:view'),
    staleTime: 5 * 60 * 1000,
  });
  const restrictedSourceTypes = useMemo(
    () => new Set((restrictedResp?.restricted ?? []).map((r) => r.source_type)),
    [restrictedResp],
  );
  // Server-side field values (fetched on-demand when field is expanded)
  const [serverFieldValues, setServerFieldValues] = useState<Map<string, ServerFieldValues>>(new Map());

  // Fetch field values when a field is expanded
  useEffect(() => {
    if (!onFetchFieldValues || !query || !timeRange) return;

    // Find fields that are expanded but don't have server values yet
    for (const field of expandedFields) {
      const existing = serverFieldValues.get(field);
      if (!existing) {
        // Start loading
        setServerFieldValues(prev => new Map(prev).set(field, { values: [], loading: true }));

        onFetchFieldValues(field, query, timeRange.start, timeRange.end)
          .then(response => {
            setServerFieldValues(prev => new Map(prev).set(field, {
              // Empty string is "field absent", not a value — don't render
              // "-" rows (percentages stay server-relative: "X% of all
              // matching events", which remains honest after the drop).
              values: response.values.filter(v => v.value !== ''),
              loading: false
            }));
          })
          .catch(error => {
            setServerFieldValues(prev => new Map(prev).set(field, {
              values: [],
              loading: false,
              error: error.message
            }));
          });
      }
    }
  }, [expandedFields, query, timeRange, onFetchFieldValues, serverFieldValues]);

  // Clear server values when field stats or dataset change (i.e., new search completed)
  // Don't clear on query keystroke - only when actual results or dataset change
  useEffect(() => {
    setServerFieldValues(new Map());
  }, [fieldStats, dataset]);

  // Helper to get values to display for a field (server values if available, else client-side)
  const getFieldValues = useCallback((stat: FieldStat): { values: FieldValueInfo[]; loading: boolean; isServerData: boolean } => {
    const serverData = serverFieldValues.get(stat.field);
    if (serverData && serverData.values.length > 0) {
      return { values: serverData.values, loading: false, isServerData: true };
    }
    if (serverData?.loading) {
      return { values: stat.topValues, loading: true, isServerData: false };
    }
    // Fall back to client-side values
    return { values: stat.topValues, loading: false, isServerData: false };
  }, [serverFieldValues]);

  // NAN-1503: ext.* (UDM) / unmapped (OCSF) JSON keys never come back in field
  // stats — those only enumerate explicit table columns. Pull the key list and
  // merge any not surfaced as a real column in as on-demand entries so they're
  // discoverable + expandable.
  // NAN-1505/1510: scope enumeration to the active search QUERY + window (keyed on
  // both) so the list matches what a field expand can return. Keying on the window
  // alone (1505) listed ext keys from other source types in the window that then
  // expanded empty; passing the query scopes it to the same predicate as the
  // per-field value fetch. Only fetch while the panel is open.
  // NAN-3299: the names only merge into a built field index (see baseStats
  // below), so wait for one — before it the panel would fetch for the pre-run
  // window and again for the run's own. The signal aborts a superseded fetch.
  const hasFieldIndex = (showBaseFields ? baseFieldStats : fieldStats).length > 0;
  const onDemandEnabled = !!onFetchFieldValues && !!timeRange && isExpanded && hasFieldIndex;
  const isOcsf = schemaFields?.schema === 'ocsf';
  const knownSchemaFields = useMemo(
    () =>
      schemaFields && schemaFields.schema !== 'udm'
        ? new Set(schemaFields.fields.map((f) => f.name))
        : undefined,
    [schemaFields],
  );
  // NAN-5485: the inventories carry their completeness; a partial list is
  // labelled in its section, never shown as if it were every field.
  const inventoryRequest = (bucket: 'spill' | 'extended') => ({
    query: query ?? '',
    start: timeRange?.start ?? '',
    end: timeRange?.end ?? '',
    ...(bucket === 'extended' ? { bucket } : {}),
    ...(requestId ? { request_id: requestId } : {}),
    ...(dataset && dataset !== 'logs' ? { dataset } : {}),
  });
  const { data: extInventory, isError: extInventoryFailed } = useQuery({
    queryKey: ['ext-field-inventory', dataset ?? 'logs', query, timeRange?.start, timeRange?.end],
    queryFn: ({ signal }) => api.getFieldInventory(inventoryRequest('spill'), signal),
    staleTime: 5 * 60 * 1000,
    enabled: onDemandEnabled,
  });
  const extFieldNames = extInventory?.names;
  // NAN-5265: OCSF's Extended bucket — valid attributes stored in the `event`
  // JSON without a promoted column. Discovered on demand like the spill; UDM
  // has no such inventory (its Extended bucket is the `ext` spill above).
  const { data: extendedInventory, isError: extendedInventoryFailed } = useQuery({
    queryKey: ['extended-field-inventory', dataset ?? 'logs', query, timeRange?.start, timeRange?.end],
    queryFn: ({ signal }) => api.getFieldInventory(inventoryRequest('extended'), signal),
    staleTime: 5 * 60 * 1000,
    enabled: onDemandEnabled && isOcsf,
  });
  const extendedFieldNames = extendedInventory?.names;
  // Which inventory feeds which section: OCSF Extended = `event` attributes,
  // Unmapped = the spill; UDM's Extended section IS the `ext` spill.
  const sectionInventory: Record<OnDemandBucket, DynamicFieldInventory | undefined> = {
    extended: isOcsf ? extendedInventory : extInventory,
    unmapped: isOcsf ? extInventory : undefined,
  };
  const sectionFailed: Record<OnDemandBucket, boolean> = {
    extended: isOcsf ? extendedInventoryFailed : extInventoryFailed,
    unmapped: isOcsf ? extInventoryFailed : false,
  };

  const baseStats = showBaseFields ? baseFieldStats : fieldStats;
  // Merge in the on-demand JSON fields (deduped against real columns) once a
  // search has produced a field index — before that we keep the clean "run a
  // query" empty state. NAN-1504/5265: the API returns bare spill keys and
  // `buildOnDemandFields` adds the `ext.` / `unmapped.` namespace exactly once,
  // so the sidebar name matches the inspector's and is the query form.
  const mergedStats = useMemo<FieldStat[]>(() => {
    const visibleBase = baseStats.filter((s) => !isInternalBookkeepingField(s.field));
    // Wait for the profile: before it resolves, an OCSF spill key would be
    // namespaced as UDM `ext.` and filed under the wrong section.
    if (visibleBase.length === 0 || !schemaFields) return visibleBase;
    const present = new Set(visibleBase.map(s => s.field));
    const onDemand: FieldStat[] = buildOnDemandFields(extFieldNames, extendedFieldNames, isOcsf, present)
      .filter(({ field }) => !isInternalBookkeepingField(field))
      .map(({ field, bucket }) => ({ field, count: 0, uniqueCount: 0, topValues: [], onDemand: true, bucket }));
    return onDemand.length > 0 ? [...visibleBase, ...onDemand] : visibleBase;
  }, [baseStats, extFieldNames, extendedFieldNames, isOcsf, schemaFields]);

  const displayStats = searchTerm
    ? mergedStats.filter(stat => {
        const needle = searchTerm.toLowerCase();
        const info = formatVendorField(stat.field, {
          knownSchemaFields,
          isOcsf,
          isVendorHint: stat.bucket === 'unmapped',
        });
        return (
          stat.field.toLowerCase().includes(needle) ||
          info.displayName.toLowerCase().includes(needle) ||
          stat.topValues.some(v => v.value.toLowerCase().includes(needle))
        );
      })
    : mergedStats;

  // NAN-1503: filtering for a field that isn't in the reduced column set used to
  // dead-end on "Execute a query to build the field index" — the full-inventory
  // fetch ("Show all fields") lived only in the non-empty branch, so it was
  // unreachable. When a filter term matches no *real* column and the set is
  // still reduced, auto-trigger the full fetch so the field surfaces. (ext
  // matches don't count — a real column may still be hiding in the unindexed
  // remainder.) isReducedFieldSet flips false once the full set arrives, so this
  // fires at most once per search.
  const hasRealMatch = displayStats.some(s => !s.onDemand);
  // Fetch at most once per distinct (search, filter-term): isLoadingMore toggles
  // true→false around the request, and a failed fetch leaves isReducedFieldSet
  // true, either of which would otherwise re-fire this effect into a loop.
  // NAN-1509: key by query+time-range too, not just the term — otherwise the same
  // filter term across a NEW reduced search (component still mounted) is blocked
  // forever and never auto-fetches.
  const autoFetchKey = `${dataset ?? 'logs'}|${query ?? ''}|${timeRange?.start ?? ''}|${timeRange?.end ?? ''}|${searchTerm}`;
  const autoFetchedForRef = useRef<string | null>(null);
  useEffect(() => {
    if (
      searchTerm &&
      isReducedFieldSet &&
      !isLoadingMore &&
      !hasRealMatch &&
      onLoadAllFields &&
      autoFetchedForRef.current !== autoFetchKey
    ) {
      autoFetchedForRef.current = autoFetchKey;
      onLoadAllFields();
    }
  }, [autoFetchKey, searchTerm, isReducedFieldSet, isLoadingMore, hasRealMatch, onLoadAllFields]);

  return (
    <div className="search-workspace-section flex flex-col min-h-0 pr-1 max-h-[calc(100dvh-var(--search-sticky-top,2.5rem)-5.5rem)] overflow-y-auto">
      <div className={isExpanded ? 'p-1' : 'p-2'}>
        <div className="flex items-center gap-2 font-mono text-[10.5px] tracking-[0.12em] uppercase text-foreground/70 font-semibold pb-2 border-b border-border mb-1 pt-1 px-1">
          <button
            onClick={onToggleExpanded}
            className={cn('flex items-center gap-2 transition-colors', isExpanded ? 'hover:text-foreground' : 'text-primary hover:text-primary/80')}
            title={isExpanded ? 'Collapse field index' : 'Expand field index'}
          >
            <Filter className="w-[12px] h-[12px] text-muted-foreground"/>
            <span>Fields</span>
            <span className="text-muted-foreground/60 text-[10px] normal-case tracking-normal">{displayStats.length}</span>
          </button>
          {isExpanded && (
            <div className="ml-auto flex items-center gap-2">
              {isAggregateQuery && baseFieldStats.length > 0 && (
                <button
                  onClick={onToggleShowBaseFields}
                  className={cn(
                    'text-[10px] px-2 py-0.5 rounded-sm transition-all normal-case tracking-normal',
                    showBaseFields ? 'bg-primary/15 text-primary' : 'bg-foreground/5 text-muted-foreground hover:text-primary'
                  )}
                >
                  Base scan
                </button>
              )}
              <button
                onClick={onToggleExpanded}
                aria-label="Collapse fields"
                className="w-5 h-5 flex items-center justify-center rounded-sm text-muted-foreground hover:bg-foreground/5 hover:text-foreground"
              >
                <ChevronLeft className="w-[11px] h-[11px]"/>
              </button>
            </div>
          )}
        </div>
        {isExpanded && statsGapNote(statsGap) && (
          <p className="px-1 pb-1 font-mono text-[10.5px] text-muted-foreground" data-testid="fields-stats-gap">
            {statsGapNote(statsGap)}
          </p>
        )}
        {isExpanded && (
          <div className="mb-1">
            <div className="relative px-2 py-1.5 my-1 flex items-center gap-1.5 font-mono text-[12px] bg-foreground/[0.02] border border-border rounded-sm">
              <Search className="w-[12px] h-[12px] text-muted-foreground/70 flex-shrink-0" />
              <input
                type="text"
                placeholder="Filter…"
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="flex-1 bg-transparent outline-none text-foreground placeholder:text-muted-foreground/50 font-mono text-[12px] min-w-0"
              />
              {searchTerm && (
                <button
                  onClick={() => setSearchTerm('')}
                  className="w-4 h-4 flex items-center justify-center rounded-sm hover:bg-foreground/5 text-muted-foreground hover:text-foreground flex-shrink-0"
                >
                  <X className="w-3 h-3" />
                </button>
              )}
            </div>
            {isLoadingMore && (
              <div className="flex items-center gap-1.5 px-2 py-1 text-[10.5px] text-muted-foreground animate-in fade-in duration-300">
                <LoadingIcon className="w-3 h-3" />
                <span>Indexing more fields…</span>
              </div>
            )}
          </div>
        )}
        {isExpanded && <div>
          {isLoading ? (
            <div className="flex items-center justify-center gap-2 py-4 text-muted-foreground">
              <LoadingIcon className="w-4 h-4" />
              <span className="text-[12px] font-mono">Indexing fields...</span>
            </div>
          ) : displayStats.length === 0 ? (
            isLoadingMore ? (
              // NAN-1503: filter matched nothing in the reduced set and the
              // full-inventory fetch is in flight — show progress, not the
              // "run a query" dead-end.
              <div className="flex items-center justify-center gap-2 py-4 text-muted-foreground">
                <LoadingIcon className="w-4 h-4" />
                <span className="text-[12px] font-mono">Indexing all fields…</span>
              </div>
            ) : searchTerm ? (
              <p className="text-muted-foreground text-[11.5px] font-mono py-4 text-center">No fields match “{searchTerm}”</p>
            ) : (
              <p className="text-muted-foreground text-[11.5px] font-mono py-4 text-center">Execute a query to build the field index</p>
            )
          ) : (() => {
            const selectedStats = displayStats.filter(s => selectedFieldSet.has(s.field));
            // Under OCSF 1.9+ (`nano-ocsf`), all mapped OCSF fields are first-class native
            // columns — fold on-demand `extended` OCSF attributes directly into `Available`
            // so only true `unmapped.*` vendor extras sit in a separate collapsible section.
            const availableStats = displayStats.filter(
              s =>
                !selectedFieldSet.has(s.field) &&
                (!s.onDemand || (isOcsf && (s.bucket ?? 'extended') === 'extended')),
            );
            const onDemandSections: { bucket: OnDemandBucket; label: string; tooltip: string; stats: FieldStat[] }[] = isOcsf
              ? [
                  {
                    bucket: 'unmapped',
                    label: FIELD_BUCKET_LABELS.unmapped,
                    tooltip: FIELD_BUCKET_TOOLTIPS.unmapped,
                    stats: displayStats.filter(s => s.onDemand && s.bucket === 'unmapped'),
                  },
                ]
              : [
                  {
                    bucket: 'extended',
                    label: FIELD_BUCKET_LABELS.extended,
                    tooltip: extendedTooltip(false),
                    stats: displayStats.filter(s => s.onDemand && (s.bucket ?? 'extended') === 'extended'),
                  },
                  {
                    bucket: 'unmapped',
                    label: FIELD_BUCKET_LABELS.unmapped,
                    tooltip: FIELD_BUCKET_TOOLTIPS.unmapped,
                    stats: displayStats.filter(s => s.onDemand && s.bucket === 'unmapped'),
                  },
                ];
            const renderRow = (stat: FieldStat, labelOverride?: string) => {
              const isOpen = expandedFields.has(stat.field);
              const vendorInfo = formatVendorField(stat.field, {
                knownSchemaFields,
                isOcsf,
                isVendorHint: stat.bucket === 'unmapped',
              });
              const queryField = vendorInfo.queryName;
              // Expanding a field fetches its values on-demand over the FULL
              // window (exact, unbounded). Once loaded, derive cardinality/events
              // from them: this both populates on-demand ext fields (which carry
              // no precomputed stats, NAN-1503) AND corrects real-column stats,
              // whose bulk numbers are a fast bounded sample on large windows
              // (NAN-1506). Exact unless the value list hit the fetch cap → "N+".
              const serverData = serverFieldValues.get(stat.field);
              const loadedValues = serverData?.values ?? [];
              const hasLoaded = loadedValues.length > 0;
              // NAN-1510: an on-demand (ext) field whose fetch completed with no
              // values (a key present but empty in the matched rows) → read "No
              // values" instead of a stuck "loaded on demand". Scoped to
              // stat.onDemand so a real column (which falls back to client-side
              // topValues when server values are empty) doesn't claim "No values"
              // while still rendering rows; excludes the error case so a failed
              // fetch isn't masked as empty.
              const loadedEmpty =
                !!stat.onDemand && !!serverData && !serverData.loading && !serverData.error && loadedValues.length === 0;
              const loadedCapped = loadedValues.length >= ON_DEMAND_VALUE_LIMIT;
              const plus = hasLoaded && loadedCapped ? '+' : '';
              const displayUnique = hasLoaded
                ? loadedValues.length
                : stat.onDemand
                  ? null
                  : stat.uniqueCount;
              const displayCount = hasLoaded
                ? loadedValues.reduce((s, v) => s + v.count, 0)
                : stat.onDemand
                  ? null
                  : stat.count;
              return (
              <div key={stat.field}>
                <div
                  data-testid="field-row"
                  data-field={stat.field}
                  data-query-field={queryField}
                  className={cn(
                    'flex items-center py-1.5 px-1 font-mono text-[12px] gap-2 cursor-pointer rounded-sm transition-colors',
                    isOpen ? 'bg-primary/8 text-primary' : 'text-foreground hover:bg-foreground/[0.03]'
                  )}
                  onClick={() => onToggleField(stat.field)}
                >
                  <span className={cn(
                    'text-[14px] leading-none w-3 inline-block text-center transition-transform shrink-0',
                    isOpen ? 'text-primary rotate-90' : 'text-muted-foreground/70'
                  )}>›</span>
                  <FieldName
                    name={stat.field}
                    displayOverride={labelOverride}
                    knownSchemaFields={knownSchemaFields}
                    isOcsf={isOcsf}
                    isVendorHint={stat.bucket === 'unmapped'}
                    truncate
                    className="flex-1 min-w-0"
                  />
                  <span
                    className={cn('text-[10.5px]', isOpen ? 'text-primary' : 'text-muted-foreground')}
                    title={
                      stat.onDemand && !hasLoaded
                        ? 'Expand to load values'
                        : `${(displayUnique ?? 0).toLocaleString()}${plus} unique values`
                    }
                  >
                    {serverData?.loading ? (
                      <LoadingIcon className="w-3 h-3" />
                    ) : hasLoaded ? (
                      `${formatCardinality(displayUnique ?? 0)}${plus}`
                    ) : stat.onDemand ? (
                      // Values load on expand: a distribution glyph (previews the
                      // value bars the expanded view shows) instead of a bare
                      // `{ }` glyph that read as a value.
                      <BarChart2 className="w-3 h-3 text-muted-foreground/50" />
                    ) : isLoadingMore && stat.uniqueCount === 0 ? (
                      <LoadingIcon className="w-3 h-3" />
                    ) : (
                      formatCardinality(stat.uniqueCount)
                    )}
                  </span>
                </div>

                {isOpen && (
                  <div className="mt-1 mb-2 pl-3 pr-1 py-1 border-l border-primary/25 anim-slide space-y-0.5">
                    <div className="flex items-center gap-2 pb-1 mb-1 font-mono text-[10px] text-muted-foreground">
                      <span className="text-muted-foreground/80">
                        {serverData?.error
                          ? `Failed to load values: ${serverData.error}`
                          : loadedEmpty
                            ? 'No values in this search'
                            : displayUnique == null
                              ? 'Values loaded on demand'
                              : `${displayUnique.toLocaleString()}${plus} unique · ${(displayCount ?? 0).toLocaleString()}${plus} events`}
                      </span>
                      {/* NAN-2209: field-scoped group-by. The value rows below
                          filter on ONE value; this aggregates the whole field,
                          which is the move analysts previously had to hand-write
                          as `| stats count by <field>`. */}
                      {onGroupBy && (
                        <button
                          type="button"
                          onClick={(e) => { e.stopPropagation(); onGroupBy(queryField); }}
                          className="ml-auto flex items-center gap-1 text-muted-foreground/70 cursor-pointer px-0.5 hover:text-primary"
                          title={`Group results by ${vendorInfo.displayName}`}
                          aria-label={`Group by ${vendorInfo.displayName}`}
                        >
                          <GroupIcon className="w-3 h-3" />
                          <span>group by</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={(e) => { e.stopPropagation(); onToggleField(stat.field); }}
                        className={cn(
                          'text-muted-foreground/60 cursor-pointer px-0.5 hover:text-foreground',
                          !onGroupBy && 'ml-auto'
                        )}
                        aria-label={`Collapse ${stat.field}`}
                      >
                        <X className="w-3 h-3" />
                      </button>
                    </div>
                    {(() => {
                      const { values: fieldValues, loading: fieldLoading } = getFieldValues(stat);
                      const isShowingAll = expandedValueFields.has(stat.field);
                      const valuesToShow = isShowingAll
                        ? fieldValues
                        : fieldValues.slice(0, INITIAL_VALUES_SHOWN);
                      const hasMore = fieldValues.length > INITIAL_VALUES_SHOWN;
                      const remainingCount = fieldValues.length - INITIAL_VALUES_SHOWN;

                      return (
                        <>
                          {fieldLoading && valuesToShow.length === 0 && (
                            <div className="flex items-center gap-2 p-1.5 text-xs text-muted-foreground">
                              <LoadingIcon className="w-3 h-3" />
                              <span>Loading values...</span>
                            </div>
                          )}
                          {fieldLoading && valuesToShow.length > 0 && (
                            <div className="flex items-center gap-1.5 px-1.5 pb-1 text-[11px] text-muted-foreground">
                              <LoadingIcon className="w-3 h-3" />
                              <span>Loading full stats…</span>
                            </div>
                          )}
                          {valuesToShow.map((valueInfo, idx) => {
                            const menuKey = `${stat.field}-${idx}`;
                            return (
                              <DropdownMenu
                                key={idx}
                                open={openMenuKey === menuKey}
                                onOpenChange={(open) => { setOpenMenuKey(open ? menuKey : null); setLabelValueExpanded(false); }}
                              >
                                <DropdownMenuTrigger asChild>
                                  <div
                                    data-testid="field-value-row"
                                    data-field={stat.field}
                                    data-value={valueInfo.value}
                                    className={cn(
                                      'grid grid-cols-[1fr_auto] gap-1.5 items-center py-[3px] px-1.5 font-mono text-[11px] cursor-pointer rounded-sm relative transition-colors isolate',
                                      openMenuKey === menuKey ? 'bg-primary/8' : 'hover:bg-foreground/5'
                                    )}
                                    onContextMenu={(e) => {
                                      e.preventDefault();
                                      setOpenMenuKey(menuKey);
                                      setLabelValueExpanded(false);
                                    }}
                                  >
                                    <span className="min-w-0 flex items-center gap-1.5">
                                      <span className="text-str whitespace-nowrap overflow-hidden text-ellipsis" title={valueInfo.value}>
                                        {valueInfo.value}
                                      </span>
                                      {(stat.field === 'source_type' ||
                                        stat.field === 'sourcetype' ||
                                        stat.field === 'deviation.origin_source_type') &&
                                        restrictedSourceTypes.has(valueInfo.value) && (
                                          <span
                                            className="shrink-0 inline-flex items-center gap-0.5 h-[13px] px-1 rounded-[3px] bg-amber-500/12 text-amber-500 text-[8.5px] uppercase tracking-wider"
                                          >
                                            <EyeOff className="w-[8px] h-[8px]" />
                                            <Term id="restricted-source" nested>Restricted</Term>
                                          </span>
                                        )}
                                    </span>
                                    <span className="text-muted-foreground text-right text-[10px] tabular-nums">
                                      {valueInfo.percentage.toFixed(1)}%
                                    </span>
                                    <span
                                      aria-hidden
                                      className="absolute bottom-0 left-0 h-full rounded-sm -z-10 pointer-events-none"
                                      style={{
                                        width: `${Math.min(100, Math.max(0, valueInfo.percentage))}%`,
                                        background: 'color-mix(in srgb, var(--foreground) 4%, transparent)',
                                      }}
                                    />
                                  </div>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="start" className="min-w-[180px] max-w-[340px] p-1">
                                  <DropdownMenuLabel className="px-2 py-1 text-[11px] tracking-normal normal-case text-muted-foreground font-normal">
                                    {vendorInfo.displayName} ={' '}
                                    <span
                                      className={cn(
                                        'text-primary font-medium break-all',
                                        // Only box/clamp large values — short ones stay
                                        // inline (`duration = 358` reads on one line).
                                        valueInfo.value.length > 240 &&
                                          (labelValueExpanded
                                            ? 'block max-h-[40vh] overflow-y-auto'
                                            : 'line-clamp-6')
                                      )}
                                    >
                                      {valueInfo.value}
                                    </span>
                                    {valueInfo.value.length > 240 && (
                                      <button
                                        type="button"
                                        onClick={(e) => { e.preventDefault(); e.stopPropagation(); setLabelValueExpanded(v => !v); }}
                                        className="mt-1 flex items-center gap-1 text-[10.5px] text-muted-foreground hover:text-primary transition-colors"
                                      >
                                        <ChevronDown className={cn('w-3 h-3 transition-transform', labelValueExpanded && 'rotate-180')} />
                                        {labelValueExpanded ? 'Show less' : 'Show all'}
                                      </button>
                                    )}
                                  </DropdownMenuLabel>
                                  <DropdownMenuSeparator className="-mx-1 my-1 h-px bg-border" />
                                  <DropdownMenuItem
                                    onClick={() => onAddToQuery(queryField, valueInfo.value, false)}
                                    className="cursor-pointer gap-1.5 px-2 py-1 text-[12px]"
                                  >
                                    <Plus className="w-[13px] h-[13px]" />
                                    <span>Add to filter</span>
                                    <DropdownMenuShortcut className="text-[10.5px]">⏎</DropdownMenuShortcut>
                                  </DropdownMenuItem>
                                  <DropdownMenuItem
                                    onClick={() => onAddToQuery(queryField, valueInfo.value, true)}
                                    className="cursor-pointer gap-1.5 px-2 py-1 text-[12px]"
                                  >
                                    <Minus className="w-[13px] h-[13px]" />
                                    <span>Exclude</span>
                                    <DropdownMenuShortcut className="text-[10.5px]">⇧⏎</DropdownMenuShortcut>
                                  </DropdownMenuItem>
                                  <DropdownMenuItem
                                    onClick={() => { void copyText(valueInfo.value); }}
                                    className="cursor-pointer gap-1.5 px-2 py-1 text-[12px]"
                                  >
                                    <Copy className="w-[13px] h-[13px]" />
                                    <span>Copy value</span>
                                    <DropdownMenuShortcut className="text-[10.5px]">⌘C</DropdownMenuShortcut>
                                  </DropdownMenuItem>
                                </DropdownMenuContent>
                              </DropdownMenu>
                            );
                          })}
                          {!fieldLoading && hasMore && (
                            <button
                              onClick={(e) => {
                                e.stopPropagation();
                                setExpandedValueFields(prev => {
                                  const next = new Set(prev);
                                  if (isShowingAll) {
                                    next.delete(stat.field);
                                  } else {
                                    next.add(stat.field);
                                  }
                                  return next;
                                });
                              }}
                              className="w-full text-left p-1.5 text-xs text-primary hover:bg-accent rounded-lg transition-all flex items-center gap-2"
                            >
                              <ChevronDown className={`w-3 h-3 transition-transform ${isShowingAll ? 'rotate-180' : ''}`} />
                              <span>{isShowingAll ? 'Show less' : `Show ${remainingCount} more`}</span>
                            </button>
                          )}
                        </>
                      );
                    })()}
                  </div>
                )}
              </div>
              );
            };
            return (
              <>
                {selectedStats.length > 0 && (
                  <>
                    <SectionHdr label="Selected" count={selectedStats.length} tooltip={FIELD_BUCKET_TOOLTIPS.core} />
                    {selectedStats.map(s => renderRow(s))}
                  </>
                )}
                {availableStats.length > 0 && (() => {
                  // Carbon-19 P1-2: when OCSF folds `extended` into `Available`, surface any
                  // partial/error state of the extended inventory instead of dropping it silently.
                  const availablePartial = isOcsf
                    ? partialInventoryNote(sectionInventory.extended, sectionFailed.extended)
                    : null;
                  const topLevelAvailable: FieldStat[] = [];
                  const freeformGroups = new Map<string, FieldStat[]>();
                  for (const s of availableStats) {
                    const root = freeformGroupRoot(s.field);
                    if (root) {
                      const list = freeformGroups.get(root);
                      if (list) list.push(s);
                      else freeformGroups.set(root, [s]);
                    } else {
                      topLevelAvailable.push(s);
                    }
                  }
                  const groupedEntries = Array.from(freeformGroups.entries()).sort(([a], [b]) => a.localeCompare(b));
                  return (
                    <>
                      <SectionHdr
                        label={availablePartial ? 'Available · partial' : 'Available'}
                        count={availableStats.length}
                        tooltip={
                          availablePartial
                            ? `${FIELD_BUCKET_TOOLTIPS.core} ${availablePartial}`
                            : FIELD_BUCKET_TOOLTIPS.core
                        }
                      />
                      {topLevelAvailable.map(s => renderRow(s))}
                      {groupedEntries.map(([root, groupStats]) => {
                        const forcedOpen = !!searchTerm;
                        const open = forcedOpen || openFreeformGroups.has(root);
                        const prefixWithDot = `${root}.`;
                        return (
                          <div key={root} data-testid={`field-group-${root}`}>
                            <button
                              type="button"
                              onClick={() => { if (!forcedOpen) toggleFreeformGroup(root); }}
                              aria-expanded={open}
                              disabled={forcedOpen}
                              title={`${groupStats.length} nested dynamic payload fields under ${root}.*`}
                              className={cn(
                                'w-full flex items-center py-1.5 px-1 font-mono text-[12px] gap-2 rounded-sm text-muted-foreground transition-colors text-left',
                                forcedOpen ? 'cursor-default' : 'cursor-pointer hover:text-foreground hover:bg-foreground/[0.03]',
                              )}
                            >
                              <span
                                className={cn(
                                  'text-[14px] leading-none w-3 inline-block text-center transition-transform shrink-0',
                                  open ? 'text-primary rotate-90' : 'text-muted-foreground/70',
                                )}
                              >
                                ›
                              </span>
                              <span className="flex-1 whitespace-nowrap overflow-hidden text-ellipsis">
                                {root}.*
                              </span>
                              <span className="text-[10.5px] tabular-nums text-muted-foreground">
                                {groupStats.length}
                              </span>
                            </button>
                            {open && (
                              <div className="pl-3 ml-2 border-l border-border/60">
                                {groupStats.map(s =>
                                  renderRow(
                                    s,
                                    s.field.startsWith(prefixWithDot)
                                      ? s.field.slice(prefixWithDot.length)
                                      : s.field,
                                  ),
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </>
                  );
                })()}
                {onDemandSections.map(({ bucket, label, tooltip, stats: sectionStats }) => {
                  /* On-demand JSON fields, bucketed like the inspector
                     (NAN-5265): Extended = UDM `ext.*` / valid non-promoted
                     OCSF attributes; Unmapped = OCSF `unmapped.*` only.
                     Collapsed by default (there can be dozens); a filter term
                     force-opens so matches always show. Values load on expand
                     (NAN-1506). */
                  const partial = partialInventoryNote(sectionInventory[bucket], sectionFailed[bucket]);
                  if (sectionStats.length === 0 && !partial) return null;
                  const open = !!searchTerm || openOnDemand.has(bucket);
                  return (
                    <div key={bucket}>
                      <SectionHdr
                        label={partial ? `${label} · partial` : label}
                        count={sectionStats.length}
                        tooltip={partial ? `${tooltip} ${partial}` : tooltip}
                        collapsible
                        open={open}
                        onToggle={() => toggleOnDemand(bucket)}
                      />
                      {open && sectionStats.map(s => renderRow(s))}
                    </div>
                  );
                })}
                {isReducedFieldSet && onLoadAllFields && (
                  /* Teaser for the unindexed remainder (NAN-1427 reduced
                     fetch): kept LAST so the fading ghost rows trail off at the
                     bottom of the list — above a populated section they read as
                     "hidden content" contradicting the rows right below. Ghosts
                     pulse while the full-inventory fetch is in flight. */
                  <div className="relative mt-1 pb-1">
                    <div
                      aria-hidden
                      className="px-1 pt-0.5 [mask-image:linear-gradient(to_bottom,black_20%,transparent)]"
                    >
                      {[68, 46, 72].map((w, i) => (
                        <div
                          key={w}
                          className={`flex items-center justify-between gap-8 py-[7px] ${
                            isLoadingMore ? 'animate-pulse' : ''
                          }`}
                          style={{ opacity: 0.65 - i * 0.2 }}
                        >
                          <span
                            className="h-[7px] rounded-full bg-foreground/15"
                            style={{ width: `${w}%` }}
                          />
                          <span className="h-[7px] w-7 rounded-full bg-foreground/10" />
                        </div>
                      ))}
                    </div>
                    <div className="absolute inset-x-0 bottom-0 flex justify-center">
                      {isLoadingMore ? (
                        <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-muted-foreground bg-card border border-border rounded-md px-2.5 py-1">
                          <LoadingIcon className="w-3 h-3" />
                          Indexing fields…
                        </span>
                      ) : (
                        <button
                          onClick={onLoadAllFields}
                          title="Stats now cover only the columns in your results. Load stats for every field."
                          className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-foreground bg-card border border-border-2 rounded-md px-2.5 py-1 hover:border-primary/50 hover:text-primary transition-colors"
                        >
                          <ChevronDown className="w-3 h-3" />
                          Show all fields
                        </button>
                      )}
                    </div>
                  </div>
                )}
              </>
            );
          })()}
        </div>}
        {!isExpanded && (
          <div className="flex items-center justify-center mt-2">
            <span className="font-mono text-[10.5px] text-muted-foreground px-1.5 py-0.5 border border-border rounded-sm">
              {displayStats.length}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
