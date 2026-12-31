// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-521 — NOC dashboard view restyled against design-ref/noc-dash.html.
// Visual layer rebuilt to redesign density tokens; data fetching, drilldown,
// auto-refresh, edit-mode plumbing, and share/settings dialogs preserved.

import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import { useParams, useSearchParams, useNavigate } from 'react-router-dom';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { useIsOcsfOptional, useKnownSchemaFieldsOptional } from '@/hooks/useSchemaFieldMap';
import { dashboardHasVariables } from '@/lib/dashboard-first-run-hint';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { MetaRow } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { ScheduleReportDialog } from '@/components/reports/ScheduleReportDialog';
import { DateTimeRangePicker } from '@/components/ui/date-time-range-picker';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { GridLayout, Panel, VisualizationRenderer, DashboardEditor, buildSearchUrl, VariableControls, DashboardShareDialog, ObsMetricWidget, metricSeriesToRows } from '@/components/dashboard';
import { getBaseSearch, unsearchableFieldMessage } from '@/lib/npl-pipeline';
import { extractDrilldownBaseQuery, unsearchableFilterFields } from '@/components/dashboard/drilldown';
import type { PanelDataState, DrilldownPayload } from '@/components/dashboard/Panel';
import { substituteVariables as substituteQueryVariables } from '@/components/dashboard/variable-substitution';
import {
  ArrowLeft,
  CircleAlert,
  Clock,
  Download,
  MoreHorizontal,
  Pencil,
  RefreshCw,
  Settings,
  Share2,
  Shield,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu';
import { toast as sonnerToast } from 'sonner';
import { useToast } from '@/hooks/use-toast';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import { useDashboard, usePanelQuery, useBatchPanelQuery, useExportDashboard, useUpdateDashboard, toApiTimeRange, type TimeRangeValue } from '@/hooks/use-api';
import {
  dashboardConcurrencyLimit,
  isBatchEndpointUnsupported,
  isBatchPanelRateLimited,
  partitionFastKpiBatch,
  prioritizePanelsForLoad,
  runSlidingWindowPool,
} from '@/components/dashboard/panel-loader';
import {
  DEFAULT_DASHBOARD_TIME_RANGE,
  hydrateDashboardTimeRange,
} from '@/lib/dashboard-time-range';
import { useRecentlyViewedDashboards } from '@/hooks/useRecentlyViewedDashboards';
import { useRecordActivity } from '@/hooks/useRecentActivity';
import { formatRelativeUTC } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import type { Dashboard, PanelConfig, LayoutItem, DashboardShareResult, UpdateDashboardRequest, TimeRange, SerializedTimeRange } from '@/lib/api';
import { api } from '@/lib/api';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { dashboardEditActions, dashboardSummary, dashboardViewActions, summarizeRows as summarizeRowsForPivt } from './dashboards/dashboardsPivt';
import { searchPivotAction } from './alerts/alertsPivt';
import { isDashboardConflictError } from '@/lib/api/dashboards';
import { FormSheet } from '@/components/ui/detail-sheet';
import { Notice } from '@/components/ui/notice';

type AutoRefreshInterval = '30s' | '1m' | '5m' | '15m' | 'off';

// DSH8/DSH40/DSH52 (CONTRACT 4): the view stores a little extra per-panel metadata
// alongside PanelDataState so <Panel> can render cache/truncation transparency and
// carry the substituted query + resolved window into "Open in Search".
type ViewPanelDataState = PanelDataState & {
  cached?: boolean;
  cacheAgeSecs?: number;
  truncated?: boolean;
  totalCount?: number;
  resolvedQuery?: string;
  effectiveTimeRange?: { start: string; end: string };
  // DSH6/DSH53: the search service's column order (group-by fields first,
  // aggregates last) so VisualizationRenderer classifies label/value columns
  // deterministically and tables render in query order, not alphabetically.
  columnOrder?: string[];
};

// DSH25: resolve a panel's persisted custom range — new relative
// SerializedTimeRange (preset stays rolling) OR legacy absolute { start, end } —
// to an absolute window at query time.
function resolvePanelCustomRange(
  cr: TimeRange | SerializedTimeRange | undefined,
  fallback: TimeRange,
): TimeRange {
  if (!cr) return fallback;
  if ('type' in cr) {
    return toApiTimeRange(hydrateDashboardTimeRange(cr));
  }
  return cr;
}

const AUTO_REFRESH_OPTIONS: { value: AutoRefreshInterval; label: string; ms: number | null }[] = [
  { value: 'off', label: 'Off', ms: null },
  { value: '30s', label: '30 seconds', ms: 30000 },
  { value: '1m', label: '1 minute', ms: 60000 },
  { value: '5m', label: '5 minutes', ms: 300000 },
  { value: '15m', label: '15 minutes', ms: 900000 },
];

/**
 * NAN-5637: true once the fetch for the current route `id` has finished.
 * `useDashboard` keeps the previous dashboard's data when `id` changes and
 * only turns `loading` on in its effect, so for one render the old dashboard
 * looks loaded under the new URL. A fetch for `id` is seen when `loading`
 * turns on with that id; done when it turns off again.
 */
function useLoadedForRoute(id: string | undefined, loading: boolean): boolean {
  const fetching = useRef<string | undefined>(undefined);
  const [loadedId, setLoadedId] = useState<string | undefined>(undefined);
  useEffect(() => {
    if (loading) fetching.current = id;
    else if (fetching.current === id) setLoadedId(id);
  }, [id, loading]);
  // A refetch of the same id keeps it true (same dashboard, newer data).
  return id !== undefined && loadedId === id;
}

export function DashboardView() {
  const { id } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const navigate = useNavigate();
  const { toast } = useToast();
  
  const isEditMode = searchParams.get('edit') === 'true';
  
  const { data: dashboard, loading, error, refetch } = useDashboard(id);
  const { mutate: executePanelQuery } = usePanelQuery();
  const { mutate: executeBatchPanelQuery } = useBatchPanelQuery();
  const { storageEngine } = useDeploymentFlags();
  const isOcsf = useIsOcsfOptional();
  const knownSchemaFields = useKnownSchemaFieldsOptional();
  const storageEngineRef = useRef(storageEngine);
  storageEngineRef.current = storageEngine;
  const { mutate: exportDashboard } = useExportDashboard();
  const { mutate: updateDashboard, loading: updatingSettings } = useUpdateDashboard();
  const { addRecentDashboard } = useRecentlyViewedDashboards();
  const { recordView } = useRecordActivity();

  // Set page title
  useDocumentTitle(dashboard?.name || 'Dashboard', [dashboard?.id]);
  useBreadcrumbTitle(dashboard?.name);

  const [timeRange, setTimeRange] = useState<TimeRangeValue>(DEFAULT_DASHBOARD_TIME_RANGE);
  const [autoRefresh, setAutoRefresh] = useState<AutoRefreshInterval>('off');
  const [panelData, setPanelData] = useState<Map<string, ViewPanelDataState>>(new Map());
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [variableValues, setVariableValues] = useState<Record<string, string>>({});
  // DSH24: unsaved-editor-changes state, lifted from DashboardEditor so the
  // edit-mode wrapper Back button + a beforeunload guard can protect edits.
  const [editorDirty, setEditorDirty] = useState(false);
  const [showEditDiscard, setShowEditDiscard] = useState(false);
  // NAN-711: dashboards default to NOT auto-running on open. The user picks
  // variables / time range and clicks Run before any panel queries fire.
  // `hasRunOnce` flips to true on the first explicit Run; afterwards the
  // existing time-range / variable-change effects re-run panels normally.
  // Dashboards opting INTO auto-run set `layout.autoRun = true` and start
  // with `hasRunOnce = true` so panels fire on initial mount as before.
  const [hasRunOnce, setHasRunOnce] = useState(false);

  // Settings dialog state
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsForm, setSettingsForm] = useState({
    name: '',
    description: '',
  });

  // Share dialog state
  const [shareDialogOpen, setShareDialogOpen] = useState(false);
  // NAN-1793: schedule this dashboard as a recurring HTML report.
  const [scheduleOpen, setScheduleOpen] = useState(false);

  const autoRefreshRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // NAN-1183 lazy-load: run panel queries on demand as panels scroll into view.
  // The dashboard body (overflow-auto) is the IntersectionObserver root.
  const [scrollRoot, setScrollRoot] = useState<HTMLElement | null>(null);
  const visiblePanelIds = useRef<Set<string>>(new Set());       // panels currently in view
  const inFlightPanels = useRef<Set<string>>(new Set());        // dedup guard
  const pendingReload = useRef<Map<string, boolean>>(new Map()); // DSH5: reload once in-flight fetch settles (value = bypassCache)
  const loadedEpoch = useRef<Map<string, number>>(new Map());   // params-epoch each panel last loaded at
  const paramsEpoch = useRef(0);                                // monotonically bumped on refresh / switch / params change
  const bypassCacheEpochRef = useRef<number | null>(null);      // P3 #5: preserve bypass_cache for off-screen panels scrolled in after manual Refresh
  const unmountedRef = useRef(false);
  useEffect(() => {
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
    };
  }, []);
  const dashboardIdRef = useRef(dashboard?.id);
  dashboardIdRef.current = dashboard?.id;
  const panelDataRef = useRef(panelData);                       // mirror, for the observer-failure safety net
  useEffect(() => {
    panelDataRef.current = panelData;
  }, [panelData]);
  // Live mirror of hasRunOnce so the visibility callback reads the committed
  // value, not a value captured before a queued setHasRunOnce(true) flushes.
  const hasRunOnceRef = useRef(hasRunOnce);
  useEffect(() => {
    hasRunOnceRef.current = hasRunOnce;
  }, [hasRunOnce]);

  // Track dashboard view in recently viewed list (local + server)
  useEffect(() => {
    if (id && dashboard && !isEditMode) {
      addRecentDashboard(id);
      recordView('dashboard', id, dashboard.name, {
        panel_count: dashboard.panels?.length || 0,
      });
    }
  }, [id, dashboard, isEditMode, addRecentDashboard, recordView]);

  // Seed (and re-seed after save) the toolbar time range from the saved
  // default. Skip while in edit mode because DashboardEditor owns its own
  // range state. After save: edit mode flips off AND defaultTimeRange has
  // updated, so this fires once and the toolbar matches the new default.
  useEffect(() => {
    if (!dashboard?.id) return;
    if (isEditMode) return;
    setTimeRange(hydrateDashboardTimeRange(dashboard.layout?.defaultTimeRange));
  }, [dashboard?.id, dashboard?.layout?.defaultTimeRange, isEditMode]);

  // Seed any variable defaults not already chosen, WITHOUT clobbering existing
  // user selections (DSH23: cross-dashboard resets are handled by the
  // dashboard-id effect below, not here). DSH16: guard against a malformed
  // imported layout whose `variables` isn't an array.
  useEffect(() => {
    const variables = dashboard?.layout?.variables;
    if (!Array.isArray(variables)) return;
    setVariableValues(prev => {
      let changed = false;
      const next = { ...prev };
      for (const variable of variables) {
        if (variable.defaultValue && next[variable.name] === undefined) {
          next[variable.name] = variable.defaultValue;
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [dashboard?.layout?.variables]);

  // Handle share - copy URL to clipboard
  const handleShare = useCallback(async () => {
    const shareUrl = `${window.location.origin}/dashboards/${id}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      toast({
        title: 'Link copied',
        description: 'Dashboard URL has been copied to clipboard',
      });
    } catch {
      toast({
        title: 'Failed to copy',
        description: 'Could not copy URL to clipboard',
        variant: 'destructive',
      });
    }
  }, [id, toast]);

  // Handle opening settings dialog
  const handleOpenSettings = useCallback(() => {
    if (!dashboard) return;
    setSettingsForm({
      name: dashboard.name,
      description: dashboard.description || '',
    });
    setSettingsOpen(true);
  }, [dashboard]);

  // Handle saving settings
  const handleSaveSettings = useCallback(async () => {
    if (!id || !dashboard) return;
    const trimmedDesc = settingsForm.description.trim();
    // CONTRACT 2 / DSH13: send explicit `null` to CLEAR the description
    // (undefined would leave it unchanged via COALESCE). DSH9: send the
    // last-seen updated_at for optimistic concurrency; a mismatch → 409. Cast
    // because the TS request type predates the clearable/concurrency fields.
    const data = {
      name: settingsForm.name.trim(),
      description: trimmedDesc === '' ? null : trimmedDesc,
      expected_updated_at: dashboard.updated_at,
    } as unknown as UpdateDashboardRequest;
    try {
      await updateDashboard({ id, data });
      toast({
        title: 'Settings saved',
        description: 'Dashboard settings have been updated',
      });
      setSettingsOpen(false);
      refetch();
    } catch (err) {
      if (isDashboardConflictError(err)) {
        toast({
          title: 'Dashboard changed on server',
          description: 'Someone else updated this dashboard. Reload before saving.',
          variant: 'destructive',
        });
      } else {
        toast({
          title: 'Failed to save',
          description: err instanceof Error ? err.message : 'Failed to update settings',
          variant: 'destructive',
        });
      }
    }
  }, [id, dashboard, settingsForm, updateDashboard, toast, refetch]);

  // Handle export - download dashboard as JSON
  const handleExport = useCallback(async () => {
    if (!id) return;
    try {
      const exportData = await exportDashboard(id);
      const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${dashboard?.name || 'dashboard'}-export.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      toast({
        title: 'Dashboard exported',
        description: 'Dashboard has been downloaded as JSON',
      });
    } catch (err) {
      toast({
        title: 'Export failed',
        description: err instanceof Error ? err.message : 'Failed to export dashboard',
        variant: 'destructive',
      });
    }
  }, [id, dashboard?.name, exportDashboard, toast]);

  // Build the resolved variable map (`values[name] ?? defaultValue ?? ''`).
  const resolveVariableValuesMap = useCallback((): Record<string, string> | undefined => {
    const variables = dashboard?.layout?.variables;
    if (!Array.isArray(variables) || variables.length === 0) return undefined;
    const values: Record<string, string> = {};
    for (const variable of variables) {
      values[variable.name] = variableValues[variable.name] ?? variable.defaultValue ?? '';
    }
    return values;
  }, [dashboard?.layout?.variables, variableValues]);
  const resolveVariableValuesMapRef = useRef(resolveVariableValuesMap);
  useEffect(() => {
    resolveVariableValuesMapRef.current = resolveVariableValuesMap;
  }, [resolveVariableValuesMap]);

  // Substitute variables via the SHARED module (CONTRACT 5) — quote-aware, only
  // touches DEFINED names, quotes/escapes per target query mode (nPL vs SQL)
  // and SQL dialect (`duckdb` on nano/spool vs `clickhouse`), and applies
  // boolean-safe empty-value semantics for nPL.
  const substituteVariables = useCallback((query: string, queryMode: 'piped' | 'sql' = 'piped'): string => {
    const values = resolveVariableValuesMap();
    if (!values) return query;
    const sqlDialect = storageEngineRef.current === 'nanostore' ? 'duckdb' : 'clickhouse';
    return substituteQueryVariables(query, values, Object.keys(values), queryMode, sqlDialect);
  }, [resolveVariableValuesMap]);

  // P0-5: memoize the resolved API time range passed to VariableControls so
  // unrelated DashboardView re-renders (e.g. panels finishing load) don't mint
  // a fresh `new Date()` object and re-trigger every query variable.
  const timeRangeStartMs = timeRange.start?.getTime();
  const timeRangeEndMs = timeRange.end?.getTime();
  const variableTimeRange = useMemo(
    () => toApiTimeRange(timeRange),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [timeRange.type, timeRange.preset, timeRangeStartMs, timeRangeEndMs, timeRange.refreshedAt],
  );

  // Resolved dashboard variable values & defined names (excluding reserved
  // `$value`/`$field`) for single-pass drilldown template expansion.
  const drilldownVariables = useMemo(() => {
    const vars = dashboard?.layout?.variables;
    if (!Array.isArray(vars) || vars.length === 0) {
      return { values: undefined, definedNames: undefined };
    }
    const definedNames = vars
      .map(v => v.name)
      .filter(name => name !== 'value' && name !== 'field');
    if (definedNames.length === 0) {
      return { values: undefined, definedNames: undefined };
    }
    const values: Record<string, string> = {};
    for (const variable of vars) {
      if (variable.name === 'value' || variable.name === 'field') continue;
      values[variable.name] = variableValues[variable.name] ?? variable.defaultValue ?? '';
    }
    return { values, definedNames };
  }, [dashboard?.layout?.variables, variableValues]);

  // DSH5: keep the latest time range + substitution fn in refs so a fetch that
  // resolves after a params change (or a reload triggered from an older callback
  // closure) always builds the request from CURRENT params — never a superseded
  // window. `fetchPanelData` reads these refs instead of closing over the values.
  const timeRangeRef = useRef(timeRange);
  useEffect(() => { timeRangeRef.current = timeRange; }, [timeRange]);
  const substituteVariablesRef = useRef(substituteVariables);
  useEffect(() => { substituteVariablesRef.current = substituteVariables; }, [substituteVariables]);

  // DSH46: the footer "Updated …" stamp reflects the most recent panel fetch,
  // not render time. Undefined until at least one panel has actually loaded.
  const lastUpdated = useMemo(() => {
    let latest: Date | undefined;
    for (const state of panelData.values()) {
      if (state.lastRefresh && (!latest || state.lastRefresh > latest)) {
        latest = state.lastRefresh;
      }
    }
    return latest;
  }, [panelData]);

  // Fetch data for a single panel. `bypassCache` is threaded from a manual
  // Refresh (CONTRACT 4) and sent as `bypass_cache` on the panel-query request,
  // so a user-initiated refresh skips the server-side result cache (DSH8/DSH52).
  const fetchPanelData = useCallback(async (panel: PanelConfig, bypassCache = false) => {
    // DSH5: capture the params-epoch at the START of the fetch. If it advances
    // (time-range / variable change) before the response lands, the result is
    // for a superseded window and must be discarded rather than rendered.
    const startedEpoch = paramsEpoch.current;
    const isStale = () => paramsEpoch.current !== startedEpoch;

    setPanelData(prev => {
      const newMap = new Map(prev);
      newMap.set(panel.id, { status: 'loading' });
      return newMap;
    });

    try {
      // DSH5: read the CURRENT time range from the ref (not a closure) so a
      // reload after a params change queries the current window.
      const currentApiTimeRange = toApiTimeRange(timeRangeRef.current);
      const effectiveTimeRange = panel.timeRangeMode === 'custom' && panel.customTimeRange
        ? resolvePanelCustomRange(panel.customTimeRange, currentApiTimeRange)
        : currentApiTimeRange;

      // NAN-1540: obs_metric widgets fetch from the metrics-v2 timeseries
      // endpoint (not the nPL/SQL panel-query path). Series are stashed as one
      // row per series so they ride the existing panelData Map; ObsMetricWidget
      // reconstructs them via rowsToMetricSeries.
      if (panel.visualizationType === 'obs_metric' && panel.metricConfig) {
        const mc = panel.metricConfig;
        const resp = await api.observability.queryMetricsV2({
          metric_name: mc.metric_name,
          time_range: effectiveTimeRange,
          service_name: mc.service_name,
          step_secs: mc.step_secs,
          agg: mc.agg,
          group_by: mc.group_by,
          filters: mc.filters,
        });
        if (isStale()) return; // DSH5: superseded — don't render stale-window data
        const rows = metricSeriesToRows(resp.series ?? []);
        const hasPoints = rows.some(
          r => Array.isArray(r.points) && (r.points as unknown[]).length > 0
        );
        setPanelData(prev => {
          const newMap = new Map(prev);
          newMap.set(panel.id, {
            status: hasPoints ? 'success' : 'empty',
            data: rows,
            lastRefresh: new Date(),
            effectiveTimeRange,
          });
          return newMap;
        });
        return;
      }

      // Substitute variables client-side (CONTRACT 5) with the CURRENT values
      // (via ref, so a post-change reload uses current selections), respecting
      // panel queryMode (`piped` nPL vs `sql`) and active SQL dialect. If SQL
      // mode fires before deployment flags hydrate (`storageEngine === undefined`),
      // defer SQL substitution to the server (which always knows its engine).
      const deferSqlToServer =
        panel.queryMode === 'sql' && storageEngineRef.current === undefined;
      const deferredVariables = deferSqlToServer
        ? resolveVariableValuesMapRef.current()
        : undefined;
      const substitutedQuery = deferSqlToServer
        ? panel.query
        : substituteVariablesRef.current(panel.query, panel.queryMode);

      const response = await executePanelQuery({
        query: substitutedQuery,
        query_mode: panel.queryMode,
        time_range: effectiveTimeRange,
        variables: deferredVariables,
        bypass_cache: bypassCache,
      });
      if (isStale()) return; // DSH5: superseded — discard this response

      // DSH8/DSH40/DSH52 (CONTRACT 1/4): read cache + truncation metadata. Typed
      // via a local view so this compiles regardless of when the shared
      // PanelQueryResponse type gains these fields.
      const meta = response as typeof response & {
        cached?: boolean;
        cache_age_secs?: number;
        truncated?: boolean;
        column_order?: string[];
      };

      setPanelData(prev => {
        const newMap = new Map(prev);
        newMap.set(panel.id, {
          status: response.results.length > 0 ? 'success' : 'empty',
          data: response.results,
          // DSH52: don't stamp "Updated just now" on a cache hit — surface the
          // cache age instead (Panel renders the "cached · refresh" affordance).
          lastRefresh: meta.cached ? undefined : new Date(),
          cached: meta.cached,
          cacheAgeSecs: meta.cache_age_secs,
          truncated: meta.truncated,
          totalCount: response.total_count,
          resolvedQuery: substitutedQuery,
          effectiveTimeRange,
          columnOrder: meta.column_order,
        });
        return newMap;
      });
    } catch (err) {
      if (isStale()) return; // DSH5: superseded — don't render a stale error
      setPanelData(prev => {
        const newMap = new Map(prev);
        // NAN-712: ApiClientError carries `code` and `details`. Threading
        // them through the panel data state lets the Panel component
        // recognize structured errors (e.g. UNSCOPED_PREVALENCE) and
        // render an instructive empty state instead of a generic banner.
        const errorCode =
          err && typeof err === 'object' && 'code' in err && typeof err.code === 'string'
            ? err.code
            : undefined;
        const errorDetails =
          err && typeof err === 'object' && 'details' in err
            ? (err as { details?: unknown }).details
            : undefined;
        newMap.set(panel.id, {
          status: 'error',
          error: err instanceof Error ? err.message : 'Failed to fetch data',
          errorCode,
          errorDetails,
          lastRefresh: new Date(),
        });
        return newMap;
      });
    }
    // Reads timeRange / substituteVariables via refs (DSH5) so its identity is
    // stable across params changes; only executePanelQuery affects it.
  }, [executePanelQuery]);

  // NAN-1183: load one panel, de-duplicated against in-flight requests, stamping
  // the params-epoch it was fetched at so a later refresh/visibility check knows
  // whether it's stale. Stamps on completion (success or error) to avoid loops.
  //
  // DSH5: if a params-epoch bump arrives WHILE this panel is already in flight,
  // record a pending reload and re-run with the current params once the in-flight
  // fetch settles — so a time-range/variable change is never silently swallowed.
  const loadPanel = useCallback(async (panel: PanelConfig, bypassCache = false) => {
    if (inFlightPanels.current.has(panel.id)) {
      const prevBypass = pendingReload.current.get(panel.id) ?? false;
      pendingReload.current.set(panel.id, prevBypass || bypassCache);
      return;
    }
    inFlightPanels.current.add(panel.id);
    const epoch = paramsEpoch.current;
    try {
      await fetchPanelData(panel, bypassCache);
    } finally {
      inFlightPanels.current.delete(panel.id);
      loadedEpoch.current.set(panel.id, epoch);
      // Re-run if params advanced during the fetch, or a reload was requested
      // while this one was in flight (DSH5). Only while still on-screen.
      const queuedBypass = pendingReload.current.get(panel.id);
      const hadQueued = pendingReload.current.delete(panel.id);
      const superseded = hadQueued || epoch !== paramsEpoch.current;
      if (superseded && visiblePanelIds.current.has(panel.id)) {
        void loadPanel(panel, queuedBypass ?? bypassCache);
      }
    }
  }, [fetchPanelData]);

  // Execute co-windowed piped KPI cards in a single batch-query round-trip on
  // `nano/spool` (with automatic fallback to individual panelQuery calls if an
  // older API pod returns 404/405/501 during a rolling upgrade, or per-panel
  // single-panel retry if individual panels inside HTTP 200 were rate-limited).
  const loadFastKpiBatch = useCallback(async (
    panels: PanelConfig[],
    concurrency: number,
    startedEpoch: number,
    bypassCache = false,
    requireVisible = true,
  ) => {
    const eligible: PanelConfig[] = [];
    for (const panel of panels) {
      if (inFlightPanels.current.has(panel.id)) {
        const prevBypass = pendingReload.current.get(panel.id) ?? false;
        pendingReload.current.set(panel.id, prevBypass || bypassCache);
      } else {
        eligible.push(panel);
      }
    }
    if (eligible.length === 0) return;
    const isStale = () => unmountedRef.current || paramsEpoch.current !== startedEpoch;
    if (eligible.length < 2) {
      await runSlidingWindowPool(
        eligible,
        concurrency,
        panel => loadPanel(panel, bypassCache),
        isStale,
      );
      return;
    }

    const startedDashboardId = dashboardIdRef.current;
    const effectiveTimeRange = toApiTimeRange(timeRangeRef.current);
    const resolvedQueries = new Map<string, string>();
    for (const panel of eligible) {
      inFlightPanels.current.add(panel.id);
      resolvedQueries.set(panel.id, substituteVariablesRef.current(panel.query, panel.queryMode));
    }

    setPanelData(prev => {
      const newMap = new Map(prev);
      for (const panel of eligible) {
        newMap.set(panel.id, { status: 'loading' });
      }
      return newMap;
    });

    let fallbackToSingle = false;
    const rateLimitedPanels: PanelConfig[] = [];
    const rateLimitedIds = new Set<string>();
    const retryBypass = new Map<string, boolean>();
    try {
      const batchResp = await executeBatchPanelQuery({
        panels: eligible.map(panel => ({
          panel_id: panel.id,
          query: resolvedQueries.get(panel.id) ?? panel.query,
          query_mode: panel.queryMode,
          time_range: effectiveTimeRange,
          bypass_cache: bypassCache,
        })),
      });
      if (!isStale()) {
        const byId = new Map(batchResp.results.map(item => [item.panel_id, item]));
        for (const panel of eligible) {
          const entry = byId.get(panel.id);
          if (!entry?.response && isBatchPanelRateLimited(entry?.error)) {
            rateLimitedPanels.push(panel);
            rateLimitedIds.add(panel.id);
          }
        }
        setPanelData(prev => {
          const newMap = new Map(prev);
          for (const panel of eligible) {
            if (rateLimitedIds.has(panel.id)) {
              // Keep card in 'loading' while single-panel retry (`retryOn429`) runs below.
              continue;
            }
            const entry = byId.get(panel.id);
            if (entry?.response) {
              const response = entry.response;
              newMap.set(panel.id, {
                status: response.results.length > 0 ? 'success' : 'empty',
                data: response.results,
                lastRefresh: response.cached ? undefined : new Date(),
                cached: response.cached,
                cacheAgeSecs: response.cache_age_secs,
                truncated: response.truncated,
                totalCount: response.total_count,
                resolvedQuery: resolvedQueries.get(panel.id),
                effectiveTimeRange,
                columnOrder: response.column_order,
              });
            } else {
              const err = entry?.error;
              newMap.set(panel.id, {
                status: 'error',
                error: err?.message ?? 'Failed to fetch data',
                errorCode: err?.code,
                errorDetails: err?.details,
                lastRefresh: new Date(),
              });
            }
          }
          return newMap;
        });
      }
    } catch (err) {
      if (isBatchEndpointUnsupported(err)) {
        fallbackToSingle = true;
      } else if (!isStale()) {
        const errorCode =
          err && typeof err === 'object' && 'code' in err && typeof err.code === 'string'
            ? err.code
            : undefined;
        const errorDetails =
          err && typeof err === 'object' && 'details' in err
            ? (err as { details?: unknown }).details
            : undefined;
        const message = err instanceof Error ? err.message : 'Failed to fetch data';
        setPanelData(prev => {
          const newMap = new Map(prev);
          for (const panel of eligible) {
            newMap.set(panel.id, {
              status: 'error',
              error: message,
              errorCode,
              errorDetails,
              lastRefresh: new Date(),
            });
          }
          return newMap;
        });
      }
    } finally {
      for (const panel of eligible) {
        inFlightPanels.current.delete(panel.id);
        if (fallbackToSingle || rateLimitedIds.has(panel.id)) {
          // Capture any queued `bypassCache: true` before clearing so the single-panel
          // fallback / 429 retry below does not drop a manual Refresh triggered mid-flight.
          if (pendingReload.current.get(panel.id)) {
            retryBypass.set(panel.id, true);
          }
          pendingReload.current.delete(panel.id);
        } else {
          loadedEpoch.current.set(panel.id, startedEpoch);
          const queuedBypass = pendingReload.current.get(panel.id);
          const hadQueued = pendingReload.current.delete(panel.id);
          const superseded = hadQueued || startedEpoch !== paramsEpoch.current;
          if (
            superseded &&
            !unmountedRef.current &&
            dashboardIdRef.current === startedDashboardId &&
            visiblePanelIds.current.has(panel.id)
          ) {
            void loadPanel(panel, queuedBypass ?? bypassCache);
          }
        }
      }
    }

    // P1 #5 + P2-15: on 404/405/501 rolling-upgrade fallback OR per-panel 429 inside
    // HTTP 200 batch response, route affected panels through individual `loadPanel`
    // (`panelQuery`, which wraps `retryOn429`), gating only on unmount / dashboard
    // switch so KPI panels are never stranded in `'loading'` or prematurely errored.
    const singleRetryPanels = fallbackToSingle ? eligible : rateLimitedPanels;
    if (
      singleRetryPanels.length > 0 &&
      !unmountedRef.current &&
      dashboardIdRef.current === startedDashboardId
    ) {
      const retryTargets = requireVisible
        ? singleRetryPanels.filter(panel => visiblePanelIds.current.has(panel.id))
        : singleRetryPanels;
      await runSlidingWindowPool(
        retryTargets,
        concurrency,
        panel => loadPanel(panel, (retryBypass.get(panel.id) ?? false) || bypassCache),
        () => unmountedRef.current || dashboardIdRef.current !== startedDashboardId,
      );
    }
  }, [executeBatchPanelQuery, loadPanel]);

  const loadPanelsWithStrategy = useCallback(async (
    targets: PanelConfig[],
    layoutItems: LayoutItem[] | undefined,
    startedEpoch: number,
    bypassCache = false,
    requireVisible = true,
  ) => {
    const engine = storageEngineRef.current;
    const concurrency = dashboardConcurrencyLimit(engine);
    const prioritized = prioritizePanelsForLoad(targets, layoutItems);
    const { batchPanels, streamPanels } = partitionFastKpiBatch(prioritized, engine);
    const isSuperseded = () => unmountedRef.current || paramsEpoch.current !== startedEpoch;
    await Promise.all([
      batchPanels.length > 0
        ? loadFastKpiBatch(batchPanels, concurrency, startedEpoch, bypassCache, requireVisible)
        : Promise.resolve(),
      runSlidingWindowPool(
        streamPanels,
        concurrency,
        panel => loadPanel(panel, bypassCache),
        isSuperseded,
      ),
    ]);
  }, [loadFastKpiBatch, loadPanel]);

  // Refresh visible panels with KPI-first prioritization and a sliding-window
  // concurrency pool (10 on `nano/spool`, 4 preserved on ClickHouse; zero wave
  // barriers). NAN-1183: lazy — only (re)loads panels currently in view;
  // off-screen panels load on demand when scrolled to. Bumps the epoch so
  // off-screen panels re-fetch with current params next time they become visible.
  // P2-16: manual toolbar Refresh passes `bypassCache = true` so analysts can
  // force a live refresh past settled 3600s cache entries.
  const refreshAllPanels = useCallback(async (bypassCache = false) => {
    if (!dashboard?.panels || dashboard.panels.length === 0) return;

    const targets = dashboard.panels.filter(panel => visiblePanelIds.current.has(panel.id));
    if (targets.length === 0) return; // nothing visible yet — observers drive the initial load

    // Bump the epoch only once we know we're reloading something, so off-screen
    // panels aren't marked stale by a refresh that loaded nothing.
    paramsEpoch.current += 1;
    const refreshEpoch = paramsEpoch.current;
    bypassCacheEpochRef.current = bypassCache ? refreshEpoch : null;
    setIsRefreshing(true);
    try {
      await loadPanelsWithStrategy(targets, dashboard.layout.items, refreshEpoch, bypassCache);
    } finally {
      // P2 #10: only clear the spinner if no newer refresh superseded this one.
      if (!unmountedRef.current && paramsEpoch.current === refreshEpoch) {
        setIsRefreshing(false);
      }
    }
  }, [dashboard?.panels, dashboard?.layout.items, loadPanelsWithStrategy]);

  // NAN-711: only opt into the initial auto-fetch when the dashboard's layout
  // explicitly sets autoRun=true. Otherwise the user has to click Run, which
  // flips `hasRunOnce` to true for subsequent time-range / variable updates.
  //
  // Always reset `hasRunOnce` based on the current dashboard's autoRun flag so
  // navigating between dashboards within the same DashboardView instance
  // (e.g. via an in-app dashboard switcher that doesn't trigger a route
  // unmount) doesn't carry "I already ran" state from the previous dashboard
  // into a fresh one.
  useEffect(() => {
    if (isEditMode) return;
    // DSH23: reset variable selections to THIS dashboard's defaults when the
    // dashboard changes in place — otherwise the previous dashboard's selections
    // (e.g. host=web1) silently filter the new dashboard's panels.
    const variables = dashboard?.layout?.variables;
    const defaults: Record<string, string> = {};
    if (Array.isArray(variables)) {
      for (const variable of variables) {
        if (variable.defaultValue) defaults[variable.name] = variable.defaultValue;
      }
    }
    setVariableValues(defaults);

    if (!dashboard?.panels) return;
    // Clear stale panelData across dashboard switches so previous dashboard
    // results never leak into `lastUpdated`, shared panel IDs, or the IO safety net.
    panelDataRef.current = new Map();
    setPanelData(new Map());

    // NAN-1183: prune visibility tracking to panels belonging to THIS dashboard
    // (never wiping already-reported visible panels of the current dashboard,
    // which used to make `autoRun` a no-op until the 1.5s fallback timer).
    const currentPanelIds = new Set(dashboard.panels.map(p => p.id));
    for (const pid of visiblePanelIds.current) {
      if (!currentPanelIds.has(pid)) {
        visiblePanelIds.current.delete(pid);
      }
    }
    inFlightPanels.current.clear();
    pendingReload.current.clear();
    loadedEpoch.current.clear();
    // P2 #10: advance monotonically instead of resetting to 0 so in-flight
    // responses from the previous dashboard can never match the new epoch.
    paramsEpoch.current += 1;
    bypassCacheEpochRef.current = null;
    setIsRefreshing(false);
    const shouldAutoRun = dashboard?.layout?.autoRun === true;
    // Sync ref downward immediately when moving to a non-autoRun dashboard so
    // the refresh effect below never fires stale queries on the same commit.
    // For autoRun=true, let `hasRunOnce` commit so Effect 2 runs the full
    // KPI-first batch once without bypassing batching via individual IO callbacks.
    if (!shouldAutoRun) {
      hasRunOnceRef.current = false;
    }
    setHasRunOnce(shouldAutoRun);
    // Deliberately keyed only on dashboard id + edit mode so metadata refetches
    // of the same dashboard never clear panel state or reset user variable picks.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dashboard?.id, isEditMode]);

  // Refresh when dashboard, time range, variables, or `hasRunOnce` change —
  // only AFTER the user has triggered an initial run (or autoRun is enabled).
  // Without this guard, hydrating the time range or seeding variable defaults
  // would fire panels before the user clicks Run, defeating NAN-711.
  useEffect(() => {
    if (!hasRunOnce || !hasRunOnceRef.current) return;
    if (dashboard?.panels && dashboard.panels.length > 0 && !isEditMode) {
      refreshAllPanels();
    }
    // `refreshAllPanels` and `dashboard.panels` intentionally omitted so panel
    // identity churn from metadata refetches doesn't trigger extra full reloads.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dashboard?.id, timeRange, substituteVariables, isEditMode, hasRunOnce]);

  // Auto-refresh setup
  useEffect(() => {
    if (autoRefreshRef.current) {
      clearInterval(autoRefreshRef.current);
      autoRefreshRef.current = null;
    }

    if (isEditMode) return; // Don't auto-refresh in edit mode

    // NAN-711: auto-refresh ticks should not fire panels until the user has
    // run the dashboard at least once. Otherwise enabling 30s auto-refresh on
    // a freshly-opened dashboard would defeat the no-auto-run default.
    if (!hasRunOnce) return;

    const option = AUTO_REFRESH_OPTIONS.find(o => o.value === autoRefresh);
    if (!option?.ms) return;

    autoRefreshRef.current = setInterval(() => {
      // DSH50: don't fire full panel-query batches in a hidden/background tab —
      // it burns per-user admission slots and triggers 429 retries that slow the
      // active tab. Ticks resume on the visibilitychange handler below.
      if (document.hidden) return;
      refreshAllPanels();
    }, option.ms);

    // DSH50: on returning to a visible tab, refresh once so data isn't stale
    // after several skipped background ticks.
    const onVisibility = () => {
      if (!document.hidden) refreshAllPanels();
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      if (autoRefreshRef.current) {
        clearInterval(autoRefreshRef.current);
      }
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [autoRefresh, refreshAllPanels, isEditMode, hasRunOnce]);

  // NAN-1183: a panel entered/left the viewport. On enter, load it if the user
  // has run the dashboard and it isn't already current for this params-epoch.
  const onPanelVisibilityChange = useCallback((panelId: string, visible: boolean) => {
    if (!visible) {
      visiblePanelIds.current.delete(panelId);
      return;
    }
    visiblePanelIds.current.add(panelId);
    if (!hasRunOnceRef.current) return;
    if (loadedEpoch.current.get(panelId) === paramsEpoch.current) return;
    const panel = dashboard?.panels.find(p => p.id === panelId);
    if (panel) {
      void loadPanel(panel, bypassCacheEpochRef.current === paramsEpoch.current);
    }
  }, [dashboard?.panels, loadPanel]);

  // NAN-1183 safety net: if the IntersectionObserver never reports any panel
  // visible (e.g. an unexpected scroll-root), fall back to eager batched loading
  // so the dashboard still populates — worst case behaves like the pre-lazy path.
  useEffect(() => {
    if (!hasRunOnce || isEditMode || !dashboard?.panels?.length) return;
    const timer = setTimeout(() => {
      // Only fall back if nothing is loaded or in flight — i.e. the observer
      // genuinely never fired. Off-screen panels staying lazy is intended.
      if (panelDataRef.current.size > 0 || inFlightPanels.current.size > 0) return;
      void loadPanelsWithStrategy(
        dashboard.panels,
        dashboard.layout.items,
        paramsEpoch.current,
        false,
        false,
      );
    }, 1500);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hasRunOnce, isEditMode, dashboard?.id]);

  // DSH24: warn on browser close / refresh while the editor has unsaved changes.
  // (The app uses BrowserRouter, so useBlocker isn't available for SPA nav —
  // the edit-mode Back button routes through handleEditBack's confirm instead.)
  useEffect(() => {
    if (!isEditMode || !editorDirty) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = '';
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [isEditMode, editorDirty]);

  // Handle edit mode toggle
  const handleEnterEditMode = useCallback(() => {
    setSearchParams({ edit: 'true' });
  }, [setSearchParams]);

  const handleExitEditMode = useCallback(() => {
    setEditorDirty(false);
    setSearchParams({});
    refetch(); // Refresh dashboard data after editing
  }, [setSearchParams, refetch]);

  const handleSaveComplete = useCallback(() => {
    setEditorDirty(false);
    setSearchParams({});
    refetch();
  }, [setSearchParams, refetch]);

  // DSH24: the edit-mode wrapper Back button routes through here so unsaved
  // edits prompt a confirm instead of being discarded. Back from the editor
  // is this dashboard's view mode: never history (-1), which leaves the app
  // when the editor was opened from a deep link.
  const handleEditBack = useCallback(() => {
    if (editorDirty) {
      setShowEditDiscard(true);
    } else {
      handleExitEditMode();
    }
  }, [editorDirty, handleExitEditMode]);

  // Handle drilldown navigation → Search. DSH26/DSH27 (CONTRACT 3): carry the
  // panel's pre-aggregation scope (plus leading `| where` filters) as baseQuery,
  // ALL clicked group-by filters, an anchored absolute window (the clicked bucket
  // for timecharts, else the panel's effective window), and the panel's custom
  // drilldown template (with dashboard `$variables` substituted) if set.
  // Disabled on raw SQL and `obs_metric` panels where piped nPL drilldown is invalid.
  const handleDrilldown = useCallback((panel: PanelConfig, payload: DrilldownPayload) => {
    if (panel.queryMode === 'sql' || panel.visualizationType === 'obs_metric') return;

    const baseQuery = extractDrilldownBaseQuery(substituteVariables(panel.query));

    const effectiveAbs = panel.timeRangeMode === 'custom' && panel.customTimeRange
      ? resolvePanelCustomRange(panel.customTimeRange, toApiTimeRange(timeRange))
      : toApiTimeRange(timeRange);

    const startTime = payload.anchorStart ?? effectiveAbs.start;
    const endTime = payload.anchorEnd ?? effectiveAbs.end;

    // Only fields that end up in a search term matter. A template replaces the
    // filters and knows the first one only; after a pipe any field name works.
    const template = panel.drilldownTemplate?.trim();
    const templateUsesField = template ? /\$field\b/.test(getBaseSearch(template)) : false;
    const searched = template ? payload.filters.slice(0, templateUsesField ? 1 : 0) : payload.filters;
    const unsearchable = unsearchableFilterFields(searched, { isOcsf, knownSchemaFields });
    if (unsearchable.length > 0) {
      sonnerToast.warning(unsearchableFieldMessage(unsearchable.join(', ')));
      // Nothing left to drill into, or a template that needs the field name.
      if (unsearchable.length === searched.length) return;
    }

    const searchUrl = buildSearchUrl(payload.filters, {
      baseQuery,
      startTime,
      endTime,
      template: panel.drilldownTemplate,
      variables: drilldownVariables.values,
      definedVariableNames: drilldownVariables.definedNames,
      isOcsf,
      knownSchemaFields,
    });
    navigate(searchUrl);
  }, [navigate, timeRange, substituteVariables, drilldownVariables, isOcsf, knownSchemaFields]);

  // NAN-5595: pivt knows this dashboard and what its panels show now (query
  // output: fenced server-side), can set the window / variables, and can add
  // or change an nPL panel as the analyst, confirmed. Edits only where the
  // server accepts them (owner, or settings:system) and never while the
  // editor holds unsaved changes.
  const { hasPermission } = useAuth();
  // The values the panels run with: explicit picks, else the defaults.
  const resolvedVariablesForPivt = (d: Dashboard, picked: Record<string, string>) => {
    const vars = Array.isArray(d.layout?.variables) ? d.layout.variables : [];
    return Object.fromEntries(vars.map((v) => [v.name, String(picked[v.name] ?? v.defaultValue ?? '').slice(0, 256)]));
  };
  // NAN-5637: who the server lets save this dashboard (PUT /api/dashboards/:id:
  // `dashboards:edit`, and the owner or `settings:system`). Edit, Settings
  // and the editor itself follow it; pivt's panel actions too.
  // Only from the dashboard fetched for THIS route: across /dashboards/:id
  // navigation the instance is reused and `dashboard` still holds the
  // previous one (not yet `loading`) for a render.
  const loadedForRoute = useLoadedForRoute(id, loading) && !error;
  const canSaveDashboard =
    loadedForRoute &&
    !!dashboard &&
    hasPermission('dashboards:edit') &&
    (!!dashboard.is_owner || hasPermission('settings:system'));
  const canEditDashboard = canSaveDashboard && !isEditMode;
  // A scheduled report runs the dashboard's queries as the analyst.
  const canScheduleReport = hasPermission('search:execute');
  // A non-owner reaching ?edit=true (a shared link, the back button) sees the
  // dashboard, not an editor whose Save would be refused.
  useEffect(() => {
    if (loadedForRoute && dashboard && isEditMode && !canSaveDashboard) setSearchParams({}, { replace: true });
  }, [loadedForRoute, dashboard, isEditMode, canSaveDashboard, setSearchParams]);
  const dashboardRef = useRef(dashboard ?? null);
  dashboardRef.current = dashboard ?? null;
  const pivtActions = useMemo(
    () => [
      ...dashboardViewActions({
        variables: () => {
          const vars = dashboardRef.current?.layout?.variables;
          return Array.isArray(vars) ? vars.map((v) => v.name) : [];
        },
        setPreset: (preset) => setTimeRange({ type: 'preset', preset }),
        setVariable: (name, value) => setVariableValues((prev) => ({ ...prev, [name]: value })),
      }),
      ...dashboardEditActions(
        {
          dashboard: () => dashboardRef.current,
          timeRange: () => toApiTimeRange(timeRangeRef.current),
          substitute: (q) => substituteVariablesRef.current(q),
          onChanged: refetch,
        },
        { canEdit: canEditDashboard },
      ),
      searchPivotAction(navigate),
    ],
    [canEditDashboard, refetch, navigate],
  );
  usePivtPage({
    icon: 'Grid',
    getContext: () =>
      dashboard
        ? {
            pageKey: 'dashboard',
            title: `Dashboard: ${dashboard.name}`,
            entity: { kind: 'dashboard', id: dashboard.id, name: dashboard.name },
            facts: [
              { label: 'panels', value: String(dashboard.panels?.length ?? 0) },
              { label: 'window', value: timeRange.type === 'preset' ? (timeRange.preset ?? '') : 'custom' },
              { label: 'owner', value: dashboard.is_owner ? 'you' : (dashboard.owner_name ?? 'shared') },
              ...(isEditMode ? [{ label: 'editing', value: 'yes' }] : []),
            ],
            data: {
              ...dashboardSummary(dashboard, (pid) => {
                const st = panelData.get(pid);
                if (!st) return undefined;
                return {
                  status: st.status,
                  rows: st.totalCount ?? st.data?.length,
                  error: st.error ? st.error.slice(0, 200) : undefined,
                  sample: st.status === 'success' ? summarizeRowsForPivt(st.data) : undefined,
                };
              }),
              window: toApiTimeRange(timeRange),
              variables: resolvedVariablesForPivt(dashboard, variableValues),
            },
          }
        : { pageKey: 'dashboard', title: 'Dashboard', facts: [{ label: 'dashboard', value: id ?? '' }] },
    actions: dashboard ? pivtActions : [],
    suggestions: dashboard ? ['What stands out on this dashboard?', 'Add a panel of top source IPs'] : undefined,
  });

  if (loading) {
    return (
      <div className="p-8 flex items-center justify-center min-h-[400px]">
        <LoadingIcon variant="stripes" className="w-6 h-6 text-primary" />
      </div>
    );
  }

  if (error || !dashboard) {
    return (
      <div className="w-full px-1 sm:px-6 pt-5 pb-6">
        <Notice
          tone="danger"
          icon={<CircleAlert className="w-[14px] h-[14px]" strokeWidth={1.5} />}
          actions={
            <Button variant="outline" size="sm" className="h-8" onClick={() => navigate('/dashboards')}>
              Back to dashboards
            </Button>
          }
        >
          {error?.message || 'Dashboard not found'}
        </Notice>
      </div>
    );
  }

  // Edit mode — DashboardEditor still owns its own chrome; just wrap with a
  // back button at redesign density.
  if (isEditMode && canSaveDashboard) {
    return (
      <div className="w-full px-1 sm:px-6 pt-5 pb-6">
        <div className="mb-3">
          <Button
            variant="ghost"
            size="sm"
            className="h-8 text-muted-foreground hover:text-primary"
            onClick={handleEditBack}
          >
            <ArrowLeft className="w-[12px] h-[12px]" />
            Back
          </Button>
        </div>
        <DashboardEditor
          dashboard={dashboard}
          onSave={handleSaveComplete}
          onCancel={handleExitEditMode}
          initialEditMode={true}
          onDirtyChange={setEditorDirty}
        />
        {/* DSH24: discard-confirm for the wrapper Back button while dirty. */}
        <ConfirmDialog
          open={showEditDiscard}
          onOpenChange={setShowEditDiscard}
          variant="danger"
          title="Discard changes?"
          description="Unsaved changes will be lost."
          confirmLabel="Discard changes"
          cancelLabel="Keep editing"
          onConfirm={() => {
            setShowEditDiscard(false);
            handleExitEditMode();
          }}
        />
      </div>
    );
  }

  // View mode — NOC layout per design-ref/noc-dash.html (header → toolbar → grid)
  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
      {/* Board header — wraps cleanly on narrower viewports so actions never clip */}
      <div className="min-h-[46px] py-1.5 shrink-0 border-b border-border px-4 flex flex-wrap items-center gap-x-3 gap-y-1.5 bg-card/40">
        <button
          type="button"
          onClick={() => navigate('/dashboards')}
          className="w-[22px] h-[22px] rounded-md flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/[0.05] shrink-0"
          aria-label="Back to dashboards"
        >
          <ArrowLeft className="w-[13px] h-[13px]" />
        </button>
        <div className="flex min-w-[180px] flex-1 items-center gap-3">
          <h1 className="min-w-0 truncate text-[13.5px] font-semibold text-foreground" title={dashboard.name}>
            {dashboard.name}
          </h1>
          <MetaRow
            className="shrink-0 gap-x-3 text-[11px] tabular-nums"
            items={[
              `${dashboard.panels.length} ${dashboard.panels.length === 1 ? 'panel' : 'panels'}`,
              autoRefresh !== 'off' && (
                <StatusText key="live" tone="success">
                  Live ({AUTO_REFRESH_OPTIONS.find(o => o.value === autoRefresh)?.label})
                </StatusText>
              ),
            ]}
          />
        </div>

        <div className="shrink-0 [&_button]:h-8 [&_button]:text-[12px]">
          <DateTimeRangePicker value={timeRange} onChange={setTimeRange} />
        </div>

        <Select
          value={autoRefresh}
          onValueChange={v => setAutoRefresh(v as AutoRefreshInterval)}
        >
          <SelectTrigger data-testid="dashboard-autorefresh" aria-label="Auto-refresh" className="h-8 w-[124px] text-[12px] gap-1.5">
            <Clock className="w-[12px] h-[12px] text-muted-foreground" />
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {AUTO_REFRESH_OPTIONS.map(option => (
              <SelectItem key={option.value} value={option.value}>
                {option.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {/* NAN-711: pre-first-run, this is the prominent "Run" button — */}
        {/* dashboards open empty until the user explicitly fires it. */}
        {/* After the first run, falls back to the standard Refresh affordance. */}
        <Button
          data-testid="dashboard-run"
          variant={hasRunOnce ? 'outline' : 'default'}
          size="sm"
          className="h-8 gap-1.5"
          onClick={() => {
            if (!hasRunOnce) {
              // Transitioning `hasRunOnce` false -> true triggers the effect above
              // to run the initial cached `refreshAllPanels(false)` exactly once.
              setHasRunOnce(true);
            } else {
              // Manual toolbar Refresh bypasses settled/live caches (P2-16).
              void refreshAllPanels(true);
            }
          }}
          disabled={isRefreshing}
        >
          <RefreshCw className={cn('w-[12px] h-[12px]', isRefreshing && 'animate-spin')} />
          {hasRunOnce ? 'Refresh' : 'Run'}
        </Button>

        <Button variant="outline" size="sm" className="h-8 gap-1.5" onClick={handleShare}>
          <Share2 className="w-[12px] h-[12px]" />
          Share
        </Button>

        {canSaveDashboard && (
          <Button variant="outline" size="sm" className="h-8 gap-1.5" onClick={handleEnterEditMode}>
            <Pencil className="w-[12px] h-[12px]" />
            Edit
          </Button>
        )}

        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="sm"
              className="h-8 w-8 p-0"
              aria-label="More actions"
            >
              <MoreHorizontal className="w-[14px] h-[14px]" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="bg-popover border-border">
            {canSaveDashboard && (
              <DropdownMenuItem
                onClick={handleOpenSettings} className="cursor-pointer"
              >
                <Settings className="w-[12px] h-[12px] mr-2" />
                Settings
              </DropdownMenuItem>
            )}
            {(dashboard.is_owner || hasPermission('settings:system')) && (
              <DropdownMenuItem
                onClick={() => setShareDialogOpen(true)} className="cursor-pointer"
              >
                <Shield className="w-[12px] h-[12px] mr-2" />
                Permissions
              </DropdownMenuItem>
            )}
            <DropdownMenuItem
              onClick={handleExport} className="cursor-pointer"
            >
              <Download className="w-[12px] h-[12px] mr-2" />
              Export as JSON
            </DropdownMenuItem>
            {canScheduleReport && (
            <DropdownMenuItem
              onClick={() => setScheduleOpen(true)} className="cursor-pointer"
            >
              <Clock className="w-[12px] h-[12px] mr-2" />
              Schedule report
            </DropdownMenuItem>
            )}
            {canSaveDashboard && (
              <>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  onClick={handleEnterEditMode} className="cursor-pointer"
                >
                  <Pencil className="w-[12px] h-[12px] mr-2" />
                  Edit dashboard
                </DropdownMenuItem>
              </>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      </div>

      {/* Variable strip — only when variables exist (DSH16: guard a malformed import) */}
      {Array.isArray(dashboard.layout.variables) && dashboard.layout.variables.length > 0 && (
        <div className="shrink-0 border-b border-border bg-card/30 px-4 py-2">
          <VariableControls
            key={dashboard.id}
            variables={dashboard.layout.variables}
            values={variableValues}
            onChange={setVariableValues}
            timeRange={variableTimeRange}
            hasRunOnce={hasRunOnce}
          />
        </div>
      )}

      {/* Body — grid of panels (or empty state). ref = IntersectionObserver root for lazy panel loading (NAN-1183). */}
      <div ref={setScrollRoot} className="flex-1 min-h-0 overflow-auto">
        {dashboard.panels.length === 0 ? (
          <div className="h-full flex flex-col items-center justify-center gap-3 p-10 text-center">
            <div className="text-[12.5px] font-medium text-foreground">No panels yet</div>
            {canSaveDashboard ? (
              <Button size="sm" className="h-8 mt-1" onClick={handleEnterEditMode}>
                <Pencil className="w-[12px] h-[12px]" />
                Edit dashboard
              </Button>
            ) : (
              <div className="text-[11.5px] text-muted-foreground">Only its owner or an admin can add panels to this dashboard.</div>
            )}
          </div>
        ) : (
          <div className="p-2">
            {/* NAN-711: pre-first-run banner. Renders above the grid until the */}
            {/* user clicks Run, then disappears. Tells the user why every */}
            {/* panel is empty without making them squint at the toolbar to */}
            {/* find the highlighted Run button. */}
            {!hasRunOnce && (
              <div className="mb-2 px-2 py-1.5">
                <span className="text-[12px] text-muted-foreground">
                  {/* NAN-5328: only mention variables when the dashboard has some. */}
                  {dashboardHasVariables(dashboard.layout?.variables) ? 'Set your variables and click ' : 'Click '}
                  <span className="font-medium text-foreground">Run</span> to load
                  panel data.
                </span>
              </div>
            )}
            <DashboardGrid
              key={dashboard.id}
              dashboard={dashboard}
              panelData={panelData}
              onRefreshPanel={loadPanel}
              onPanelVisibilityChange={onPanelVisibilityChange}
              scrollRoot={scrollRoot}
              timeRange={timeRange}
              onDrilldown={handleDrilldown}
              hasRunOnce={hasRunOnce}
            />
          </div>
        )}
      </div>

      {/* Status bar — compact footer with last-updated stamp */}
      <div className="shrink-0 h-[24px] border-t border-border px-4 flex items-center gap-4 text-[11px] text-muted-foreground bg-card/40">
        {lastUpdated && (
          <span className="tabular-nums">Updated {formatRelativeUTC(lastUpdated)}</span>
        )}
        {dashboard.description && (
          <span className="ml-auto min-w-0 truncate" title={dashboard.description}>{dashboard.description}</span>
        )}
      </div>

      {/* Settings — right flyout */}
      <FormSheet
        open={settingsOpen}
        onOpenChange={setSettingsOpen}
        size="sm"
        title="Dashboard settings"
        description="Update the name and description."
        onSubmit={() => void handleSaveSettings()}
        submitOnEnter={false}
        submitDisabled={!settingsForm.name.trim()}
        pending={updatingSettings}
      >
          <div className="flex flex-col gap-3">
            <div className="flex flex-col gap-1.5">
              <SectionLabel as="label" htmlFor="dashboard-settings-name">Name</SectionLabel>
              <Input
                id="dashboard-settings-name"
                value={settingsForm.name}
                onChange={e => setSettingsForm({ ...settingsForm, name: e.target.value })}
                placeholder="Dashboard name"
                className="h-8 text-[12.5px]"
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <SectionLabel as="label" htmlFor="dashboard-settings-description">Description (optional)</SectionLabel>
              <Textarea
                id="dashboard-settings-description"
                value={settingsForm.description}
                onChange={e => setSettingsForm({ ...settingsForm, description: e.target.value })}
                placeholder="Describe this dashboard…"
                className="text-[12px] resize-none"
                rows={3}
              />
            </div>
          </div>
      </FormSheet>

      {/* Share Dialog (component owns its own visuals; left as-is for now) */}
      <DashboardShareDialog
        open={shareDialogOpen}
        onOpenChange={setShareDialogOpen}
        dashboardId={dashboard.id}
        dashboardName={dashboard.name}
        currentVisibility={dashboard.visibility || 'public'}
        currentSharedGroups={dashboard.shared_groups || []}
        isOwner={dashboard.is_owner ?? false}
        isAdmin={hasPermission('settings:system')}
        onShare={(result: DashboardShareResult) => {
          refetch();
          toast({
            title: 'Permissions updated',
            description: `Dashboard visibility set to ${result.dashboard.visibility}`,
          });
        }}
      />

      {/* Schedule report (NAN-1793) — cron this dashboard into an HTML artifact */}
      {canScheduleReport && (
      <ScheduleReportDialog
        open={scheduleOpen}
        onOpenChange={setScheduleOpen}
        preset={{
          source_type: 'dashboard',
          source_dashboard_id: dashboard.id,
          dashboard_name: dashboard.name,
          defaultName: `${dashboard.name} report`,
        }}
      />
      )}
    </div>
  );
}

interface DashboardGridProps {
  dashboard: Dashboard;
  panelData: Map<string, ViewPanelDataState>;
  onRefreshPanel: (panel: PanelConfig, bypassCache?: boolean) => void;
  onPanelVisibilityChange?: (panelId: string, visible: boolean) => void;
  scrollRoot?: Element | null;
  timeRange: TimeRangeValue;
  isEditing?: boolean;
  onLayoutChange?: (layout: LayoutItem[]) => void;
  onDrilldown?: (panel: PanelConfig, payload: DrilldownPayload) => void;
  hasRunOnce?: boolean;
}

function DashboardGrid({
  dashboard,
  panelData,
  onRefreshPanel,
  onPanelVisibilityChange,
  scrollRoot,
  timeRange,
  isEditing = false,
  onLayoutChange,
  onDrilldown,
  hasRunOnce = false,
}: DashboardGridProps) {
  const { layout, panels } = dashboard;

  // Handle layout changes (only in edit mode)
  const handleLayoutChange = useCallback((newLayout: LayoutItem[]) => {
    if (onLayoutChange) {
      onLayoutChange(newLayout);
    }
  }, [onLayoutChange]);

  // Render function for each panel
  const renderPanel = useCallback((panel: PanelConfig) => {
    const data = panelData.get(panel.id);

    // Check if drilldown is enabled for this panel (default to true for piped nPL;
    // disabled for raw SQL and obs_metric where piped nPL drilldown is invalid).
    const drilldownEnabled =
      panel.drilldownEnabled !== false &&
      panel.queryMode !== 'sql' &&
      panel.visualizationType !== 'obs_metric';
    // CONTRACT 3: bind the panel into the drilldown callback so DashboardView can
    // derive baseQuery / template / anchored window from it.
    const drilldownHandler =
      drilldownEnabled && onDrilldown
        ? (payload: DrilldownPayload) => onDrilldown(panel, payload)
        : undefined;

    return (
      <Panel
        config={panel}
        data={data}
        timeRange={timeRange}
        isEditing={isEditing}
        onRefresh={(bypassCache) => onRefreshPanel(panel, bypassCache)}
        onVisibilityChange={onPanelVisibilityChange}
        scrollRoot={scrollRoot}
        onDrilldown={drilldownHandler}
        hasRunOnce={hasRunOnce}
        cached={data?.cached}
        cacheAgeSecs={data?.cacheAgeSecs}
        truncated={data?.truncated}
        totalCount={data?.totalCount}
        resolvedQuery={data?.resolvedQuery}
        effectiveTimeRange={data?.effectiveTimeRange}
      >
        {data?.status === 'success' && data.data && (
          panel.visualizationType === 'obs_metric' && panel.metricConfig ? (
            <ObsMetricWidget config={panel.metricConfig} data={data.data} />
          ) : (
            <VisualizationRenderer
              type={panel.visualizationType}
              config={panel.visualizationConfig}
              data={data.data}
              columnOrder={data.columnOrder}
              query={data.resolvedQuery ?? panel.query}
              onDrilldown={drilldownHandler}
            />
          )
        )}
      </Panel>
    );
  }, [panelData, onRefreshPanel, onPanelVisibilityChange, scrollRoot, timeRange, isEditing, onDrilldown, hasRunOnce]);

  return (
    <GridLayout
      panels={panels}
      layoutItems={layout.items}
      isEditing={isEditing}
      onLayoutChange={handleLayoutChange}
      renderPanel={renderPanel}
      columns={layout.columns}
      rowHeight={layout.rowHeight}
    />
  );
}
