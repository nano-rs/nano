// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-746 — open-core triage list page.
//
// Visual sibling to `enterprise/pages/Cases.tsx` (PageHeader + MetaRow,
// underlined status filter tabs with inline counts, flat filter toolbar,
// shared SortHeader / SeverityBadge / StatusText, single-px borders, mono
// strictly on literal IDs / rule names / timestamps / counts) while stripping
// every cases-coupled hook: no playbooks, no notebooks, no shadow
// investigation, no AI triage hints. The page is the open-edition analyst
// inbox — list, filter, ack, close, assign.
//
// Backend: `nanosiem-api/src/handlers/alerts.rs`. Status, severity, time
// range, search and the severity-first order all run server-side, paged by
// "Load more"; bulk acknowledge / close / assign go through
// `POST /api/alerts/bulk` (100 ids per call).

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Check,
  CircleCheck,
  RefreshCw,
  Search as SearchIcon,
  UserPlus,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Label } from '@/components/ui/label';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SortHeader, type SortDirection } from '@/components/ui/sort-header';
import { SeverityBadge, StatusText, type StatusTone } from '@/components/ui/status-text';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { Alert as ApiAlert, AlertCounts } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import {
  alertAssigneeLabel,
  assigneePickerPlaceholder,
  pickableAssignee,
} from '@/lib/alert-assignee';
import { useAlertAssignees } from '@/hooks/use-alert-assignees';
import {
  appendPage,
  chunkIds,
  createdAfterFor,
  hasMoreAlerts,
  parseAlertsSearchParams,
  serverSortFor,
  timeRangeMs,
  type SeverityFilter,
  type StatusFilter,
  type TimeRangeFilter,
} from './alerts/alertsList';
import { trailingWindowTitle } from '@/lib/time-range';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { alertActions, alertSummary } from './alerts/alertsPivt';
import { Term } from '@/components/ui/term';
import { shortAlertId as shortAlertIdOf } from '@/lib/alert-id';

export type AlertSortField =
  | 'created_at'
  | 'severity'
  | 'status'
  | 'rule_name'
  | 'matched_event_count';
type Disposition = 'true_positive' | 'false_positive' | 'benign';

const PAGE_SIZE = 100;

const VALID_SORT_FIELDS: readonly AlertSortField[] = [
  'created_at',
  'severity',
  'status',
  'rule_name',
  'matched_event_count',
];

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  informational: 4,
};

const STATUS_ORDER: Record<string, number> = {
  new: 0,
  acknowledged: 1,
  closed: 2,
};

const TIME_RANGE_LABEL: Record<TimeRangeFilter, string> = {
  '1h': 'Last 1h',
  '24h': 'Last 24h',
  '7d': 'Last 7d',
  '30d': 'Last 30d',
  all: 'All time',
};

const ALERT_STATUS_TABS: readonly { value: StatusFilter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'new', label: 'New' },
  { value: 'acknowledged', label: 'Acknowledged' },
  { value: 'closed', label: 'Closed' },
];

export interface AlertsListUrlState {
  status: StatusFilter;
  severity: SeverityFilter;
  range: TimeRangeFilter;
  q: string;
  sort: AlertSortField;
  dir: SortDirection;
  selected?: string;
}

/** Parse full `/alerts` filter/sort state from URL query params. */
function readAlertsUrlState(params: URLSearchParams): AlertsListUrlState {
  const base = parseAlertsSearchParams(params);
  const linkedFilter = base.status !== 'all' || base.severity !== 'all';
  const rawSort = params.get('sort') as AlertSortField | null;
  const rawDir = params.get('dir');
  return {
    status: base.status,
    severity: base.severity,
    range: base.range ?? (linkedFilter ? 'all' : '24h'),
    q: params.get('q') ?? '',
    sort: rawSort && VALID_SORT_FIELDS.includes(rawSort) ? rawSort : 'created_at',
    dir: rawDir === 'asc' || rawDir === 'desc' ? rawDir : 'desc',
    selected: base.selected,
  };
}

/** Serialize `/alerts` filters into URL query params, omitting defaults and preserving unmanaged keys. */
function buildAlertsSearchParams(
  current: URLSearchParams,
  state: Omit<AlertsListUrlState, 'selected'>,
): URLSearchParams {
  const next = new URLSearchParams(current);
  next.delete('status');
  next.delete('severity');
  next.delete('range');
  next.delete('q');
  next.delete('sort');
  next.delete('dir');

  if (state.status !== 'all') next.set('status', state.status);
  if (state.severity !== 'all') next.set('severity', state.severity);

  // `parseAlertsSearchParams` widens a missing `range` to `all` whenever
  // status or severity is linked, so omit `range` only when it matches that
  // implicit default to keep refresh/share round-trips exact.
  const implicitRange: TimeRangeFilter =
    state.status !== 'all' || state.severity !== 'all' ? 'all' : '24h';
  if (state.range !== implicitRange) next.set('range', state.range);

  const trimmedQuery = state.q.trim();
  if (trimmedQuery) next.set('q', trimmedQuery);
  if (state.sort !== 'created_at') next.set('sort', state.sort);
  if (state.dir !== 'desc') next.set('dir', state.dir);

  return next;
}

function alertStatusLabel(status: string): string {
  if (status === 'new') return 'New';
  if (status === 'acknowledged') return 'Acknowledged';
  if (status === 'closed') return 'Closed';
  return status;
}

function alertStatusTone(status: string): StatusTone {
  if (status === 'new') return 'info';
  return 'neutral';
}

function alertStatusCount(counts: AlertCounts | null, status: StatusFilter): number | null {
  if (!counts) return null;
  if (status === 'all') return counts.total;
  if (status === 'new') return counts.new;
  if (status === 'acknowledged') return counts.acknowledged;
  return counts.closed;
}

function fmtAge(iso: string): string {
  const now = Date.now();
  const ts = new Date(iso).getTime();
  if (!Number.isFinite(ts)) return '—';
  const seconds = Math.max(0, Math.floor((now - ts) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d`;
  const months = Math.floor(days / 30);
  return `${months}mo`;
}

function fmtUTC(iso: string): string {
  return iso.replace('T', ' ').slice(0, 19) + ' UTC';
}

function shortAlertId(id: string): string {
  return shortAlertIdOf(id);
}

// NAN-1792: risk notables ride the alert spine with rule_id NULL; the display
// name is derived from the payload entity instead of a rule.
function alertDisplayName(alert: ApiAlert): string {
  if (alert.kind === 'risk_notable') {
    const first = Array.isArray(alert.matched_events) ? alert.matched_events[0] : undefined;
    const entity =
      first && typeof first === 'object' ? (first as Record<string, unknown>).entity : undefined;
    return typeof entity === 'string' && entity.length > 0
      ? `Risk alert — ${entity}`
      : 'Risk alert';
  }
  return alert.rule_name || 'Unknown rule';
}

// NAN-3884: the selector stays relative ("Last 7d"); its resolved window,
// in the viewer's timezone, is the hover text.
function timeRangeWindowTitle(range: TimeRangeFilter): string | undefined {
  const ms = timeRangeMs(range);
  return ms == null ? undefined : trailingWindowTitle(ms);
}

/** Debounce a value (search box → server `q` and URL sync) with an immediate override for URL hydration. */
function useDebounced<T>(value: T, ms: number): [T, (next: T) => void] {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return [debounced, setDebounced];
}

export function Alerts() {
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const { toast } = useToast();

  useDocumentTitle('Alerts');

  // Deep links (`/alerts?status=new`, `?severity=high`, `?q=...`,
  // `?selected=<id>`) initialize filters, and in-UI filter edits write back
  // to URL searchParams so views are shareable and survive refresh.
  const [searchParams, setSearchParams] = useSearchParams();
  const searchParamsKey = searchParams.toString();
  const initialUrl = useMemo(() => readAlertsUrlState(new URLSearchParams(searchParamsKey)), [searchParamsKey]);

  const [statusFilter, setStatusFilter] = useState<StatusFilter>(initialUrl.status);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>(initialUrl.severity);
  const [timeRangeFilter, setTimeRangeFilter] = useState<TimeRangeFilter>(initialUrl.range);
  const [searchQuery, setSearchQuery] = useState(initialUrl.q);
  const [debouncedSearch, setDebouncedSearch] = useDebounced(searchQuery.trim(), 300);
  const [sortField, setSortField] = useState<AlertSortField>(initialUrl.sort);
  const [sortDirection, setSortDirection] = useState<SortDirection>(initialUrl.dir);
  const serverSort = serverSortFor(sortField, sortDirection);

  // Track our own URL writes so external deep-link changes re-apply cleanly
  // without clobbering an in-progress debounced search keystroke or letting
  // the outbound effect overwrite an incoming external URL in the same commit.
  const lastWrittenSearchRef = useRef<string | null>(searchParamsKey);
  const skipNextUrlWriteRef = useRef(false);

  // External URL changes (in-app link or browser history) re-apply filters.
  useEffect(() => {
    if (searchParamsKey === lastWrittenSearchRef.current) return;
    lastWrittenSearchRef.current = searchParamsKey;
    skipNextUrlWriteRef.current = true;
    const parsed = readAlertsUrlState(new URLSearchParams(searchParamsKey));
    setStatusFilter(parsed.status);
    setSeverityFilter(parsed.severity);
    setTimeRangeFilter(parsed.range);
    setSearchQuery(parsed.q);
    setDebouncedSearch(parsed.q.trim());
    setSortField(parsed.sort);
    setSortDirection(parsed.dir);
  }, [searchParamsKey, setDebouncedSearch]);

  // `?selected=<id>` opens that alert.
  useEffect(() => {
    if (initialUrl.selected) {
      navigate(`/alerts/${encodeURIComponent(initialUrl.selected)}`, { replace: true });
    }
  }, [initialUrl.selected, navigate]);

  // Write filter/sort state back to URL searchParams cleanly.
  useEffect(() => {
    if (skipNextUrlWriteRef.current) {
      skipNextUrlWriteRef.current = false;
      return;
    }
    if (initialUrl.selected) return;
    const current = new URLSearchParams(searchParamsKey);
    const next = buildAlertsSearchParams(current, {
      status: statusFilter,
      severity: severityFilter,
      range: timeRangeFilter,
      q: debouncedSearch,
      sort: sortField,
      dir: sortDirection,
    });
    const nextKey = next.toString();
    if (nextKey === searchParamsKey) return;
    lastWrittenSearchRef.current = nextKey;
    setSearchParams(next, { replace: true });
  }, [
    initialUrl.selected,
    searchParamsKey,
    setSearchParams,
    statusFilter,
    severityFilter,
    timeRangeFilter,
    debouncedSearch,
    sortField,
    sortDirection,
  ]);

  const [alerts, setAlerts] = useState<ApiAlert[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [counts, setCounts] = useState<AlertCounts | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [actionBusy, setActionBusy] = useState(false);

  // Close-with-disposition dialog state. Single-id when invoked from a row;
  // null `id` means "apply to current selection" from the bulk bar.
  const [closeDialog, setCloseDialog] = useState<
    { id: string | null; ruleName?: string } | null
  >(null);
  const [closeDisposition, setCloseDisposition] = useState<Disposition>('true_positive');

  // Assign dialog — a user picker from /api/alerts/assignees. `id: null`
  // assigns the current selection.
  const [assignDialog, setAssignDialog] = useState<{ id: string | null; ruleName?: string } | null>(null);
  const [assignTo, setAssignTo] = useState('');
  const assignees = useAlertAssignees(assignDialog != null);
  const users = assignees.users;

  // NAN-1066: ack/close/assign are open-core triage. Enterprise tenants
  // run the Cases workflow instead — keep the page navigable, hide the
  // single-alert lifecycle buttons.
  const isOpenCoreTriage = !capabilities.cases;
  const canAck = isOpenCoreTriage && hasPermission('alerts:acknowledge');
  const canClose = isOpenCoreTriage && hasPermission('alerts:close');
  const canAssign = isOpenCoreTriage && hasPermission('alerts:assign');

  // The list request for the current filters at `offset`. Every filter runs
  // server-side, so paging never hides rows a client filter would drop.
  const listParams = useCallback(
    (offset: number, createdAfter: string | undefined): Parameters<typeof api.listAlerts>[0] => ({
      limit: PAGE_SIZE,
      offset,
      // NAN-1541: SIEM alerts view shows ONLY security streams — detections
      // plus risk notables (NAN-1792). Observability monitor alerts
      // (metric_monitor/slo/synthetic) live in their own surface.
      kinds: ['detection', 'risk_notable'],
      status: statusFilter !== 'all' ? statusFilter : undefined,
      severity: severityFilter !== 'all' ? severityFilter : undefined,
      created_after: createdAfter,
      q: debouncedSearch || undefined,
      sort: serverSort,
    }),
    [statusFilter, severityFilter, debouncedSearch, serverSort],
  );

  // Drops a slow response for superseded filters.
  const fetchSeq = useRef(0);
  // The time window is fixed when the first page loads, so "Load more" pages
  // through the same window instead of one that slid forward meanwhile.
  const windowStart = useRef<string | undefined>(undefined);
  const fetchAlerts = useCallback(async () => {
    const seq = ++fetchSeq.current;
    try {
      setIsLoading(true);
      setError(null);
      windowStart.current = createdAfterFor(timeRangeFilter);
      const { alerts: rows, truncated } = await api.listAlertsPage(listParams(0, windowStart.current));
      if (seq !== fetchSeq.current) return;
      setAlerts(rows);
      setHasMore(hasMoreAlerts(rows.length, PAGE_SIZE, truncated));
    } catch (err) {
      if (seq !== fetchSeq.current) return;
      setError(err as Error);
      console.error('Failed to fetch alerts:', err);
    } finally {
      if (seq === fetchSeq.current) setIsLoading(false);
    }
  }, [listParams, timeRangeFilter]);

  const loadMore = useCallback(async () => {
    const seq = fetchSeq.current;
    setLoadingMore(true);
    try {
      const { alerts: rows, truncated } = await api.listAlertsPage(listParams(alerts.length, windowStart.current));
      if (seq !== fetchSeq.current) return;
      setAlerts((prev) => appendPage(prev, rows));
      setHasMore(hasMoreAlerts(rows.length, PAGE_SIZE, truncated));
    } catch (err) {
      console.error('Failed to load more alerts:', err);
      toast({
        title: 'Could not load more alerts',
        description: err instanceof Error ? err.message : undefined,
        variant: 'destructive',
      });
    } finally {
      setLoadingMore(false);
    }
  }, [alerts.length, listParams, toast]);

  const fetchCounts = useCallback(async () => {
    try {
      const data = await api.getAlertCounts(['detection', 'risk_notable']);
      setCounts(data);
    } catch (err) {
      console.error('Failed to fetch alert counts:', err);
    }
  }, []);

  useEffect(() => {
    fetchAlerts();
  }, [fetchAlerts]);

  useEffect(() => {
    fetchCounts();
  }, [fetchCounts]);

  // Reset selection when filters change.
  useEffect(() => {
    setSelected(new Set());
  }, [statusFilter, severityFilter, timeRangeFilter, searchQuery]);

  const refetch = useCallback(() => {
    fetchAlerts();
    fetchCounts();
  }, [fetchAlerts, fetchCounts]);

  const hasActiveFilters =
    statusFilter !== 'all' ||
    severityFilter !== 'all' ||
    timeRangeFilter !== '24h' ||
    searchQuery.trim().length > 0;

  const clearFilters = useCallback(() => {
    setStatusFilter('all');
    setSeverityFilter('all');
    setTimeRangeFilter('24h');
    setSearchQuery('');
    setDebouncedSearch('');
  }, [setDebouncedSearch]);

  // Filters ran server-side; this only orders the loaded rows by the
  // clicked column.
  const filteredAlerts = useMemo(() => {
    const dir = sortDirection === 'asc' ? 1 : -1;
    return [...alerts].sort((a, b) => {
      switch (sortField) {
        case 'severity':
          return ((SEVERITY_ORDER[a.severity] ?? 99) - (SEVERITY_ORDER[b.severity] ?? 99)) * dir;
        case 'status':
          return ((STATUS_ORDER[a.status] ?? 99) - (STATUS_ORDER[b.status] ?? 99)) * dir;
        case 'rule_name':
          return alertDisplayName(a).localeCompare(alertDisplayName(b)) * dir;
        case 'matched_event_count':
          return (
            ((a.matched_event_count ?? a.matched_events?.length ?? 0) -
              (b.matched_event_count ?? b.matched_events?.length ?? 0)) *
            dir
          );
        case 'created_at':
        default: {
          const ta = new Date(a.created_at).getTime();
          const tb = new Date(b.created_at).getTime();
          return (ta - tb) * dir;
        }
      }
    });
  }, [alerts, sortField, sortDirection]);

  const handleSort = (field: AlertSortField) => {
    if (sortField === field) {
      setSortDirection((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDirection('desc');
    }
  };

  const allVisibleSelected =
    filteredAlerts.length > 0 && filteredAlerts.every((a) => selected.has(a.id));

  const toggleAll = () => {
    if (allVisibleSelected) {
      setSelected(new Set());
    } else {
      setSelected(new Set(filteredAlerts.map((a) => a.id)));
    }
  };

  const toggleOne = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const runOnIds = useCallback(
    async (ids: string[], runner: (id: string) => Promise<unknown>, action: string) => {
      if (ids.length === 0) return;
      setActionBusy(true);
      let succeeded = 0;
      let failed = 0;
      for (const id of ids) {
        try {
          await runner(id);
          succeeded += 1;
        } catch (err) {
          failed += 1;
          console.error(`${action} failed for ${id}:`, err);
        }
      }
      if (failed > 0) {
        toast({
          title: `${action}: ${succeeded} ok, ${failed} failed`,
          variant: 'destructive',
        });
      } else {
        toast({ title: `${action}: ${succeeded} alert${succeeded === 1 ? '' : 's'}` });
      }
      setSelected(new Set());
      setActionBusy(false);
      refetch();
    },
    [refetch, toast],
  );

  const acknowledgeOne = useCallback(
    async (id: string) => {
      await runOnIds([id], (i) => api.acknowledgeAlert(i), 'Acknowledged');
    },
    [runOnIds],
  );

  // Bulk actions go through POST /api/alerts/bulk, 100 ids per call.
  const runBulk = useCallback(
    async (
      ids: string[],
      request: Omit<Parameters<typeof api.bulkAlerts>[0], 'alert_ids'>,
      verb: string,
    ) => {
      if (ids.length === 0) return;
      setActionBusy(true);
      let affected = 0;
      let failedChunks = 0;
      for (const chunk of chunkIds(ids)) {
        try {
          const res = await api.bulkAlerts({ ...request, alert_ids: chunk });
          affected += res?.affected ?? 0;
        } catch (err) {
          failedChunks += 1;
          console.error(`${verb} failed for ${chunk.length} alerts:`, err);
        }
      }
      const noun = (n: number) => `alert${n === 1 ? '' : 's'}`;
      if (failedChunks > 0) {
        toast({
          title: `${verb} ${affected} of ${ids.length} ${noun(ids.length)}; some requests failed`,
          variant: 'destructive',
        });
      } else if (affected < ids.length) {
        toast({
          title: `${verb} ${affected} of ${ids.length} ${noun(ids.length)}`,
          description: 'The rest were already in that state or are not visible to you.',
        });
      } else {
        toast({ title: `${verb} ${affected} ${noun(affected)}` });
      }
      setSelected(new Set());
      setActionBusy(false);
      refetch();
    },
    [refetch, toast],
  );

  const acknowledgeBulk = useCallback(async () => {
    await runBulk(Array.from(selected), { action: 'acknowledge' }, 'Acknowledged');
  }, [runBulk, selected]);

  const closeBulk = useCallback(async () => {
    const ids = closeDialog?.id ? [closeDialog.id] : Array.from(selected);
    setCloseDialog(null);
    if (ids.length === 1) {
      await runOnIds(ids, (i) => api.closeAlert(i, { disposition: closeDisposition }), 'Closed');
      return;
    }
    await runBulk(ids, { action: 'close', disposition: closeDisposition }, 'Closed');
  }, [closeDialog, closeDisposition, runBulk, runOnIds, selected]);

  // NAN-5774: the picker lists active users only. A current assignee who is
  // not among them (a deleted user) is never preselected, shown raw, or
  // re-submitted: the dialog starts empty instead.
  const pickedAssignee = pickableAssignee(users, assignTo);
  const submitAssign = useCallback(async () => {
    const target = assignDialog;
    if (!target || !pickedAssignee) {
      setAssignDialog(null);
      setAssignTo('');
      return;
    }
    const assignee = users.find((u) => u.id === pickedAssignee);
    const displayName = assignee?.display_name ?? 'the analyst';
    setAssignDialog(null);
    setAssignTo('');
    if (target.id == null) {
      await runBulk(
        Array.from(selected),
        { action: 'assign', assigned_to: pickedAssignee },
        `Assigned to ${displayName}:`,
      );
      return;
    }
    setActionBusy(true);
    try {
      await api.assignAlert(target.id, pickedAssignee);
      toast({ title: `Assigned to ${displayName}` });
      refetch();
    } catch (err) {
      console.error('Failed to assign alert:', err);
      toast({ title: 'Assign failed', variant: 'destructive' });
    } finally {
      setActionBusy(false);
    }
  }, [assignDialog, pickedAssignee, refetch, runBulk, selected, toast, users]);

  const selectionCount = selected.size;

  // NAN-5588: what pivt knows and may do here (the alerts on screen, the
  // filters and the selection; triage actions run as the analyst).
  const pivtActions = useMemo(
    () => [
      // NAN-1066: triage only where this page offers it (not on Cases tenants).
      ...alertActions(
        {
          visible: () => filteredAlerts,
          selected: () => Array.from(selected),
          onChanged: refetch,
        },
        { triageAllowed: isOpenCoreTriage },
      ),
      definePivtAction<{ status?: StatusFilter; severity?: SeverityFilter }>({
        name: 'alerts.filter',
        description: 'Filter the alert list by status and/or severity.',
        params: {
          status: { type: 'enum', description: 'Alert status', values: ['all', 'new', 'acknowledged', 'closed'] },
          severity: {
            type: 'enum',
            description: 'Alert severity',
            values: ['all', 'critical', 'high', 'medium', 'low', 'informational'],
          },
        },
        permission: 'alerts:view',
        mutates: false,
        preview: (p) => ({
          summary: 'Filter the list',
          rows: [
            ['status', p.status ?? statusFilter],
            ['severity', p.severity ?? severityFilter],
          ],
        }),
        run: async (p) => {
          if (p.status) setStatusFilter(p.status);
          if (p.severity) setSeverityFilter(p.severity);
          return { summary: 'Filtered' };
        },
      }),
    ],
    [filteredAlerts, selected, refetch, statusFilter, severityFilter, isOpenCoreTriage],
  );
  usePivtPage({
    icon: 'AlertTriangle',
    getContext: () => ({
      pageKey: 'alerts',
      title: 'Alerts',
      facts: [
        { label: 'showing', value: `${alerts.length}${hasMore ? '+' : ''}` },
        { label: 'filters', value: `${statusFilter}, ${severityFilter}, ${timeRangeFilter}` },
        ...(selected.size > 0 ? [{ label: 'selected', value: String(selected.size) }] : []),
      ],
      selection: selected.size > 0 ? { kind: 'alert', ids: Array.from(selected).slice(0, 20) } : undefined,
      data: {
        counts,
        filters: { status: statusFilter, severity: severityFilter, window: timeRangeFilter, search: searchQuery },
        alerts: filteredAlerts.slice(0, 15).map(alertSummary),
      },
    }),
    actions: pivtActions,
    suggestions: ['Which of these alerts look most urgent?', 'Group these alerts by rule'],
  });

  // NAN-1066: only render selection UI when at least one bulk action is
  // available. In enterprise (cases-mode) all three are hidden, so the
  // checkboxes + bulk bar + row action column collapse cleanly.
  const showSelection = canAck || canClose || canAssign;
  const showBulkBar = showSelection && selectionCount > 0;
  const tableColCount = showSelection ? 9 : 7;

  return (
    <div className="space-y-3 p-3">
      <PageHeader
        title="Alerts"
        description="Triage detection alerts by severity, status, and rule before escalating or closing."
        meta={
          <MetaRow
            items={[
              <span key="shown" data-testid="alerts-shown-count">
                <span className="font-mono tabular-nums text-foreground">
                  {alerts.length.toLocaleString()}
                  {hasMore ? '+' : ''}
                </span>{' '}
                shown
              </span>,
              <span key="window" title={timeRangeWindowTitle(timeRangeFilter)}>
                {TIME_RANGE_LABEL[timeRangeFilter]}
              </span>,
            ]}
          />
        }
        actions={
          <Button
            variant="outline"
            size="sm"
            onClick={refetch}
            disabled={isLoading || actionBusy}
            className="h-8 text-[12px]"
          >
            <RefreshCw className={cn('h-3.5 w-3.5', isLoading && 'animate-spin')} strokeWidth={1.5} />
            Refresh
          </Button>
        }
      />

      {/* Status filter bar with merged lifetime counts (sibling to Cases) */}
      <Tabs
        value={statusFilter}
        onValueChange={(v) => setStatusFilter(v as StatusFilter)}
      >
        <TabsList
          data-testid="alerts-status-filter"
          aria-label="Status filter"
          className="w-full justify-start"
        >
          {ALERT_STATUS_TABS.map((tab) => {
            const tabCount = alertStatusCount(counts, tab.value);
            return (
              <TabsTrigger key={tab.value} value={tab.value}>
                <span>{tab.label}</span>
                {tabCount != null && (
                  <span
                    className="font-mono text-[10.5px] font-normal tabular-nums text-muted-foreground"
                    title="Lifetime count"
                  >
                    {tabCount.toLocaleString()}
                  </span>
                )}
              </TabsTrigger>
            );
          })}
        </TabsList>
      </Tabs>

      {/* Filter toolbar — flat controls on canvas, single border level */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <SearchIcon
            aria-hidden="true"
            strokeWidth={1.5}
            className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            data-testid="alerts-search"
            placeholder="Search rule or alert id…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="h-8 w-64 pl-8 text-[12px]"
          />
        </div>
        <Select value={severityFilter} onValueChange={(v) => setSeverityFilter(v as SeverityFilter)}>
          <SelectTrigger
            data-testid="alerts-severity-filter"
            aria-label="Severity filter"
            className="h-8 w-36 text-[12px]"
          >
            <SelectValue placeholder="Severity" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All severity</SelectItem>
            <SelectItem value="critical">Critical</SelectItem>
            <SelectItem value="high">High</SelectItem>
            <SelectItem value="medium">Medium</SelectItem>
            <SelectItem value="low">Low</SelectItem>
            <SelectItem value="informational">Informational</SelectItem>
          </SelectContent>
        </Select>
        <Select value={timeRangeFilter} onValueChange={(v) => setTimeRangeFilter(v as TimeRangeFilter)}>
          <SelectTrigger
            data-testid="alerts-time-filter"
            aria-label="Time range"
            className="h-8 w-32 text-[12px]"
            title={timeRangeWindowTitle(timeRangeFilter)}
          >
            <SelectValue placeholder="Time" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="1h">Last 1h</SelectItem>
            <SelectItem value="24h">Last 24h</SelectItem>
            <SelectItem value="7d">Last 7d</SelectItem>
            <SelectItem value="30d">Last 30d</SelectItem>
            <SelectItem value="all">All time</SelectItem>
          </SelectContent>
        </Select>
        {hasActiveFilters && (
          <Button
            variant="ghost"
            size="sm"
            onClick={clearFilters}
            className="h-8 text-[11px] text-muted-foreground hover:text-foreground"
          >
            Reset
          </Button>
        )}
      </div>

      {/* Bulk action bar — appears above the table when something is selected. */}
      {showBulkBar && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-primary/[0.04] px-3 py-2">
          <span className="text-[11px] text-foreground">
            <span className="font-mono tabular-nums">{selectionCount}</span> selected
          </span>
          {canAck && (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy}
              onClick={acknowledgeBulk}
              className="h-7 text-[11px]"
            >
              <Check className="h-3 w-3" strokeWidth={1.5} />
              Acknowledge
            </Button>
          )}
          {canClose && (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy}
              onClick={() => setCloseDialog({ id: null })}
              className="h-7 text-[11px]"
            >
              <CircleCheck className="h-3 w-3" strokeWidth={1.5} />
              Close…
            </Button>
          )}
          {canAssign && (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy}
              data-testid="alerts-bulk-assign"
              onClick={() => {
                setAssignDialog({ id: null });
                setAssignTo('');
              }}
              className="h-7 text-[11px]"
            >
              <UserPlus className="h-3 w-3" strokeWidth={1.5} />
              Assign…
            </Button>
          )}
          <div className="flex-1" />
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setSelected(new Set())}
            className="h-7 text-[11px] text-muted-foreground hover:text-foreground"
          >
            <X className="h-3 w-3" strokeWidth={1.5} />
            Clear
          </Button>
        </div>
      )}

      {/* Loading / error / empty / table */}
      {isLoading && (
        <div className="flex h-64 items-center justify-center">
          <LoadingIcon className="h-6 w-6 text-muted-foreground" />
        </div>
      )}
      {error && !isLoading && (
        <div className="rounded-md border border-destructive/30 bg-destructive/[0.05] p-4">
          <div className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="h-4 w-4" strokeWidth={1.5} />
            <span className="text-[12px] font-medium">Failed to load alerts</span>
          </div>
          <p className="mt-1 text-[11px] text-muted-foreground">{error.message}</p>
        </div>
      )}

      {!isLoading && !error && (
        <div className="overflow-hidden rounded-md border border-border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="border-border hover:bg-transparent">
                {showSelection && (
                  <TableHead className="w-[34px] pl-3">
                    <Checkbox
                      checked={allVisibleSelected}
                      onCheckedChange={toggleAll}
                      className="h-3.5 w-3.5"
                      aria-label="Select all"
                    />
                  </TableHead>
                )}
                <SortHeader
                  field="severity"
                  current={sortField}
                  dir={sortDirection}
                  onSort={handleSort}
                  className="w-[88px] [&_button]:w-full"
                >
                  Sev
                </SortHeader>
                <SortHeader
                  field="status"
                  current={sortField}
                  dir={sortDirection}
                  onSort={handleSort}
                  className="w-[112px] [&_button]:w-full"
                >
                  <Term id="alert-status" nested>
                    Status
                  </Term>
                </SortHeader>
                <TableHead className="w-[140px]">Alert</TableHead>
                <SortHeader
                  field="rule_name"
                  current={sortField}
                  dir={sortDirection}
                  onSort={handleSort}
                  className="[&_button]:w-full"
                >
                  Rule
                </SortHeader>
                <SortHeader
                  field="matched_event_count"
                  current={sortField}
                  dir={sortDirection}
                  onSort={handleSort}
                  className="w-[80px] [&_button]:w-full"
                >
                  Events
                </SortHeader>
                <TableHead className="w-[120px]">Assignee</TableHead>
                <SortHeader
                  field="created_at"
                  current={sortField}
                  dir={sortDirection}
                  onSort={handleSort}
                  className="w-[80px] [&_button]:w-full"
                >
                  Age
                </SortHeader>
                {showSelection && <TableHead className="w-[96px]" />}
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredAlerts.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={tableColCount}
                    className="py-10 text-center text-[12px] text-muted-foreground"
                  >
                    No alerts match the current filters.
                  </TableCell>
                </TableRow>
              ) : (
                filteredAlerts.map((alert) => {
                  const isSelected = selected.has(alert.id);
                  const eventCount = alert.matched_event_count ?? alert.matched_events?.length ?? 0;
                  const ruleName = alertDisplayName(alert);
                  return (
                    <TableRow
                      key={alert.id}
                      data-testid="alert-row"
                      data-alert-id={alert.id}
                      data-selected={isSelected}
                      className={cn(
                        'group h-8 cursor-pointer border-border transition-colors',
                        isSelected ? 'bg-primary/10 hover:bg-primary/12' : 'hover:bg-muted/50',
                      )}
                      onClick={() => navigate(`/alerts/${alert.id}`)}
                    >
                      {showSelection && (
                        <TableCell className="pl-3" onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            checked={isSelected}
                            onCheckedChange={() => toggleOne(alert.id)}
                            className="h-3.5 w-3.5"
                            aria-label={`Select ${shortAlertId(alert.id)}`}
                          />
                        </TableCell>
                      )}
                      <TableCell>
                        <SeverityBadge severity={alert.severity} />
                      </TableCell>
                      <TableCell>
                        <StatusText
                          tone={alertStatusTone(alert.status)}
                          dot={alert.status === 'new'}
                        >
                          {alertStatusLabel(alert.status)}
                        </StatusText>
                      </TableCell>
                      <TableCell>
                        <span
                          className="font-mono text-[10.5px] tabular-nums text-foreground"
                          title={alert.id}
                        >
                          {shortAlertId(alert.id)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Link
                          to={`/alerts/${alert.id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="inline-block max-w-[420px] truncate align-middle font-mono text-[12px] text-foreground hover:text-primary focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring rounded-sm"
                          title={ruleName}
                        >
                          {ruleName}
                        </Link>
                      </TableCell>
                      <TableCell>
                        <span className="font-mono text-[11px] tabular-nums text-foreground">
                          {eventCount.toLocaleString()}
                        </span>
                      </TableCell>
                      <TableCell>
                        {alert.assigned_to ? (
                          <span
                            className="inline-block max-w-[110px] truncate text-[11px] text-foreground"
                            title={alertAssigneeLabel(alert)}
                          >
                            {alertAssigneeLabel(alert)}
                          </span>
                        ) : (
                          <span className="text-[11px] text-muted-foreground">
                            Unassigned
                          </span>
                        )}
                      </TableCell>
                      <TableCell>
                        <span
                          className="font-mono text-[10.5px] tabular-nums text-muted-foreground"
                          title={fmtUTC(alert.created_at)}
                        >
                          {fmtAge(alert.created_at)}
                        </span>
                      </TableCell>
                      {showSelection && (
                        <TableCell onClick={(e) => e.stopPropagation()}>
                          <div className="flex items-center justify-end gap-1 opacity-0 transition-opacity group-hover:opacity-100 group-focus-within:opacity-100 focus-within:opacity-100">
                            {alert.status === 'new' && canAck && (
                              <button
                                type="button"
                                onClick={() => acknowledgeOne(alert.id)}
                                disabled={actionBusy}
                                title="Acknowledge"
                                aria-label="Acknowledge"
                                className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                              >
                                <Check className="h-3 w-3" strokeWidth={1.5} />
                              </button>
                            )}
                            {alert.status !== 'closed' && canClose && (
                              <button
                                type="button"
                                onClick={() =>
                                  setCloseDialog({ id: alert.id, ruleName })
                                }
                                disabled={actionBusy}
                                title="Close"
                                aria-label="Close"
                                className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                              >
                                <CircleCheck className="h-3 w-3" strokeWidth={1.5} />
                              </button>
                            )}
                            {alert.status !== 'closed' && canAssign && (
                              <button
                                type="button"
                                onClick={() => {
                                  setAssignDialog({ id: alert.id, ruleName });
                                  setAssignTo(alert.assigned_to || '');
                                }}
                                disabled={actionBusy}
                                title="Assign"
                                aria-label="Assign"
                                className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                              >
                                <UserPlus className="h-3 w-3" strokeWidth={1.5} />
                              </button>
                            )}
                          </div>
                        </TableCell>
                      )}
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
          {hasMore && (
            <div className="flex items-center justify-center border-t border-border py-2">
              <Button
                variant="outline"
                size="sm"
                data-testid="alerts-load-more"
                onClick={loadMore}
                disabled={loadingMore}
                className="h-7 text-[11px]"
              >
                {loadingMore ? <LoadingIcon className="h-3 w-3" /> : null}
                Load more
              </Button>
            </div>
          )}
        </div>
      )}

      {/* Close dialog */}
      <Dialog open={closeDialog != null} onOpenChange={(o) => !o && setCloseDialog(null)}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[13px]">
              {closeDialog?.id ? 'Close alert' : `Close ${selectionCount} alert${selectionCount === 1 ? '' : 's'}`}
            </DialogTitle>
            <DialogDescription className="text-[12px]">
              {closeDialog?.ruleName ? (
                <span className="font-mono">{closeDialog.ruleName}</span>
              ) : (
                'Pick a disposition. The alert lifecycle records who closed it and how.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="close-disposition" className="text-[12px]"><Term id="disposition">Disposition</Term></Label>
            <Select
              value={closeDisposition}
              onValueChange={(v) => setCloseDisposition(v as Disposition)}
            >
              <SelectTrigger id="close-disposition" className="h-8 text-[12px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive" className="text-[12px]">True positive</SelectItem>
                <SelectItem value="false_positive" className="text-[12px]">False positive</SelectItem>
                <SelectItem value="benign" className="text-[12px]">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloseDialog(null)} className="h-8 text-[12px]">
              Cancel
            </Button>
            <Button size="sm" onClick={closeBulk} className="h-8 text-[12px]" disabled={actionBusy}>
              Close alert{closeDialog?.id ? '' : 's'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Assign dialog */}
      <Dialog open={assignDialog != null} onOpenChange={(o) => !o && setAssignDialog(null)}>
        <DialogContent className="sm:max-w-[400px]">
          <DialogHeader>
            <DialogTitle className="text-[13px]">
              {assignDialog && assignDialog.id == null
                ? `Assign ${selectionCount} alert${selectionCount === 1 ? '' : 's'}`
                : 'Assign alert'}
            </DialogTitle>
            <DialogDescription className="text-[12px]">
              {assignDialog?.ruleName ? (
                <span className="font-mono">{assignDialog.ruleName}</span>
              ) : (
                'Pick the analyst who owns this alert.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="assign-to" className="text-[12px]">Assignee</Label>
            <Select
              value={pickedAssignee}
              onValueChange={setAssignTo}
              disabled={assignees.loading || users.length === 0}
            >
              <SelectTrigger id="assign-to" className="h-8 text-[12px]">
                <SelectValue
                  placeholder={assigneePickerPlaceholder({
                    loading: assignees.loading,
                    error: assignees.error != null,
                    count: users.length,
                  })}
                />
              </SelectTrigger>
              <SelectContent>
                {users.map((u) => (
                  <SelectItem key={u.id} value={u.id} className="text-[12px]">
                    {u.display_name}
                    <span className="ml-2 font-mono text-[10.5px] text-muted-foreground">
                      {u.username}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {assignees.error && (
              <div
                role="alert"
                data-testid="assign-users-error"
                className="flex items-center gap-2 text-[11px] text-destructive"
              >
                <span>Could not load users: {assignees.error}</span>
                <button
                  type="button"
                  onClick={assignees.retry}
                  className="text-[11px] underline underline-offset-2 hover:text-foreground"
                >
                  Retry
                </button>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setAssignDialog(null)} className="h-8 text-[12px]">
              Cancel
            </Button>
            <Button size="sm" onClick={submitAssign} className="h-8 text-[12px]" disabled={actionBusy || !pickedAssignee}>
              Assign
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default Alerts;
