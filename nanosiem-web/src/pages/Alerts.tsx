// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-746 — open-core triage list page.
//
// Mirrors the dense-table pattern of `enterprise/pages/Cases.tsx` (single-px
// borders, mono on IDs/timestamps/counts, 28px row height, no shadows) but
// strips every cases-coupled hook: no playbooks, no notebooks, no shadow
// investigation, no AI triage hints. The page is the open-edition analyst
// inbox — list, filter, ack, close, assign.
//
// Backend: `nanosiem-api/src/handlers/alerts.rs`. Status, severity, time
// range, search and the severity-first order all run server-side, paged by
// "Load more"; bulk acknowledge / close / assign go through
// `POST /api/alerts/bulk` (100 ids per call).
//
// Density per CLAUDE.md UI conventions cookbook:
//   - 11.5px body / 10.5px mono meta
//   - h-9 row, 1px border
//   - mono on alert id, rule name, event count, timestamps
//   - severity / status as tone-tinted pills (no big colored backgrounds)

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  CircleCheck,
  Clock,
  Eye,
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

type SortField = 'created_at' | 'severity' | 'status' | 'rule_name' | 'matched_event_count';
type SortDirection = 'asc' | 'desc';
type Disposition = 'true_positive' | 'false_positive' | 'benign';

const PAGE_SIZE = 100;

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

const SEVERITY_PILL: Record<string, string> = {
  critical: 'bg-destructive/15 text-destructive border-destructive/30',
  high: 'bg-accent-orange/15 text-accent-orange border-accent-orange/30',
  medium: 'bg-accent-yellow/15 text-accent-yellow border-accent-yellow/30',
  low: 'bg-accent-blue/15 text-accent-blue border-accent-blue/30',
  informational: 'bg-muted/40 text-muted-foreground border-border',
};

const STATUS_PILL: Record<string, string> = {
  new: 'bg-destructive/12 text-destructive border-destructive/30',
  acknowledged: 'bg-accent-yellow/15 text-accent-yellow border-accent-yellow/30',
  closed: 'bg-accent-green/15 text-accent-green border-accent-green/30',
};

function shortSeverity(s: string): string {
  if (s === 'critical') return 'CRIT';
  if (s === 'high') return 'HIGH';
  if (s === 'medium') return 'MED';
  if (s === 'low') return 'LOW';
  if (s === 'informational') return 'INFO';
  return s.toUpperCase();
}

function shortStatus(s: string): string {
  if (s === 'new') return 'New';
  if (s === 'acknowledged') return 'Ack';
  if (s === 'closed') return 'Closed';
  return s;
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

/** Debounce a value (search box → server `q`). */
function useDebounced<T>(value: T, ms: number): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return debounced;
}

export function Alerts() {
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const { toast } = useToast();

  useDocumentTitle('Alerts');

  // Deep links (`/alerts?status=new`, `?severity=high` from the dashboard,
  // `?selected=<id>` from recent activity) set the initial filters. A linked
  // status / severity widens the window to all time: the counts that link
  // here are lifetime totals.
  const [searchParams] = useSearchParams();
  const initialUrl = useMemo(() => parseAlertsSearchParams(searchParams), [searchParams]);
  const linkedFilter = initialUrl.status !== 'all' || initialUrl.severity !== 'all';

  const [statusFilter, setStatusFilter] = useState<StatusFilter>(initialUrl.status);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>(initialUrl.severity);
  const [timeRangeFilter, setTimeRangeFilter] = useState<TimeRangeFilter>(
    initialUrl.range ?? (linkedFilter ? 'all' : '24h'),
  );
  const [searchQuery, setSearchQuery] = useState('');
  const debouncedSearch = useDebounced(searchQuery.trim(), 300);
  const [sortField, setSortField] = useState<SortField>('created_at');
  const [sortDirection, setSortDirection] = useState<SortDirection>('desc');
  const serverSort = serverSortFor(sortField, sortDirection);

  // A changed URL (in-app link while on /alerts) re-applies its filters.
  useEffect(() => {
    setStatusFilter(initialUrl.status);
    setSeverityFilter(initialUrl.severity);
    if (initialUrl.range) setTimeRangeFilter(initialUrl.range);
    else if (initialUrl.status !== 'all' || initialUrl.severity !== 'all') setTimeRangeFilter('all');
  }, [initialUrl]);

  // `?selected=<id>` opens that alert.
  useEffect(() => {
    if (initialUrl.selected) {
      navigate(`/alerts/${encodeURIComponent(initialUrl.selected)}`, { replace: true });
    }
  }, [initialUrl.selected, navigate]);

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
      // eslint-disable-next-line no-console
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
      // eslint-disable-next-line no-console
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
      // eslint-disable-next-line no-console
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

  const handleSort = (field: SortField) => {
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
          // eslint-disable-next-line no-console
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
          // eslint-disable-next-line no-console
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
      // eslint-disable-next-line no-console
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
        { label: 'filters', value: `${statusFilter} · ${severityFilter} · ${timeRangeFilter}` },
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
  // checkboxes + bulk bar collapse and the table stays read-only.
  const showSelection = canAck || canClose || canAssign;
  const showBulkBar = showSelection && selectionCount > 0;

  return (
    <div className="space-y-3 p-3">
      {/* Header — eyebrow, title, meta. The TopBar renders the breadcrumb. */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-3">
        <div>
          <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            Detection
          </div>
          <div className="mt-0.5 flex items-center gap-2">
            <h1 className="text-[18px] font-semibold leading-tight text-foreground">Alerts</h1>
            {counts && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                · {counts.total.toLocaleString()} total
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          <Button
            variant="outline"
            size="sm"
            onClick={refetch}
            disabled={isLoading || actionBusy}
            className="h-8 border-border text-[11.5px]"
          >
            <RefreshCw className={cn(' h-3 w-3', isLoading && 'animate-spin')} />
            Refresh
          </Button>
        </div>
      </div>

      {/* Stat tiles — click reveals the alerts behind each number by setting
          status + expanding the time range to all-time. The counts come from
          a lifetime-totals endpoint, so the default 24h window otherwise hides
          everything the tile is advertising. */}
      {counts && (
        <div className="grid gap-2 md:grid-cols-4">
          <StatTile
            label="Total"
            value={counts.total}
            icon={AlertTriangle}
            tint="text-muted-foreground"
            onClick={() => {
              setStatusFilter('all');
              setTimeRangeFilter('all');
            }}
            ariaLabel="Show all alerts (all time)"
          />
          <StatTile
            label="New"
            value={counts.new}
            icon={AlertTriangle}
            tint="text-destructive"
            onClick={() => {
              setStatusFilter('new');
              setTimeRangeFilter('all');
            }}
            ariaLabel="Show new alerts (all time)"
          />
          <StatTile
            label="Acknowledged"
            value={counts.acknowledged}
            icon={Clock}
            tint="text-accent-yellow"
            onClick={() => {
              setStatusFilter('acknowledged');
              setTimeRangeFilter('all');
            }}
            ariaLabel="Show acknowledged alerts (all time)"
          />
          <StatTile
            label="Closed"
            value={counts.closed}
            icon={CircleCheck}
            tint="text-accent-green"
            onClick={() => {
              setStatusFilter('closed');
              setTimeRangeFilter('all');
            }}
            ariaLabel="Show closed alerts (all time)"
          />
        </div>
      )}

      {/* Filter row */}
      <div className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-card px-3 py-2">
        <div className="relative">
          <SearchIcon className="absolute left-2.5 top-1/2 h-3 w-3 -translate-y-1/2 text-muted-foreground" />
          <Input
            data-testid="alerts-search"
            placeholder="Search rule or alert id…"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="h-8 w-64 border-border bg-[var(--card-2)] pl-7 text-[11.5px]"
          />
        </div>
        <Select value={statusFilter} onValueChange={(v) => setStatusFilter(v as StatusFilter)}>
          <SelectTrigger data-testid="alerts-status-filter" aria-label="Status filter" className="h-8 w-32 border-border bg-[var(--card-2)] text-[11.5px]">
            <SelectValue placeholder="Status" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">All status</SelectItem>
            <SelectItem value="new">New</SelectItem>
            <SelectItem value="acknowledged">Acknowledged</SelectItem>
            <SelectItem value="closed">Closed</SelectItem>
          </SelectContent>
        </Select>
        <Select value={severityFilter} onValueChange={(v) => setSeverityFilter(v as SeverityFilter)}>
          <SelectTrigger data-testid="alerts-severity-filter" aria-label="Severity filter" className="h-8 w-32 border-border bg-[var(--card-2)] text-[11.5px]">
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
            className="h-8 w-32 border-border bg-[var(--card-2)] text-[11.5px]"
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
        <div className="flex-1" />
        <div data-testid="alerts-shown-count" className="font-mono text-[10.5px] text-muted-foreground tabular-nums">
          {alerts.length.toLocaleString()}
          {hasMore ? '+' : ''} shown
        </div>
      </div>

      {/* Bulk action bar — appears above the table when something is selected. */}
      {showBulkBar && (
        <div className="flex flex-wrap items-center gap-2 rounded-md border border-primary/40 bg-primary/[0.04] px-3 py-2">
          <span className="font-mono text-[11px] tabular-nums text-foreground">
            {selectionCount} selected
          </span>
          <span className="text-muted-foreground/40 select-none">·</span>
          {canAck && (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy}
              onClick={acknowledgeBulk}
              className="h-7 border-border text-[11px]"
            >
              <Check className=" h-3 w-3" />
              Acknowledge
            </Button>
          )}
          {canClose && (
            <Button
              variant="outline"
              size="sm"
              disabled={actionBusy}
              onClick={() => setCloseDialog({ id: null })}
              className="h-7 border-border text-[11px]"
            >
              <CircleCheck className=" h-3 w-3" />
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
              className="h-7 border-border text-[11px]"
            >
              <UserPlus className=" h-3 w-3" />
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
            <X className=" h-3 w-3" />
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
            <AlertTriangle className="h-4 w-4" strokeWidth={2} />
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
                <SortHeader field="severity" current={sortField} dir={sortDirection} onSort={handleSort} className="w-[80px]">
                  Sev
                </SortHeader>
                <SortHeader field="status" current={sortField} dir={sortDirection} onSort={handleSort} className="w-[96px]">
                  <Term id="alert-status" nested>
                    Status
                  </Term>
                </SortHeader>
                <TableHead className="w-[140px] font-mono text-[10.5px] uppercase tracking-[0.1em] text-muted-foreground">
                  Alert
                </TableHead>
                <SortHeader field="rule_name" current={sortField} dir={sortDirection} onSort={handleSort}>
                  Rule
                </SortHeader>
                <SortHeader field="matched_event_count" current={sortField} dir={sortDirection} onSort={handleSort} className="w-[80px]">
                  Events
                </SortHeader>
                <TableHead className="w-[120px] font-mono text-[10.5px] uppercase tracking-[0.1em] text-muted-foreground">
                  Assignee
                </TableHead>
                <SortHeader field="created_at" current={sortField} dir={sortDirection} onSort={handleSort} className="w-[80px]">
                  Age
                </SortHeader>
                <TableHead className="w-[120px]" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {filteredAlerts.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={showSelection ? 9 : 8}
                    className="py-10 text-center text-[11.5px] text-muted-foreground"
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
                        'group h-9 cursor-pointer border-border transition-colors',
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
                        <span
                          className={cn(
                            'inline-flex h-[18px] items-center rounded-sm border px-1.5 font-mono text-[10px] font-semibold tracking-wide',
                            SEVERITY_PILL[alert.severity] || SEVERITY_PILL.informational,
                          )}
                        >
                          {shortSeverity(alert.severity)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <span
                          className={cn(
                            'inline-flex h-[18px] items-center rounded-sm border px-1.5 font-mono text-[10px]',
                            STATUS_PILL[alert.status] || STATUS_PILL.new,
                          )}
                        >
                          {shortStatus(alert.status)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <span
                          className="font-mono text-[11px] tabular-nums text-foreground"
                          title={alert.id}
                        >
                          {shortAlertId(alert.id)}
                        </span>
                      </TableCell>
                      <TableCell>
                        <Link
                          to={`/alerts/${alert.id}`}
                          onClick={(e) => e.stopPropagation()}
                          className="font-mono text-[11.5px] text-foreground hover:text-primary truncate inline-block max-w-[420px] align-middle"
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
                            className="font-mono text-[10.5px] text-foreground truncate inline-block max-w-[110px]"
                            title={alertAssigneeLabel(alert)}
                          >
                            {alertAssigneeLabel(alert)}
                          </span>
                        ) : (
                          <span className="font-mono text-[10.5px] text-muted-foreground/70">
                            unassigned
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
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <div className="flex items-center justify-end gap-1 opacity-60 transition-opacity group-hover:opacity-100">
                          {alert.status === 'new' && canAck && (
                            <button
                              type="button"
                              onClick={() => acknowledgeOne(alert.id)}
                              disabled={actionBusy}
                              title="Acknowledge"
                              className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground"
                            >
                              <Check className="h-3 w-3" />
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
                              className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground"
                            >
                              <CircleCheck className="h-3 w-3" />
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
                              className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground"
                            >
                              <UserPlus className="h-3 w-3" />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => navigate(`/alerts/${alert.id}`)}
                            title="Open"
                            className="inline-flex h-6 w-6 items-center justify-center rounded-sm border border-border bg-card text-muted-foreground hover:text-foreground"
                          >
                            <Eye className="h-3 w-3" />
                          </button>
                        </div>
                      </TableCell>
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
                className="h-7 border-border text-[11px]"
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
            <DialogTitle className="text-[14px]">
              {closeDialog?.id ? 'Close alert' : `Close ${selectionCount} alert${selectionCount === 1 ? '' : 's'}`}
            </DialogTitle>
            <DialogDescription className="text-[11.5px]">
              {closeDialog?.ruleName ? (
                <span className="font-mono">{closeDialog.ruleName}</span>
              ) : (
                'Pick a disposition. The alert lifecycle records who closed it and how.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="close-disposition" className="text-[11.5px]"><Term id="disposition">Disposition</Term></Label>
            <Select
              value={closeDisposition}
              onValueChange={(v) => setCloseDisposition(v as Disposition)}
            >
              <SelectTrigger id="close-disposition" className="h-8 text-[11.5px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive" className="text-[11.5px]">True positive</SelectItem>
                <SelectItem value="false_positive" className="text-[11.5px]">False positive</SelectItem>
                <SelectItem value="benign" className="text-[11.5px]">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloseDialog(null)} className="h-8 text-[11.5px]">
              Cancel
            </Button>
            <Button size="sm" onClick={closeBulk} className="h-8 text-[11.5px]" disabled={actionBusy}>
              Close alert{closeDialog?.id ? '' : 's'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Assign dialog */}
      <Dialog open={assignDialog != null} onOpenChange={(o) => !o && setAssignDialog(null)}>
        <DialogContent className="sm:max-w-[400px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">
              {assignDialog && assignDialog.id == null
                ? `Assign ${selectionCount} alert${selectionCount === 1 ? '' : 's'}`
                : 'Assign alert'}
            </DialogTitle>
            <DialogDescription className="text-[11.5px]">
              {assignDialog?.ruleName ? (
                <span className="font-mono">{assignDialog.ruleName}</span>
              ) : (
                'Pick the analyst who owns this alert.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="assign-to" className="text-[11.5px]">Assignee</Label>
            <Select
              value={pickedAssignee}
              onValueChange={setAssignTo}
              disabled={assignees.loading || users.length === 0}
            >
              <SelectTrigger id="assign-to" className="h-8 text-[11.5px]">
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
                  <SelectItem key={u.id} value={u.id} className="text-[11.5px]">
                    {u.display_name}
                    <span className="ml-2 text-muted-foreground font-mono text-[10.5px]">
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
                  className="font-mono text-[10.5px] underline underline-offset-2 hover:text-foreground"
                >
                  Retry
                </button>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setAssignDialog(null)} className="h-8 text-[11.5px]">
              Cancel
            </Button>
            <Button size="sm" onClick={submitAssign} className="h-8 text-[11.5px]" disabled={actionBusy || !pickedAssignee}>
              Assign
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// ---------- Sub-components ----------

function StatTile({
  label,
  value,
  icon: Icon,
  tint,
  onClick,
  ariaLabel,
}: {
  label: string;
  value: string | number;
  icon: typeof AlertTriangle;
  tint: string;
  onClick?: () => void;
  ariaLabel?: string;
}) {
  const body = (
    <>
      <div>
        <div className="font-mono text-[9.5px] uppercase tracking-[0.14em] text-muted-foreground">
          {label}
        </div>
        <div className="mt-0.5 font-mono text-[18px] font-semibold tabular-nums text-foreground">
          {value}
        </div>
      </div>
      <Icon className={cn('h-4 w-4', tint)} />
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-label={ariaLabel}
        className={cn(
          'flex w-full items-center justify-between rounded-md border border-border bg-card px-3 py-2.5 text-left',
          'transition-colors hover:border-foreground/25 hover:bg-[var(--card-2)]',
          'focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
        )}
      >
        {body}
      </button>
    );
  }

  return (
    <div className="flex items-center justify-between rounded-md border border-border bg-card px-3 py-2.5">
      {body}
    </div>
  );
}

function SortHeader({
  field,
  current,
  dir,
  onSort,
  children,
  className,
}: {
  field: SortField;
  current: SortField;
  dir: SortDirection;
  onSort: (field: SortField) => void;
  children: React.ReactNode;
  className?: string;
}) {
  const active = current === field;
  return (
    <TableHead
      className={cn(
        'cursor-pointer select-none font-mono text-[10.5px] uppercase tracking-[0.1em]',
        active ? 'text-foreground' : 'text-muted-foreground hover:text-foreground',
        className,
      )}
      onClick={() => onSort(field)}
    >
      <div className="flex items-center">
        {children}
        {active ? (
          dir === 'asc' ? (
            <ArrowUp className="ml-1 h-3 w-3" />
          ) : (
            <ArrowDown className="ml-1 h-3 w-3" />
          )
        ) : (
          <ArrowUpDown className="ml-1 h-3 w-3 opacity-40" />
        )}
      </div>
    </TableHead>
  );
}

export default Alerts;
