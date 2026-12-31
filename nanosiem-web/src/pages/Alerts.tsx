// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6164 — redesigned Alerts landing page (/alerts).
//
// Event-first headlines, clean single-row filter toolbar (search + severity +
// owner + time range), status-grouped list (New sorted most-severe-first,
// Acknowledged, Closed folded by default and auto-unfolded during search),
// repeat folding for consecutive/repeated rule+entity alerts, and bulk triage.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from '@/components/ui/inspector-card';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Label } from '@/components/ui/label';
import { Term } from '@/components/ui/term';

import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { useAlertAssignees } from '@/hooks/use-alert-assignees';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import { api } from '@/lib/api';
import type { Alert as ApiAlert } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { trailingWindowTitle } from '@/lib/time-range';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { alertActions, alertSummary } from './alerts/alertsPivt';
import {
  appendPage,
  chunkIds,
  createdAfterFor,
  hasMoreAlerts,
  parseAlertsSearchParams,
  timeRangeMs,
  type SeverityFilter,
  type StatusFilter,
  type TimeRangeFilter,
} from './alerts/alertsList';
import {
  formatAlertOwner,
  groupAndFoldAlerts,
  severityLabel,
  severityTextClass,
  type FoldedAlertRow,
} from '@/components/alerts/alertHeadline';
import { AssociateCaseButton } from '@/components/alerts/AssociateCaseButton';

type Disposition = 'true_positive' | 'false_positive' | 'benign';

const PAGE_SIZE = 100;

const TIME_RANGE_LABELS: Record<TimeRangeFilter, string> = {
  '1h': 'Last 1 hour',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
  all: 'All time',
};

const CLOSED_WINDOW_SUBTITLES: Record<TimeRangeFilter, string> = {
  '1h': 'In the last hour',
  '24h': 'In the last 24 hours',
  '7d': 'In the last 7 days',
  '30d': 'In the last 30 days',
  all: 'All time',
};

const GROUP_SUBTITLES: Record<'new' | 'acknowledged', string> = {
  new: 'No one has looked yet',
  acknowledged: 'Someone is on it',
};

interface AlertsUrlFilters {
  status: StatusFilter;
  severity: SeverityFilter;
  owner: string;
  range: TimeRangeFilter;
  q: string;
  selected?: string;
}

function readAlertsUrlFilters(params: URLSearchParams): AlertsUrlFilters {
  const base = parseAlertsSearchParams(params);
  const linkedFilter = base.status !== 'all' || base.severity !== 'all';
  return {
    status: base.status,
    severity: base.severity,
    owner: params.get('owner')?.trim() || 'all',
    range: base.range ?? (linkedFilter ? 'all' : '24h'),
    q: params.get('q') ?? '',
    selected: base.selected,
  };
}

function buildAlertsUrlParams(
  current: URLSearchParams,
  state: Omit<AlertsUrlFilters, 'selected'>,
): URLSearchParams {
  const next = new URLSearchParams(current);
  next.delete('status');
  next.delete('severity');
  next.delete('owner');
  next.delete('range');
  next.delete('q');
  next.delete('sort');
  next.delete('dir');

  if (state.status !== 'all') next.set('status', state.status);
  if (state.severity !== 'all') next.set('severity', state.severity);
  if (state.owner !== 'all') next.set('owner', state.owner);

  const implicitRange: TimeRangeFilter =
    state.status !== 'all' || state.severity !== 'all' ? 'all' : '24h';
  if (state.range !== implicitRange) next.set('range', state.range);

  const trimmed = state.q.trim();
  if (trimmed) next.set('q', trimmed);
  return next;
}

function fmtAge(iso: string): string {
  const ts = new Date(iso).getTime();
  if (!Number.isFinite(ts)) return '';
  const seconds = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d`;
  return `${Math.floor(days / 30)}mo`;
}

function fmtUTC(iso: string): string {
  return `${iso.replace('T', ' ').slice(0, 19)} UTC`;
}

function formatAlertStatusLabel(lead: ApiAlert): string {
  const base = lead.status.charAt(0).toUpperCase() + lead.status.slice(1);
  if (lead.status === 'closed' && lead.disposition) {
    return `${base} (${lead.disposition.replace(/_/g, ' ')})`;
  }
  return base;
}

function extractAlertMitre(lead: ApiAlert): string | null {
  const seen = new Set<string>();
  for (const ev of lead.matched_events ?? []) {
    if (!ev || typeof ev !== 'object') continue;
    for (const key of ['mitre_techniques', 'mitre_tactics', 'mitre_technique', 'mitre_tactic']) {
      const raw = (ev as Record<string, unknown>)[key];
      if (typeof raw === 'string' && raw.trim()) {
        seen.add(raw.trim());
      } else if (Array.isArray(raw)) {
        for (const item of raw) {
          if (typeof item === 'string' && item.trim()) seen.add(item.trim());
        }
      }
    }
  }
  if (seen.size === 0) return null;
  return Array.from(seen).slice(0, 4).join(', ');
}

function AlertInspectorCard({
  row,
  ownerLabel,
  showCases,
  canAck,
  canViewCases,
  canAddToCase,
  actionBusy,
  onClose,
  onAcknowledge,
  onOpenCase,
  onAssociated,
  onInspectFull,
}: {
  row: FoldedAlertRow<ApiAlert>;
  ownerLabel: string;
  showCases: boolean;
  canAck: boolean;
  canViewCases: boolean;
  canAddToCase: boolean;
  actionBusy: boolean;
  onClose: () => void;
  onAcknowledge: () => void;
  onOpenCase: (caseId: string) => void;
  onAssociated: () => void;
  onInspectFull: () => void;
}) {
  const lead = row.lead;
  const mitre = extractAlertMitre(lead);
  const caseLabel = row.caseNumber != null ? `CASE-${row.caseNumber}` : 'CASE';
  const showAck = canAck && lead.status === 'new';
  const showOpenCase = showCases && Boolean(row.caseId) && canViewCases;
  const showAddToCase = showCases && !row.caseId && canAddToCase;
  const hasQuickActions = showAck || showOpenCase || showAddToCase;

  return (
    <InspectorCard
      title={row.headline}
      titleTooltip={row.headline}
      badge={
        <span className={cn('text-[11.5px] font-medium', severityTextClass(lead.severity))}>
          {severityLabel(lead.severity)}
        </span>
      }
      subtitle={
        row.count > 1
          ? `${row.count} repeated alerts folded for this rule and entity`
          : undefined
      }
      onClose={onClose}
      closeTestId="alert-inspector-close"
      onInspectFull={onInspectFull}
      inspectFullTestId="alert-inspect-full-btn"
      data-testid="alert-inspector-card"
      actions={
        hasQuickActions ? (
          <>
            {showAck && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={actionBusy}
                data-testid="alert-inspector-ack-btn"
                onClick={onAcknowledge}
                className="h-8 flex-1 text-[12px]"
              >
                Acknowledge
              </Button>
            )}
            {showOpenCase && row.caseId && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                data-testid="alert-inspector-open-case-btn"
                onClick={() => onOpenCase(row.caseId!)}
                className="h-8 flex-1 text-[12px]"
              >
                Open {caseLabel}
              </Button>
            )}
            {showAddToCase && (
              <AssociateCaseButton
                alertIds={row.alertIds}
                variant="outline"
                label="Add to case"
                disabled={actionBusy}
                onAssociated={onAssociated}
                className="h-8 flex-1 text-[12px]"
              />
            )}
          </>
        ) : undefined
      }
    >
      <InspectorFactGrid>
        <InspectorField
          label="Severity"
          valueClassName={severityTextClass(lead.severity)}
          value={severityLabel(lead.severity)}
        />
        <InspectorField
          label="Status"
          valueTestId="alert-inspector-status"
          value={formatAlertStatusLabel(lead)}
        />
        <InspectorField
          label="Entity"
          mono
          truncate
          title={row.primaryEntity || undefined}
          valueTestId="alert-inspector-entity"
          value={row.primaryEntity || '-'}
        />
        <InspectorField
          label="Rule"
          mono
          breakAll
          valueTestId="alert-inspector-rule"
          value={row.secondaryLabel}
        />
        <InspectorField
          hidden={!mitre}
          label="MITRE"
          mono
          truncate
          title={mitre ?? undefined}
          value={mitre}
        />
        <InspectorField
          label="Matches"
          tabular
          value={`${row.eventCount.toLocaleString()} ${row.eventCount === 1 ? 'event' : 'events'}${row.count > 1 ? ` (${row.count} alerts)` : ''}`}
        />
        <InspectorField label="Owner" value={ownerLabel} />
        <InspectorField
          label="Triggered"
          tabular
          title={fmtUTC(lead.created_at)}
          value={`${fmtAge(lead.created_at)} ago`}
        />
        <InspectorField
          hidden={!showCases || !row.caseId}
          label="Case"
          mono
          value={
            row.caseId ? (
              canViewCases ? (
                <Link
                  to={`/cases/${encodeURIComponent(row.caseId)}`}
                  className="text-primary hover:underline"
                >
                  {caseLabel}
                </Link>
              ) : (
                caseLabel
              )
            ) : null
          }
        />
      </InspectorFactGrid>
    </InspectorCard>
  );
}

function timeRangeWindowTitle(range: TimeRangeFilter): string | undefined {
  const ms = timeRangeMs(range);
  return ms == null ? undefined : trailingWindowTitle(ms);
}

/**
 * Only forward a single-token search term that does not reference a case ID
 * (`CASE-3`) to the server SQL filter; multi-word headline queries, owner names,
 * and case IDs filter client-side across the loaded window so they never get
 * dropped by the backend SQL `ILIKE`.
 */
function serverQueryFor(raw: string): string | undefined {
  const q = raw.trim();
  if (!q) return undefined;
  if (/\s/.test(q)) return undefined;
  if (/^case-?\d*$/i.test(q)) return undefined;
  return q;
}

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
  const { hasPermission, user } = useAuth();
  const { capabilities } = useCapabilities();
  const { toast } = useToast();
  const { resolveEntityType } = useSchemaEntityMap();

  useDocumentTitle('Alerts');

  const [searchParams, setSearchParams] = useSearchParams();
  const searchParamsKey = searchParams.toString();
  const initialUrl = useMemo(
    () => readAlertsUrlFilters(new URLSearchParams(searchParamsKey)),
    [searchParamsKey],
  );

  const [statusFilter, setStatusFilter] = useState<StatusFilter>(initialUrl.status);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>(initialUrl.severity);
  const [ownerFilter, setOwnerFilter] = useState<string>(initialUrl.owner);
  const [timeRangeFilter, setTimeRangeFilter] = useState<TimeRangeFilter>(initialUrl.range);
  const [searchQuery, setSearchQuery] = useState(initialUrl.q);
  const [debouncedSearch, setDebouncedSearch] = useDebounced(searchQuery.trim(), 250);
  const [closedExpanded, setClosedExpanded] = useState(initialUrl.status === 'closed');

  const lastWrittenSearchRef = useRef<string | null>(searchParamsKey);
  const skipNextUrlWriteRef = useRef(false);

  // Sync external URL navigation into local filter state.
  useEffect(() => {
    if (searchParamsKey === lastWrittenSearchRef.current) return;
    lastWrittenSearchRef.current = searchParamsKey;
    skipNextUrlWriteRef.current = true;
    const parsed = readAlertsUrlFilters(new URLSearchParams(searchParamsKey));
    setStatusFilter(parsed.status);
    setSeverityFilter(parsed.severity);
    setOwnerFilter(parsed.owner);
    setTimeRangeFilter(parsed.range);
    setSearchQuery(parsed.q);
    setDebouncedSearch(parsed.q.trim());
    if (parsed.status === 'closed') setClosedExpanded(true);
  }, [searchParamsKey, setDebouncedSearch]);

  // `?selected=<id>` opens that alert directly.
  useEffect(() => {
    if (initialUrl.selected) {
      navigate(`/alerts/${encodeURIComponent(initialUrl.selected)}`, { replace: true });
    }
  }, [initialUrl.selected, navigate]);

  // Write filter edits back to URL searchParams.
  useEffect(() => {
    if (skipNextUrlWriteRef.current) {
      skipNextUrlWriteRef.current = false;
      return;
    }
    if (initialUrl.selected) return;
    const current = new URLSearchParams(searchParamsKey);
    const next = buildAlertsUrlParams(current, {
      status: statusFilter,
      severity: severityFilter,
      owner: ownerFilter,
      range: timeRangeFilter,
      q: debouncedSearch,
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
    ownerFilter,
    timeRangeFilter,
    debouncedSearch,
  ]);

  const [alerts, setAlerts] = useState<ApiAlert[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<Error | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [inspectedKey, setInspectedKey] = useState<string | null>(null);
  const [actionBusy, setActionBusy] = useState(false);

  // Close-with-disposition dialog state.
  const [closeOpen, setCloseOpen] = useState(false);
  const [closeDisposition, setCloseDisposition] = useState<Disposition>('true_positive');

  // Enterprise-gated case number lookup for linked alerts (CASE-# links & search).
  const [caseNumbersById, setCaseNumbersById] = useState<Map<string, number>>(new Map());
  const canViewCases = capabilities.cases && hasPermission('cases:view');

  const canAck = hasPermission('alerts:acknowledge');
  const canClose = hasPermission('alerts:close');
  const canAddToCase = capabilities.cases && hasPermission('cases:edit') && hasPermission('alerts:view');
  const showSelection = canAck || canClose || canAddToCase;

  // Fetch assignable users for the Owner filter dropdown when allowed.
  const assignees = useAlertAssignees(hasPermission('alerts:assign'));

  const serverQ = serverQueryFor(debouncedSearch);
  const listParams = useCallback(
    (offset: number, createdAfter: string | undefined): Parameters<typeof api.listAlerts>[0] => ({
      limit: PAGE_SIZE,
      offset,
      kinds: ['detection', 'risk_notable'],
      status: statusFilter !== 'all' ? statusFilter : undefined,
      severity: severityFilter !== 'all' ? severityFilter : undefined,
      created_after: createdAfter,
      q: serverQ,
      sort: 'newest',
    }),
    [statusFilter, severityFilter, serverQ],
  );

  const fetchSeq = useRef(0);
  const windowStart = useRef<string | undefined>(undefined);

  const fetchAlerts = useCallback(async () => {
    const seq = ++fetchSeq.current;
    try {
      setIsLoading(true);
      setError(null);
      windowStart.current = createdAfterFor(timeRangeFilter);
      const { alerts: rows, truncated } = await api.listAlertsPage(
        listParams(0, windowStart.current),
      );
      if (seq !== fetchSeq.current) return;
      setAlerts(rows);
      setHasMore(hasMoreAlerts(rows.length, PAGE_SIZE, truncated));
    } catch (err) {
      if (seq !== fetchSeq.current) return;
      setError(err as Error);
    } finally {
      if (seq === fetchSeq.current) setIsLoading(false);
    }
  }, [listParams, timeRangeFilter]);

  const loadMore = useCallback(async () => {
    const seq = fetchSeq.current;
    setLoadingMore(true);
    try {
      const { alerts: rows, truncated } = await api.listAlertsPage(
        listParams(alerts.length, windowStart.current),
      );
      if (seq !== fetchSeq.current) return;
      setAlerts((prev) => appendPage(prev, rows));
      setHasMore(hasMoreAlerts(rows.length, PAGE_SIZE, truncated));
    } catch (err) {
      toast({
        title: 'Could not load more alerts',
        description: err instanceof Error ? err.message : undefined,
        variant: 'destructive',
      });
    } finally {
      setLoadingMore(false);
    }
  }, [alerts.length, listParams, toast]);

  useEffect(() => {
    void fetchAlerts();
  }, [fetchAlerts]);

  // Resolve CASE-# numbers for alerts that carry `case_id` without `case_number` (enterprise-only).
  // Track attempted IDs in a ref so an unresolvable/older case_id never triggers a fetch loop.
  const attemptedCaseIdsRef = useRef<Set<string>>(new Set());
  useEffect(() => {
    if (!canViewCases) return;
    const missingIds = alerts
      .filter(
        (a) =>
          a.case_id &&
          a.case_number == null &&
          !caseNumbersById.has(a.case_id) &&
          !attemptedCaseIdsRef.current.has(a.case_id),
      )
      .map((a) => a.case_id as string);
    if (missingIds.length === 0) return;

    for (const id of missingIds) attemptedCaseIdsRef.current.add(id);

    let cancelled = false;
    api
      .listCases({ limit: 100, sort: 'newest' })
      .then((res) => {
        if (cancelled || !res?.cases || res.cases.length === 0) return;
        setCaseNumbersById((prev) => {
          let changed = false;
          const next = new Map(prev);
          for (const c of res.cases) {
            if (next.get(c.id) !== c.case_number) {
              next.set(c.id, c.case_number);
              changed = true;
            }
          }
          return changed ? next : prev;
        });
      })
      .catch(() => {
        // Non-fatal: fall back to linking without the numeric suffix.
      });
    return () => {
      cancelled = true;
    };
  }, [alerts, canViewCases, caseNumbersById]);

  // Reset selection when filters change.
  useEffect(() => {
    setSelected(new Set());
  }, [statusFilter, severityFilter, ownerFilter, timeRangeFilter, searchQuery]);

  // Distinct named owners available in the Owner dropdown.
  const ownerOptions = useMemo(() => {
    const names = new Set<string>();
    for (const a of alerts) {
      const owner = formatAlertOwner(a, user);
      if (owner.isAssigned && !owner.isCurrentUser) {
        names.add(owner.detailLabel);
      }
    }
    for (const u of assignees.users) {
      if (user?.id && u.id === user.id) continue;
      if (u.display_name?.trim()) names.add(u.display_name.trim());
    }
    return [...names].sort((a, b) => a.localeCompare(b));
  }, [alerts, assignees.users, user]);

  // Group & fold alerts, then apply client-side owner + search filters so
  // headlines, addresses, owners, and CASE-# IDs all match smoothly.
  const allGroups = useMemo(
    () =>
      groupAndFoldAlerts(alerts, {
        caseNumbersById: capabilities.cases ? caseNumbersById : undefined,
        resolveEntityType,
      }),
    [alerts, capabilities.cases, caseNumbersById, resolveEntityType],
  );

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const isSearching = normalizedSearch.length > 0;

  const visibleGroups = useMemo(() => {
    const matchesRow = (row: FoldedAlertRow<ApiAlert>): boolean => {
      if (severityFilter !== 'all' && row.lead.severity !== severityFilter) {
        return false;
      }
      if (ownerFilter !== 'all') {
        const owner = formatAlertOwner(row.lead, user);
        if (ownerFilter === 'unassigned' && owner.isAssigned) return false;
        if (ownerFilter === 'me' && !owner.isCurrentUser) return false;
        if (
          ownerFilter !== 'unassigned' &&
          ownerFilter !== 'me' &&
          owner.detailLabel.toLowerCase() !== ownerFilter.toLowerCase()
        ) {
          return false;
        }
      }
      if (normalizedSearch) {
        const owner = formatAlertOwner(row.lead, user);
        const caseTag =
          capabilities.cases && row.caseNumber != null ? `case-${row.caseNumber}` : '';
        const haystackParts = [
          row.headline,
          row.secondaryLabel,
          row.primaryEntity,
          owner.detailLabel,
          owner.listLabel,
          caseTag,
          row.lead.id,
        ];
        // Also scan flattened string values on the lead's first matched event (IPs, hosts, users).
        const firstEv = row.lead.matched_events?.[0];
        if (firstEv && typeof firstEv === 'object') {
          try {
            haystackParts.push(JSON.stringify(firstEv));
          } catch {
            // ignore non-serializable values
          }
        }
        const haystack = haystackParts.join(' ').toLowerCase();
        if (!haystack.includes(normalizedSearch)) return false;
      }
      return true;
    };

    return allGroups
      .map((group) => {
        const rows = group.rows.filter(matchesRow);
        const alertCount = rows.reduce((sum, r) => sum + r.count, 0);
        return { ...group, rows, alertCount };
      })
      .filter((group) => group.rows.length > 0);
  }, [allGroups, capabilities.cases, normalizedSearch, ownerFilter, severityFilter, user]);

  const flatVisibleAlerts = useMemo(
    () => visibleGroups.flatMap((g) => g.rows.flatMap((r) => r.alerts)),
    [visibleGroups],
  );

  const visibleRows = useMemo(
    () =>
      visibleGroups.flatMap((g) => {
        const isFolded = g.id === 'closed' && !closedExpanded && !isSearching;
        return isFolded ? [] : g.rows;
      }),
    [visibleGroups, closedExpanded, isSearching],
  );
  const visibleRowKeys = useMemo(() => visibleRows.map((r) => r.key), [visibleRows]);
  const inspectedRow = useMemo(
    () => (inspectedKey ? visibleRows.find((r) => r.key === inspectedKey) ?? null : null),
    [inspectedKey, visibleRows],
  );

  const hasActiveFilters =
    statusFilter !== 'all' ||
    severityFilter !== 'all' ||
    ownerFilter !== 'all' ||
    timeRangeFilter !== '24h' ||
    searchQuery.trim().length > 0;

  const clearFilters = useCallback(() => {
    setStatusFilter('all');
    setSeverityFilter('all');
    setOwnerFilter('all');
    setTimeRangeFilter('24h');
    setSearchQuery('');
    setDebouncedSearch('');
    setClosedExpanded(false);
  }, [setDebouncedSearch]);

  const toggleRowSelection = useCallback((row: FoldedAlertRow<ApiAlert>) => {
    setSelected((prev) => {
      const next = new Set(prev);
      const allSelected = row.alertIds.every((id) => next.has(id));
      if (allSelected) {
        for (const id of row.alertIds) next.delete(id);
      } else {
        for (const id of row.alertIds) next.add(id);
      }
      return next;
    });
  }, []);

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
        } catch {
          failedChunks += 1;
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
      void fetchAlerts();
    },
    [fetchAlerts, toast],
  );

  const acknowledgeBulk = useCallback(async () => {
    await runBulk(Array.from(selected), { action: 'acknowledge' }, 'Acknowledged');
  }, [runBulk, selected]);

  const closeBulk = useCallback(async () => {
    const ids = Array.from(selected);
    setCloseOpen(false);
    if (ids.length === 1) {
      setActionBusy(true);
      try {
        await api.closeAlert(ids[0], { disposition: closeDisposition });
        toast({ title: 'Closed 1 alert' });
        setSelected(new Set());
        void fetchAlerts();
      } catch {
        toast({ title: 'Could not close alert', variant: 'destructive' });
      } finally {
        setActionBusy(false);
      }
      return;
    }
    await runBulk(ids, { action: 'close', disposition: closeDisposition }, 'Closed');
  }, [closeDisposition, fetchAlerts, runBulk, selected, toast]);

  const selectionCount = selected.size;
  const selectedIds = useMemo(() => Array.from(selected), [selected]);

  // pivt page context & actions.
  const pivtActions = useMemo(
    () => [
      ...alertActions(
        {
          visible: () => flatVisibleAlerts,
          selected: () => selectedIds,
          onChanged: () => void fetchAlerts(),
        },
        { triageAllowed: canAck || canClose },
      ),
      definePivtAction<{ status?: StatusFilter; severity?: SeverityFilter }>({
        name: 'alerts.filter',
        description: 'Filter the alert list by status and/or severity.',
        params: {
          status: {
            type: 'enum',
            description: 'Alert status',
            values: ['all', 'new', 'acknowledged', 'closed'],
          },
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
    [flatVisibleAlerts, selectedIds, fetchAlerts, canAck, canClose, statusFilter, severityFilter],
  );

  usePivtPage({
    icon: 'AlertTriangle',
    getContext: () => ({
      pageKey: 'alerts',
      title: 'Alerts',
      facts: [
        { label: 'showing', value: `${flatVisibleAlerts.length}${hasMore ? '+' : ''}` },
        { label: 'filters', value: `${severityFilter}, ${ownerFilter}, ${timeRangeFilter}` },
        ...(selectionCount > 0 ? [{ label: 'selected', value: String(selectionCount) }] : []),
      ],
      selection:
        selectionCount > 0
          ? { kind: 'alert', ids: selectedIds.slice(0, 20) }
          : undefined,
      data: {
        filters: {
          status: statusFilter,
          severity: severityFilter,
          owner: ownerFilter,
          window: timeRangeFilter,
          search: searchQuery,
        },
        alerts: flatVisibleAlerts.slice(0, 15).map(alertSummary),
      },
    }),
    actions: pivtActions,
    suggestions: ['Which of these alerts look most urgent?', 'Group these alerts by rule'],
  });

  return (
    <div className="w-full px-1 sm:px-6 pt-5 pb-6">
      {/* Clean Page Title */}
      <h1 className="text-[20px] font-semibold leading-tight tracking-tight text-foreground">
        Alerts
      </h1>

      {/* Single-row Filter Bar */}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Input
          type="search"
          data-testid="alerts-search"
          aria-label="Search alerts"
          placeholder="Search alerts, rules, names, addresses or case IDs"
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          className="h-8 w-full sm:w-auto sm:flex-1 sm:min-w-[240px] rounded-md bg-card px-3 text-[13px]"
        />

        <Select
          value={severityFilter}
          onValueChange={(v) => setSeverityFilter(v as SeverityFilter)}
        >
          <SelectTrigger
            data-testid="alerts-severity-filter"
            aria-label="Severity"
            className="h-8 w-[136px] rounded-md bg-background text-[13px]"
          >
            <SelectValue placeholder="Any severity" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">Any severity</SelectItem>
            <SelectItem value="critical">Critical</SelectItem>
            <SelectItem value="high">High</SelectItem>
            <SelectItem value="medium">Medium</SelectItem>
            <SelectItem value="low">Low</SelectItem>
            <SelectItem value="informational">Informational</SelectItem>
          </SelectContent>
        </Select>

        <Select value={ownerFilter} onValueChange={setOwnerFilter}>
          <SelectTrigger
            data-testid="alerts-owner-filter"
            aria-label="Owner"
            className="h-8 w-[144px] rounded-md bg-background text-[13px]"
          >
            <SelectValue placeholder="Anyone" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">Anyone</SelectItem>
            <SelectItem value="me">Assigned to me</SelectItem>
            <SelectItem value="unassigned">Unassigned</SelectItem>
            {ownerOptions.map((name) => (
              <SelectItem key={name} value={name}>
                {name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select
          value={timeRangeFilter}
          onValueChange={(v) => setTimeRangeFilter(v as TimeRangeFilter)}
        >
          <SelectTrigger
            data-testid="alerts-time-filter"
            aria-label="Time range"
            title={timeRangeWindowTitle(timeRangeFilter)}
            className="h-8 w-[144px] rounded-md bg-background text-[13px]"
          >
            <SelectValue placeholder="Last 24 hours" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="24h">{TIME_RANGE_LABELS['24h']}</SelectItem>
            <SelectItem value="7d">{TIME_RANGE_LABELS['7d']}</SelectItem>
            <SelectItem value="30d">{TIME_RANGE_LABELS['30d']}</SelectItem>
            <SelectItem value="all">{TIME_RANGE_LABELS.all}</SelectItem>
          </SelectContent>
        </Select>

        {hasActiveFilters && (
          <button
            type="button"
            data-testid="alerts-clear-filters"
            onClick={clearFilters}
            className="px-1.5 min-h-7 text-[12.5px] text-primary hover:underline"
          >
            Clear
          </button>
        )}
      </div>

      {/* Bulk Selection Bar */}
      {showSelection && selectionCount > 0 && (
        <div
          data-testid="alerts-bulk-bar"
          className="mt-3 min-h-9 rounded-md bg-muted px-3 py-1.5 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[13px]"
        >
          <span className="flex-1 font-medium text-foreground tabular-nums">
            {selectionCount} selected
          </span>
          {canAck && (
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => void acknowledgeBulk()}
              className="min-h-7 text-primary hover:underline disabled:opacity-50"
            >
              Acknowledge
            </button>
          )}
          {canAddToCase && (
            <AssociateCaseButton
              alertIds={selectedIds}
              variant="link"
              label="Add to case"
              disabled={actionBusy}
              onAssociated={() => {
                setSelected(new Set());
                void fetchAlerts();
              }}
            />
          )}
          {canClose && (
            <button
              type="button"
              disabled={actionBusy}
              onClick={() => setCloseOpen(true)}
              className="min-h-7 text-primary hover:underline disabled:opacity-50"
            >
              Close
            </button>
          )}
          <button
            type="button"
            onClick={() => setSelected(new Set())}
            className="min-h-7 text-primary hover:underline"
          >
            Clear selection
          </button>
        </div>
      )}

      {/* Loading / Error / Empty / Grouped List */}
      {isLoading && (
        <div className="flex h-64 items-center justify-center">
          <LoadingIcon variant="join" className="h-6 w-6 text-muted-foreground" />
        </div>
      )}

      {error && !isLoading && (
        <div className="mt-5 rounded-md border border-destructive/30 bg-destructive/[0.05] p-4">
          <div className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="h-4 w-4" strokeWidth={1.5} />
            <span className="text-[13px] font-medium">Failed to load alerts</span>
          </div>
          <p className="mt-1 text-[12px] text-muted-foreground">{error.message}</p>
        </div>
      )}

      {!isLoading && !error && visibleGroups.length === 0 && (
        <p className="mt-6 text-[13px] text-muted-foreground">
          No alerts match.{' '}
          {hasActiveFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="text-primary hover:underline"
            >
              Clear filters
            </button>
          )}
        </p>
      )}

      {!isLoading && !error && visibleGroups.length > 0 && (
        <MasterDetailLayout
          itemIds={visibleRowKeys}
          selectedId={inspectedRow?.key ?? null}
          onSelectId={setInspectedKey}
          onCloseInspector={() => setInspectedKey(null)}
          keyboardEnabled={!closeOpen}
          inspector={
            inspectedRow ? (
              <div className="lg:mt-6">
                <AlertInspectorCard
                  row={inspectedRow}
                  ownerLabel={formatAlertOwner(inspectedRow.lead, user).detailLabel}
                  showCases={capabilities.cases}
                  canAck={canAck}
                  canViewCases={canViewCases}
                  canAddToCase={canAddToCase}
                  actionBusy={actionBusy}
                  onClose={() => setInspectedKey(null)}
                  onAcknowledge={() =>
                    void runBulk(inspectedRow.alertIds, { action: 'acknowledge' }, 'Acknowledged')
                  }
                  onOpenCase={(caseId) => navigate(`/cases/${encodeURIComponent(caseId)}`)}
                  onAssociated={() => void fetchAlerts()}
                  onInspectFull={() =>
                    navigate(`/alerts/${encodeURIComponent(inspectedRow.lead.id)}`)
                  }
                />
              </div>
            ) : null
          }
        >
          <div className="overflow-x-auto">
            <div className="min-w-[600px]">
              {visibleGroups.map((group) => {
                const isClosedGroup = group.id === 'closed';
                const isFolded = isClosedGroup && !closedExpanded && !isSearching;
                const subtitle =
                  group.id === 'closed'
                    ? CLOSED_WINDOW_SUBTITLES[timeRangeFilter]
                    : GROUP_SUBTITLES[group.id];

                return (
                  <section
                    key={group.id}
                    data-testid={`alerts-group-${group.id}`}
                    className="mt-6"
                  >
                    <div className="pb-2 border-b border-border flex items-center gap-3">
                      <h2 className="text-[13.5px] leading-5 font-semibold text-foreground">
                        {group.label}{' '}
                        <span className="font-normal tabular-nums text-muted-foreground">
                          {group.alertCount}
                        </span>
                      </h2>
                      <span className="flex-1 text-[12px] text-muted-foreground">{subtitle}</span>
                      {isClosedGroup && !isSearching && (
                        <button
                          type="button"
                          data-testid="toggle-closed-alerts"
                          onClick={() => setClosedExpanded((open) => !open)}
                          className="min-h-6 text-[12.5px] text-primary hover:underline"
                        >
                          {isFolded ? 'Show' : 'Hide'}
                        </button>
                      )}
                    </div>

                    {!isFolded && (
                      <div>
                        {group.rows.map((row) => {
                          const isRowSelected = row.alertIds.every((id) => selected.has(id));
                          const isInspected = inspectedRow?.key === row.key;
                          const owner = formatAlertOwner(row.lead, user);
                          const caseLabel =
                            row.caseNumber != null ? `CASE-${row.caseNumber}` : 'CASE';

                          return (
                            <div
                              key={row.key}
                              data-testid="alert-row"
                              data-alert-id={row.lead.id}
                              data-selected={isRowSelected}
                              data-inspected={isInspected ? 'true' : 'false'}
                              onClick={() =>
                                setInspectedKey((prev) => (prev === row.key ? null : row.key))
                              }
                              onDoubleClick={() =>
                                navigate(`/alerts/${encodeURIComponent(row.lead.id)}`)
                              }
                              className={cn(
                                'grid items-center min-h-[52px] border-b border-border cursor-pointer transition-colors',
                                showSelection
                                  ? 'grid-cols-[32px_minmax(0,1fr)_88px_88px_116px_48px]'
                                  : 'grid-cols-[minmax(0,1fr)_88px_88px_116px_48px]',
                                isInspected
                                  ? 'bg-primary/[0.09] hover:bg-primary/[0.11]'
                                  : isRowSelected
                                    ? 'bg-primary/10'
                                    : 'hover:bg-muted/35',
                              )}
                            >
                              {showSelection && (
                                <div
                                  className="pl-1.5 flex items-center"
                                  onClick={(e) => e.stopPropagation()}
                                >
                                  <Checkbox
                                    checked={isRowSelected}
                                    onCheckedChange={() => toggleRowSelection(row)}
                                    aria-label={`Select ${row.headline}`}
                                    className="h-3.5 w-3.5"
                                  />
                                </div>
                              )}

                              <div className="min-w-0 py-2 pr-5">
                                <Link
                                  to={`/alerts/${row.lead.id}`}
                                  onClick={(e) => e.stopPropagation()}
                                  className="block text-[13.5px] leading-5 font-medium text-foreground hover:text-primary truncate"
                                >
                                  {row.headline}
                                </Link>
                                <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted-foreground">
                                  <span className="font-mono text-[12px] min-w-0 truncate max-w-full">
                                    {row.secondaryLabel}
                                  </span>
                                  {row.count > 1 && (
                                    <span
                                      data-testid="alert-repeat-count"
                                      className="text-foreground/80 tabular-nums"
                                    >
                                      {row.count} alerts
                                    </span>
                                  )}
                                  {capabilities.cases && row.caseId && (
                                    canViewCases ? (
                                      <Link
                                        to={`/cases/${encodeURIComponent(row.caseId)}`}
                                        onClick={(e) => e.stopPropagation()}
                                        data-testid="alert-case-link"
                                        className="font-mono text-[12px] text-primary hover:underline"
                                      >
                                        {caseLabel}
                                      </Link>
                                    ) : (
                                      <span
                                        data-testid="alert-case-label"
                                        className="font-mono text-[12px] text-muted-foreground"
                                      >
                                        {caseLabel}
                                      </span>
                                    )
                                  )}
                                </div>
                              </div>

                              <span className={cn('text-[12.5px]', severityTextClass(row.lead.severity))}>
                                {severityLabel(row.lead.severity)}
                              </span>

                              <span className="text-[12.5px] tabular-nums text-muted-foreground">
                                {row.eventCount.toLocaleString()}{' '}
                                {row.eventCount === 1 ? 'event' : 'events'}
                              </span>

                              <span
                                title={owner.detailLabel}
                                className={cn(
                                  'text-[12.5px] truncate',
                                  owner.isAssigned ? 'text-foreground' : 'text-muted-foreground',
                                )}
                              >
                                {owner.listLabel}
                              </span>

                              <span
                                title={fmtUTC(row.lead.created_at)}
                                className="text-right text-[12.5px] tabular-nums text-muted-foreground"
                              >
                                {fmtAge(row.lead.created_at)}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                );
              })}
            </div>
          </div>

          {hasMore && (
            <div className="mt-4">
              <button
                type="button"
                data-testid="alerts-load-more"
                onClick={() => void loadMore()}
                disabled={loadingMore}
                className="min-h-7 text-[12.5px] text-primary hover:underline disabled:opacity-50 inline-flex items-center gap-1.5"
              >
                {loadingMore && <LoadingIcon variant="join" className="h-3.5 w-3.5" />}
                Load more
              </button>
            </div>
          )}
        </MasterDetailLayout>
      )}

      {/* Close with disposition dialog */}
      <Dialog open={closeOpen} onOpenChange={setCloseOpen}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">
              Close {selectionCount} alert{selectionCount === 1 ? '' : 's'}
            </DialogTitle>
            <DialogDescription className="text-[12px]">
              Pick a disposition. The alert lifecycle records who closed it and how.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="close-disposition" className="text-[12px]">
              <Term id="disposition">Disposition</Term>
            </Label>
            <Select
              value={closeDisposition}
              onValueChange={(v) => setCloseDisposition(v as Disposition)}
            >
              <SelectTrigger id="close-disposition" className="h-8 text-[12px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive">True positive</SelectItem>
                <SelectItem value="false_positive">False positive</SelectItem>
                <SelectItem value="benign">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloseOpen(false)}>
              Cancel
            </Button>
            <Button size="sm" onClick={() => void closeBulk()} disabled={actionBusy}>
              Close alert{selectionCount === 1 ? '' : 's'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default Alerts;
