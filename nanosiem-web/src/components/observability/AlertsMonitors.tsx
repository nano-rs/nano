// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * AlertsMonitors (NAN-1536) — the Alerts/Monitors surface for the Observability
 * console.
 *
 * Ported from the design handoff's obs-alerts.jsx (Alerts/Monitors section).
 * The design is mock-fixture driven (OBS_MONITORS); here we ADAPT nano's REAL
 * alerting subsystem into the design's monitor shape client-side — there is NO
 * new alert backend. Data comes from:
 *   - api.getAlertCounts()    → the status tab counts
 *   - api.listAlerts({...})   → the monitors table + active incidents
 *   - api.getAlertVelocity()  → the shared hourly eval sparkline
 *
 * Mapping (detection alert → monitor):
 *   status 'new'          → 'alerting'  (firing, unhandled)
 *   status 'acknowledged' → 'warn'      (triaged, being worked)
 *   status 'closed'       → 'ok'        (resolved)
 * Each alert's rule fills the monitor name/scope; severity drives tone; the
 * created_at age fills the "for" duration.
 */

import { useCallback, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, CircleCheck, Eye, Search as SearchIcon } from 'lucide-react';

import { useAlertCounts, useAlerts } from '@/hooks/use-api';
import type { Alert } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { formatUTC } from '@/lib/date-utils';
import { api } from '@/lib/api';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  MONITOR_KINDS as MONITOR_KIND_TUPLE,
  MONITOR_KIND_LABEL,
  comparatorSymbol,
  formatMetricValue,
  monitorScope,
  monitorLabelText,
  parseMonitorAlert,
  type MonitorAlertView,
  type MonitorKind,
} from '@/components/alerts/monitorAlert';
import { SegmentedSev, FilterSelect } from '@/components/rules/RulesToolbarChips';
import { normalizeSeverity } from '@/components/matches/helpers';
import { Term } from '@/components/ui/term';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { SeverityBadge, StatusText, type StatusTone } from '@/components/ui/status-text';
import { LoadErrorBanner } from '@/components/ui/load-error-banner';
import { InputGroup } from '@/components/ui/input-group';

// ---------------------------------------------------------------------------
// adapter — alert → monitor
// ---------------------------------------------------------------------------

type MonStatus = 'alerting' | 'warn' | 'ok';

type Disposition = 'true_positive' | 'false_positive' | 'benign';

interface Monitor {
  id: string;
  name: string;
  kind?: MonitorKind; // undefined only for a stray detection row
  kindLabel: string; // 'Metric monitor' | 'SLO' | 'Synthetic check'
  labels: string;
  evaluatedAt?: string;
  scope: string; // metric (with agg) for metric/slo, target URL for synthetic
  /** Big breach figure — the actual value / observed status. */
  breachPrimary: string;
  /** Breach context — the comparator+threshold / expected status. */
  breachSecondary: string;
  status: MonStatus;
  sev: Alert['severity'];
  for: string; // human age, or '-'
}

const STATUS_OF: Record<Alert['status'], MonStatus> = {
  new: 'alerting',
  acknowledged: 'warn',
  closed: 'ok',
};

const MON_STATUS: Record<MonStatus, { tone: StatusTone; label: string }> = {
  alerting: { tone: 'danger', label: 'Firing' },
  warn: { tone: 'warning', label: 'Acknowledged' },
  ok: { tone: 'success', label: 'Resolved' },
};

/** Compact age, e.g. "14m", "3h", "2d". '-' when unparseable. */
function ageOf(iso?: string): string {
  if (!iso) return '-';
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return '-';
  const s = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h`;
  return `${Math.floor(h / 24)}d`;
}

/** Breach figures off a parsed monitor payload. */
export function breachFigures(m: MonitorAlertView): { primary: string; secondary: string } {
  if (m.kind === 'synthetic') {
    if (m.status === 'recovered') {
      return { primary: 'recovered', secondary: `exp ${m.expectedStatus ?? '-'}` };
    }
    const observed = m.observedStatus && m.observedStatus > 0 ? String(m.observedStatus) : 'down';
    return { primary: observed, secondary: `exp ${m.expectedStatus ?? '-'}` };
  }
  if (m.kind === 'slo' && (m.current != null || m.target != null || m.burnRate != null)) {
    const primary = m.current != null ? `${(m.current * 100).toFixed(2)}%` : '-';
    const parts: string[] = [];
    if (m.target != null) parts.push(`target ${(m.target * 100).toFixed(2)}%`);
    if (m.burnRate != null) parts.push(`${m.burnRate.toFixed(1)}×`);
    return { primary, secondary: parts.join(', ') };
  }
  return {
    primary: formatMetricValue(m.value),
    secondary: `${comparatorSymbol(m.comparator)} ${formatMetricValue(m.threshold)}`,
  };
}

function toMonitor(a: Alert): Monitor {
  // NAN-1547: read the monitor's identity + breach from the spine payload, not
  // the (NULL) rule. Falls back to rule fields for any stray detection row.
  const mv = parseMonitorAlert(a);
  const figures = mv ? breachFigures(mv) : { primary: '-', secondary: '' };
  return {
    id: a.id,
    name: mv?.title ?? a.rule_name ?? a.rule_id ?? a.id,
    kind: mv?.kind,
    kindLabel: mv ? MONITOR_KIND_LABEL[mv.kind] : 'Monitor',
    scope: mv ? monitorScope(mv) : a.rule_id ?? '-',
    labels: mv ? monitorLabelText(mv) : '',
    evaluatedAt: mv?.evaluatedAt,
    breachPrimary: figures.primary,
    breachSecondary: figures.secondary,
    status: STATUS_OF[a.status],
    sev: a.severity,
    for: a.status === 'new' ? ageOf(a.created_at) : '-',
  };
}

// NAN-1541: this surface shows OBSERVABILITY monitor alerts ONLY. Security
// detection alerts live on the SIEM /alerts page. The unified alert spine
// discriminates by `kind`; we scope every read here to the monitor kinds so
// detection alerts never leak into the Observability console. (Sourced from the
// shared tuple in monitorAlert.ts so the kind list has one home.)
const MONITOR_KINDS: string[] = [...MONITOR_KIND_TUPLE];

// ---------------------------------------------------------------------------

type FilterKey = 'all' | 'new' | 'acknowledged' | 'closed';

// NAN-1547: client-side search/filter over the fetched slice. The status filter
// stays server-side (the status tabs); kind/severity/text refine the result
// in-memory — instant, and the slice is already bounded at 200 rows.
type SevFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'info';
type KindFilter = 'all' | MonitorKind;

const KIND_OPTIONS: Array<{ id: KindFilter; label: string }> = [
  { id: 'all', label: 'All kinds' },
  { id: 'metric_monitor', label: MONITOR_KIND_LABEL.metric_monitor },
  { id: 'slo', label: MONITOR_KIND_LABEL.slo },
  { id: 'synthetic', label: MONITOR_KIND_LABEL.synthetic },
];

export function AlertsMonitors() {
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const [filter, setFilter] = useState<FilterKey>('all');
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<KindFilter>('all');
  const [sevFilter, setSevFilter] = useState<SevFilter>('all');

  // Triage gating by permission only. Unlike the SIEM Alerts page, this surface
  // is monitor-only (MONITOR_KINDS) — observability monitor alerts never enter
  // the Cases workflow, so the NAN-1066 cases-suppression does NOT apply here
  // (NAN-1547). Otherwise cases-enabled tenants would have no way to ack/close
  // a firing monitor at all.
  const canAck = hasPermission('alerts:acknowledge');
  const canClose = hasPermission('alerts:close');
  const showActions = canAck || canClose;

  const [actionBusy, setActionBusy] = useState(false);
  const [closeDialog, setCloseDialog] = useState<{ id: string; name?: string } | null>(null);
  const [closeDisposition, setCloseDisposition] = useState<Disposition>('true_positive');

  const { data: counts, error: countsError, refetch: refetchCounts } = useAlertCounts(MONITOR_KINDS);
  // The table re-queries when the status filter changes; 'all' fetches the
  // recent slice unfiltered. Bounded by the backend default limit.
  const {
    data: alerts,
    loading,
    error: alertsError,
    refetch: refetchAlerts,
  } = useAlerts(
    filter === 'all'
      ? { kinds: MONITOR_KINDS, limit: 200 }
      : { status: filter, kinds: MONITOR_KINDS, limit: 200 },
  );

  const monitors = useMemo(() => (alerts ?? []).map(toMonitor), [alerts]);
  // Active = unhandled, high-urgency alerts. Pulled separately so the banner is
  // stable regardless of the table filter.
  const { data: activeAlerts, error: activeError, refetch: refetchActive } = useAlerts({
    status: 'new',
    kinds: MONITOR_KINDS,
    limit: 50,
  });
  const active = useMemo(
    () =>
      (activeAlerts ?? [])
        .filter((a) => a.severity === 'critical' || a.severity === 'high')
        .map(toMonitor),
    [activeAlerts],
  );

  // Client-side refinement (text / kind / severity), applied to both the table
  // and the active-incidents banner so they stay in sync.
  const q = query.trim().toLowerCase();
  const matchesFilters = useCallback(
    (m: Monitor) => {
      if (kindFilter !== 'all' && m.kind !== kindFilter) return false;
      if (sevFilter !== 'all' && normalizeSeverity(m.sev) !== sevFilter) return false;
      if (q && !`${m.name} ${m.scope} ${m.labels}`.toLowerCase().includes(q)) return false;
      return true;
    },
    [kindFilter, sevFilter, q],
  );
  const hasFilters = q !== '' || kindFilter !== 'all' || sevFilter !== 'all';
  const clearFilters = () => {
    setQuery('');
    setKindFilter('all');
    setSevFilter('all');
  };

  const visibleMonitors = useMemo(
    () => monitors.filter(matchesFilters),
    [monitors, matchesFilters],
  );
  const visibleActive = useMemo(() => active.filter(matchesFilters), [active, matchesFilters]);

  // --- inline triage (ack / close) --------------------------------------
  const refetch = useCallback(() => {
    refetchAlerts();
    refetchCounts();
    refetchActive();
  }, [refetchAlerts, refetchCounts, refetchActive]);

  const runAction = useCallback(
    async (id: string, runner: (id: string) => Promise<unknown>, label: string) => {
      setActionBusy(true);
      try {
        await runner(id);
        toast({ title: `${label} monitor alert` });
      } catch (err) {
        // eslint-disable-next-line no-console
        console.error(`${label} failed for ${id}:`, err);
        toast({ title: `${label} failed`, variant: 'destructive' });
      } finally {
        setActionBusy(false);
        refetch();
      }
    },
    [refetch, toast],
  );

  const acknowledge = useCallback(
    (id: string) => runAction(id, (i) => api.acknowledgeAlert(i), 'Acknowledged'),
    [runAction],
  );

  const confirmClose = useCallback(async () => {
    const target = closeDialog;
    setCloseDialog(null);
    if (!target) return;
    await runAction(
      target.id,
      (i) => api.closeAlert(i, { disposition: closeDisposition }),
      'Closed',
    );
  }, [closeDialog, closeDisposition, runAction]);

  // A failed load is said out loud: never a silent 0 or "No alerts yet".
  const loadError = alertsError ?? countsError ?? activeError;

  const countOf = (n: number | undefined) => (countsError ? undefined : (n ?? 0));

  // Shared column template — the trailing actions column only exists when the
  // viewer can triage (keeps the table from reserving dead space otherwise).
  // O55 (NAN-1721): the per-row "Eval" sparkline column was dropped (it showed
  // the same global velocity on every row), so its 56px track is gone too.
  const gridCols = showActions
    ? 'minmax(0,1.4fr) 130px 100px minmax(120px,1.3fr) 72px minmax(110px,1fr) 64px'
    : 'minmax(0,1.4fr) 130px 100px minmax(120px,1.3fr) 72px minmax(110px,1fr)';

  return (
    <div className="flex flex-col gap-4">
      {loadError && (
        <div data-testid="monitor-alerts-error">
          <LoadErrorBanner what="monitor alerts" error={loadError} onRetry={() => void refetch()} />
        </div>
      )}
      {/* Counts are monitor ALERTS by status, not a count of monitors (O55, NAN-1721). */}
      <FilterTabs
        aria-label="Alert status"
        value={filter}
        // Clicking the active status again goes back to all alerts.
        onValueChange={(next) => setFilter((cur) => (cur === next ? 'all' : next))}
        options={[
          { value: 'all', label: 'All alerts', count: countOf(counts?.total) },
          { value: 'new', label: 'Firing', count: countOf(counts?.new) },
          { value: 'acknowledged', label: 'Acknowledged', count: countOf(counts?.acknowledged) },
          { value: 'closed', label: 'Resolved', count: countOf(counts?.closed) },
        ]}
      />

      {/* toolbar — text search + kind + severity (client-side refine) */}
      <div className="flex items-center gap-2 flex-wrap">
        <InputGroup icon={SearchIcon} className="flex-1 min-w-[180px] max-w-[320px]">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search monitors…"
            className="h-8 w-full pr-3 rounded-md border border-border bg-transparent text-[11.5px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary/60"
          />
        </InputGroup>
        <FilterSelect<KindFilter>
          label="Kind"
          value={kindFilter}
          options={KIND_OPTIONS}
          onChange={setKindFilter}
        />
        <SegmentedSev value={sevFilter} onChange={setSevFilter} />
        {hasFilters && (
          <button onClick={clearFilters} className="text-[11px] text-muted-foreground hover:text-primary h-8 px-1.5">
            Clear
          </button>
        )}
      </div>

      {/* active incidents */}
      {visibleActive.length > 0 && (
        <div>
          <h2 className="border-b border-border pb-2 text-[12.5px] font-semibold text-foreground">
            Firing now
            <span className="ml-1.5 text-[11px] font-normal tabular-nums text-muted-foreground">{visibleActive.length}</span>
          </h2>
          <div className="divide-y divide-border/60 border-b border-border/60">
            {visibleActive.map((m) => (
              <button
                key={m.id}
                onClick={() => navigate(`/alerts/${m.id}`)}
                className="flex w-full items-center gap-3 py-2 text-left transition-colors hover:bg-card/50"
              >
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-destructive" strokeWidth={1.5} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12.5px] font-medium text-foreground">{m.name}</span>
                  <span className="mt-0.5 flex flex-wrap items-center gap-x-3 text-[11px] text-muted-foreground">
                    <span className="truncate font-mono">{m.scope}</span>
                    {m.labels && <span className="truncate font-mono" title={m.labels}>{m.labels}</span>}
                    <span>Firing for {m.for}</span>
                    {m.evaluatedAt && <span>Last seen <span className="font-mono">{formatUTC(m.evaluatedAt)}</span></span>}
                  </span>
                </span>
                <SeverityBadge severity={m.sev} />
                <span className="shrink-0 text-right">
                  <span className="block font-mono text-[12.5px] tabular-nums text-destructive">{m.breachPrimary}</span>
                  <span className="block font-mono text-[11px] text-muted-foreground">{m.breachSecondary || 'breach'}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* monitors table */}
      <div className="overflow-x-auto">
        <div className="min-w-[820px]">
        <h2 className="text-[12.5px] font-semibold text-foreground">
          Monitors
          {(hasFilters || (counts && visibleMonitors.length < counts.total && filter === 'all')) && (
            <span className="ml-1.5 text-[11px] font-normal tabular-nums text-muted-foreground">
              {visibleMonitors.length} of {hasFilters ? monitors.length : counts?.total}
            </span>
          )}
        </h2>
        <div
          className="grid h-8 items-center gap-3 border-b border-border text-[11.5px] font-medium text-muted-foreground"
          style={{ gridTemplateColumns: gridCols }}
        >
          <span>Monitor</span>
          <span>Status</span>
          <span>Kind</span>
          <span>Metric / target</span>
          <span>Severity</span>
          <span className="text-right">Breach</span>
          {showActions && <span className="text-right">Actions</span>}
        </div>

        {loading && monitors.length === 0 && (
          <div className="py-8 text-center text-[12.5px] text-muted-foreground">Loading monitors…</div>
        )}
        {!loading && visibleMonitors.length === 0 && (
          <div className="py-8 text-center text-[12.5px] text-muted-foreground">
            {alertsError
              ? 'Could not load alerts.'
              : monitors.length === 0
                ? `No alerts ${filter === 'all' ? 'yet' : `with status “${filter}”`}.`
                : 'No monitors match your search.'}
          </div>
        )}

        {visibleMonitors.map((m) => {
          const st = MON_STATUS[m.status];
          const open = () => navigate(`/alerts/${m.id}`);
          // Ack only an unhandled (firing) alert; close anything not already
          // resolved. Both stop propagation so they don't open the detail.
          const canAckRow = canAck && m.status === 'alerting';
          const canCloseRow = canClose && m.status !== 'ok';
          return (
            <div
              key={m.id}
              role="button"
              tabIndex={0}
              onClick={open}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  open();
                }
              }}
              className="group w-full grid gap-3 py-2 border-b border-border/60 hover:bg-card/50 items-center text-left cursor-pointer"
              style={{ gridTemplateColumns: gridCols }}
            >
              <div className="min-w-0">
                <div className="text-[12.5px] font-medium text-foreground truncate">{m.name}</div>
                {m.labels && <div className="font-mono text-[11px] text-muted-foreground truncate" title={m.labels}>{m.labels}</div>}
              </div>
              <span className="flex items-baseline gap-2 whitespace-nowrap">
                <StatusText tone={st.tone} className="text-[12px]">{st.label}</StatusText>
                {m.for !== '-' && <span className="text-[11px] tabular-nums text-muted-foreground">{m.for}</span>}
              </span>
              <span className="text-[11px] text-muted-foreground truncate">{m.kindLabel}</span>
              <span className="font-mono text-[11px] text-foreground truncate">{m.scope}</span>
              <SeverityBadge severity={m.sev} />
              <span className="text-right font-mono text-[11px] tabular-nums truncate">
                <span className={cn(m.status === 'alerting' ? 'text-destructive' : 'text-foreground')}>{m.breachPrimary}</span>
                {m.breachSecondary && <span className="text-muted-foreground"> {m.breachSecondary}</span>}
              </span>
              {showActions && (
                <span className="flex justify-end items-center gap-0.5">
                  {canAckRow && (
                    <button
                      type="button"
                      title="Acknowledge"
                      disabled={actionBusy}
                      onClick={(e) => {
                        e.stopPropagation();
                        acknowledge(m.id);
                      }}
                      className="h-6 w-6 rounded flex items-center justify-center text-muted-foreground hover:text-foreground hover:bg-foreground/5 disabled:opacity-40"
                    >
                      <Eye className="w-3.5 h-3.5" strokeWidth={1.5} />
                    </button>
                  )}
                  {canCloseRow && (
                    <button
                      type="button"
                      title="Resolve / close"
                      disabled={actionBusy}
                      onClick={(e) => {
                        e.stopPropagation();
                        setCloseDisposition('true_positive');
                        setCloseDialog({ id: m.id, name: m.name });
                      }}
                      className="h-6 w-6 rounded flex items-center justify-center text-muted-foreground hover:text-success hover:bg-foreground/5 disabled:opacity-40"
                    >
                      <CircleCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                    </button>
                  )}
                  {/* Resolved rows have no pending action — show a muted marker
                      so the column stays aligned rather than empty. */}
                  {m.status === 'ok' && (
                    <span
                      title="Resolved"
                      className="h-6 w-6 flex items-center justify-center text-muted-foreground"
                    >
                      <CircleCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
                    </span>
                  )}
                </span>
              )}
            </div>
          );
        })}
        </div>
      </div>

      {/* Close-with-disposition dialog (mirrors the SIEM Alerts page). */}
      <Dialog open={closeDialog != null} onOpenChange={(o) => !o && setCloseDialog(null)}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle >Close monitor alert</DialogTitle>
            <DialogDescription className="text-[11.5px]">
              {closeDialog?.name ? (
                <span className="font-mono">{closeDialog.name}</span>
              ) : (
                'Pick a disposition. The alert lifecycle records who closed it and how.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="mon-close-disposition" className="text-[11.5px]"><Term id="disposition">Disposition</Term></Label>
            <Select value={closeDisposition} onValueChange={(v) => setCloseDisposition(v as Disposition)}>
              <SelectTrigger id="mon-close-disposition" className="h-8 text-[11.5px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive">True positive</SelectItem>
                <SelectItem value="false_positive">False positive (noise)</SelectItem>
                <SelectItem value="benign">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button variant="ghost" size="sm" onClick={() => setCloseDialog(null)} className="h-8 text-[11.5px]">
              Cancel
            </Button>
            <Button size="sm" onClick={confirmClose} className="h-8 text-[11.5px]" disabled={actionBusy}>
              Close alert
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default AlertsMonitors;
