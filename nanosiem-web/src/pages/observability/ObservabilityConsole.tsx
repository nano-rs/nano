// SPDX-License-Identifier: AGPL-3.0-or-later

// ObservabilityConsole (NAN-1536) — the single tabbed Observability surface.
// Subsumes the standalone NAN-1534 Traces/Metrics explorer pages. Tabs this
// pass: Services · Traces · Metrics · Alerts · SLOs. Drill-ins: Service detail
// (inline) and Trace waterfall (routes to the existing /trace/:id page so the
// log->trace pivot stays shared).
//
// Tab state lives in the URL (/observability/:tab); service drill-in lives in a
// ?service= query param so it's deep-linkable and survives refresh. The dense
// in-area tab bar mirrors the design handoff's ObsTabs.

import { lazy, Suspense, useCallback, useMemo, useState, type ReactNode } from 'react';
import { useParams, useNavigate, useSearchParams } from 'react-router-dom';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import {
  Box,
  GitBranch,
  LineChart,
  Bell,
  Target,
  Server,
  MonitorSmartphone,
  Radar,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import { toApiTimeRange, type TimeRangeValue } from '@/hooks/use-api';
import { DateTimeRangePicker } from '@/components/ui/date-time-range-picker';
import { PageHeader } from '@/components/ui/page-header';
import { cn } from '@/lib/utils';
import { useAuth } from '@/contexts/AuthContext';
import type { ObservabilityTab, ObservabilityTabProps } from './types';
import { ServiceDetail } from './ServiceDetail';

// Lazy tab bodies — surface agents fill these; the shell only wires them.
const ServicesTab = lazy(() => import('./tabs/ServicesTab'));
const TracesTab = lazy(() => import('./tabs/TracesTab'));
const MetricsTab = lazy(() => import('./tabs/MetricsTab'));
const InfraTab = lazy(() => import('./tabs/InfraTab'));
const RumTab = lazy(() => import('./tabs/RumTab'));
const SyntheticsTab = lazy(() => import('./tabs/SyntheticsTab'));
const AlertsTab = lazy(() => import('./tabs/AlertsTab'));
const SlosTab = lazy(() => import('./tabs/SlosTab'));

const TABS: Array<{ id: ObservabilityTab; label: string; icon: typeof Box }> = [
  { id: 'services', label: 'Services', icon: Box },
  { id: 'traces', label: 'Traces', icon: GitBranch },
  { id: 'metrics', label: 'Metrics', icon: LineChart },
  { id: 'infrastructure', label: 'Infrastructure', icon: Server },
  { id: 'rum', label: 'RUM', icon: MonitorSmartphone },
  { id: 'synthetics', label: 'Synthetics', icon: Radar },
  { id: 'alerts', label: 'Alerts', icon: Bell },
  { id: 'slos', label: 'SLOs', icon: Target },
];

const VALID_TABS = new Set<string>(TABS.map((t) => t.id));

function TabFallback() {
  return (
    <div className="flex items-center justify-center py-16">
      <LoadingIcon className="w-5 h-5 text-muted-foreground" />
    </div>
  );
}

export function ObservabilityConsole() {
  const { tab: tabParam } = useParams<{ tab?: string }>();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { hasPermission } = useAuth();
  const canViewAlerts = hasPermission('alerts:view');
  const visibleTabs = useMemo(
    () => (canViewAlerts ? TABS : TABS.filter((t) => t.id !== 'alerts')),
    [canViewAlerts]
  );

  const tab: ObservabilityTab =
    tabParam && VALID_TABS.has(tabParam) ? (tabParam as ObservabilityTab) : 'services';
  const service = searchParams.get('service') ?? undefined;

  useDocumentTitle(service ? `Observability · ${service}` : 'Observability');
  // AppBreadcrumbs renders "Observability" as the parent on /observability/:tab;
  // the :dynamic leaf (the TopBar title) is the drilled-in service or the tab.
  useBreadcrumbTitle(service ?? TABS.find((t) => t.id === tab)?.label ?? 'Observability');

  // The console keeps a single shared time range; default to last hour to match
  // the design's topbar default. (Per-tab refinement can layer on later.)
  const [timeRange, setTimeRange] = useState<TimeRangeValue>({ type: 'preset', preset: 'Last 15 minutes' });
  const apiTimeRange = useMemo(() => toApiTimeRange(timeRange), [timeRange]);

  const goTab = useCallback(
    (next: ObservabilityTab) => {
      // O30 (NAN-1721): presets must track "now". `apiTimeRange` is memoized on
      // `timeRange`, so a preset resolved at mount stays frozen at that absolute
      // window forever. Bump `refreshedAt` on tab switch so the resolved window
      // re-resolves to the current time for the tab we're navigating to (custom
      // absolute ranges are left untouched). Owned data tabs additionally
      // re-resolve at fetch time to cover in-tab filter changes and refreshes.
      setTimeRange((prev) =>
        prev.type === 'preset' ? { ...prev, refreshedAt: Date.now() } : prev,
      );
      // Switching tabs clears any service drill-in.
      navigate(`/observability/${next}`);
    },
    [navigate],
  );

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ tab: ObservabilityTab }>({
        name: 'observability.switch_tab',
        description: 'Switch the active tab in the Observability console.',
        params: {
          tab: {
            type: 'enum',
            description: 'Observability console tab',
            required: true,
            values: visibleTabs.map((t) => t.id),
          },
        },
        permission: 'search:execute',
        mutates: false,
        run: async (p) => {
          goTab(p.tab);
          return { summary: `Switched to ${p.tab}`, href: `/observability/${p.tab}` };
        },
      }),
    ],
    [visibleTabs, goTab],
  );

  usePivtPage({
    icon: 'Gauge',
    getContext: () => ({
      pageKey: 'observability',
      title: service ? `Observability · ${service}` : `Observability · ${TABS.find((t) => t.id === tab)?.label ?? tab}`,
      entity: service ? { kind: 'service', id: service, name: service } : undefined,
      facts: [
        { label: 'tab', value: tab },
        { label: 'window', value: timeRange.type === 'preset' ? (timeRange.preset ?? 'preset') : 'custom' },
        ...(service ? [{ label: 'service', value: service }] : []),
      ],
      data: {
        active_tab: tab,
        service: service ?? null,
        time_range: timeRange.type === 'preset' ? timeRange.preset : { start: apiTimeRange.start, end: apiTimeRange.end },
      },
    }),
    actions: pivtActions,
    suggestions: service
      ? [`Investigate errors or latency spikes for ${service}`, 'Find recent logs for this service']
      : ['Which services have elevated error rates or latency?', 'Check recent SLO burn or monitor alerts'],
  });

  const openService = (svc: string) => {
    navigate(`/observability/services?service=${encodeURIComponent(svc)}`);
  };
  const closeService = () => navigate('/observability/services');

  // Trace drill-in reuses the shared full-page waterfall (keeps the log->trace
  // pivot single-sourced at /trace/:id).
  const openTrace = (traceId: string) => {
    navigate(`/trace/${encodeURIComponent(traceId)}`);
  };

  const tabProps: ObservabilityTabProps = {
    timeRange,
    apiTimeRange,
    onOpenService: openService,
    onOpenTrace: openTrace,
  };

  // Service drill-in takes over the body (only meaningful on the Services tab).
  const showServiceDetail = tab === 'services' && !!service;

  let body: ReactNode;
  if (showServiceDetail && service) {
    body = (
      <ServiceDetail
        service={service}
        timeRange={timeRange}
        apiTimeRange={apiTimeRange}
        onBack={closeService}
        onOpenTrace={openTrace}
      />
    );
  } else {
    body = (
      <Suspense fallback={<TabFallback />}>
        {tab === 'services' && <ServicesTab {...tabProps} />}
        {tab === 'traces' && <TracesTab {...tabProps} />}
        {tab === 'metrics' && <MetricsTab {...tabProps} />}
        {tab === 'infrastructure' && <InfraTab {...tabProps} />}
        {tab === 'rum' && <RumTab {...tabProps} />}
        {tab === 'synthetics' && <SyntheticsTab {...tabProps} />}
        {tab === 'alerts' && (
          canViewAlerts ? (
            <AlertsTab {...tabProps} />
          ) : (
            <div className="rounded-lg border border-border bg-card px-4 py-8 text-center text-[12.5px] text-fg-3">
              You need <span className="font-mono text-fg-2">alerts:view</span> permission to view monitor alerts.
            </div>
          )
        )}
        {tab === 'slos' && <SlosTab {...tabProps} />}
      </Suspense>
    );
  }

  return (
    <div className="px-4 py-3 w-full">
      {/* Page header: title + 1-line description + time range. Global TopBar owns the breadcrumb. */}
      <PageHeader
        className="mb-2.5"
        title="Observability"
        description="Inspect service health, distributed traces, metrics, infrastructure, and SLOs."
        actions={<DateTimeRangePicker value={timeRange} onChange={setTimeRange} variant="search" />}
      />

      {/* Tab row */}
      <div className="flex items-center gap-3 border-b border-border pb-2.5 mb-3">
        <div className="flex items-center gap-0.5 overflow-x-auto scrollbar-thin">
          {visibleTabs.map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                onClick={() => goTab(id)}
                className={cn(
                  'inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md text-[12.5px] font-medium transition-colors whitespace-nowrap shrink-0',
                  active
                    ? 'bg-primary/10 text-primary'
                    : 'text-muted-foreground hover:bg-foreground/5 hover:text-foreground'
                )}
              >
                <Icon className="w-[14px] h-[14px]" />
                {label}
              </button>
            );
          })}
        </div>
      </div>

      {body}
    </div>
  );
}

export default ObservabilityConsole;
