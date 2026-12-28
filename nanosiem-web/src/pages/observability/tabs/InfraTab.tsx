// SPDX-License-Identifier: AGPL-3.0-or-later

import { TelemetrySetupHint } from '@/components/observability/TelemetrySetupHint';

// Cluster-scoped Kubernetes node and pod inventory. All metrics are real samples;
// missing samples are explicit. Reuses the app's Select, Table and LoadingIcon.
// Both views share the bounded inventory request, environment and health filters.

import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Search } from 'lucide-react';
import { api } from '@/lib/api';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Table, TableHeader, TableBody, TableRow, TableHead, TableCell } from '@/components/ui/table';
import { Select, SelectTrigger, SelectValue, SelectContent, SelectItem } from '@/components/ui/select';
import type { CacheMeta } from '@/lib/api';
import { toApiTimeRange } from '@/hooks/use-api';
import type { TimeRange } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { CachedNotice } from '@/components/search/CachedNotice';
import { HEALTH, toDesignHealth } from '@/components/observability/format';
import {
  INFRA_METRICS,
  InfraWaffle,
  InfraLegend,
  heatColor,
  metricScaleMax,
  type InfraMetric,
  type InfraMetricKey,
} from '@/components/observability/infra-waffle';
import type { InfraHost, HostStatus } from '@/lib/api/observability';
import type { ObservabilityTabProps } from '../types';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { InputGroup } from '@/components/ui/input-group';

// The server bounds inventory to 10,000 entities. Fetch that bounded set so
// switching between nodes/pods cannot silently omit pods behind the node page.
const PAGE_SIZE = 10_000;

const STATUS_FILTERS: Array<{ key: HostStatus | 'all'; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'bad', label: 'Critical' },
  { key: 'warn', label: 'Degraded' },
  { key: 'good', label: 'Healthy' },
];

const HOST_TONE: Record<string, StatusTone> = { good: 'success', warn: 'warning', bad: 'danger' };

// ---------------------------------------------------------------------------
// detail panel — latest snapshot for the selected host
// ---------------------------------------------------------------------------

function HostDetail({ host }: { host: InfraHost | null }) {
  const fieldMap = useSchemaFieldMap();
  if (!host) {
    return (
      <p className="py-3 text-[12.5px] text-muted-foreground">Select a host to see its latest readings.</p>
    );
  }

  const tone = toDesignHealth(host.status === 'unknown' ? 'warn' : host.status);
  // O34 (NAN-1721): pivot on the real UDM/OCSF host columns via an OR-query
  // (mirrors ServiceSecuritySignals). The old `host.name="…"` resolved to
  // `ext.host.name` on the logs table, which UDM/OCSF parsers never populate —
  // so "Explore in search" always came back empty. A pod pivots on its node.
  // NAN-4903: the active profile's host columns from the field map.
  const hostSearchQuery = fieldMap.filterAny(
    ['srcHost', 'destHost', 'host'],
    host.node_name || host.host,
    fieldMap.isOcsf ? [] : ['hostname'],
  );
  const fmtCell = (v: number | null, fmt: (n: number) => string) => (v == null ? '–' : fmt(v));
  const stats: Array<{ k: string; v: string; hot: boolean }> = [
    { k: 'CPU', v: fmtCell(host.cpu_pct, (n) => Math.round(n) + '%'), hot: (host.cpu_pct ?? 0) >= 90 },
    { k: 'Memory', v: fmtCell(host.mem_pct, (n) => Math.round(n) + '%'), hot: (host.mem_pct ?? 0) >= 90 },
    { k: 'Load avg', v: fmtCell(host.load, (n) => n.toFixed(2)), hot: false },
    {
      k: 'Net',
      v: fmtCell(host.net_bytes_per_sec, (n) =>
        n >= 1e6 ? (n / 1e6).toFixed(1) + ' MB/s' : n >= 1e3 ? (n / 1e3).toFixed(1) + ' KB/s' : Math.round(n) + ' B/s'
      ),
      hot: false,
    },
  ];

  return (
    <div>
      <div className="flex items-center gap-2">
        <div className="min-w-0 flex-1">
          <div className="font-mono text-[12.5px] font-medium text-foreground truncate">{host.node_name || host.host}</div>
          <div className="flex gap-3 text-[11px] text-muted-foreground">
            <span className="truncate">{host.group ?? 'ungrouped'}</span>
            {host.instance_type && <span className="truncate font-mono">{host.instance_type}</span>}
          </div>
        </div>
        <StatusText tone={HOST_TONE[host.status] ?? 'neutral'} className="shrink-0 text-[11.5px]">
          {host.status === 'unknown' ? 'Unknown' : HEALTH[tone].label}
        </StatusText>
      </div>
      <div className="py-3 grid grid-cols-2 gap-y-2.5 gap-x-4">
        {stats.map((s) => (
          <div key={s.k} className="flex flex-col">
            <span className="text-[11.5px] text-muted-foreground">{s.k}</span>
            <span className={cn('text-[12.5px] font-medium tabular-nums', s.hot ? 'text-destructive' : 'text-foreground')}>
              {s.v}
            </span>
          </div>
        ))}
      </div>
      <div>
        <Link
          // NAN-4903: no pivot until the tenant's schema profile is known.
          to={fieldMap.ready ? `/search#q=${encodeURIComponent(hostSearchQuery)}` : '#'}
          onClick={fieldMap.ready ? undefined : (ev) => { ev.preventDefault(); fieldMap.guard(() => {})(); }}
          aria-disabled={!fieldMap.ready}
          className="inline-flex items-center gap-1.5 h-8 px-2.5 rounded-md border border-border text-[12px] text-foreground hover:bg-muted"
        >
          <Search className="w-[12px] h-[12px] text-muted-foreground" />
          Explore in search
        </Link>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// hottest list — top hosts by the active metric
// ---------------------------------------------------------------------------

function HottestList({
  hosts,
  metric,
  scaleMax,
  onSelect,
}: {
  hosts: InfraHost[];
  metric: InfraMetric;
  scaleMax: number;
  onSelect: (h: InfraHost) => void;
}) {
  const ranked = useMemo(
    () =>
      hosts
        .filter((h) => metric.value(h) != null)
        .sort((a, b) => (metric.value(b) ?? 0) - (metric.value(a) ?? 0))
        .slice(0, 6),
    [hosts, metric]
  );

  if (ranked.length === 0) return null;

  return (
    <div>
      <h2 className="border-b border-border pb-1.5 text-[12.5px] font-semibold text-foreground">Hottest by {metric.label}</h2>
      {ranked.map((h) => {
        const v = metric.value(h) ?? 0;
        const hot = v >= scaleMax * 0.8;
        return (
          <button
            key={h.host}
            type="button"
            onClick={() => onSelect(h)}
            className="w-full flex items-center gap-2 py-1.5 border-b border-border/60 hover:bg-card/50 text-left"
          >
            <span
              className="w-2 h-2 rounded-[2px] shrink-0"
              style={{ background: heatColor(Math.min(1, v / scaleMax)) }}
            />
            <span className="font-mono text-[11px] text-foreground truncate flex-1">{h.node_name || h.host}</span>
            <span className={cn('font-mono text-[11px] tabular-nums', hot ? 'text-destructive' : 'text-foreground')}>
              {metric.fmt(v)}
            </span>
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------------
// tab
// ---------------------------------------------------------------------------

function PodsInventory({ pods }: { pods: InfraHost[] }) {
  return <div className="overflow-x-auto">
    <Table>
      <TableHeader><TableRow>
        {['Cluster / region', 'Namespace / workload', 'Pod', 'Node', 'CPU cores', 'Memory', 'Restarts', 'Status'].map((label) => <TableHead key={label} className="h-8 text-[11.5px]">{label}</TableHead>)}
      </TableRow></TableHeader>
      <TableBody>{pods.map((pod) => <TableRow key={pod.host}>
        <TableCell className="py-1 font-mono text-[11px] leading-4">
          {[pod.cluster, pod.region].filter(Boolean).join(' / ') || 'unreported'}
        </TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">
          {[pod.namespace, pod.workload].filter(Boolean).join(' / ') || 'unreported'}
        </TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">{pod.pod_name || pod.host}</TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">{pod.node_name || 'unreported'}</TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">{pod.cpu_cores == null ? 'no samples in range' : pod.cpu_cores.toFixed(3)}</TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">{pod.mem_bytes == null ? 'no samples in range' : `${(pod.mem_bytes / 1048576).toFixed(1)} MiB`}</TableCell>
        <TableCell className="py-1 font-mono text-[11px] leading-4">{pod.restarts ?? 'no samples in range'}</TableCell>
        <TableCell className={cn('py-1 font-mono text-[11px] leading-4', pod.status === 'bad' ? 'text-destructive' : pod.status === 'warn' ? 'text-warning' : 'text-foreground')}>
          {pod.phase || 'Unknown'}, {pod.status === 'good' ? 'healthy' : pod.status === 'warn' ? 'degraded' : pod.status === 'bad' ? 'critical' : 'unknown'}
        </TableCell>
      </TableRow>)}</TableBody>
    </Table>
  </div>;
}

export function InfraTab({ timeRange }: ObservabilityTabProps) {
  const [view, setView] = useState<'node' | 'pod'>('node');
  const [inventory, setHosts] = useState<InfraHost[] | null>(null);
  const [inventoryTotal, setTotal] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [metricKey, setMetricKey] = useState<InfraMetricKey>('cpu');
  const [selected, setSelected] = useState<string | null>(null);
  // NAN-1595: server cache status of the displayed (first-page) host inventory.
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  // Filter controls — pushed to the backend (NAN-1543). `q` and `env` are
  // debounced into their `debounced*` mirrors so typing doesn't fire per key.
  const [q, setQ] = useState('');
  const [debouncedQ, setDebouncedQ] = useState('');
  const [group, setGroup] = useState('');
  const [env, setEnv] = useState('');
  const [debouncedEnv, setDebouncedEnv] = useState('');
  const [status, setStatus] = useState<HostStatus | 'all'>('all');

  // O30 (NAN-1721): resolve the window fresh at fetch time so presets track
  // "now" across filter changes and manual refreshes rather than reusing the
  // absolute window frozen when the console first mounted. The window used by
  // the current page-0 fetch is captured so "Load more" pages stay inside it.
  const windowRef = useRef<TimeRange>(toApiTimeRange(timeRange));

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(q.trim()), 250);
    return () => clearTimeout(t);
  }, [q]);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedEnv(env.trim()), 250);
    return () => clearTimeout(t);
  }, [env]);

  const filterArgs = useMemo(
    () => ({
      q: debouncedQ || undefined,
      group: group || undefined,
      env: debouncedEnv || undefined,
      status: status === 'all' ? undefined : status,
    }),
    [debouncedQ, group, debouncedEnv, status]
  );

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setCacheMeta(null); // clear stale badge while the fresh (page-0) list loads
    const resolved = toApiTimeRange(timeRange);
    windowRef.current = resolved;
    api.observability
      .getInfraHosts(
        resolved,
        { ...filterArgs, limit: PAGE_SIZE, offset: 0 },
        { onMeta: (m) => !cancelled && setCacheMeta(m) }
      )
      .then((res) => {
        if (cancelled) return;
        setHosts(res.hosts);
        setTotal(res.total ?? res.hosts.length);
        setHasMore(res.has_more ?? false);
        setSelected(null);
      })
      .catch((err) => {
        if (!cancelled) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [timeRange, filterArgs]);

  // NAN-1595: force a live re-fetch of the first page, bypassing the server cache.
  const refresh = () => {
    if (refreshing) return;
    setRefreshing(true);
    setError(null);
    const resolved = toApiTimeRange(timeRange);
    windowRef.current = resolved;
    api.observability
      .getInfraHosts(
        resolved,
        { ...filterArgs, limit: PAGE_SIZE, offset: 0 },
        { onMeta: setCacheMeta, bypass: true }
      )
      .then((res) => {
        setHosts(res.hosts);
        setTotal(res.total ?? res.hosts.length);
        setHasMore(res.has_more ?? false);
        setSelected(null);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setRefreshing(false));
  };

  const loadMore = () => {
    if (loadingMore || !hasMore) return;
    const offset = inventory?.length ?? 0;
    setLoadingMore(true);
    api.observability
      .getInfraHosts(windowRef.current, { ...filterArgs, limit: PAGE_SIZE, offset })
      .then((res) => {
        setHosts((prev) => [...(prev ?? []), ...res.hosts]);
        setTotal(res.total ?? offset + res.hosts.length);
        setHasMore(res.has_more ?? false);
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoadingMore(false));
  };

  const hosts = useMemo(() => inventory?.filter((row) => view === 'pod' ? row.kind === 'pod' : row.kind !== 'pod') ?? null, [inventory, view]);
  const loadedInventoryCount = inventory?.length ?? 0;
  const hasMixedKinds = loadedInventoryCount > (hosts?.length ?? 0);
  const total = hasMore && !hasMixedKinds ? inventoryTotal : hosts?.length ?? 0;

  // Group options are derived from the loaded slice (best-effort — the wire
  // contract has no distinct-groups endpoint). A selected group survives even
  // if the current slice no longer contains it.
  const groupOptions = useMemo(() => {
    const set = new Set<string>();
    for (const h of hosts ?? []) if (h.group) set.add(h.group);
    if (group) set.add(group);
    return [...set].sort();
  }, [hosts, group]);

  const metric = INFRA_METRICS.find((m) => m.key === metricKey) ?? INFRA_METRICS[0];
  const scaleMax = useMemo(() => metricScaleMax(metric, hosts ?? []), [metric, hosts]);

  // Summary: reported-host count + average of the active metric over reporters.
  const summary = useMemo(() => {
    const xs = (hosts ?? []).map((h) => metric.value(h)).filter((v): v is number => v != null);
    const avg = xs.length ? xs.reduce((s, v) => s + v, 0) / xs.length : null;
    return { reporters: xs.length, avg };
  }, [hosts, metric]);

  const selectedHost = useMemo(
    () => (hosts ?? []).find((h) => h.host === selected) ?? null,
    [hosts, selected]
  );

  if (loading && hosts == null) {
    return (
      <div className="flex items-center justify-center py-16 text-muted-foreground">
        <LoadingIcon variant="stripes" className="w-4 h-4" />
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-md border border-destructive/30 bg-destructive/5 px-4 py-6 text-[12.5px] text-destructive">
        Failed to load hosts: {error}
      </div>
    );
  }

  const rows = hosts ?? [];
  const filtersActive = debouncedQ !== '' || group !== '' || debouncedEnv !== '' || status !== 'all';
  const empty = rows.length === 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <Select value={view} onValueChange={(value) => { setView(value as 'node' | 'pod'); setSelected(null); setGroup(''); }}>
          <SelectTrigger aria-label="Infrastructure view" className="w-[180px]"><SelectValue /></SelectTrigger>
          <SelectContent><SelectItem value="node">Hosts and Kubernetes nodes</SelectItem><SelectItem value="pod">Pods / workloads</SelectItem></SelectContent>
        </Select>
      </div>
      {/* color-metric selector + count + legend */}
      <div className="flex items-center gap-2 flex-wrap">
        {view === 'node' && <div className="flex items-center gap-1.5">
          <span className="text-[12px] text-muted-foreground">Color by</span>
          <FilterTabs
            aria-label="Color by"
            value={metricKey}
            onValueChange={setMetricKey}
            options={INFRA_METRICS.map((m) => ({ value: m.key, label: m.label }))}
          />
        </div>}
        <div className="flex-1" />
        <span className="text-[11px] text-muted-foreground tabular-nums">
          {total > rows.length ? `${rows.length} of ${total}` : rows.length} {view === 'pod' ? 'pods' : total === 1 ? 'host' : 'hosts'}
          {view === 'node' && summary.avg != null && `, average ${metric.label} ${metric.fmt(summary.avg)}`}
        </span>
        <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
        {view === 'node' && <InfraLegend metric={metric} scaleMax={scaleMax} />}
        {view === 'node' && rows.length > summary.reporters && (
          <span role="status" className="text-[11px] text-muted-foreground">
            {rows.length - summary.reporters} {rows.length - summary.reporters === 1 ? 'host' : 'hosts'} with no {metric.label} samples in range
          </span>
        )}
      </div>

      {/* filters — hostname / group / env / status (pushed to backend, NAN-1543) */}
      <div className="flex items-center gap-2 flex-wrap">
        <InputGroup icon={Search}>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={view === 'pod' ? 'Filter pods' : 'Filter hosts'}
            className="h-8 w-[180px] rounded-md border border-border bg-transparent pr-2.5 text-[12px] outline-none focus:border-primary/50 placeholder:text-muted-foreground"
          />
        </InputGroup>
        <Select value={group || '__all__'} onValueChange={(value) => setGroup(value === '__all__' ? '' : value)}>
          <SelectTrigger aria-label="Filter by infrastructure group" className="w-auto min-w-[140px]">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="__all__">All groups</SelectItem>
            {groupOptions.map((g) => <SelectItem key={g} value={g}>{g}</SelectItem>)}
          </SelectContent>
        </Select>
        <input
          value={env}
          onChange={(e) => setEnv(e.target.value)}
          placeholder="Environment"
          aria-label="Filter by deployment environment"
          className="h-8 w-[120px] rounded-md border border-border bg-transparent px-2.5 text-[12px] outline-none focus:border-primary/50 placeholder:text-muted-foreground"
        />
        <FilterTabs
          aria-label="Status"
          value={status}
          onValueChange={setStatus}
          options={STATUS_FILTERS.map((s) => ({ value: s.key, label: s.label }))}
        />
      </div>

      {view === 'pod' && !empty ? (
        <PodsInventory pods={rows} />
      ) : empty ? (
        <div className="py-12 text-center text-[12.5px] text-muted-foreground">
          {filtersActive
            ? `No ${view === 'pod' ? 'pods' : 'hosts'} match the current filters.`
            : `No ${view === 'pod' ? 'pod' : 'node'} inventory in the selected range. Check regional infrastructure collection.`}
          <TelemetrySetupHint />
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-[1fr_300px] gap-6 items-start">
          <InfraWaffle
            hosts={rows}
            metric={metric}
            selectedHost={selected}
            onSelect={(h) => setSelected(h.host)}
          />
          <div className="flex flex-col gap-5">
            <HostDetail host={selectedHost} />
            <HottestList hosts={rows} metric={metric} scaleMax={scaleMax} onSelect={(h) => setSelected(h.host)} />
          </div>
        </div>
      )}

      {hasMore && !empty && (
        <div className="flex justify-center">
          <button
            type="button"
            onClick={loadMore}
            disabled={loadingMore}
            className="inline-flex items-center gap-1.5 h-8 px-3 rounded-md border border-border text-[12px] text-foreground hover:bg-muted disabled:opacity-50"
          >
            {loadingMore ? <LoadingIcon variant="stripes" className="w-3 h-3" /> : null}
            {hasMixedKinds
              ? `Load more (${loadedInventoryCount} of ${inventoryTotal} in inventory)`
              : `Load more (${rows.length} of ${total})`}
          </button>
        </div>
      )}
    </div>
  );
}

export default InfraTab;
