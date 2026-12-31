// SPDX-License-Identifier: AGPL-3.0-or-later

// ServiceDetail (NAN-1536) — single-service RED drill-in inside the console.
//
// Ported from the design handoff's obs-services.jsx (ServiceDetail + RedPanel +
// EndpointsTable + ExemplarTraces). Data is REAL:
//   api.observability.getServiceDetail(service, apiTimeRange) → RED timeseries,
//   endpoints (by span_name), exemplar traces.
// The SLO strip is rendered only when api.observability.listSlos() returns an
// SLO bound to this service (no synthetic owner/runbook/deploy metadata — the
// mock's TagSpotlight / ServiceMetaStrip rely on data the wire contract does not
// carry, so they're omitted rather than faked).

import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowLeft,
  Box,
  AreaChart,
  AlertTriangle,
  LineChart,
  List as ListIcon,
  GitBranch,
  ChevronRight,
  Target,
} from 'lucide-react';
import { api } from '@/lib/api';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import type { CacheMeta } from '@/lib/api';
import { cn } from '@/lib/utils';
import { CachedNotice } from '@/components/search/CachedNotice';
import { useReportPhase2Status } from '@/components/search/footer-reporter';
import { useIsLiveRun } from '@/components/search/live-run-context';
import { useCapabilities } from '@/hooks/use-capabilities';
import { REDChart, LatencyScatter, BudgetBar, type RedSeries, type ScatterTrace } from '@/components/observability/charts';
import { ServiceSecuritySignals } from '@/components/observability/ServiceSecuritySignals';
import { HEALTH, fmtNum, fmtRate, fmtMs, fmtPct, type DesignHealth } from '@/components/observability/format';
import type { ServiceDetailResponse, SeriesPoint, Slo } from '@/lib/api/observability';
import type { TimeRange } from '@/lib/api/types';
import { toApiTimeRange, type TimeRangeValue } from '@/lib/time-range';
import { parseUTCTimestamp } from '@/lib/date-utils';
import { Term } from '@/components/ui/term';

export interface ServiceDetailProps {
  service: string;
  timeRange?: TimeRangeValue;
  apiTimeRange: TimeRange;
  onBack: () => void;
  onOpenTrace: (traceId: string) => void;
}

const HealthDot = ({ h, pulse }: { h: DesignHealth; pulse?: boolean }) => (
  <span
    className={cn(
      'inline-block w-[7px] h-[7px] rounded-full shrink-0',
      HEALTH[h].dot,
      pulse && h !== 'good' && 'animate-pulse'
    )}
  />
);

// ---------------------------------------------------------------------------
// RED panel — header metric + chart
// ---------------------------------------------------------------------------

interface RedPanelProps {
  title: string;
  icon: React.ReactNode;
  value: string;
  unit?: string;
  sub?: string;
  subTone?: string;
  children: React.ReactNode;
}

function RedPanel({ title, icon, value, unit, sub, subTone, children }: RedPanelProps) {
  return (
    <div className="rounded-lg border border-border bg-card flex flex-col overflow-hidden">
      <div className="px-3.5 pt-3 pb-1.5">
        <div className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.12em] text-fg-3">
          {icon}
          {title}
        </div>
        <div className="flex items-baseline gap-1.5 mt-2">
          <span className="text-[26px] font-semibold font-mono tabular-nums text-fg leading-none">{value}</span>
          {unit && <span className="text-[11px] text-fg-3">{unit}</span>}
        </div>
        {sub && <div className={cn('text-[11px] mt-1', subTone || 'text-fg-3')}>{sub}</div>}
      </div>
      <div className="px-2 pb-2 mt-1">{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Endpoints — per span_name breakdown
// ---------------------------------------------------------------------------

function EndpointsTable({ endpoints }: { endpoints: ServiceDetailResponse['endpoints'] }) {
  return (
    <div className="rounded-lg border border-border bg-card overflow-hidden">
      <div className="px-3.5 py-2.5 border-b border-border font-mono text-[10.5px] uppercase tracking-[0.12em] text-fg-2 font-semibold flex items-center gap-2">
        <ListIcon className="w-[13px] h-[13px] text-brand" /> Endpoints
      </div>
      <div className="overflow-x-auto">
        <div className="min-w-[440px]">
          <div className="grid grid-cols-[1fr_80px_80px_90px] gap-2 px-3.5 py-1.5 border-b border-border font-mono text-[9px] uppercase tracking-[0.1em] text-fg-4">
            <span>Operation</span>
            <span className="text-right">Requests</span>
            <span className="text-right">Errors</span>
            <span className="text-right">p95</span>
          </div>
          {endpoints.length === 0 ? (
            <div className="px-3.5 py-6 text-center text-[11.5px] text-fg-3">No endpoints in range.</div>
          ) : (
            endpoints.map((e) => {
              const errPct = e.error_rate * 100;
              return (
                <div
                  key={e.span_name}
                  className="grid grid-cols-[1fr_80px_80px_90px] gap-2 px-3.5 py-2 border-b border-border/50 hover:bg-foreground/5 items-center"
                >
                  <span className="font-mono text-[11.5px] text-fg truncate" title={e.span_name}>
                    {e.span_name}
                  </span>
                  <span className="font-mono text-[11.5px] text-fg-2 tabular-nums text-right">
                    {fmtNum(e.request_count)}
                  </span>
                  <span
                    className={cn(
                      'font-mono text-[11.5px] tabular-nums text-right',
                      errPct >= 5 ? 'text-danger' : errPct >= 1 ? 'text-warn' : 'text-fg-3'
                    )}
                  >
                    {fmtPct(errPct)}
                  </span>
                  <span
                    className={cn(
                      'font-mono text-[11.5px] tabular-nums text-right',
                      e.p95_ms >= 600 ? 'text-warn' : 'text-fg-2'
                    )}
                  >
                    {fmtMs(e.p95_ms)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Exemplar traces — latency scatter + slowest/errored list
// ---------------------------------------------------------------------------

function ExemplarTraces({
  exemplars,
  onOpenTrace,
}: {
  exemplars: ServiceDetailResponse['exemplars'];
  onOpenTrace: (traceId: string) => void;
}) {
  const scatter: ScatterTrace[] = useMemo(
    () =>
      exemplars.map((e) => ({
        id: e.trace_id,
        // O12: backend start_time is CH-format ("YYYY-MM-DD HH:MM:SS", no zone);
        // parseUTCTimestamp reads it as UTC instead of the browser's local zone.
        startTs: parseUTCTimestamp(e.start_time).getTime() || 0,
        durationMs: e.duration_ms,
        errors: e.error ? 1 : 0,
        root: e.span_name,
      })),
    [exemplars]
  );

  const ranked = useMemo(
    () =>
      exemplars
        .slice()
        .sort((a, b) => Number(b.error) - Number(a.error) || b.duration_ms - a.duration_ms)
        .slice(0, 8),
    [exemplars]
  );

  return (
    <div className="rounded-lg border border-border bg-card overflow-hidden">
      <div className="px-3.5 py-2.5 border-b border-border flex items-center gap-2">
        <GitBranch className="w-[13px] h-[13px] text-brand" />
        <span className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-fg-2 font-semibold">
          <Term id="exemplar-trace">Exemplar traces</Term>
        </span>
        <span className="text-[10.5px] text-fg-4">slowest · errored</span>
      </div>
      {exemplars.length === 0 ? (
        <div className="px-3.5 py-10 text-center text-[11.5px] text-fg-3">No exemplar traces in range.</div>
      ) : (
        <>
          <div className="px-2 pt-2">
            <LatencyScatter traces={scatter} height={180} onPick={(t) => onOpenTrace(t.id)} />
          </div>
          {ranked.map((t) => (
            <button
              key={t.trace_id}
              onClick={() => onOpenTrace(t.trace_id)}
              className="group w-full text-left px-3.5 py-2 border-b border-border/50 hover:bg-foreground/5 flex items-center gap-2.5"
            >
              <span
                className={cn(
                  'w-1.5 h-1.5 rounded-full shrink-0',
                  t.error ? 'bg-danger' : t.duration_ms >= 600 ? 'bg-warn' : 'bg-good'
                )}
              />
              <span className="font-mono text-[11px] text-fg-3 truncate w-[88px] shrink-0">
                {t.trace_id.slice(0, 10)}…
              </span>
              <span className="font-mono text-[11px] text-fg truncate flex-1">{t.span_name}</span>
              {t.error && <span className="font-mono text-[10px] text-danger shrink-0">err</span>}
              <span
                className={cn(
                  'font-mono text-[11px] tabular-nums shrink-0',
                  t.duration_ms >= 600 ? 'text-warn' : 'text-fg-2'
                )}
              >
                {fmtMs(t.duration_ms)}
              </span>
              <ChevronRight className="w-3 h-3 text-fg-4 group-hover:text-fg-2 shrink-0" />
            </button>
          ))}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// SLO strip — real SLOs bound to this service (rendered only if present)
// ---------------------------------------------------------------------------

function SloStrip({ slos }: { slos: Slo[] }) {
  // Surface the SLO under most budget pressure.
  const worst = slos.slice().sort((a, b) => (a.budget_remaining_pct ?? Infinity) - (b.budget_remaining_pct ?? Infinity))[0];
  if (!worst) return null;
  const unavailable = worst.status === 'partial' || worst.status === 'no_data' || worst.current == null || worst.budget_remaining_pct == null;
  const consumed = unavailable ? 0 : 100 - (worst.budget_remaining_pct ?? 0);
  const statusTone: Record<Slo['status'], string> =
    {
      ok: 'text-good',
      at_risk: 'text-warn',
      breaching: 'text-danger',
      no_data: 'text-fg-4',
      partial: 'text-fg-4',
    };
  return (
    <div className="rounded-lg border border-border bg-card px-3.5 py-2.5 flex items-center gap-x-4 gap-y-2 flex-wrap text-[11.5px]">
      <div className="flex items-center gap-1.5">
        <Target className="w-[13px] h-[13px] text-brand" />
        <span className="font-mono text-[10.5px] uppercase tracking-[0.12em] text-fg-2 font-semibold">
          <Term id="slo">SLO</Term>
        </span>
      </div>
      <span className="font-mono text-fg truncate max-w-[220px]">{worst.name}</span>
      {slos.length > 1 && (
        <span
          className="px-1.5 py-0.5 rounded border border-border bg-foreground/5 font-mono text-[10px] text-fg-3"
          title={`${slos.length} SLOs bound to this service (showing highest budget pressure)`}
        >
          +{slos.length - 1} more
        </span>
      )}
      <span className="px-1.5 py-0.5 rounded border border-border font-mono text-[10px] text-fg-3">
        {worst.sli_kind === 'latency' ? `latency < ${fmtMs(worst.latency_threshold_ms ?? 0)}` : 'availability'}
      </span>
      <div className="flex items-center gap-2">
        <span className="text-fg-4">current</span>
        <span className="font-mono text-fg-2 tabular-nums">{unavailable ? '–' : `${((worst.current ?? 0) * 100).toFixed(2)}%`}</span>
      </div>
      <div className="flex items-center gap-2">
        <span className="text-fg-4">target</span>
        <span className="font-mono text-fg-2 tabular-nums">{(worst.target * 100).toFixed(2)}%</span>
      </div>
      <div className="flex-1 min-w-[120px]" />
      <div className="flex items-center gap-2.5">
        <div className="w-28">
          <BudgetBar consumedPct={consumed} />
        </div>
        <span
          className={cn(
            'font-mono text-[10.5px] tabular-nums',
            consumed >= 100 ? 'text-danger' : consumed >= 75 ? 'text-warn' : 'text-fg-3'
          )}
        >
          {unavailable ? '–' : `${Math.max(0, worst.budget_remaining_pct ?? 0).toFixed(0)}%`}{' '}
          <Term id="error-budget">budget</Term> left
        </span>
        <span className={cn('font-mono text-[10.5px] uppercase tracking-wider', statusTone[worst.status])}>
          {worst.status.replace('_', ' ')}
        </span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Aggregate helpers — collapse RED timeseries into header summary figures
// ---------------------------------------------------------------------------

// Seconds per RED bucket, derived from the GCD of positive consecutive deltas
// across ALL returned bucket timestamps (since sparse buckets may have an outage
// gap between bucket 0 and bucket 1). Falls back to `fallbackSecs` (default 1)
// when fewer than 2 valid timestamps exist.
export function bucketStepSecs(points: SeriesPoint[], fallbackSecs = 1): number {
  if (points.length < 2) return Math.max(1, fallbackSecs);
  const ts = points
    .map((p) => parseUTCTimestamp(p.t).getTime())
    .filter((t) => Number.isFinite(t))
    .sort((a, b) => a - b);
  const deltas: number[] = [];
  for (let i = 1; i < ts.length; i += 1) {
    const secs = Math.round((ts[i] - ts[i - 1]) / 1000);
    if (secs > 0) deltas.push(secs);
  }
  if (deltas.length === 0) return Math.max(1, fallbackSecs);
  const gcd = (a: number, b: number): number => {
    let x = Math.abs(a);
    let y = Math.abs(b);
    while (y !== 0) {
      const t = x % y;
      x = y;
      y = t;
    }
    return x;
  };
  const step = deltas.reduce((acc, d) => gcd(acc, d));
  return step > 0 ? step : Math.min(...deltas);
}

function summarize(detail: ServiceDetailResponse) {
  const { rate, errors, latency } = detail.red;
  const totalReq = rate.reduce((s, p) => s + p.v, 0);
  const totalErr = errors.reduce((s, p) => s + p.v, 0);
  const errPct = totalReq > 0 ? (totalErr / totalReq) * 100 : 0;
  // O50: window-consistent peak percentiles (all worst-bucket, labeled in the
  // header) instead of mixing a last-bucket p50 with worst-bucket p95/p99.
  const peakP50 = latency.length ? Math.max(...latency.map((p) => p.p50)) : 0;
  const peakP95 = latency.length ? Math.max(...latency.map((p) => p.p95)) : 0;
  const peakP99 = latency.length ? Math.max(...latency.map((p) => p.p99)) : 0;
  // O50: mirror the server's service_health thresholds (error_rate 5%/1%,
  // p95 1000/600 ms) so the badge agrees with the Services-tab classification.
  const health: DesignHealth =
    errPct >= 5 || peakP95 >= 1000 ? 'danger' : errPct >= 1 || peakP95 >= 600 ? 'warn' : 'good';
  return { totalReq, totalErr, errPct, peakP50, peakP95, peakP99, health };
}

// ---------------------------------------------------------------------------
// Component
// ---------------------------------------------------------------------------

export function ServiceDetail({ service, timeRange, apiTimeRange, onBack, onOpenTrace }: ServiceDetailProps) {
  const [detail, setDetail] = useState<ServiceDetailResponse | null>(null);
  const [slos, setSlos] = useState<Slo[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // NAN-1595: server cache status of the displayed RED detail.
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [activeRange, setActiveRange] = useState<TimeRange>(apiTimeRange);
  const reqIdRef = useRef(0);
  // NAN-1544: the convergence strip is enterprise-only — its backing route is
  // absent (404) on open builds, so gate the render on the capability flag.
  const { capabilities } = useCapabilities();

  // NAN-1602: a user-initiated search's first detail fetch is live (no "cached"
  // badge); later window changes read cache. No-op in the console.
  const liveOnceRef = useRef(useIsLiveRun());

  useEffect(() => {
    setActiveRange(apiTimeRange);
    const myReq = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    setCacheMeta(null); // clear stale badge while the fresh detail loads
    const bypass = liveOnceRef.current;
    liveOnceRef.current = false;
    api.observability
      .getServiceDetail(service, apiTimeRange, {
        onMeta: (m) => {
          if (reqIdRef.current === myReq) setCacheMeta(m);
        },
        bypass,
      })
      .then((res) => {
        if (reqIdRef.current === myReq) setDetail(res);
      })
      .catch((err) => {
        if (reqIdRef.current === myReq) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (reqIdRef.current === myReq) setLoading(false);
      });
    return () => {
      reqIdRef.current += 1;
    };
  }, [service, apiTimeRange]);

  // NAN-1595: force a live re-fetch of the detail, recomputing preset windows
  // and canceling any stale in-flight request via reqIdRef.
  const refresh = () => {
    if (refreshing) return;
    const myReq = ++reqIdRef.current;
    const nextRange = timeRange ? toApiTimeRange(timeRange) : activeRange;
    setActiveRange(nextRange);
    setRefreshing(true);
    setError(null);
    api.observability
      .getServiceDetail(service, nextRange, {
        onMeta: (m) => {
          if (reqIdRef.current === myReq) setCacheMeta(m);
        },
        bypass: true,
      })
      .then((res) => {
        if (reqIdRef.current === myReq) setDetail(res);
      })
      .catch((err) => {
        if (reqIdRef.current === myReq) setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (reqIdRef.current === myReq) setRefreshing(false);
      });
  };

  // SLOs are best-effort decoration — never block / error the detail on them.
  useEffect(() => {
    let cancelled = false;
    api.observability
      .listSlos()
      .then((res) => {
        if (!cancelled) setSlos(res.slos.filter((s) => s.service === service));
      })
      .catch(() => {
        if (!cancelled) setSlos([]);
      });
    return () => {
      cancelled = true;
    };
  }, [service]);

  const Header = (
    <div className="flex items-center gap-3 flex-wrap">
      <button
        onClick={onBack}
        className="inline-flex items-center gap-1.5 h-7 px-2 rounded-md text-[11px] text-fg-3 hover:text-fg hover:bg-foreground/5"
      >
        <ArrowLeft className="w-[13px] h-[13px]" /> Services
      </button>
      <span className="w-7 h-7 rounded-md bg-foreground/5 flex items-center justify-center text-fg-2">
        <Box className="w-[15px] h-[15px]" />
      </span>
      <h2 className="text-[18px] font-semibold text-fg font-mono tracking-tight">{service}</h2>
      {detail && (
        <span
          className={cn(
            'inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10.5px] font-medium',
            HEALTH[summarize(detail).health].bg,
            HEALTH[summarize(detail).health].text
          )}
        >
          <HealthDot h={summarize(detail).health} pulse />
          {HEALTH[summarize(detail).health].label}
        </span>
      )}
      <span className="flex-1" />
      <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
    </div>
  );

  // NAN-1600: when embedded in the search page (`| service <name>`), report the
  // real RED-detail fetch to the footer (spinner → endpoint count · query time).
  // No-op in the Observability console.
  useReportPhase2Status({
    loading,
    settled: detail != null || error != null,
    error,
    totalCount: detail?.endpoints.length,
  });

  if (loading && !detail) {
    return (
      <div className="flex flex-col gap-3">
        {Header}
        <div className="flex items-center justify-center py-16 text-fg-3">
          <LoadingIcon variant="stripes" className="w-4 h-4" />
        </div>
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className="flex flex-col gap-3">
        {Header}
        <div className="rounded-lg border border-danger/30 bg-danger/5 px-4 py-6 text-[12.5px] text-danger">
          {error ? `Failed to load service: ${error}` : 'No data for this service in range.'}
        </div>
      </div>
    );
  }

  const sum = summarize(detail);
  const buckets = detail.red.rate.map((p) => p.t);
  // O9: `rate[].v` is a per-bucket span COUNT (not a rate). The chart plots each
  // bucket's true req/s (count / bucket width); the header shows the window
  // average req/s = total requests / window seconds, exactly matching
  // ServicesTab's server-side rate_per_sec so overview and drill-in agree. (RED
  // buckets are sparse — no zero-fill — so averaging over the bucket COUNT would
  // overstate a low-traffic service and re-open the very disagreement O9 fixes.)
  const windowSecs = Math.max(
    1,
    (parseUTCTimestamp(activeRange.end).getTime() - parseUTCTimestamp(activeRange.start).getTime()) / 1000
  );
  const rateStepSecs = bucketStepSecs(detail.red.rate, Math.max(1, Math.round(windowSecs / 60)));
  const avgRate = sum.totalReq / windowSecs;
  const rateSeries: RedSeries[] = [
    { points: detail.red.rate.map((p) => p.v / rateStepSecs), color: 'var(--color-brand)', label: 'req/s', fill: true },
  ];
  const errSeries: RedSeries[] = [
    { points: detail.red.errors.map((p) => p.v), color: 'var(--color-danger)', label: 'errors', fill: true },
  ];
  const latencyBuckets = detail.red.latency.map((p) => p.t);
  const latencySeries: RedSeries[] = [
    { points: detail.red.latency.map((p) => p.p99), color: 'var(--color-warn)', label: 'p99' },
    { points: detail.red.latency.map((p) => p.p95), color: 'var(--color-brand)', label: 'p95' },
    { points: detail.red.latency.map((p) => p.p50), color: 'var(--color-fg-3)', label: 'p50', dashed: true },
  ];

  return (
    <div className="flex flex-col gap-3">
      {Header}

      {slos.length > 0 && <SloStrip slos={slos} />}

      {/* Convergence cross-link (NAN-1542): security detections on this service's
          hosts. Enterprise-only (NAN-1544) — hidden on open builds where the route
          is absent. */}
      {capabilities.observabilityConvergence && (
        <ServiceSecuritySignals service={service} apiTimeRange={activeRange} />
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-2.5">
        <RedPanel
          title="Request rate"
          icon={<AreaChart className="w-[12px] h-[12px] text-brand" />}
          value={fmtRate(avgRate)}
          unit="req/s"
          sub={`${fmtNum(sum.totalReq)} requests in range`}
        >
          <REDChart buckets={buckets} height={132} unit=" rps" series={rateSeries} yFmt={fmtNum} />
        </RedPanel>

        <RedPanel
          title="Error rate"
          icon={<AlertTriangle className="w-[12px] h-[12px] text-danger" />}
          value={fmtPct(sum.errPct)}
          sub={`${fmtNum(sum.totalErr)} errors in range`}
          subTone={sum.errPct >= 1 ? 'text-danger' : 'text-fg-3'}
        >
          <REDChart buckets={buckets} height={132} unit="" series={errSeries} yFmt={fmtNum} />
        </RedPanel>

        <RedPanel
          title="Latency"
          icon={<LineChart className="w-[12px] h-[12px] text-brand" />}
          value={fmtMs(sum.peakP95)}
          unit="peak p95"
          sub={`peak p50 ${fmtMs(sum.peakP50)} · peak p99 ${fmtMs(sum.peakP99)}`}
        >
          <REDChart
            buckets={latencyBuckets}
            height={132}
            unit="ms"
            series={latencySeries}
            // O10: percentile values are already ms; render them as-is with the
            // "ms" unit. The old strip-'s'/'ms' chain turned 1.5s into "1.50ms".
            yFmt={(v) => String(Math.round(v))}
          />
        </RedPanel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[1.5fr_1fr] gap-2.5">
        <EndpointsTable endpoints={detail.endpoints} />
        <ExemplarTraces exemplars={detail.exemplars} onOpenTrace={onOpenTrace} />
      </div>
    </div>
  );
}

export default ServiceDetail;
