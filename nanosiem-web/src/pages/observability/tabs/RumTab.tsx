// SPDX-License-Identifier: AGPL-3.0-or-later

import { TelemetrySetupHint } from '@/components/observability/TelemetrySetupHint';

// RumTab (NAN-1538) — real-user-monitoring: web vitals, page views, JS errors.
//
// Ported from the design handoff's obs-rum.jsx (RUMView) + the WebVital gauge in
// obs-charts2.jsx. Data is REAL: api.observability.getRum returns p75 Core Web
// Vitals, page-view count + per-bucket series, JS-error count + recent errors,
// and a top-pages breakdown over the shared time window.
//
// Deviations from the mock: the wire contract has no sessions / Apdex / per-page
// INP+error% / browser-on-error / dedicated error-rate series, so those are
// omitted rather than faked. LCP arrives in ms and is shown in seconds on the
// gauge (good ≤ 2.5s, poor > 4.0s); INP stays ms; CLS is unitless. A web-vital
// the page never reported (null) renders a muted "no data" gauge.

import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search } from 'lucide-react';
import { api } from '@/lib/api';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import type { CacheMeta } from '@/lib/api';
import { toApiTimeRange } from '@/hooks/use-api';
import { parseUTCTimestamp } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { CachedNotice } from '@/components/search/CachedNotice';
import { useCapabilities } from '@/hooks/use-capabilities';
import { REDChart } from '@/components/observability/charts';
import { WebVital } from '@/components/observability/web-vital';
import { fmtNum, fmtMs } from '@/components/observability/format';
import type { RumResponse, RumRecentError } from '@/lib/api/observability';
import type { ObservabilityTabProps } from '../types';
import { Term } from '@/components/ui/term';
import { Stat } from '@/components/ui/stat-strip';
import { InputGroup } from '@/components/ui/input-group';

// NAN-1553: enterprise RUM→investigation pivot. Each non-empty entity on an
// error span (user / client IP / session) links to the unified search, tying a
// client-side error to that identity's security activity. Gated on
// `observabilityConvergence` (the same convergence capability as the Service-
// detail security-signals strip) — the core RUM drill-in stays open.
function ErrorEntityPivots({
  e,
  onPivot,
}: {
  e: RumRecentError;
  onPivot: (query: string) => void;
}) {
  // NAN-4903: pivot columns from the profile-aware field map.
  const fieldMap = useSchemaFieldMap();
  const chips: Array<{ label: string; value: string; query: string }> = [];
  if (e.user) chips.push({ label: 'user', value: e.user, query: fieldMap.filter('user', e.user) });
  if (e.src_ip) chips.push({ label: 'ip', value: e.src_ip, query: fieldMap.filter('srcIp', e.src_ip) });
  if (e.session)
    chips.push({ label: 'session', value: e.session, query: fieldMap.filter('sessionId', e.session) });
  if (chips.length === 0) return null;
  return (
    <div className="flex items-center gap-1.5 mt-1 flex-wrap">
      {chips.map((c) => (
        <button
          key={c.label}
          type="button"
          onClick={fieldMap.guard(() => onPivot(c.query))}
          title={`Investigate this ${c.label} in search`}
          className="inline-flex items-center gap-1 h-6 px-1.5 rounded-sm border border-border font-mono text-[11px] hover:border-primary/50 hover:text-primary cursor-pointer"
        >
          <span className="text-muted-foreground">{c.label}</span>
          <span className="text-foreground truncate max-w-[120px]">{c.value}</span>
        </button>
      ))}
    </div>
  );
}

// Short relative-time label for the recent-errors strip ("38s ago", "4m ago").
const timeAgo = (ts: string): string => {
  // O12 (NAN-1721): backend `ts` is bare "YYYY-MM-DD HH:MM:SS" (no timezone) —
  // parse as UTC, not browser-local. A local parse shifts the age by the
  // browser's UTC offset (a 10s-old error shows "2h ago" in UTC+2).
  const t = parseUTCTimestamp(ts).getTime();
  if (Number.isNaN(t)) return '';
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.round(h / 24)}d ago`;
};

// ---------------------------------------------------------------------------
// Counts — page views + JS errors (the two scalars the wire carries)
// ---------------------------------------------------------------------------

function Counts({ rum }: { rum: RumResponse }) {
  return (
    <>
      <Stat label="Page views" value={fmtNum(rum.page_views)} />
      <Stat
        label="JS errors"
        value={fmtNum(rum.js_errors)}
        valueClassName={rum.js_errors > 0 ? 'text-destructive' : undefined}
      />
    </>
  );
}

// ---------------------------------------------------------------------------
// Top pages — path · views · LCP
// ---------------------------------------------------------------------------

const TOP_COLS = 'grid-cols-[1fr_90px_80px]';

function TopPages({ rum, onPickPage }: { rum: RumResponse; onPickPage: (page: string) => void }) {
  return (
    <div>
      <h2 className="text-[12.5px] font-semibold text-foreground">Top pages</h2>
      <div
        className={cn(
          'grid gap-2 h-8 items-center border-b border-border text-[11.5px] font-medium text-muted-foreground',
          TOP_COLS
        )}
      >
        <span>Path</span>
        <span className="text-right">Views</span>
        <span className="text-right">
          <Term id="lcp">LCP</Term> <Term id="p75">p75</Term>
        </span>
      </div>
      {rum.top_pages.length === 0 ? (
        <div className="py-6 text-center text-[12.5px] text-muted-foreground">No page views in range.</div>
      ) : (
        rum.top_pages.map((p) => (
          <button
            key={p.page}
            type="button"
            onClick={() => onPickPage(p.page)}
            title="Filter this tab to this page"
            className={cn(
              'group w-full text-left grid gap-2 py-2 border-b border-border/60 hover:bg-card/50 items-center cursor-pointer',
              TOP_COLS
            )}
          >
            <span className="font-mono text-[11.5px] text-foreground truncate group-hover:text-primary">{p.page}</span>
            <span className="font-mono text-[11.5px] text-foreground tabular-nums text-right">{fmtNum(p.views)}</span>
            <span
              className={cn(
                'font-mono text-[11.5px] tabular-nums text-right',
                p.lcp_ms != null && p.lcp_ms > 2500 ? 'text-warning' : 'text-foreground'
              )}
            >
              {fmtMs(p.lcp_ms)}
            </span>
          </button>
        ))
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Recent JS errors
// ---------------------------------------------------------------------------

function RecentErrors({
  rum,
  timeRange,
  onPickPage,
}: {
  rum: RumResponse;
  timeRange: ObservabilityTabProps['timeRange'];
  onPickPage: (page: string) => void;
}) {
  const navigate = useNavigate();
  const { capabilities } = useCapabilities();
  const pivot = (query: string) => {
    const window = toApiTimeRange(timeRange);
    const params = new URLSearchParams();
    params.set('q', query);
    if (window.start) params.set('start', window.start);
    if (window.end) params.set('end', window.end);
    navigate(`/search#${params.toString()}`);
  };
  return (
    <div>
      <h2 className="border-b border-border pb-2 text-[12.5px] font-semibold text-foreground">Recent JS errors</h2>
      {rum.recent_errors.length === 0 ? (
        <div className="py-6 text-center text-[12.5px] text-muted-foreground">No client errors in range.</div>
      ) : (
        rum.recent_errors.map((e, i) => (
          <div key={i} className="py-2 border-b border-border/60 hover:bg-card/50">
            <div className="flex items-start gap-2">
              <span className="font-mono text-[11px] text-foreground leading-snug flex-1 break-words">{e.message}</span>
              <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0 mt-px">{timeAgo(e.ts)}</span>
            </div>
            <button
              type="button"
              onClick={() => onPickPage(e.page)}
              title="Filter this tab to this page"
              className="block max-w-full text-left text-[11px] text-muted-foreground mt-0.5 font-mono truncate hover:text-primary cursor-pointer"
            >
              {e.page}
            </button>
            {capabilities.observabilityConvergence && <ErrorEntityPivots e={e} onPivot={pivot} />}
          </div>
        ))
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Tab
// ---------------------------------------------------------------------------

export function RumTab({ timeRange }: ObservabilityTabProps) {
  const [rum, setRum] = useState<RumResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // NAN-1595: server cache status of the displayed RUM payload.
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  // Filters — page/route substring + browser + env, pushed to the backend
  // (NAN-1543). Text inputs are debounced into their `debounced*` mirrors.
  const [page, setPage] = useState('');
  const [debouncedPage, setDebouncedPage] = useState('');
  const [browser, setBrowser] = useState('');
  const [debouncedBrowser, setDebouncedBrowser] = useState('');
  const [env, setEnv] = useState('');
  const [debouncedEnv, setDebouncedEnv] = useState('');

  useEffect(() => {
    const t = setTimeout(() => setDebouncedPage(page.trim()), 250);
    return () => clearTimeout(t);
  }, [page]);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedBrowser(browser.trim()), 250);
    return () => clearTimeout(t);
  }, [browser]);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedEnv(env.trim()), 250);
    return () => clearTimeout(t);
  }, [env]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    setCacheMeta(null); // clear stale badge while the fresh payload loads
    // O30 (NAN-1721): resolve the window fresh at fetch time so presets track
    // "now" across filter changes rather than reusing the window frozen at
    // console mount.
    api.observability
      .getRum(
        toApiTimeRange(timeRange),
        {
          page: debouncedPage || undefined,
          browser: debouncedBrowser || undefined,
          env: debouncedEnv || undefined,
        },
        { onMeta: (m) => !cancelled && setCacheMeta(m) }
      )
      .then((res) => {
        if (!cancelled) setRum(res);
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
  }, [timeRange, debouncedPage, debouncedBrowser, debouncedEnv]);

  // NAN-1595: force a live re-fetch of the RUM payload, bypassing the server cache.
  const refresh = () => {
    if (refreshing) return;
    setRefreshing(true);
    setError(null);
    api.observability
      .getRum(
        toApiTimeRange(timeRange),
        {
          page: debouncedPage || undefined,
          browser: debouncedBrowser || undefined,
          env: debouncedEnv || undefined,
        },
        { onMeta: setCacheMeta, bypass: true }
      )
      .then((res) => setRum(res))
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setRefreshing(false));
  };

  // Page-views series → REDChart inputs (buckets + values), memoized.
  const pv = useMemo(() => {
    const series = rum?.page_views_series ?? [];
    return {
      buckets: series.map((p) => p.t),
      points: series.map((p) => p.v),
    };
  }, [rum]);

  const filtersActive = debouncedPage !== '' || debouncedBrowser !== '' || debouncedEnv !== '';

  // Filter bar — always rendered so filters stay reachable across loading /
  // empty / data states (NAN-1543).
  const filterBar = (
    <div className="flex items-center gap-2 flex-wrap">
      <InputGroup icon={Search}>
        <input
          value={page}
          onChange={(e) => setPage(e.target.value)}
          placeholder="Filter by page/route"
          className="h-8 w-[200px] rounded-md border border-border bg-transparent pr-2.5 text-[12px] outline-none focus:border-primary/50 placeholder:text-muted-foreground"
        />
      </InputGroup>
      <input
        value={browser}
        onChange={(e) => setBrowser(e.target.value)}
        placeholder="Browser"
        aria-label="Filter by browser"
        className="h-8 w-[130px] rounded-md border border-border bg-transparent px-2.5 text-[12px] outline-none focus:border-primary/50 placeholder:text-muted-foreground"
      />
      <input
        value={env}
        onChange={(e) => setEnv(e.target.value)}
        placeholder="Environment"
        aria-label="Filter by deployment environment"
        className="h-8 w-[120px] rounded-md border border-border bg-transparent px-2.5 text-[12px] outline-none focus:border-primary/50 placeholder:text-muted-foreground"
      />
      {loading && rum != null && <LoadingIcon variant="stripes" className="w-3.5 h-3.5 text-muted-foreground" />}
      <span className="flex-1" />
      <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
    </div>
  );

  if (loading && rum == null) {
    return (
      <div className="flex flex-col gap-5">
        {filterBar}
        <div className="flex items-center justify-center py-16 text-muted-foreground">
          <LoadingIcon variant="stripes" className="w-4 h-4" />
        </div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="flex flex-col gap-5">
        {filterBar}
        <div className="rounded-md border border-destructive/30 bg-destructive/5 px-4 py-6 text-[12.5px] text-destructive">
          Failed to load <Term id="rum">RUM</Term> data: {error}
        </div>
      </div>
    );
  }

  const hasData =
    rum != null &&
    (rum.page_views > 0 ||
      rum.js_errors > 0 ||
      rum.web_vitals.lcp_ms != null ||
      rum.web_vitals.inp_ms != null ||
      rum.web_vitals.cls != null);

  if (!rum || !hasData) {
    return (
      <div className="flex flex-col gap-5">
        {filterBar}
        <div className="py-12 text-center text-[12.5px] text-muted-foreground">
          {filtersActive
            ? 'No real-user-monitoring data matches the current filters.'
            : 'No browser telemetry in the selected range. Send web.vitals.* metrics or pageview spans with page.url; server traces alone do not populate RUM.'}
          <TelemetrySetupHint />
        </div>
      </div>
    );
  }

  const v = rum.web_vitals;

  return (
    <div className="flex flex-col gap-5">
      {filterBar}

      {/* web vitals + counts */}
      <div className="grid grid-cols-1 gap-x-8 gap-y-4 md:grid-cols-[1fr_1fr_1fr_auto_auto]">
        <WebVital
          label="LCP"
          value={v.lcp_ms == null ? null : v.lcp_ms / 1000}
          unit="s"
          good={2.5}
          poor={4.0}
          fmt={(x) => x.toFixed(2)}
        />
        <WebVital label="INP" value={v.inp_ms} unit="ms" good={200} poor={500} fmt={(x) => String(Math.round(x))} />
        <WebVital label="CLS" value={v.cls} unit="" good={0.1} poor={0.25} fmt={(x) => x.toFixed(2)} />
        <Counts rum={rum} />
      </div>

      {/* page-views series */}
      <div>
        <h2 className="mb-2 text-[12.5px] font-semibold text-foreground">Page views over time</h2>
        <div>
          {pv.points.length === 0 ? (
            <div className="flex items-center justify-center text-[12px] text-muted-foreground" style={{ height: 130 }}>
              No page-view samples in range.
            </div>
          ) : (
            <REDChart
              buckets={pv.buckets}
              height={130}
              unit=""
              yFmt={fmtNum}
              series={[{ points: pv.points, color: 'var(--primary)', label: 'page views', fill: true }]}
            />
          )}
        </div>
      </div>

      {/* top pages + recent errors */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.3fr_1fr] gap-6">
        <TopPages rum={rum} onPickPage={setPage} />
        <RecentErrors rum={rum} timeRange={timeRange} onPickPage={setPage} />
      </div>
    </div>
  );
}

export default RumTab;
