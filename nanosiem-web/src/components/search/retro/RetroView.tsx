// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * IOC retro-hunt view (NAN-1580) — front door to the value-sorted observables
 * projection. One engine, three pivot axes:
 *   ioc=<value> | retro              → single-indicator hunt summary
 *   ioc in [..]|feed() | retro       → campaign list, rarest-first
 *   … | retro by asset|user          → IR-shaped rollup, oldest first-seen first
 *
 * The initial /api/search response is a marker carrying `_retro_*` fields; the
 * actual data is fetched from POST /api/search/retro via useRetro. View-switcher
 * picks rewrite the `| retro` segment of the query and re-run through the
 * standard search path; drill-downs set `ioc=<value> | retro` (or pivot to
 * events). Verdict = prevalence band (rare/uncommon/common).
 */

import { useEffect, useMemo } from 'react';
import { Crosshair, Clock, Download, ChevronRight } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import type { SemanticField } from '@/lib/schema-fields';
import type {
  TimeRange,
  RetroAxis,
  RetroSubmode,
  RetroListRow,
  RetroPivotRow,
  RetroIndicator,
} from '@/lib/api/types';
import { useRetro, readRetroMarker, prefetchRetro } from './useRetro';
import { CachedNotice } from '../CachedNotice';
import { RetroSummary } from './RetroSummary';
import { RetroCampaign } from './RetroCampaign';
import { RetroPivot } from './RetroPivot';
import { RetroTruncationBanner } from './RetroTruncationBanner';
import { isDeepScanActiveStatus, type DeepScanController } from '../deep-scan';
import { getRetroCompleteness } from './completeness';
import { nplExactEquals } from '@/lib/npl-quote';
import { csvExportFilename, downloadCsv } from '@/lib/csv-download';
import { OCSF_EXTRA_HOST_IDENTITY_FIELDS, OCSF_EXTRA_USER_IDENTITY_FIELDS } from '@/lib/asset-pivot';
import { getBaseSearch } from '@/lib/npl-pipeline';
import { nplLiteral } from '@/lib/npl-quote';
import { retroCsv } from './retro-csv';
import { rewriteRetroQuery, type RetroViewId as ViewId } from './rewrite-query';

/** Local row shape — matches the sibling special views' `SearchResult`. */
interface SearchResult {
  id: string;
  timestamp: Date;
  source: string;
  fields: Record<string, unknown>;
}

export interface RetroViewProps {
  /** The /api/search marker rows — results[0].fields carries the `_retro_*` marker. */
  results: SearchResult[];
  /** The executed query string (carries the `| retro` command). */
  query?: string;
  /** Time window the query was evaluated over. */
  timeRange?: TimeRange;
  /** Whether the Fields panel is collapsed (shows a restore pill). */
  fieldsCollapsed?: boolean;
  /** Current visible-fields count (for the Fields restore pill). */
  fieldsCount?: number;
  /** Expand the collapsed Fields panel. */
  onExpandFields?: () => void;
  /** Replace the running query and re-run (view-switcher + drill-down). */
  onSetQuery?: (query: string) => void;
  /** Replace the running query AND jump the time window, then re-run in one search. */
  onSetQueryWithTime?: (query: string, startIso: string, endIso: string) => void;
  /** Add a field=value filter to the running query (drill-down fallback). */
  onAddToQuery?: (field: string, value: string, exclude: boolean) => void;
  /** Opt-in async full-scan controller for truncation banners (NAN-6510). */
  deepScan?: DeepScanController;
  /** True when the active results already came from an async deep_scan job. */
  deepScanned?: boolean;
}


const VIEWS: { id: ViewId; label: string }[] = [
  { id: 'summary', label: 'Summary' },
  { id: 'list', label: 'Campaign' },
  { id: 'asset', label: 'By asset' },
  { id: 'user', label: 'By user' },
];

function RetroHeader({
  scope,
  count,
  active,
  views,
  fieldsCollapsed,
  fieldsCount,
  onExpandFields,
  onPick,
  cacheNotice,
  onDownload,
}: {
  scope: React.ReactNode;
  count?: string;
  active: ViewId;
  views: { id: ViewId; label: string }[];
  fieldsCollapsed?: boolean;
  fieldsCount?: number;
  onExpandFields?: () => void;
  onPick: (id: ViewId) => void;
  cacheNotice?: React.ReactNode;
  /** Export the shown rows as CSV; the button is hidden when nothing is shown. */
  onDownload?: () => void;
}) {
  return (
    <div className="py-2 px-3 border-b border-border flex items-center gap-2 font-mono text-[10.5px] tracking-[0.12em] uppercase text-fg/70 font-semibold whitespace-nowrap">
      <span className="flex items-center gap-1.5 shrink-0">
        <Crosshair className="w-[13px] h-[13px] text-brand" />
        Retro hunt
      </span>
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-border text-[10px] normal-case tracking-normal font-semibold text-fg">
        <Clock className="w-[10px] h-[10px] text-fg-3" />
        <span className="text-fg-3">retention</span>
        <span className="text-brand">all history</span>
      </span>
      {scope && <span className="normal-case tracking-normal text-fg-2 truncate">{scope}</span>}
      {fieldsCollapsed && typeof fieldsCount === 'number' && onExpandFields && (
        <button
          onClick={onExpandFields}
          className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-brand/40 text-[10px] normal-case tracking-normal font-semibold text-brand hover:bg-brand/10 transition-colors"
        >
          <span className="w-1.5 h-1.5 rounded-full bg-brand/70" />
          Fields <span className="font-mono">{fieldsCount}</span>
          <ChevronRight className="w-3 h-3" />
        </button>
      )}
      <span className="flex-1" />
      {cacheNotice && <span className="normal-case tracking-normal">{cacheNotice}</span>}
      {count && <span className="text-fg-3 font-mono normal-case tracking-normal">{count}</span>}
      {/* view switcher */}
      <div className="flex items-center gap-0.5 p-0.5 rounded-md border border-border bg-fg/3 normal-case tracking-normal">
        {views.map((v) => (
          <button
            key={v.id}
            onClick={() => onPick(v.id)}
            className={cn(
              'px-2 py-0.5 rounded-[4px] text-[10.5px] font-semibold transition-colors',
              active === v.id ? 'bg-brand/15 text-brand' : 'text-fg-3 hover:text-fg'
            )}
          >
            {v.label}
          </button>
        ))}
      </div>
      {onDownload && (
        <button
          type="button"
          onClick={onDownload}
          title="Download shown rows as CSV"
          aria-label="Download retro hunt rows as CSV"
          className="text-fg-3 hover:text-fg p-1 rounded-[4px] transition-colors"
        >
          <Download className="w-[12px] h-[12px]" />
        </button>
      )}
    </div>
  );
}

export function RetroView({
  results,
  query,
  timeRange,
  fieldsCollapsed,
  fieldsCount,
  onExpandFields,
  onSetQuery,
  onSetQueryWithTime,
  onAddToQuery,
  deepScan,
  deepScanned = false,
}: RetroViewProps) {
  const marker = useMemo(() => readRetroMarker(results?.[0]?.fields), [results]);
  const { data, loading, loadingMore, error, hasMore, loadMore, cacheMeta, refresh } = useRetro(query ?? '', timeRange, marker);

  const submode: RetroSubmode = data?.submode ?? marker.submode;
  const axis: RetroAxis = data?.axis ?? marker.axis;
  const active: ViewId = submode === 'pivot' ? (axis === 'user' ? 'user' : 'asset') : (submode as ViewId);

  const completeness = useMemo(() => getRetroCompleteness(data), [data]);

  // NAN-1594: once the active view has loaded, background-prefetch the other
  // pivot axes (by asset / by user) so switching tabs is instant. Non-blocking
  // and best-effort; uses the exact rewritten query the pivot will run so the
  // prefetch cache key matches the live fetch (and warms the backend cache too).
  useEffect(() => {
    if (!data || loading || !timeRange || completeness.sourceUnavailable || data.deep_scan || deepScanned) return;
    for (const ax of ['asset', 'user'] as const) {
      if (submode === 'pivot' && axis === ax) continue; // already showing this axis
      prefetchRetro(rewriteRetroQuery(query, ax, marker.indicator), timeRange, ax);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, loading, query, axis, submode, timeRange?.start, timeRange?.end, completeness.sourceUnavailable, deepScanned]);

  // Summary (one indicator) and Campaign (a list/feed of indicators) are
  // mutually exclusive on the source — you can't toggle a single IOC into a
  // campaign — so show whichever applies. By asset / By user work for both.
  const isMultiSource = /\bioc\s+in\b/i.test(getBaseSearch(query ?? ''));
  const views = VIEWS.filter((v) =>
    v.id === 'summary' ? !isMultiSource : v.id === 'list' ? isMultiSource : true
  );

  const pick = (id: ViewId) => {
    const rewritten = rewriteRetroQuery(query, id, marker.indicator);
    if (rewritten && onSetQuery) onSetQuery(rewritten);
  };

  const fieldMap = useSchemaFieldMap();

  // Drill-down: set `ioc=<value> | retro` and reuse the standard search path.
  const openIndicator = (value: string) => {
    if (onSetQuery) onSetQuery(`ioc=${nplLiteral(value).literal} | retro`);
    else onAddToQuery?.('ioc', value, false);
  };
  // Run `q` over the exposure window (first→last seen, padded ±1h so a
  // single-point hit stays viewable) in one search; falls back to no time jump.
  const drillToEvents = (q: string, firstSeen?: string | null, lastSeen?: string | null) => {
    const last = lastSeen ? new Date(lastSeen) : new Date();
    const first = firstSeen ? new Date(firstSeen) : last;
    const padMs = 60 * 60 * 1000;
    const startIso = new Date(Math.min(first.getTime(), last.getTime()) - padMs).toISOString();
    const endIso = new Date(last.getTime() + padMs).toISOString();
    if (onSetQueryWithTime) onSetQueryWithTime(q, startIso, endIso);
    else if (onSetQuery) onSetQuery(q);
  };

  // Drill into a hostname/user ENTITY's own events (an asset/user is not an
  // observable to sweep — `ioc="<host>"` matches nothing).
  const openEntity = (
    name: string,
    kind: 'asset' | 'user',
    firstSeen?: string | null,
    lastSeen?: string | null
  ) => {
    // NAN-4903: columns from the profile-aware field map; none until known.
    if (!fieldMap.ready) return fieldMap.guard(() => {})();
    const keys: SemanticField[] = kind === 'user' ? ['user'] : ['srcHost', 'destHost', 'srcIp', 'destIp'];
    // NAN-6140: under OCSF a rollup row can name a user id / email or the
    // reporting device, so search those columns too.
    const extra = fieldMap.isOcsf
      ? kind === 'user'
        ? OCSF_EXTRA_USER_IDENTITY_FIELDS
        : OCSF_EXTRA_HOST_IDENTITY_FIELDS
      : [];
    const q = fieldMap
      .columnsOf(keys, extra)
      .map((col) => nplExactEquals(col, name))
      .join(' OR ');
    drillToEvents(q, firstSeen, lastSeen);
  };

  // Pivot the INDICATOR itself to its raw events — the observable matchset (NOT
  // `| retro`) so the analyst sees the actual hits across all hosts — scoped to
  // its exposure window.
  const openIndicatorEvents = (value: string) =>
    drillToEvents(`ioc=${nplLiteral(value).literal}`, data?.indicator?.first_seen, data?.indicator?.last_seen);

  const campaignLabel =
    marker.feed && marker.feedArg
      ? `${marker.feed} · ${marker.feedArg}`
      : marker.feed
        ? marker.feed
        : marker.indicator ?? 'campaign';

  const csv = useMemo(() => retroCsv(data), [data]);

  let scope: React.ReactNode;
  let count: string | undefined;
  if (submode === 'summary') {
    scope = (
      <span>
        indicator <span className="font-mono text-fg">{marker.indicator ?? data?.indicator?.value ?? ''}</span>
      </span>
    );
    count = completeness.isPartial ? '1 indicator · partial' : '1 indicator';
  } else if (submode === 'pivot') {
    scope = (
      <span>
        <span className="font-mono text-fg">{campaignLabel}</span> · by {axis === 'user' ? 'user' : 'asset'}
      </span>
    );
    const n = data?.rows?.length ?? 0;
    const moreSuffix = hasMore || completeness.rowsTruncated ? '+' : '';
    count = `${n}${moreSuffix} ${axis === 'user' ? 'users' : 'assets'}${completeness.isPartial ? ' · partial' : ''}`;
  } else {
    scope = (
      <span>
        list <span className="font-mono text-fg">{campaignLabel}</span>
      </span>
    );
    if (data) {
      const hitCount = data.rows?.length ?? 0;
      if (completeness.isPartial) {
        count = `${hitCount.toLocaleString()}${completeness.rowsTruncated ? '+' : ''} hit · partial`;
      } else if (typeof data.no_hits_total === 'number' && Number.isFinite(data.no_hits_total)) {
        const totalNoHits = Math.max(data.no_hits_total, data.no_hits?.length ?? 0);
        count = `${hitCount.toLocaleString()} hit · ${totalNoHits.toLocaleString()} no hits`;
      } else {
        count = `${hitCount.toLocaleString()} hit · ${(data.total_indicators ?? hitCount).toLocaleString()} total`;
      }
    }
  }

  return (
    <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
      <RetroHeader
        scope={scope}
        count={count}
        active={active}
        views={views}
        fieldsCollapsed={fieldsCollapsed}
        fieldsCount={fieldsCount}
        onExpandFields={onExpandFields}
        onPick={pick}
        cacheNotice={<CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={loading} />}
        onDownload={csv ? () => downloadCsv(csv, csvExportFilename('retro')) : undefined}
      />

      {(data || isDeepScanActiveStatus(deepScan?.status) || deepScan?.status === 'failed' || deepScan?.status === 'cancelled') && (
        <RetroTruncationBanner
          data={data}
          deepScan={deepScan}
          deepScanned={deepScanned || data?.deep_scan === true}
        />
      )}

      {error && (
        <div className="m-4 rounded-lg border border-[oklch(62%_0.18_28/0.4)] p-4 text-[12px] text-[oklch(72%_0.17_28)]">
          Failed to load retro hunt: {error.message}
        </div>
      )}

      {!data && loading && (
        <div className="flex items-center justify-center py-12 text-[12px] font-mono text-fg-3">
          <LoadingIcon variant="sweep" className="w-4 h-4 mr-2" /> Running retro hunt…
        </div>
      )}

      {data && submode === 'summary' && data.indicator && (
        <RetroSummary
          indicator={data.indicator as RetroIndicator}
          totalHosts={data.total_hosts}
          rowsTruncated={completeness.rowsTruncated}
          onPivot={(id) => openEntity(id, 'asset', data?.indicator?.first_seen, data?.indicator?.last_seen)}
          onOpenIndicator={openIndicatorEvents}
        />
      )}

      {data && submode === 'summary' && !data.indicator && (
        <div className="flex items-center justify-center py-12 px-4 text-center text-[12px] font-mono text-fg-3">
          {completeness.isPartial
            ? 'No hits found in partial scan — coverage was incomplete, so this indicator cannot be confirmed clean.'
            : 'No retention hits for this indicator.'}
        </div>
      )}

      {data && submode === 'list' && (
        <RetroCampaign
          rows={(data.rows ?? []) as RetroListRow[]}
          totalIndicators={data.total_indicators ?? data.rows?.length ?? 0}
          noHits={data.no_hits ?? []}
          noHitsTotal={data.no_hits_total}
          partial={completeness.isPartial}
          rowsTruncated={completeness.rowsTruncated}
          indicatorsTruncated={completeness.indicatorsTruncated}
          totalHosts={data.total_hosts}
          hasMore={hasMore}
          loadingMore={loadingMore}
          onLoadMore={loadMore}
          onOpenIndicator={openIndicator}
        />
      )}

      {data && submode === 'pivot' && (
        <RetroPivot
          axis={axis}
          rows={(data.rows ?? []) as RetroPivotRow[]}
          partial={completeness.isPartial}
          rowsTruncated={completeness.rowsTruncated}
          hasMore={hasMore}
          loadingMore={loadingMore}
          onLoadMore={loadMore}
          onOpenEntity={(row) => openEntity(row.name, axis === 'user' ? 'user' : 'asset', row.first_seen, row.last_seen)}
        />
      )}
    </div>
  );
}
