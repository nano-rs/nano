// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { retryOnAdmissionDenied } from '@/lib/admission-retry';
import { allSections, loadOverviewSections, mergeOverviewSection, type OverviewSection, type SectionStatus } from './progressive';
import type { CacheMeta } from '@/lib/api';
import type {
  CloudOverviewAccount,
  CloudOverviewAnomaly,
  CloudOverviewPrincipal,
  CloudOverviewResponse,
  QueryWarning,
  TimeRange,
} from '@/lib/api/types';
import { CachedNotice } from '@/components/search/CachedNotice';
import { InteractiveViewTruncationBanner } from '@/components/search/InteractiveTruncationBanner';
import type { DeepScanController } from '@/components/search/deep-scan';
import { useReportPhase2Status } from '@/components/search/footer-reporter';
import { useIsLiveRun } from '@/components/search/live-run-context';
import { CloudOverviewTopStrip } from './CloudOverviewTopStrip';
import { CloudOverviewHeader } from './CloudOverviewHeader';
import { AccountsGrid } from './AccountsGrid';
import { RiskyPrincipals } from './RiskyPrincipals';
import { CrossAccountTimeline } from './CrossAccountTimeline';
import { AnomalyFeed } from './AnomalyFeed';
import { ServiceHealth } from './ServiceHealth';
import { TopChanges } from './TopChanges';
import {
  buildCloudAccountClause,
  buildCloudActorClause,
  buildCloudAnomalyPivotQuery,
  buildCloudResourceClause,
  buildCloudServiceClause,
  isSyntheticCloudAccount,
  isSyntheticCloudPrincipal,
  isSyntheticCloudService,
  leaveCloudWithClause,
} from './pivots';
import { parseCloudQuery, setCloudArgs } from '@/lib/npl-pipeline';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';

interface CloudOverviewViewProps {
  /** Optional account scope from the `| cloud account=...` marker row */
  account?: string | null;
  /** Optional provider scope from the `| cloud provider=...` marker row */
  provider?: string | null;
  /** The time window the initial `| cloud` query was evaluated over */
  timeRange?: TimeRange;
  /** The executed query string to echo in the header (e.g. "| cloud") */
  query?: string;
  /** Current visible-fields count (for the Fields restore pill, when collapsed) */
  fieldsCount?: number;
  /** Callback to expand the collapsed Fields panel */
  onExpandFields?: () => void;
  /** Callback to add a field=value pivot to the running query */
  onAddToQuery?: (field: string, value: string, exclude: boolean) => void;
  /**
   * Replace the full query and re-run. Used for command-level rewrites
   * (e.g. appending `principal="..."` to the `| cloud` command to pivot
   * from the overview into the principal dossier). When omitted, principal
   * picks fall back to `onAddToQuery('user', ...)`.
   */
  onSetQuery?: (query: string) => void;
  /** Pre-computed overview embedded by an opt-in async deep_scan job (NAN-6510). */
  initialOverview?: CloudOverviewResponse | null;
  warnings?: QueryWarning[];
  deepScan?: DeepScanController;
  deepScanned?: boolean;
}

export function CloudOverviewView({
  account,
  provider,
  timeRange,
  query,
  fieldsCount,
  onExpandFields,
  onAddToQuery,
  onSetQuery,
  initialOverview,
  warnings,
  deepScan,
  deepScanned = false,
}: CloudOverviewViewProps) {
  // Profile-aware pivot columns: OCSF API Activity keeps the caller in
  // actor.user.name, the account in cloud.account.uid, the service in
  // api.service.name and targets in resources.name (NAN-5271).
  const fieldMap = useSchemaFieldMap();
  const actorField = fieldMap.field('srcUser');
  const parsedQuery = useMemo(() => parseCloudQuery(query), [query]);
  const activeProvider = provider ?? parsedQuery.provider ?? null;
  const activeAccount = account ?? parsedQuery.account ?? null;
  const request = useMemo(() => {
    if (!timeRange) return null;
    return {
      provider: activeProvider,
      account: activeAccount,
      query: parsedQuery.baseQuery,
      time_range: timeRange,
    };
  }, [activeProvider, activeAccount, parsedQuery.baseQuery, timeRange]);

  // Primary overview fetch (NAN-1595). Owned locally (rather than via the
  // useCloudOverview hook) so we can capture the server cache status via
  // `onMeta` and force a live re-fetch with `bypass` from the header notice.
  const [overview, setOverview] = useState<CloudOverviewResponse | null>(null);
  // NAN-3077: each card loads independently after the cheap `page` answer.
  const [sections, setSections] = useState<Record<OverviewSection, SectionStatus>>(() => allSections('loading'));
  const [loading, setLoading] = useState(!!request);
  const [error, setError] = useState<Error | null>(null);
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  // NAN-1595: sequence guard so a slow older request can't overwrite newer
  // data / badge / loading state (or setState after unmount).
  const reqSeq = useRef(0);
  // NAN-3077: a superseded window (or unmount) aborts every in-flight card.
  const requestAbort = useRef<AbortController | null>(null);
  useEffect(() => () => { requestAbort.current?.abort(); ++reqSeq.current; }, []);
  const fetchOverview = useCallback(
    // NAN-1602: `bypass` controls the cache; `asRefresh` controls the UI. They
    // usually match (the refresh button), but a live INITIAL load bypasses the
    // cache while still showing the loading state (asRefresh=false).
    async (bypass: boolean, asRefresh: boolean = bypass) => {
      // Bump first so even a no-request call invalidates any older in-flight response.
      requestAbort.current?.abort();
      const controller = new AbortController();
      requestAbort.current = controller;
      const signal = controller.signal;
      const seq = ++reqSeq.current;
      if (!request) {
        setLoading(false);
        setRefreshing(false);
        setCacheMeta(null);
        return;
      }
      if (asRefresh) setRefreshing(true);
      else {
        setLoading(true);
        setOverview(null);
        setCacheMeta(null); // clear stale badge while a fresh load runs
      }
      setError(null);
      setSections(allSections('loading'));
      try {
        const outcome = await loadOverviewSections(
          (fetch) => retryOnAdmissionDenied(() => api.getCloudOverview({ ...request, fetch }, {
            // The page answer defines the header's cache badge.
            onMeta: fetch === 'page' ? (m) => { if (seq === reqSeq.current) setCacheMeta(m); } : undefined,
            bypass,
            signal,
          }), signal),
          signal,
          (part) => { if (seq === reqSeq.current) setOverview((previous) => mergeOverviewSection(previous, part)); },
          (section, status) => { if (seq === reqSeq.current) setSections((previous) => ({ ...previous, [section]: status })); },
        );
        if (seq === reqSeq.current && !signal.aborted && outcome.full) setSections(allSections('ready'));
      } catch (err) {
        if (seq === reqSeq.current) setError(err instanceof Error ? err : new Error(String(err)));
      } finally {
        if (seq === reqSeq.current) {
          if (asRefresh) setRefreshing(false);
          else setLoading(false);
        }
      }
    },
    [request]
  );

  // NAN-1602: a user-initiated search's first overview fetch is live (no
  // "cached" badge); later pivots read cache. No-op outside the search page.
  const liveOnceRef = useRef(useIsLiveRun());

  // Re-run on a fresh (non-refresh) load whenever the request changes, or
  // hydrate directly when an async `deep_scan` job embedded `_cloud_overview` (NAN-6510).
  useEffect(() => {
    if (initialOverview) {
      requestAbort.current?.abort();
      ++reqSeq.current;
      setOverview(initialOverview);
      setSections(allSections('ready'));
      setError(null);
      setCacheMeta(null);
      setLoading(false);
      setRefreshing(false);
      return;
    }
    const bypass = liveOnceRef.current;
    liveOnceRef.current = false;
    void fetchOverview(bypass, false);
    return () => { requestAbort.current?.abort(); ++reqSeq.current; };
  }, [fetchOverview, initialOverview]);

  const refresh = useCallback(() => {
    void fetchOverview(true);
  }, [fetchOverview]);

  // NAN-1600: report the real overview fetch to the search footer (spinner →
  // events_total hits · query time), replacing the marker query's "0ms".
  useReportPhase2Status({
    loading,
    settled: overview != null || error != null,
    error,
    totalCount: sections.identities === 'ready' ? overview?.header.events_total : undefined,
  });

  const handlePickAccountById = (accountId: string) => {
    const trimmed = accountId.trim();
    if (!trimmed) return;
    // Account scope goes through the `| cloud` command's `account=` arg so the
    // resulting overview is scoped server-side (same page, narrower data).
    const rewritten = setCloudArgs(query, { account: trimmed });
    if (rewritten && onSetQuery) onSetQuery(rewritten);
    else if (!isSyntheticCloudAccount(trimmed)) {
      onAddToQuery?.(fieldMap.field('cloudAccountId'), trimmed, false);
    }
  };
  const handlePickAccount = (acct: CloudOverviewAccount) => {
    handlePickAccountById(acct.id);
  };
  const handleClearAccount = () => {
    const rewritten = setCloudArgs(query, { account: null });
    if (rewritten && onSetQuery) onSetQuery(rewritten);
  };
  const handlePickPrincipal = (principal: CloudOverviewPrincipal) => {
    // Principal click pivots to the dossier — append `principal="..."` to the
    // `| cloud` command so the backend emits `_cloud_principal` and the
    // frontend dispatcher renders CloudPrincipalDossier.
    const rewritten = setCloudArgs(query, { principal: principal.id });
    if (rewritten && onSetQuery) onSetQuery(rewritten);
    else onAddToQuery?.(actorField, principal.id, false);
  };
  const handleOpenAnomaly = (anomaly: CloudOverviewAnomaly) => {
    const nextQuery = buildCloudAnomalyPivotQuery(anomaly, query, fieldMap.isOcsf);
    if (nextQuery && onSetQuery) {
      onSetQuery(nextQuery);
      return;
    }
    if (anomaly.principal && !isSyntheticCloudPrincipal(anomaly.principal)) {
      onAddToQuery?.(actorField, anomaly.principal, false);
    } else if (anomaly.service && !isSyntheticCloudService(anomaly.service)) {
      onAddToQuery?.(fieldMap.field('cloudService'), anomaly.service, false);
    } else if (anomaly.account && !isSyntheticCloudAccount(anomaly.account)) {
      onAddToQuery?.(fieldMap.field('cloudAccountId'), anomaly.account, false);
    } else if (anomaly.id) {
      onAddToQuery?.('id', anomaly.id, false);
    }
  };

  // Non-principal pivots (service, actor, target, raw account) — "leave the cloud
  // view and explore this dimension broadly". Drop `| cloud ...` and append the
  // multi-field OCSF clause so the analyst sees all matching raw events.
  const handleLeaveCloudWithClause = (
    clause: string | null,
    fallbackField: string,
    fallbackValue: string
  ) => {
    if (!clause) return;
    if (onSetQuery) {
      onSetQuery(leaveCloudWithClause(query, clause));
      return;
    }
    onAddToQuery?.(fallbackField, fallbackValue, false);
  };

  const headerQuery = query && query.trim().length > 0 ? query.trim() : '| cloud';
  const providerLabel = activeProvider ?? overview?.header.providers[0]?.id ?? 'all';
  const windowLabel = overview?.header.window_label ?? null;

  return (
    <div className="flex flex-col min-h-0 min-w-0 overflow-hidden">
      <CloudOverviewTopStrip
        provider={providerLabel}
        account={activeAccount}
        onClearAccount={activeAccount && onSetQuery ? handleClearAccount : undefined}
        windowLabel={windowLabel}
        fieldsCount={fieldsCount}
        onExpandFields={onExpandFields}
      />

      <InteractiveViewTruncationBanner
        view="cloud"
        warnings={warnings}
        deepScan={deepScan}
        deepScanned={deepScanned}
      />

      <div className="flex-1 min-w-0 overflow-y-auto overflow-x-hidden">
        <div className="px-4 py-4 space-y-4 min-w-0">
          {error && (
            <div className="bg-card border border-[oklch(62%_0.18_28/0.4)] rounded-lg p-4 text-[12px] text-[oklch(72%_0.17_28)]">
              Failed to load cloud overview: {error.message}
            </div>
          )}

          {!overview && loading && (
            <div className="bg-card border border-border rounded-lg p-6 text-center text-[12px] font-mono text-muted-foreground/70">
              Loading cloud overview…
            </div>
          )}

          {overview && (
            <>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  {sections.identities === 'ready' ? (
                    <CloudOverviewHeader data={overview.header} query={headerQuery} deniedStatus={sections.denied} />
                  ) : (
                    <SectionPending name="Identity and risk" status={sections.identities} />
                  )}
                </div>
                <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
              </div>

              {sections.identities === 'ready' && (
                <>
                  <div className="grid grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)] gap-3">
                    <AccountsGrid accounts={overview.accounts} onPickAccount={handlePickAccount} />
                    <RiskyPrincipals
                      principals={overview.risky_principals}
                      onPick={handlePickPrincipal}
                    />
                  </div>

                  <CrossAccountTimeline
                    timeline={overview.timeline}
                    onPickAccount={handlePickAccountById}
                  />
                </>
              )}

              <div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)] gap-3">
                {sections.changes === 'ready' ? (
                  <AnomalyFeed
                    anomalies={overview.anomalies}
                    windowLabel={overview.header.window_label}
                    onOpen={handleOpenAnomaly}
                  />
                ) : (
                  <SectionPending name="Recent changes" status={sections.changes} />
                )}
                {sections.services === 'ready' ? (
                  <ServiceHealth
                    services={overview.service_health}
                    onPivotService={(id) =>
                      handleLeaveCloudWithClause(
                        buildCloudServiceClause(id, fieldMap.isOcsf),
                        fieldMap.field('cloudService'),
                        id
                      )
                    }
                  />
                ) : (
                  <SectionPending name="Service health" status={sections.services} />
                )}
              </div>

              {sections.changes === 'ready' && (
                <TopChanges
                  changes={overview.changes}
                  onPivotActor={(actor) =>
                    handleLeaveCloudWithClause(
                      buildCloudActorClause(actor, fieldMap.isOcsf),
                      actorField,
                      actor
                    )
                  }
                  onPivotTarget={(target) =>
                    handleLeaveCloudWithClause(
                      buildCloudResourceClause(target, fieldMap.isOcsf),
                      fieldMap.isOcsf ? 'resources.name' : 'resource_name',
                      target
                    )
                  }
                  onPivotAccount={(acct) =>
                    handleLeaveCloudWithClause(
                      buildCloudAccountClause(acct, fieldMap.isOcsf),
                      fieldMap.field('cloudAccountId'),
                      acct
                    )
                  }
                />
              )}
            </>
          )}

          <div className="h-6" />
        </div>
      </div>
    </div>
  );
}

/** Per-card placeholder while a card loads, or the reason it is unavailable. */
function SectionPending({ name, status }: { name: string; status: SectionStatus }) {
  return (
    <div role="status" className="bg-card border border-border rounded-lg p-3 font-mono text-[10.5px] text-muted-foreground">
      {name}: {status === 'loading' ? 'loading for the requested window…' : `unavailable for the requested window: ${status}`}
    </div>
  );
}
