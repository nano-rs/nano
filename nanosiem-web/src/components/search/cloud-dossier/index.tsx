// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { api } from '@/lib/api';
import type { CacheMeta } from '@/lib/api';
import type { CloudDossierResponse, QueryWarning, TimeRange } from '@/lib/api/types';
import { CachedNotice } from '@/components/search/CachedNotice';
import { InteractiveViewTruncationBanner } from '@/components/search/InteractiveTruncationBanner';
import type { DeepScanController } from '@/components/search/deep-scan';
import { useReportPhase2Status } from '@/components/search/footer-reporter';
import { useIsLiveRun } from '@/components/search/live-run-context';
import { CloudDossierTopStrip } from './CloudDossierTopStrip';
import { IdentityHeader } from './IdentityHeader';
import { FacetsBand } from './FacetsBand';
import { AssumeRoleChain } from './AssumeRoleChain';
import { TimelineLanes } from './TimelineLanes';
import { RegionsStrip } from './RegionsStrip';
import { AuthPosture } from './AuthPosture';
import { TopActions } from './TopActions';
import { TopResources } from './TopResources';
import { ErrorRate } from './ErrorRate';
import { Stream } from './Stream';
import {
  addSearchFilter,
  nplSearchFieldRef,
  parseCloudQuery,
  removeStage,
  setCloudArgs,
  unsearchableFieldMessage,
} from '@/lib/npl-pipeline';
import {
  buildCloudAccountClause,
  buildCloudActionClause,
  buildCloudActorClause,
  buildCloudErrorCodeClause,
  buildCloudResourceClause,
  buildCloudServiceClause,
  leaveCloudWithClause,
} from '../cloud-overview/pivots';
import { toast } from 'sonner';
import { nplExactEquals } from '@/lib/npl-quote';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';

interface CloudPrincipalDossierProps {
  principal: string;
  account?: string | null;
  provider?: string | null;
  /** The executed query, used for rewriting the `| cloud` command on pivots */
  query?: string;
  timeRange?: TimeRange;
  fieldsCount?: number;
  onExpandFields?: () => void;
  onAddToQuery?: (field: string, value: string, exclude: boolean) => void;
  /** Replace the full query and re-run (for command-level pivots) */
  onSetQuery?: (query: string) => void;
  /** Pre-computed dossier embedded by an opt-in async deep_scan job (NAN-6510). */
  initialDossier?: CloudDossierResponse | null;
  warnings?: QueryWarning[];
  deepScan?: DeepScanController;
  deepScanned?: boolean;
}

export function CloudPrincipalDossier({
  principal,
  account,
  provider,
  query,
  timeRange,
  fieldsCount,
  onExpandFields,
  onAddToQuery,
  onSetQuery,
  initialDossier,
  warnings,
  deepScan,
  deepScanned = false,
}: CloudPrincipalDossierProps) {
  // NAN-4903: pivot columns come from the profile-aware field map.
  const fieldMap = useSchemaFieldMap();
  // Facet filters live entirely client-side: clicking a chip toggles entries
  // in this state, and the dossier hook re-fetches with the new filter set so
  // every section (identity, facets, timeline, stream, …) narrows in lockstep.
  // Intentionally NOT wired to `onAddToQuery` — the outer query stays at
  // `| cloud principal=X`, while these filters scope the dossier view only.
  type FacetKey = 'services' | 'regions' | 'accounts' | 'resource_types' | 'change_types';
  const parsedQuery = useMemo(() => parseCloudQuery(query), [query]);
  const effectiveAccount = account ?? parsedQuery.account ?? null;
  const initialProvider = provider ?? parsedQuery.provider ?? null;
  const [selectedProvider, setSelectedProvider] = useState<string | null>(initialProvider);
  useEffect(() => {
    setSelectedProvider(initialProvider);
  }, [initialProvider]);
  const [filters, setFilters] = useState<Record<FacetKey, string[]>>({
    services: [],
    regions: [],
    accounts: [],
    resource_types: [],
    change_types: [],
  });

  const request = useMemo(() => {
    if (!timeRange || !principal) return null;
    return {
      principal,
      account: effectiveAccount,
      provider: selectedProvider ?? null,
      query: parsedQuery.baseQuery,
      services: filters.services,
      regions: filters.regions,
      accounts: filters.accounts,
      resource_types: filters.resource_types,
      change_types: filters.change_types,
      time_range: timeRange,
    };
  }, [principal, effectiveAccount, selectedProvider, parsedQuery.baseQuery, timeRange, filters]);

  // Primary dossier fetch (NAN-1595). Owned locally (rather than via the
  // useCloudDossier hook) so we can capture the server cache status via
  // `onMeta` and force a live re-fetch with `bypass` from the header notice.
  const [dossier, setDossier] = useState<CloudDossierResponse | null>(null);
  const [loading, setLoading] = useState(!!request);
  const [error, setError] = useState<Error | null>(null);
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  // NAN-1595: sequence guard so a slow older request can't overwrite newer
  // data / badge / loading state (or setState after unmount).
  const reqSeq = useRef(0);
  // NAN-3077: a superseded principal / scope / window (or unmount) aborts the request.
  const requestAbort = useRef<AbortController | null>(null);
  useEffect(() => () => { requestAbort.current?.abort(); ++reqSeq.current; }, []);
  const fetchDossier = useCallback(
    // NAN-1602: `bypass` controls the cache; `asRefresh` controls the UI — a
    // live initial load bypasses the cache but still shows loading.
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
        setCacheMeta(null); // clear stale badge while a fresh load runs
      }
      setError(null);
      try {
        const result = await api.getCloudDossier(request, {
          onMeta: (m) => { if (seq === reqSeq.current) setCacheMeta(m); },
          bypass,
          signal,
        });
        if (seq === reqSeq.current) setDossier(result);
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

  // NAN-1602: a user-initiated search's first dossier fetch is live (no "cached"
  // badge); later facet/scope changes read cache. No-op outside the search page.
  const liveOnceRef = useRef(useIsLiveRun());

  const hasLocalFacetFilters =
    (selectedProvider ?? null) !== (initialProvider ?? null) ||
    filters.services.length > 0 ||
    filters.regions.length > 0 ||
    filters.accounts.length > 0 ||
    filters.resource_types.length > 0 ||
    filters.change_types.length > 0;

  // Re-run on a fresh (non-refresh) load whenever the request changes
  // (principal / account / provider / window / facet filters), or hydrate
  // directly from an async `deep_scan` embedded dossier when unfiltered (NAN-6510).
  useEffect(() => {
    if (initialDossier && !hasLocalFacetFilters) {
      requestAbort.current?.abort();
      ++reqSeq.current;
      setDossier(initialDossier);
      setError(null);
      setCacheMeta(null);
      setLoading(false);
      setRefreshing(false);
      return;
    }
    const bypass = liveOnceRef.current;
    liveOnceRef.current = false;
    void fetchDossier(bypass, false);
    return () => { requestAbort.current?.abort(); ++reqSeq.current; };
  }, [fetchDossier, initialDossier, hasLocalFacetFilters]);

  const refresh = useCallback(() => {
    void fetchDossier(true);
  }, [fetchDossier]);

  const providerLabel = selectedProvider ?? dossier?.facets.provider[0]?.name ?? initialProvider ?? 'all';
  const eventsTotal = dossier?.error_rate.events_total ?? 0;
  const accountId = dossier?.identity.account ?? effectiveAccount ?? null;

  // NAN-1600: report the real dossier fetch to the search footer (spinner →
  // events_total hits · query time), replacing the marker query's "0ms".
  useReportPhase2Status({
    loading,
    settled: dossier != null || error != null,
    error,
    totalCount: dossier ? eventsTotal : undefined,
  });

  const handleFacetClick = (dim: string, value: string) => {
    if (dim === 'provider') {
      setSelectedProvider((prev) => (prev === value ? null : value));
      return;
    }
    const key = facetDimToFilterKey(dim);
    if (!key) return;
    setFilters((prev) => {
      const current = prev[key];
      const next = current.includes(value)
        ? current.filter((v) => v !== value)
        : [...current, value];
      return { ...prev, [key]: next };
    });
  };

  // Pivot to a different principal's dossier — rewrite the `| cloud` command
  // so the query state flips and the dispatcher re-mounts the dossier for the
  // new principal. Falls back to a filter-append when onSetQuery isn't wired.
  const handlePivotPrincipal = (id: string) => {
    if (!id || id === principal) return;
    if (!fieldMap.ready) return fieldMap.guard(() => {})();
    if (query && onSetQuery) {
      onSetQuery(setCloudArgs(query, { principal: id }) ?? query);
    } else {
      onAddToQuery?.(fieldMap.field('user'), id, false);
    }
  };

  const handleLeaveCloudWithClause = (
    clause: string | null,
    fallbackField: string,
    fallbackValue: string
  ) => {
    if (!clause) return;
    // NAN-4903: pivot columns come from the profile; none until it is known.
    if (!fieldMap.ready) return fieldMap.guard(() => {})();
    if (onSetQuery) {
      onSetQuery(leaveCloudWithClause(query, clause));
    } else {
      onAddToQuery?.(fallbackField, fallbackValue, false);
    }
  };

  // Generic filter pivot — used by non-facet sections (regions, IPs, actions,
  // resources, error codes, stream fields). These are "leave the dossier and
  // explore this dimension broadly" clicks, so we DROP the `| cloud ...`
  // command from the query and append the new filter to the base search.
  // Facet chips stay in the dossier (they're dossier-local filters);
  // principal pivots use `handlePivotPrincipal` instead to stay in dossier
  // mode on a different entity.
  const handleAddFilter = (field: string, value: string) => {
    if (!field || !value) return;
    // NAN-4903: pivot columns come from the profile; none until it is known.
    if (!fieldMap.ready) return fieldMap.guard(() => {})();

    // Upgrade multi-field OCSF cloud concepts (service, action, resource,
    // account, actor, error/status) so Stream & detail clicks match both 6003 and 3002 rows.
    // Once a semantic field is matched, always return (even if its builder returns null for
    // synthetic placeholders like `"default"` / `"unknown"`) so we never fall through to emit
    // a broken raw filter like `cloud.account.uid="default"`.
    if (fieldMap.isOcsf && onSetQuery) {
      let matchedSemantic = false;
      let semanticClause: string | null = null;
      if (field === 'api.service.name') {
        matchedSemantic = true;
        semanticClause = buildCloudServiceClause(value, true);
      } else if (field === 'api.operation') {
        matchedSemantic = true;
        semanticClause = buildCloudActionClause(value, true);
      } else if (field === 'resources.name' || field === 'resources.uid') {
        matchedSemantic = true;
        semanticClause = buildCloudResourceClause(value, true);
      } else if (field === 'cloud.account.uid' || field === 'cloud.account.name') {
        matchedSemantic = true;
        semanticClause = buildCloudAccountClause(value, true);
      } else if (field === 'user.name' || field === 'actor.user.name') {
        matchedSemantic = true;
        semanticClause = buildCloudActorClause(value, true);
      } else if (field === 'status') {
        matchedSemantic = true;
        semanticClause = buildCloudErrorCodeClause(value, true);
      }
      if (matchedSemantic) {
        if (semanticClause) {
          onSetQuery(leaveCloudWithClause(query, semanticClause));
        }
        return;
      }
    }

    if (onSetQuery) {
      const fieldRef = nplSearchFieldRef(field);
      if (!fieldRef) {
        toast.warning(unsearchableFieldMessage(field));
        return;
      }
      const filter = nplExactEquals(fieldRef, value);
      onSetQuery(addSearchFilter(removeStage(query ?? '', 'cloud'), filter));
    } else {
      onAddToQuery?.(field, value, false);
    }
  };

  const clearFilter = (key: FacetKey | 'provider', value: string) => {
    if (key === 'provider') {
      setSelectedProvider(null);
      return;
    }
    setFilters((prev) => ({ ...prev, [key]: prev[key].filter((v) => v !== value) }));
  };

  const clearAllFilters = () => {
    setSelectedProvider(null);
    setFilters({
      services: [],
      regions: [],
      accounts: [],
      resource_types: [],
      change_types: [],
    });
  };

  const activeFilters: Array<{ key: FacetKey | 'provider'; value: string; label: string }> = [];
  if (selectedProvider) {
    activeFilters.push({ key: 'provider', value: selectedProvider, label: 'provider' });
  }
  for (const [key, values] of Object.entries(filters) as [FacetKey, string[]][]) {
    for (const value of values) {
      activeFilters.push({ key, value, label: filterKeyToLabel(key) });
    }
  }

  return (
    <div className="flex flex-col min-h-0 min-w-0 overflow-hidden">
      <CloudDossierTopStrip
        provider={providerLabel}
        principal={principal}
        account={accountId}
        windowLabel={dossier?.window_label ?? null}
        fieldsCount={fieldsCount}
        onExpandFields={onExpandFields}
        lastEventLabel={dossier?.identity.last_seen?.slice(11, 19) ?? null}
      />

      <InteractiveViewTruncationBanner
        view="cloud"
        warnings={warnings}
        deepScan={deepScan}
        deepScanned={deepScanned}
      />

      <div className="flex-1 min-w-0 overflow-y-auto overflow-x-hidden">
        <div className="px-4 py-4 space-y-3 min-w-0">
          {error && (
            <div className="bg-card border border-[oklch(62%_0.18_28/0.4)] rounded-lg p-4 text-[12px] text-[oklch(72%_0.17_28)]">
              Failed to load cloud dossier: {error.message}
            </div>
          )}

          {!dossier && loading && (
            <div className="bg-card border border-border rounded-lg p-6 text-center text-[12px] font-mono text-muted-foreground/70">
              Loading cloud dossier for {principal}…
            </div>
          )}

          {dossier && (
            <>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 flex-1">
                  <IdentityHeader
                    identity={dossier.identity}
                    risk={dossier.risk}
                    eventsTotal={eventsTotal}
                    onPivotAccount={(id) =>
                      handleLeaveCloudWithClause(
                        buildCloudAccountClause(id, fieldMap.isOcsf),
                        fieldMap.field('cloudAccountId'),
                        id
                      )
                    }
                    onPivotIp={(ip) => handleAddFilter(fieldMap.field('srcIp'), ip)}
                    onPivotAssumedRole={handlePivotPrincipal}
                  />
                </div>
                <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={refreshing} />
              </div>

              {activeFilters.length > 0 && (
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-[9.5px] font-mono uppercase tracking-[0.1em] text-muted-foreground/70">
                    filters
                  </span>
                  {activeFilters.map((f) => (
                    <button
                      key={`${f.key}:${f.value}`}
                      onClick={() => clearFilter(f.key, f.value)}
                      className="inline-flex items-center gap-1.5 h-6 px-2 rounded-md border border-primary/40 bg-primary/10 text-primary text-[10.5px] font-mono hover:bg-primary/15 transition-colors"
                    >
                      <span className="text-muted-foreground/70">{f.label}:</span>
                      <span className="text-foreground">{f.value}</span>
                      <X className="w-3 h-3" strokeWidth={1.5} />
                    </button>
                  ))}
                  <button
                    onClick={clearAllFilters}
                    className="text-[10px] font-mono text-muted-foreground/80 hover:text-foreground underline"
                  >
                    clear all
                  </button>
                </div>
              )}

              <FacetsBand
                facets={dossier.facets}
                eventsTotal={eventsTotal}
                onFacetClick={handleFacetClick}
                activeFilters={{ ...filters, provider: selectedProvider }}
              />

              <div className="grid grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] gap-3">
                <TimelineLanes timeline={dossier.timeline} timeRange={timeRange} />
                <AssumeRoleChain
                  chain={dossier.assume_chain}
                  onPivotPrincipal={handlePivotPrincipal}
                  onPivotAction={(action) =>
                    handleLeaveCloudWithClause(
                      buildCloudActionClause(action, fieldMap.isOcsf),
                      fieldMap.isOcsf ? 'api.operation' : 'event_type',
                      action
                    )
                  }
                  onPivotTarget={(target) =>
                    handleLeaveCloudWithClause(
                      buildCloudResourceClause(target, fieldMap.isOcsf),
                      fieldMap.isOcsf ? 'resources.name' : 'resource_name',
                      target
                    )
                  }
                />
              </div>

              <div className="grid grid-cols-[minmax(0,1.15fr)_minmax(0,1fr)] gap-3">
                <RegionsStrip
                  regions={dossier.regions}
                  identity={dossier.identity}
                  onPivotRegion={(id) => handleAddFilter(fieldMap.field('cloudRegion'), id)}
                  onPivotIp={(ip) => handleAddFilter(fieldMap.field('srcIp'), ip)}
                />
                <ErrorRate
                  data={dossier.error_rate}
                  onPivotErrorCode={(code) =>
                    handleLeaveCloudWithClause(
                      buildCloudErrorCodeClause(code, fieldMap.isOcsf),
                      fieldMap.field('status'),
                      code
                    )
                  }
                />
              </div>

              <div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3">
                <AuthPosture
                  posture={dossier.auth_posture}
                  onPivotPrincipal={handlePivotPrincipal}
                />
                <TopActions
                  actions={dossier.top_actions}
                  onPivotAction={(name) =>
                    handleLeaveCloudWithClause(
                      buildCloudActionClause(name, fieldMap.isOcsf),
                      fieldMap.isOcsf ? 'api.operation' : 'event_type',
                      name
                    )
                  }
                />
              </div>

              <TopResources
                resources={dossier.top_resources}
                onPivotResource={(arn) =>
                  handleLeaveCloudWithClause(
                    buildCloudResourceClause(arn, fieldMap.isOcsf),
                    arn.startsWith('arn:')
                      ? fieldMap.isOcsf ? 'resources.uid' : 'resource_id'
                      : fieldMap.isOcsf ? 'resources.name' : 'resource_name',
                    arn
                  )
                }
              />

              <Stream
                events={dossier.stream}
                onPivotField={(field, value) => handleAddFilter(field, value)}
              />
            </>
          )}

          <div className="h-6" />
        </div>
      </div>
    </div>
  );
}

function facetDimToFilterKey(
  dim: string
): 'services' | 'regions' | 'accounts' | 'resource_types' | 'change_types' | null {
  switch (dim) {
    case 'service':
      return 'services';
    case 'region':
      return 'regions';
    case 'account':
      return 'accounts';
    case 'resource_type':
      return 'resource_types';
    case 'change_type':
      return 'change_types';
    default:
      return null;
  }
}

function filterKeyToLabel(key: string): string {
  switch (key) {
    case 'services':
      return 'service';
    case 'regions':
      return 'region';
    case 'accounts':
      return 'account';
    case 'resource_types':
      return 'resource';
    case 'change_types':
      return 'change';
    default:
      return key;
  }
}
