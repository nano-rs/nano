// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { api } from '@/lib/api';
import type { CacheMeta } from '@/lib/api';
import { useIsLiveRun } from '@/components/search/live-run-context';
import type {
  AssetDossierIdentity,
  AssetDossierResponse,
  AssetEventsResponse,
  EntityContextResponse,
  IdentityCandidateDto,
  IdentityConfidenceLevel,
  IdentitySourceProvenance,
  QueryWarning,
  TimeRange,
} from '@/lib/api/types';
import { CachedNotice } from '@/components/search/CachedNotice';
import { InteractiveViewTruncationBanner } from '@/components/search/InteractiveTruncationBanner';
import type { DeepScanController } from '@/components/search/deep-scan';
import { AssetTopStrip } from './AssetTopStrip';
import { AssetIdentityHeader } from './AssetIdentityHeader';
import { AssetActivityTimeline } from './AssetActivityTimeline';
import { AlertsCard } from './sections/AlertsCard';
import { ProcessesCard } from './sections/ProcessesCard';
import { NetworkCard } from './sections/NetworkCard';
import { AuthCard } from './sections/AuthCard';
import { FilesCard } from './sections/FilesCard';
import { DnsCard } from './sections/DnsCard';
import { AssetPrevalenceCard } from './AssetPrevalenceCard';
import { AssetBaselineCard } from './AssetBaselineCard';
import { AssetStream } from './AssetStream';
import {
  computeBucketWindow,
  formatTimestampHMS,
  hostMatchesAssetFamily,
  isBuiltinServiceAccount,
  isNonRoutableAssetIp,
  isPlaceholderAssetValue,
  userMatchesPrincipal,
  withAssetIdentity,
  type AssetIdentityRecordLike,
} from './helpers';
import { nplExactEquals } from '@/lib/npl-quote';
import { prevalencePivotFilter } from '@/lib/prevalence/pivot';
import type { PrevalenceScatterArtifactType } from '@/components/prevalence/PrevalenceScatterPlot';
import { isOcsfUserIdentityField, profileEntityFilter } from '@/lib/asset-pivot';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import {
  assetConceptDrill,
  isSchemaField,
  semanticFieldsFor,
  type SchemaFieldMap,
  type SemanticField,
} from '@/lib/schema-fields';

// nPL `| where` snippets used by more than one drilldown, built from the
// profile-aware field map (NAN-4903) so each pivot names the active schema's
// columns. Event-KIND drilldowns (auth / logon type / file) are concepts, not
// columns: `assetConceptDrill` (NAN-5271 E).
function assetNpl(m: SchemaFieldMap) {
  const dnsQuery = m.field('dnsQuery');
  const destHost = m.field('destHost');
  const destIp = m.field('destIp');
  return {
    TOP_DOMAINS: `| where ${dnsQuery}!="" | stats count by ${dnsQuery} | sort -count`,
    // NEW_DOMAINS mirrors the backend tile (destination domains seen on fewer
    // than 5 hosts). NAN-6140: through the nPL `prevalence` filter command, not
    // the ClickHouse-only `prevalence_dest_domain` column, so the drilldown
    // runs on every search backend. Don't reuse TOP_DOMAINS — that aggregates
    // the DNS-question field, which is empty on the asset's network rows.
    NEW_DOMAINS: `| where ${destHost}!="" | prevalence domain_prevalence < 5 | stats count by ${destHost} | sort -count`,
    TOP_DESTINATIONS_BY_BYTES:
      `| where ${destIp}!="" | stats count, sum(${m.field('bytesOut')}) as bytes by ${destIp}, ${destHost} | sort -bytes`,
    TOP_DESTINATIONS_BY_COUNT: `| where ${destIp}!="" | stats count by ${destIp}, ${destHost} | sort -count`,
    PROCESS_TREE: `| where ${m.field('processName')}!="" | tree process`,
    // Timeline lane → drilldown command. AUTH/PROC/NET/FILE use `| where`; ALERT
    // is the `alerts` concept (assetConceptDrill).
    LANE_PROC: `| where ${m.field('processName')}!=""`,
    LANE_NET: `| where ${destIp}!=""`,
  };
}

// ---------------------------------------------------------------------------
// Types (mirrors the shape SearchResults passes today)
// ---------------------------------------------------------------------------

export interface AssetIdentityRecord {
  ip?: string | null;
  hostname?: string | null;
  mac?: string | null;
  user?: string | null;
  identity_source?: IdentitySourceProvenance | null;
  identity_confidence?: IdentityConfidenceLevel | null;
  reassignment_suspected?: boolean;
  identity_gap_secs?: number | null;
  identity_candidates?: IdentityCandidateDto[];
}

const CONFIDENCE_SEVERITY: Record<string, number> = {
  ambiguous: 0,
  stale: 1,
  low: 2,
  medium: 3,
  high: 4,
};

function pickWorstIdentityConfidence(
  levels: Array<IdentityConfidenceLevel | null | undefined>,
): IdentityConfidenceLevel | null | undefined {
  let worst: IdentityConfidenceLevel | null | undefined = undefined;
  let worstRank = Number.POSITIVE_INFINITY;
  for (const level of levels) {
    if (!level || level === 'none') continue;
    const rank = Object.prototype.hasOwnProperty.call(CONFIDENCE_SEVERITY, level)
      ? CONFIDENCE_SEVERITY[level]
      : 5;
    if (rank < worstRank) {
      worstRank = rank;
      worst = level;
    }
  }
  return worst;
}

function hasIdentityGuardSignal(id: AssetIdentityRecord): boolean {
  return Boolean(
    id.reassignment_suspected ||
      id.identity_confidence ||
      id.identity_source ||
      id.identity_gap_secs != null ||
      (id.identity_candidates && id.identity_candidates.length > 0),
  );
}

/**
 * Collect strictly entity-kind-scoped, clean identity values to pass to
 * `api.getEntityContext(entityType, identifierValue, idValues)`.
 *
 * Prevents cross-host contamination (e.g. a host view passing shared users like
 * `SYSTEM`/`unknown`, foreign hostnames, unattributed IP tuples, `0.0.0.0`/`127.0.0.1`,
 * `network_observed`, or `reassignment_suspected` IPs into entity risk/alerts lookup,
 * or a user view pulling in `SYSTEM` / unrelated accounts).
 */
export function collectContextIdentityValues(
  entityType: string,
  identifierValue: string,
  identities: AssetIdentityRecord[],
): string[] {
  const target = identifierValue.trim();
  const targetLower = target.toLowerCase();
  const kind = entityType.trim().toLowerCase();
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (val: string) => {
    const trimmed = val.trim();
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(trimmed);
    }
  };

  const seedIpRoutable = target !== '' && !isNonRoutableAssetIp(target);

  for (const id of identities) {
    const reassignmentSuspected = Boolean(id.reassignment_suspected);
    const isNetworkObserved =
      typeof id.identity_source === 'string' &&
      id.identity_source.trim().toLowerCase() === 'network_observed';
    const rawHost = (id.hostname ?? '').trim();
    const validHost = !isPlaceholderAssetValue(rawHost) ? rawHost : '';
    const rawIp = (id.ip ?? '').trim();
    const validIp = !isNonRoutableAssetIp(rawIp) ? rawIp : '';
    const rawUser = (id.user ?? '').trim();
    const validUser = !isPlaceholderAssetValue(rawUser) ? rawUser : '';

    if (kind === 'host') {
      const hostMatches = Boolean(validHost && targetLower && hostMatchesAssetFamily(validHost, targetLower));
      if (hostMatches) {
        add(validHost);
        if (validIp && !reassignmentSuspected && !isNetworkObserved) {
          add(validIp);
        }
      }
    } else if (kind === 'user') {
      if (
        validUser &&
        targetLower &&
        !isBuiltinServiceAccount(validUser) &&
        userMatchesPrincipal(validUser, targetLower)
      ) {
        add(validUser);
      }
    } else if (kind === 'ip') {
      if (!seedIpRoutable) continue;
      const ipMatches = Boolean(validIp && validIp.toLowerCase() === targetLower);
      if (ipMatches) {
        add(validIp);
        if (validHost && !reassignmentSuspected && !isNetworkObserved) {
          add(validHost);
        }
      }
    } else {
      // Unknown entityType fallback: never cross-expand into users for host/IP targets.
      if (targetLower.includes('@')) {
        if (validUser && !isBuiltinServiceAccount(validUser) && userMatchesPrincipal(validUser, targetLower)) {
          add(validUser);
        }
      } else if (validHost && targetLower && hostMatchesAssetFamily(validHost, targetLower)) {
        add(validHost);
      }
    }
  }

  return out;
}

/**
 * Merge multi-identity profile guard signals into the asset header identity (R2-27):
 * - `reassignment_suspected` is OR'd across all identities (`identities.some(...)`) so a later
 *   suspected tuple is never masked by an earlier clean tuple.
 * - `identity_confidence` reports the worst confidence across base + all identities
 *   (`ambiguous` < `stale` < `low` < `medium` < `high`).
 * - Detail fields (`identity_source`, `identity_gap_secs`, `identity_candidates`) prefer the
 *   tuple matching the header's own host/IP (prioritizing suspected tuples when flagged).
 */
export function mergeAssetHeaderIdentity(
  base: AssetDossierIdentity,
  identities: AssetIdentityRecord[],
  identifierValue?: string,
): AssetDossierIdentity {
  const withSignal = identities.filter(hasIdentityGuardSignal);
  if (withSignal.length === 0) return base;

  const reassignmentSuspected =
    Boolean(base.reassignment_suspected) ||
    identities.some((id) => Boolean(id.reassignment_suspected));

  const worstConfidence = pickWorstIdentityConfidence([
    base.identity_confidence,
    ...identities.map((id) => id.identity_confidence),
  ]);

  const norm = (v?: string | null) => (v ?? '').trim().toLowerCase();
  const targetIp = norm(base.ip);
  const targetHost = norm(base.hostname);
  const targetEntity = norm(identifierValue);
  const matchesHeader = (id: AssetIdentityRecord): boolean => {
    const idIp = norm(id.ip);
    const idHost = norm(id.hostname);
    if (idIp && (idIp === targetIp || idIp === targetEntity)) return true;
    if (idHost && (idHost === targetHost || idHost === targetEntity)) return true;
    return false;
  };

  const detailIdent = reassignmentSuspected
    ? withSignal.find((id) => id.reassignment_suspected && matchesHeader(id)) ??
      withSignal.find((id) => id.reassignment_suspected) ??
      withSignal.find(matchesHeader) ??
      withSignal[0]
    : withSignal.find(matchesHeader) ?? withSignal[0];

  const detailCandidates =
    detailIdent.identity_candidates && detailIdent.identity_candidates.length > 0
      ? detailIdent.identity_candidates
      : undefined;
  const baseCandidates =
    base.identity_candidates && base.identity_candidates.length > 0
      ? base.identity_candidates
      : undefined;
  const fallbackSuspectedCandidates = reassignmentSuspected
    ? withSignal.find(
        (id) =>
          id.reassignment_suspected &&
          id.identity_candidates &&
          id.identity_candidates.length > 0,
      )?.identity_candidates
    : undefined;

  const mergedCandidates = reassignmentSuspected
    ? detailCandidates ?? fallbackSuspectedCandidates ?? baseCandidates
    : baseCandidates ?? detailCandidates;

  const mergedSource =
    reassignmentSuspected && detailIdent.reassignment_suspected
      ? detailIdent.identity_source ?? base.identity_source
      : matchesHeader(detailIdent)
        ? detailIdent.identity_source ?? base.identity_source
        : base.identity_source ?? detailIdent.identity_source;

  const mergedGapSecs =
    reassignmentSuspected && detailIdent.reassignment_suspected
      ? detailIdent.identity_gap_secs ?? base.identity_gap_secs
      : matchesHeader(detailIdent)
        ? detailIdent.identity_gap_secs ?? base.identity_gap_secs
        : base.identity_gap_secs ?? detailIdent.identity_gap_secs;

  return {
    ...base,
    identity_source: mergedSource,
    identity_confidence:
      worstConfidence ?? base.identity_confidence ?? detailIdent.identity_confidence,
    reassignment_suspected: reassignmentSuspected,
    identity_gap_secs: mergedGapSecs,
    identity_candidates: mergedCandidates,
  };
}

interface AssetProfile {
  primary_identifier: { field: string; value: string } | null;
  identities: AssetIdentityRecord[];
  first_seen: string | null;
  last_seen: string | null;
  // NAN-1455: set by `| asset` when the requested window had no events and the
  // command re-anchored to the entity's last activity. The frontend then drives
  // the dossier/timeline/stream off this window so they match the events shown.
  reanchored?: boolean;
  effective_time_range?: { start: string; end: string } | null;
}

interface SearchResult {
  id: string;
  timestamp: Date;
  source: string;
  fields: Record<string, unknown>;
}

export interface AssetViewProps {
  results: SearchResult[];
  onDrilldown?: (filters: Record<string, unknown>) => void;
  onAddToQuery?: (field: string, value: string, exclude: boolean) => void;
  prevalenceFilter?: {
    artifacts: string[];
    filterType: 'include' | 'rare';
    timestamp?: number;
  } | null;
  timeRange?: TimeRange;
  onFetchLog?: (id: string, timestamp: Date, sourceType?: string) => Promise<Record<string, unknown> | null>;
  /** Current visible-fields count for the Fields restore pill (22 in the mockup) */
  fieldsCollapsedCount?: number;
  /** Callback to expand the Fields panel */
  onExpandFields?: () => void;
  warnings?: QueryWarning[];
  deepScan?: DeepScanController;
  deepScanned?: boolean;
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

export function AssetView({
  results,
  timeRange,
  fieldsCollapsedCount,
  onExpandFields,
  onDrilldown,
  warnings,
  deepScan,
  deepScanned = false,
}: AssetViewProps) {
  // Pull the asset profile out of the first result (set by `| asset` command)
  const assetProfile = useMemo<AssetProfile | null>(() => {
    if (!results.length) return null;
    const fields = results[0]?.fields;
    if (fields?._display_type === 'asset' && fields?._asset_profile) {
      return fields._asset_profile as AssetProfile;
    }
    return null;
  }, [results]);

  const primary = assetProfile?.primary_identifier;
  const identifierField = primary?.field ?? '';
  const identifierValue = primary?.value ?? '';
  const identities = useMemo(
    () => (assetProfile?.identities ?? []) as unknown as Record<string, unknown>[],
    [assetProfile]
  );

  const schemaMap = useSchemaFieldMap();
  const npl = useMemo(() => assetNpl(schemaMap), [schemaMap]);

  // NAN-6140: a user id / email identifier (`user.uid`, `actor.user.email_addr`)
  // is a user, not a host.
  const kind: 'host' | 'user' =
    isSchemaField(identifierField, 'user') ||
    isSchemaField(identifierField, 'srcUser') ||
    isOcsfUserIdentityField(identifierField)
      ? 'user'
      : 'host';

  // NAN-1455: when `| asset` re-anchored to the entity's last activity (the
  // requested window was empty), drive every window-scoped fetch off that
  // effective range so the dossier/timeline/stream match the events the command
  // surfaced. Otherwise use the requested window verbatim.
  const reanchored = !!assetProfile?.reanchored && !!assetProfile?.effective_time_range;
  const effectiveTimeRange = reanchored ? assetProfile!.effective_time_range! : timeRange;

  // Focus mode — persisted in localStorage, mirrors the mockup
  const [focus, setFocus] = useState<boolean>(() => {
    if (typeof window === 'undefined') return false;
    return window.localStorage.getItem('nano-asset-focus') === '1';
  });
  useEffect(() => {
    if (typeof window !== 'undefined') {
      window.localStorage.setItem('nano-asset-focus', focus ? '1' : '0');
    }
  }, [focus]);

  // Dossier aggregate fetch
  const dossierRequest = useMemo(() => {
    if (!identifierField || !identifierValue || !effectiveTimeRange) return null;
    return {
      identifier_field: identifierField,
      identifier_value: identifierValue,
      identities,
      time_range: effectiveTimeRange,
    };
  }, [identifierField, identifierValue, identities, effectiveTimeRange]);
  // Primary dossier fetch (NAN-1595). Driven directly off the api client (rather
  // than the useAssetDossier hook) so it can capture the server cache status via
  // `onMeta` and support a `bypass` refresh — the hook doesn't thread cacheOpts.
  const [dossier, setDossier] = useState<AssetDossierResponse | null>(null);
  const [dossierLoading, setDossierLoading] = useState(false);
  const [cacheMeta, setCacheMeta] = useState<CacheMeta | null>(null);

  // NAN-1595: sequence guard so a slow older request (incl. a refresh racing a
  // window/entity change) can't overwrite newer data/badge or setState after unmount.
  const reqSeq = useRef(0);
  // NAN-3077: a superseded entity / window (or unmount) aborts its dossier request.
  const requestAbort = useRef<AbortController | null>(null);
  useEffect(() => () => { requestAbort.current?.abort(); ++reqSeq.current; }, []);
  const [dossierError, setDossierError] = useState<string | null>(null);
  const loadDossier = useCallback(
    (bypass: boolean) => {
      // Bump first so even a no-request call invalidates any older in-flight response.
      requestAbort.current?.abort();
      const controller = new AbortController();
      requestAbort.current = controller;
      const signal = controller.signal;
      const seq = ++reqSeq.current;
      if (!dossierRequest) {
        setDossier(null);
        setCacheMeta(null);
        setDossierLoading(false);
        return;
      }
      // Fresh load clears the stale badge; refresh keeps the current data visible
      // until the live result lands.
      if (!bypass) setCacheMeta(null);
      setDossierLoading(true);
      setDossierError(null);
      api
        .getAssetDossier(dossierRequest, {
          onMeta: (m) => { if (seq === reqSeq.current) setCacheMeta(m); },
          bypass,
          signal,
        })
        .then((resp) => {
          if (seq === reqSeq.current) setDossier(resp);
        })
        .catch((error) => {
          // One panel's failure never blanks the page: the stream, artifacts
          // and header keep rendering; the dossier shows a one-line error.
          if (seq === reqSeq.current && !signal.aborted) {
            setDossierError(error instanceof Error ? error.message : String(error));
          }
        })
        .finally(() => {
          if (seq === reqSeq.current) setDossierLoading(false);
        });
    },
    [dossierRequest],
  );

  // NAN-1602: a user-initiated search's first dossier fetch is live (no "cached"
  // badge); later window/entity changes read cache. No-op outside the search page.
  const liveOnceRef = useRef(useIsLiveRun());

  // Pre-computed deep-scan payloads embedded by an opt-in async job (NAN-6510).
  const embeddedDossier = useMemo<AssetDossierResponse | null>(() => {
    const raw = results[0]?.fields?._asset_dossier;
    return raw && typeof raw === 'object' ? (raw as AssetDossierResponse) : null;
  }, [results]);
  const embeddedEvents = useMemo<Record<string, unknown>[] | null>(() => {
    const raw = results[0]?.fields?._asset_events;
    return Array.isArray(raw) ? (raw as Record<string, unknown>[]) : null;
  }, [results]);
  const embeddedPagination = useMemo<{
    total_count: number;
    offset: number;
    limit: number;
    has_more: boolean;
    facets?: AssetEventsResponse['facets'];
  } | null>(() => {
    const raw = results[0]?.fields?._asset_pagination;
    return raw && typeof raw === 'object'
      ? (raw as {
          total_count: number;
          offset: number;
          limit: number;
          has_more: boolean;
          facets?: AssetEventsResponse['facets'];
        })
      : null;
  }, [results]);

  // Reset + load whenever the request (entity / window / identities) changes,
  // or hydrate directly from an async `deep_scan` embedded dossier (NAN-6510).
  useEffect(() => {
    if (embeddedDossier) {
      requestAbort.current?.abort();
      ++reqSeq.current;
      setDossier(embeddedDossier);
      setDossierError(null);
      setCacheMeta(null);
      setDossierLoading(false);
      return;
    }
    setDossier(null);
    const bypass = liveOnceRef.current;
    liveOnceRef.current = false;
    loadDossier(bypass);
    return () => { requestAbort.current?.abort(); ++reqSeq.current; };
  }, [loadDossier, embeddedDossier]);

  // NAN-1595: force a live re-fetch of the dossier, bypassing the server cache.
  const refresh = useCallback(() => {
    loadDossier(true);
  }, [loadDossier]);

  // Identity-aware drilldown — see `helpers.tsx:withAssetIdentity`. Wrapped in
  // a callback so each card can route clicks through one call.
  const handleAssetDrilldown = useCallback(
    (filters: Record<string, unknown>) => {
      if (!onDrilldown) return;
      // NAN-4903: no profile-shaped query until the schema profile is known.
      if (!schemaMap.ready) return schemaMap.guard(() => {})();
      // NAN-1458: land the pivot in the window the asset view is actually showing
      // (event-centered, or re-anchored to last activity), not the picker's
      // default. Callers that already scope a window — e.g. a timeline bucket —
      // keep theirs.
      const scoped =
        effectiveTimeRange && filters._timeRangeOverride === undefined
          ? { ...filters, _timeRangeOverride: effectiveTimeRange }
          : filters;
      onDrilldown(
        withAssetIdentity(
          scoped,
          identities as AssetIdentityRecordLike[],
          identifierField && identifierValue ? { field: identifierField, value: identifierValue } : null,
          schemaMap.profile,
        ),
      );
    },
    [onDrilldown, identities, identifierField, identifierValue, effectiveTimeRange, schemaMap],
  );

  // Prevalence scatter drill — narrow the asset's events to a clicked artifact.
  // Reuses handleAssetDrilldown so the asset identity + view window ride along;
  // on OCSF, `prevalencePivotFilter` builds exact multi-column clauses across all 8 kinds.
  const handleArtifactDrilldown = useCallback(
    (artifact: string, artifactType: PrevalenceScatterArtifactType) => {
      const rawClause = schemaMap.isOcsf
        ? prevalencePivotFilter(artifactType, artifact)
        : (() => {
            const concepts: SemanticField[] =
              artifactType === 'hash'
                ? ['fileHash', 'processHash']
                : artifactType === 'ip'
                  ? ['destIp']
                  : artifactType === 'src_ip' || artifactType === 'web_src_ip'
                    ? ['srcIp']
                    : artifactType === 'process_name' || artifactType === 'parent_child_process'
                      ? ['processName']
                      : ['destHost', 'dnsQuery', 'domain'];
            const cols = [...new Set(concepts.flatMap((k) => [...schemaMap.candidates(k)]))];
            return `(${cols.map((c) => nplExactEquals(c, artifact)).join(' OR ')})`;
          })();
      handleAssetDrilldown({ _rawClause: rawClause });
    },
    [handleAssetDrilldown, schemaMap],
  );

  // Investigate pivot — the plain entity filter, scoped to the asset view's
  // window (NAN-1458). Kept separate from handleAssetDrilldown so it doesn't
  // OR-expand across related identities.
  // NAN-5312: the header passes the primary identifier by its UDM canonical
  // name (`src_host`); translate it to the active profile's columns.
  const handleInvestigate = useCallback(
    (filters: Record<string, unknown>) => {
      if (!onDrilldown) return;
      if (!schemaMap.ready) return schemaMap.guard(() => {})();
      const native = profileEntityFilter(filters, schemaMap.profile);
      onDrilldown(
        effectiveTimeRange ? { ...native, _timeRangeOverride: effectiveTimeRange } : native,
      );
    },
    [onDrilldown, effectiveTimeRange, schemaMap],
  );

  const navigate = useNavigate();
  const handleAlertClick = useCallback(
    (alertRowId: string) => {
      navigate(`/alerts/${alertRowId}`);
    },
    [navigate],
  );

  // Map a timeline lane (auth/proc/net/file/alert) + bucket index to a
  // lane-scoped, time-narrowed drilldown. Each bucket spans
  // (timeRange / dossier.timeline.buckets) of wall-clock time; we pass the
  // bucket's [start, end] as `_timeRangeOverride` so handleDrilldown in
  // Search.tsx narrows the time picker to that window (NAN-1050).
  const handleTimelineCellClick = useCallback(
    (lane: string, bucketIdx: number) => {
      const bucketCount = dossier?.timeline.buckets;
      const bucketWindow =
        effectiveTimeRange && bucketCount && bucketCount > 0
          ? computeBucketWindow(effectiveTimeRange, bucketCount, bucketIdx)
          : undefined;
      const extras: Record<string, unknown> = bucketWindow
        ? { _timeRangeOverride: bucketWindow }
        : {};
      switch (lane) {
        case 'auth':
          handleAssetDrilldown({ ...extras, ...assetConceptDrill(schemaMap.profile, 'authLane') });
          return;
        case 'proc':
          handleAssetDrilldown({ ...extras, _tableCommand: npl.LANE_PROC });
          return;
        case 'net':
          handleAssetDrilldown({ ...extras, _tableCommand: npl.LANE_NET });
          return;
        case 'file':
          handleAssetDrilldown({ ...extras, ...assetConceptDrill(schemaMap.profile, 'fileLane') });
          return;
        case 'alert':
          handleAssetDrilldown({ ...extras, ...assetConceptDrill(schemaMap.profile, 'alerts') });
          return;
        default:
          handleAssetDrilldown(extras);
      }
    },
    [handleAssetDrilldown, dossier?.timeline.buckets, effectiveTimeRange, npl, schemaMap.profile],
  );

  // Entity context (risk + alerts + cases) fetched in parallel from nanosiem-api
  const [entityContext, setEntityContext] = useState<EntityContextResponse | null>(null);
  useEffect(() => {
    setEntityContext(null);
    if (!identifierField || !identifierValue) return;
    const controller = new AbortController();
    const entityType = mapFieldToEntityType(identifierField);
    const idValues = collectContextIdentityValues(
      entityType,
      identifierValue,
      identities as AssetIdentityRecord[],
    );

    api
      .getEntityContext(entityType, identifierValue, idValues.length ? idValues : undefined, controller.signal)
      .then((context) => { if (!controller.signal.aborted) setEntityContext(context); })
      .catch(() => {
        /* context is supplementary — fail silently */
      });
    return () => controller.abort();
  }, [identifierField, identifierValue, identities]);

  if (!primary) {
    return (
      <div className="flex flex-col min-h-0 min-w-0">
        <InteractiveViewTruncationBanner
          view="asset"
          warnings={warnings}
          deepScan={deepScan}
          deepScanned={deepScanned || embeddedDossier != null}
        />
        <div className="p-8 text-center text-[12px] text-muted-foreground/70 font-mono">
          Asset view requires an | asset command with a resolved identifier.
        </div>
      </div>
    );
  }

  const kindLabel = kind === 'host' ? 'host dossier' : 'user dossier';
  const spanLabel = labelForRange(effectiveTimeRange);
  const lastObservationLabel = dossier?.identity.last_seen_in_range
    ? formatTimestampHMS(dossier.identity.last_seen_in_range)
    : undefined;
  const resolvedSourcesLabel = dossier?.identity.log_sources.length
    ? `identity resolved from ${dossier.identity.log_sources.length} sources`
    : undefined;

  return (
    <div className="flex flex-col min-h-0 min-w-0 overflow-hidden">
      <AssetTopStrip
        entityField={identifierField}
        entityValue={identifierValue}
        kindLabel={kindLabel}
        fieldsCount={fieldsCollapsedCount}
        onExpandFields={onExpandFields}
        focus={focus}
        onToggleFocus={() => setFocus((f) => !f)}
        resolvedSourcesLabel={resolvedSourcesLabel}
        lastObservationLabel={lastObservationLabel}
        cachedNotice={
          <CachedNotice meta={cacheMeta} onRefresh={refresh} refreshing={dossierLoading} />
        }
      />

      <InteractiveViewTruncationBanner
        view="asset"
        warnings={warnings}
        deepScan={deepScan}
        deepScanned={deepScanned || embeddedDossier != null}
      />

      <div className="flex-1 min-w-0 overflow-y-auto overflow-x-hidden">
        <div className="px-4 py-4 space-y-4 min-w-0">
          {reanchored && (
            <div className="flex items-center gap-2 px-3 py-1.5 border border-amber-500/40 bg-amber-500/10 text-[11px] font-mono text-muted-foreground">
              <AlertTriangle className="w-4 h-4 shrink-0 text-amber-500" strokeWidth={1.5} />
              <span>
                <span className="text-amber-500 font-medium">No activity in the selected range</span>
                {'; showing the last 6h'}
                {assetProfile?.effective_time_range
                  ? ` (ending ${formatTimestampHMS(assetProfile.effective_time_range.end)})`
                  : ''}.
              </span>
            </div>
          )}
          {!focus && (
            <>
              <AssetIdentityHeader
                kind={kind}
                entityValue={identifierValue}
                entityField={identifierField}
                onInvestigate={onDrilldown ? handleInvestigate : undefined}
                identity={mergeAssetHeaderIdentity(
                  dossier?.identity ?? {
                    hostname: null,
                    ip: null,
                    mac: null,
                    user: null,
                    vendor_product: null,
                    first_seen_in_range: null,
                    last_seen_in_range: null,
                    log_sources: [],
                    domain: null,
                  },
                  assetProfile?.identities ?? [],
                  identifierValue,
                )}
                risk={entityContext?.risk ?? null}
                tags={[]}
              />

              {dossier && (
                <AssetActivityTimeline
                  timeline={dossier.timeline}
                  spanLabel={spanLabel}
                  onCellClick={onDrilldown ? handleTimelineCellClick : undefined}
                />
              )}

              <div className="grid grid-cols-2 gap-3">
                <AlertsCard
                  alerts={entityContext?.alerts ?? []}
                  total={entityContext?.alert_count}
                  onAlertClick={handleAlertClick}
                  onOpenSequence={onDrilldown ? () => handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'alerts')) : undefined}
                />
                {dossier && (
                  <ProcessesCard
                    processes={dossier.processes}
                    onOpenTree={onDrilldown ? () => handleAssetDrilldown({ _tableCommand: npl.PROCESS_TREE }) : undefined}
                  />
                )}
                {dossier && (
                  <NetworkCard
                    network={dossier.network}
                    onOpenTopDestinations={onDrilldown ? () => handleAssetDrilldown({ _tableCommand: npl.TOP_DESTINATIONS_BY_BYTES }) : undefined}
                    onStatClick={onDrilldown ? (key, ctx) => {
                      switch (key) {
                        case 'UNIQ_DSTS':
                          handleAssetDrilldown({ _tableCommand: npl.TOP_DESTINATIONS_BY_COUNT });
                          return;
                        case 'NEW_DOMAINS':
                          handleAssetDrilldown({ _tableCommand: npl.NEW_DOMAINS });
                          return;
                        case 'RARE_COUNTRY':
                          // Dossier returns enriched_dest_country_code (e.g. "CN"),
                          // not the full name in enriched_dest_country — filter the
                          // column the value came from.
                          if (ctx?.country) {
                            // OCSF keeps the ISO code in dst_endpoint.location.country.
                            const countryField = schemaMap.isOcsf ? schemaMap.field('destCountry') : 'enriched_dest_country_code';
                            handleAssetDrilldown({ [countryField]: ctx.country });
                          }
                          return;
                      }
                    } : undefined}
                  />
                )}
                {dossier && (
                  <AuthCard
                    auth={dossier.auth}
                    onOpenAll={onDrilldown ? () => handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'authAll')) : undefined}
                    onStatClick={onDrilldown ? (key) => {
                      switch (key) {
                        case 'SUCCESS':
                          handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'authSuccess'));
                          return;
                        case 'FAILURE':
                          handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'authFailure'));
                          return;
                        case 'INTERACT':
                          handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'interactiveLogon'));
                          return;
                        case 'NETWORK':
                          handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'networkLogon'));
                          return;
                      }
                    } : undefined}
                  />
                )}
                {dossier && (
                  <FilesCard
                    files={dossier.files}
                    onOpenAll={onDrilldown ? () => handleAssetDrilldown(assetConceptDrill(schemaMap.profile, 'fileEvents')) : undefined}
                  />
                )}
                {dossier && (
                  <DnsCard
                    dns={dossier.dns}
                    onOpenTopDomains={onDrilldown ? () => handleAssetDrilldown({ _tableCommand: npl.TOP_DOMAINS }) : undefined}
                  />
                )}
              </div>
            </>
          )}

          <AssetPrevalenceCard
            identifierField={identifierField}
            identifierValue={identifierValue}
            identities={identities}
            timeRange={effectiveTimeRange}
            focus={focus}
            onArtifactClick={onDrilldown ? handleArtifactDrilldown : undefined}
          />

          <AssetBaselineCard
            identifierValue={identifierValue}
            focus={focus}
          />

          <AssetStream
            identifierField={identifierField}
            identifierValue={identifierValue}
            identities={identities}
            timeRange={effectiveTimeRange}
            initialEvents={embeddedEvents}
            initialPagination={embeddedPagination}
            preferInitial={deepScanned || embeddedDossier != null}
          />

          {dossierLoading && !dossier && !dossierError && (
            <div className="text-[11px] text-muted-foreground/70 font-mono">
              Loading dossier…
            </div>
          )}
          {dossierError && !dossier && (
            <div role="alert" className="flex items-center gap-2 text-[11px] font-mono text-muted-foreground">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-amber-500" strokeWidth={1.5} />
              <span>Dossier unavailable: {dossierError}</span>
              <button type="button" className="underline" onClick={refresh}>retry</button>
            </div>
          )}

          <div className="h-6" />
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Either profile's column (NAN-4903 field map) → entity type.
const IDENTIFIER_ENTITY_TYPE: Partial<Record<SemanticField, string>> = {
  srcIp: 'ip',
  destIp: 'ip',
  deviceIp: 'ip',
  srcHost: 'host',
  destHost: 'host',
  host: 'host',
  user: 'user',
  srcUser: 'user',
  destUser: 'user',
};

function mapFieldToEntityType(field: string): string {
  if (isOcsfUserIdentityField(field)) return 'user';
  for (const concept of semanticFieldsFor(field)) {
    const t = IDENTIFIER_ENTITY_TYPE[concept];
    if (t) return t;
  }
  return field;
}

function labelForRange(tr: TimeRange | undefined): string {
  if (!tr) return 'selected range';
  const start = new Date(tr.start).getTime();
  const end = new Date(tr.end).getTime();
  const hours = Math.max(1, Math.round((end - start) / 3_600_000));
  if (hours <= 1) return 'last hour';
  if (hours < 24) return `last ${hours}h`;
  const days = Math.round(hours / 24);
  if (days === 1) return 'last 24h';
  return `last ${days}d`;
}
