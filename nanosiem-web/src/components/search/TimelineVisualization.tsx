// SPDX-License-Identifier: AGPL-3.0-or-later

import { memo, useState, useEffect, useMemo, useCallback, useRef } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Card, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { cn } from '@/lib/utils';
import {
  ChartColumn,
  TrendingUp,
  Activity,
  LineChart as LineChartIcon,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  AlertTriangle,
  RefreshCw,
  Fingerprint,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ReferenceArea,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Button } from '@/components/ui/button';
import {
  PrevalenceScatterPlot,
  type PrevalenceScatterArtifactType,
  type PrevalenceScatterData,
} from '@/components/prevalence/PrevalenceScatterPlot';
import { allScatterPoints } from '@/components/prevalence/scatter-helpers';
import { usePrevalenceScatterData } from '@/hooks/use-api';
import { useInternalDomains } from '@/hooks/use-internal-domains';
import { shouldWarnRowShortfall } from '@/lib/timeline-row-shortfall';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { isInternalName } from '@/lib/internal-domains';
import { api } from '@/lib/api';
import type { ArtifactOccurrence as ApiArtifactOccurrence, SearchDataset } from '@/lib/api/types';
import { resultRowSource } from '@/lib/result-row-source';
import { CHART_AXIS_LINE, CHART_AXIS_TEXT } from '@/lib/chart-colors';

// Chart props that never change, hoisted so they keep one identity. recharts
// memoizes XAxis/YAxis on shallow prop equality and re-registers an axis whose
// props changed (a store write that recomputes the whole chart); a fresh
// `tick={{...}}` object made every render (every drag mousemove re-renders
// this component) defeated that memo (NAN-5869).
const AXIS_TICK = { fill: CHART_AXIS_TEXT };
const BAR_TOOLTIP_CURSOR = { fill: 'color-mix(in srgb, var(--foreground) 6%, transparent)' };
const BAR_MIN_POINT_SIZE = (value: number | undefined | null): number =>
  typeof value === 'number' && value > 0 ? 2 : 0;
const LINE_ACTIVE_DOT = { fill: 'var(--primary)', strokeWidth: 0, r: 5 };
const CHART_STYLE_STATIC = { cursor: 'default' } as const;
const CHART_STYLE_DRAG = { cursor: 'crosshair' } as const;
import {
  artifactCandidates,
  extendedArtifactCandidates,
  extractRegisteredDomain,
} from '@/lib/prevalence/artifactFields';
import { buildTimelinePlotData, timelinePlotDomain, timelineSeriesData, resolveBucketStart, type TimelinePlotPoint } from './timeline-fill';
import { formatTimelineAxisLabel, formatTimelineTooltipTime, timelineAxisTicks } from './timeline-axis';
import { allocateRarityArtifactBudget } from './rarity-budget';
import {
  applyInWindowObservation,
  baselineFromScatterPoint,
  buildObservationQueries,
  mergeObservations,
  OBSERVATION_BATCH_SIZE,
  observationPathsFor,
  type BaselinePrevalence,
  type InWindowObservation,
} from '@/lib/prevalence/inWindowObservation';
import { Term } from '@/components/ui/term';

interface TimelineDataPoint {
  time: string;
  timestamp: number;
  events: number;
}

// Calculate bucket interval from timeline data
function calculateBucketInterval(data: TimelineDataPoint[]): number {
  if (data.length < 2) return 60 * 1000; // default 1 minute
  // Find the most common interval between consecutive points
  const intervals: number[] = [];
  for (let i = 1; i < data.length; i++) {
    intervals.push(data[i].timestamp - data[i - 1].timestamp);
  }
  // Return the median interval (more robust than average)
  intervals.sort((a, b) => a - b);
  return intervals[Math.floor(intervals.length / 2)] || 60 * 1000;
}

// Short human bucket label for the header subtitle (e.g. "1h", "5m", "30s")
function formatBucketLabel(data: TimelineDataPoint[]): string {
  const ms = calculateBucketInterval(data);
  if (ms >= 86_400_000) return `${Math.round(ms / 86_400_000)}d`;
  if (ms >= 3_600_000) return `${Math.round(ms / 3_600_000)}h`;
  if (ms >= 60_000) return `${Math.round(ms / 60_000)}m`;
  return `${Math.max(1, Math.round(ms / 1000))}s`;
}

// Format Y-axis numbers with abbreviations (K, M) for large values
function formatYAxisTick(value: number): string {
  if (value >= 1_000_000) {
    return `${(value / 1_000_000).toFixed(value % 1_000_000 === 0 ? 0 : 1)}M`;
  }
  if (value >= 1_000) {
    return `${(value / 1_000).toFixed(value % 1_000 === 0 ? 0 : 1)}K`;
  }
  return value.toString();
}

// Custom tooltip for the histogram
interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload: TimelineDataPoint & { partialLabel?: string | null } }>;
  bucketInterval: number;
  formatTime: (timestamp: number) => string;
}

function HistogramTooltip({ active, payload, bucketInterval, formatTime }: CustomTooltipProps) {
  if (!active || !payload || !payload.length) return null;

  const data = payload[0].payload;
  const startTime = data.timestamp;
  const endTime = startTime + bucketInterval;

  return (
    <div className="bg-popover border border-border rounded-md px-2.5 py-1.5 shadow-[0_8px_24px_rgba(0,0,0,0.25)] font-mono min-w-[140px]">
      <div className="text-[10px] text-muted-foreground tracking-[0.08em] uppercase">
        {formatTime(startTime)} — {formatTime(endTime)} UTC
      </div>
      <div className="text-[13px] font-semibold tabular-nums text-primary mt-0.5">
        {data.events.toLocaleString()}{' '}
        <span className="text-muted-foreground text-[10.5px] font-normal">event{data.events !== 1 ? 's' : ''}</span>
      </div>
      {/* Explain coverage without changing the raw event count. */}
      {data.partialLabel && (
        <div className="text-[10px] text-muted-foreground mt-0.5">{data.partialLabel}</div>
      )}
    </div>
  );
}

interface SearchResult {
  id: string;
  timestamp: Date;
  source: string;
  fields: Record<string, unknown>;
}

/**
 * Artifact occurrence with event timestamp from search results
 */
interface ArtifactOccurrence {
  artifact: string;
  eventTimestamp: Date;
  occurrenceCount: number;
}

/**
 * Parse timestamp string as UTC (handles database format without Z suffix)
 */
function parseTimestampAsUTC(timestamp: string | Date | undefined): Date {
  if (!timestamp) return new Date();
  if (timestamp instanceof Date) return timestamp;

  // If it already has timezone info (Z or +/-), parse directly
  if (timestamp.endsWith('Z') || /[+-]\d{2}:\d{2}$/.test(timestamp)) {
    return new Date(timestamp);
  }

  // Database format: "YYYY-MM-DD HH:MM:SS.ffffff" - append Z to treat as UTC
  const isoString = timestamp.replace(' ', 'T') + 'Z';
  return new Date(isoString);
}

// NAN-1701: a dotted string is only a trackable DOMAIN artifact if its last
// label is a plausible public TLD — otherwise filenames (`BGInfo.bmp`,
// `kernel32.dll`), internal hostnames (`ws-01.corp.local`) and the like get
// plotted as domains the prevalence agg can never baseline, flooding the rarity
// scatter with fake "not baselined" dots. The internal-TLD set mirrors the
// backend domain-prevalence MV's exclusion (migration 129); the file-extension
// set catches Windows telemetry noise.
// NOTE: deliberately EXCLUDES anything that is also a real public TLD —
// `.com/.zip/.mov` are gTLDs, `.so/.md/.sh/.py/.pl/.cab` are ccTLDs/gTLDs — so we
// only list extensions that are unambiguously NOT delegated TLDs. A file with a
// TLD-shaped extension (`evil.sh`) will slip through as a "domain"; that's the
// safe failure (over-include rare junk) vs dropping every `.com` domain.
const NON_DOMAIN_LAST_LABELS = new Set([
  // internal / non-public TLDs (match backend domain_prevalence_*_mv)
  'local', 'corp', 'internal', 'lan', 'home', 'localdomain', 'intranet', 'private', 'arpa',
  // file extensions that are NOT real TLDs
  'exe', 'dll', 'sys', 'bin', 'dat', 'tmp', 'temp', 'log', 'txt', 'ini', 'cfg', 'conf',
  'xml', 'json', 'yaml', 'bmp', 'png', 'jpg', 'jpeg', 'gif', 'ico', 'msi', 'bat', 'vbs',
  'cmd', 'scr', 'pif', 'jar', 'rar', 'tar', 'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt',
  'pptx', 'csv', 'bak', 'lnk', 'mui', 'nls', 'tlb', 'ocx', 'cpl', 'drv', 'dylib', 'crt',
  'pfx', 'class',
]);

function isTrackableDomain(value: string, internalSuffixes: readonly string[] = []): boolean {
  if (!value.includes('.') || value.includes(' ')) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return false; // IPv4
  const labels = value.split('.');
  const tld = labels[labels.length - 1].toLowerCase();
  // Public TLDs are alphabetic and 2+ chars; reject numeric/short and the
  // internal-TLD / file-extension blocklist.
  if (tld.length < 2 || !/^[a-z]{2,24}$/.test(tld)) return false;
  if (NON_DOMAIN_LAST_LABELS.has(tld)) return false;
  // NAN-3226: names under an internal suffix (Settings > Risk) are internal
  // hosts; the domain prevalence lists exclude them, so never plot them.
  return !isInternalName(value, internalSuffixes);
}

// NAN-1701: rarity is a small-window tool. Auto-populate only for searches this
// short; larger windows (which in a busy estate can extract tens of thousands of
// artifacts) require an explicit "Load rarity" click.
const RARITY_AUTO_MAX_HOURS = 4;
// Hard ceiling on artifacts scored per search — a runaway `*`-over-a-week result
// set can't fire hundreds of requests or drop tens of thousands of SVG dots.
const RARITY_MAX_ARTIFACTS = 1000;
const RARITY_BATCH_SIZE = 100; // == backend MAX_BULK_ARTIFACTS
const RARITY_MAX_CONCURRENT = 6; // cap parallel prevalence batches
// In-window observation queries are real searches: keep them under the search
// admission budget (over-limit requests 429 rather than queue).
const OBSERVATION_MAX_CONCURRENT = 2;

/**
 * G22 / NAN-2361 layer 1: the prevalence aggregates lag ingest, so a
 * minutes-old artifact has no baseline yet and would plot as "not baselined"
 * (hostCount 0, indistinguishable from boring). For exactly those artifacts,
 * ask the searched window itself: an equality-filtered
 * `stats dc(host) by <path>` per OCSF artifact path (see
 * `lib/prevalence/inWindowObservation`). Best effort: a failed query leaves
 * its artifacts unbaselined, it never breaks the chart.
 */
async function fetchInWindowObservations(
  timeRange: { start: string; end: string } | undefined,
  hashes: string[],
  domains: string[],
  isOcsf: boolean,
): Promise<Map<string, InWindowObservation>> {
  const out = new Map<string, InWindowObservation>();
  if (!timeRange?.start || !timeRange?.end || (hashes.length === 0 && domains.length === 0)) return out;
  // Over the whole searched window, not the user's filter: "how many hosts
  // touched this artifact", like the baseline.
  const { hashPaths, domainPaths, hostEval } = observationPathsFor(isOcsf);
  const queries = [
    ...buildObservationQueries(hashes, hashPaths, hostEval),
    ...buildObservationQueries(domains, domainPaths, hostEval),
  ];
  const results = await mapLimit(queries, OBSERVATION_MAX_CONCURRENT, async (q) => {
    try {
      const resp = await api.search({
        query: q.npl,
        time_range: timeRange,
        limit: OBSERVATION_BATCH_SIZE * 4,
        skip_field_stats: true,
        skip_histogram: true,
      });
      const rows = (resp.results || []).filter(
        (r): r is Record<string, unknown> => r != null && typeof r === 'object',
      );
      return rows.map((row) => ({ path: q.path, row }));
    } catch {
      return [];
    }
  });
  const merged = mergeObservations([...hashes, ...domains], results.flat());
  for (const [artifact, obs] of merged) out.set(artifact.toLowerCase(), obs);
  return out;
}

// Run `fn` over `items` with at most `limit` in flight; preserves input order.
async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const i = next++;
        out[i] = await fn(items[i]);
      }
    }),
  );
  return out;
}

/**
 * Extract unique prevalence artifacts across all 8 tracked kinds from search
 * results WITH their event timestamps. This ensures the chart shows artifacts
 * at the time they appeared in the search results, not at the global first/last
 * seen times from prevalence aggregation.
 */
function extractArtifactsWithTimestamps(
  results: SearchResult[],
  internalSuffixes: readonly string[] = [],
): {
  hashes: string[];
  domains: string[];
  registeredDomains: string[];
  ips: string[];
  srcIps: string[];
  webSrcIps: string[];
  processes: string[];
  parentChildProcesses: string[];
  hashOccurrences: ArtifactOccurrence[];
  domainOccurrences: ArtifactOccurrence[];
  registeredDomainOccurrences: ArtifactOccurrence[];
  ipOccurrences: ArtifactOccurrence[];
  srcIpOccurrences: ArtifactOccurrence[];
  webSrcIpOccurrences: ArtifactOccurrence[];
  processOccurrences: ArtifactOccurrence[];
  parentChildOccurrences: ArtifactOccurrence[];
  droppedCount: number;
} {
  const hashes = new Set<string>();
  const domains = new Set<string>();
  const registeredDomains = new Set<string>();
  const ips = new Set<string>();
  const srcIps = new Set<string>();
  const webSrcIps = new Set<string>();
  const processes = new Set<string>();
  const parentChildProcesses = new Set<string>();

  // Per-event occurrences — one dot per event, no deduplication.
  // This lets users click individual dots to navigate to the underlying event.
  const hashOccurrences: ArtifactOccurrence[] = [];
  const domainOccurrences: ArtifactOccurrence[] = [];
  const registeredDomainOccurrences: ArtifactOccurrence[] = [];
  const ipOccurrences: ArtifactOccurrence[] = [];
  const srcIpOccurrences: ArtifactOccurrence[] = [];
  const webSrcIpOccurrences: ArtifactOccurrence[] = [];
  const processOccurrences: ArtifactOccurrence[] = [];
  const parentChildOccurrences: ArtifactOccurrence[] = [];

  // Handle asset view: events are nested in _asset_events
  let eventsToProcess: Array<{ timestamp: Date; fields: Record<string, unknown> }> = [];

  if (results.length === 1 && results[0]?.fields?._display_type === 'asset') {
    // Asset view - extract from individual _asset_events so each event gets its own dot
    const assetEvents = results[0].fields._asset_events as Array<{ timestamp: string; details?: Record<string, unknown> }> | undefined;
    if (assetEvents) {
      eventsToProcess = assetEvents.map(e => ({
        timestamp: parseTimestampAsUTC(e.timestamp),
        fields: e.details || (e as unknown as Record<string, unknown>),
      }));
    }
  } else {
    // Normal search results
    eventsToProcess = results.map(r => ({
      timestamp: r.timestamp,
      fields: r.fields || {},
    }));
  }

  for (const event of eventsToProcess) {
    const fields = event.fields;
    if (!fields) continue;

    const eventTimestamp = event.timestamp;
    // Dedup within the same event (same artifact extracted from multiple fields)
    const seenInEvent = new Set<string>();

    const pushOcc = (
      prefix: string,
      value: string,
      set: Set<string>,
      occurrences: ArtifactOccurrence[],
    ) => {
      set.add(value);
      const eventKey = `${prefix}_${value}`;
      if (!seenInEvent.has(eventKey)) {
        seenInEvent.add(eventKey);
        occurrences.push({
          artifact: value,
          eventTimestamp,
          occurrenceCount: 1,
        });
      }
    };

    // Helper to add hash with timestamp
    const addHash = (hash: unknown) => {
      if (hash && typeof hash === 'string' && hash.length >= 32 && /^[a-fA-F0-9]{32,64}$/.test(hash)) {
        pushOcc('h', hash.toLowerCase(), hashes, hashOccurrences);
      }
    };

    const addRegisteredDomain = (reg: string | null) => {
      if (reg && isTrackableDomain(reg, internalSuffixes)) {
        pushOcc('rd', reg, registeredDomains, registeredDomainOccurrences);
      }
    };

    // Helper to add domain with timestamp
    const addDomain = (domain: unknown) => {
      if (domain && typeof domain === 'string' && isTrackableDomain(domain, internalSuffixes)) {
        const normalizedDomain = domain.toLowerCase();
        pushOcc('d', normalizedDomain, domains, domainOccurrences);
        addRegisteredDomain(extractRegisteredDomain(normalizedDomain));
      }
    };

    // Helper to extract domain from URL
    const extractDomainFromUrl = (url: unknown) => {
      if (!url || typeof url !== 'string') return;
      try {
        // Handle URLs with protocol
        if (url.startsWith('http://') || url.startsWith('https://')) {
          const urlObj = new URL(url);
          addDomain(urlObj.hostname);
        }
      } catch {
        // Not a valid URL, ignore
      }
    };

    // NAN-5270: UDM + OCSF artifact fields (OCSF rows carry flat dotted keys
    // like `dst_endpoint.hostname`; reading UDM names only left OCSF searches
    // with zero artifacts → Rarity "0 unique").
    const rowFields = fields as Record<string, unknown>;
    const candidates = artifactCandidates(rowFields);
    candidates.hashes.forEach(addHash);
    candidates.domains.forEach(addDomain);
    candidates.urls.forEach(extractDomainFromUrl);

    // Extended OCSF kinds (public dst/src/web IPs, process basenames, parent->child, eTLD+1)
    const ext = extendedArtifactCandidates(rowFields);
    ext.dstIps.forEach((ip) => pushOcc('ip', ip, ips, ipOccurrences));
    ext.srcIps.forEach((ip) => pushOcc('sip', ip, srcIps, srcIpOccurrences));
    ext.webSrcIps.forEach((ip) => pushOcc('wip', ip, webSrcIps, webSrcIpOccurrences));
    ext.processes.forEach((proc) => pushOcc('p', proc, processes, processOccurrences));
    ext.parentChildProcesses.forEach((pair) => pushOcc('pc', pair, parentChildProcesses, parentChildOccurrences));
    ext.registeredDomains.forEach(addRegisteredDomain);
  }

  // NAN-1701: no arbitrary 50-cap — an analyst must see every artifact up to
  // the RARITY_MAX_ARTIFACTS ceiling. Allocate budget with priority fair-share
  // for universal/ClickHouse-tracked kinds (hashes, domains, ips) before
  // filling remaining capacity fairly across the 5 extended spool kinds.
  const budgeted = allocateRarityArtifactBudget(
    {
      hashes,
      domains,
      ips,
      parentChildProcesses,
      processes,
      srcIps,
      webSrcIps,
      registeredDomains,
    },
    RARITY_MAX_ARTIFACTS,
  );
  const { droppedCount } = budgeted;

  if (droppedCount === 0) {
    return {
      hashes: budgeted.hashes,
      domains: budgeted.domains,
      registeredDomains: budgeted.registeredDomains,
      ips: budgeted.ips,
      srcIps: budgeted.srcIps,
      webSrcIps: budgeted.webSrcIps,
      processes: budgeted.processes,
      parentChildProcesses: budgeted.parentChildProcesses,
      hashOccurrences,
      domainOccurrences,
      registeredDomainOccurrences,
      ipOccurrences,
      srcIpOccurrences,
      webSrcIpOccurrences,
      processOccurrences,
      parentChildOccurrences,
      droppedCount,
    };
  }

  const filterOcc = (kept: string[], occs: ArtifactOccurrence[]) => {
    const set = new Set(kept);
    return occs.filter((o) => set.has(o.artifact));
  };

  return {
    hashes: budgeted.hashes,
    domains: budgeted.domains,
    registeredDomains: budgeted.registeredDomains,
    ips: budgeted.ips,
    srcIps: budgeted.srcIps,
    webSrcIps: budgeted.webSrcIps,
    processes: budgeted.processes,
    parentChildProcesses: budgeted.parentChildProcesses,
    hashOccurrences: filterOcc(budgeted.hashes, hashOccurrences),
    domainOccurrences: filterOcc(budgeted.domains, domainOccurrences),
    registeredDomainOccurrences: filterOcc(budgeted.registeredDomains, registeredDomainOccurrences),
    ipOccurrences: filterOcc(budgeted.ips, ipOccurrences),
    srcIpOccurrences: filterOcc(budgeted.srcIps, srcIpOccurrences),
    webSrcIpOccurrences: filterOcc(budgeted.webSrcIps, webSrcIpOccurrences),
    processOccurrences: filterOcc(budgeted.processes, processOccurrences),
    parentChildOccurrences: filterOcc(budgeted.parentChildProcesses, parentChildOccurrences),
    droppedCount,
  };
}

type VisualizationMode = 'timeline' | 'prevalence';

interface TimelineVisualizationProps {
  /**
   * NAN-4927: when the parent owns the page URL (Search keeps its state in
   * the fragment), it passes the `view=rarity` flag and a setter so there is
   * one URL-state owner. Without them the component reads/writes
   * `?view=rarity` itself (dashboard panels).
   */
  urlRarityView?: boolean;
  onUrlRarityViewChange?: (rarity: boolean) => void;
  timelineData: TimelineDataPoint[];
  eventCount: number;
  collapsed: boolean;
  onToggleCollapsed: () => void;
  chartType: 'bar' | 'line' | 'area';
  onChartTypeChange: (type: 'bar' | 'line' | 'area') => void;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onResetZoom: () => void;
  onTimelineClick: (data: { activePayload?: Array<{ payload: { timestamp?: number } }> }) => void;
  refAreaLeft: string | number | null;
  refAreaRight: string | number | null;
  onMouseDown: (e: { activeLabel?: string | number }) => void;
  onMouseMove: (e: { activeLabel?: string | number }) => void;
  onMouseUp: () => void;
  results: SearchResult[];
  hasSearched: boolean;
  onArtifactFilter?: (artifact: string, artifactType: PrevalenceScatterArtifactType, timestamp?: Date) => void;
  onSelectionFilter?: (artifacts: string[]) => void;
  timeWindow?: string;
  query?: string;
  /**
   * NAN-6140: the dataset `query` ran on. The Rarity full-field fetch re-runs
   * the query, so it must target the same dataset (signals / spans / ...).
   */
  dataset?: SearchDataset;
  timeRange?: { start: string; end: string };
  /**
   * NAN-3254: the window the chart plots, when it differs from `timeRange`
   * (live tail slides it to now). Only the x-axis / partial-bucket window
   * reads it; fetches stay keyed on `timeRange`.
   */
  plotRange?: { start: string; end: string };
  resultCount?: number;
  /** NAN-5328: aggregate pipelines return fewer rows than events by design; suppresses the row-shortfall warning. */
  isAggregate?: boolean;
  /** Static mode: hides zoom controls, prevalence toggle, and drag-to-select. Used for timechart results. */
  staticMode?: boolean;
  /** Title override for the card header */
  title?: string;
  /** Asset mode: prevalence clicks filter the asset timeline instead of modifying query */
  isAssetMode?: boolean;
  /** Callback to clear asset prevalence filter */
  onClearAssetFilter?: () => void;
  /** Whether an asset filter is currently active */
  assetFilterActive?: boolean;
  /** Asset context for fetching full artifact summaries (required in asset mode for prevalence) */
  assetContext?: {
    identifier_field: string;
    identifier_value: string;
    identities: Record<string, unknown>[];
  };
}

function TimelineVisualizationImpl({
  timelineData,
  eventCount,
  collapsed,
  onToggleCollapsed,
  chartType,
  onChartTypeChange,
  onZoomIn,
  onZoomOut,
  onResetZoom,
  onTimelineClick,
  refAreaLeft,
  refAreaRight,
  onMouseDown,
  onMouseMove,
  onMouseUp,
  results,
  hasSearched,
  onArtifactFilter,
  onSelectionFilter,
  timeWindow = '30d',
  query: _query,
  dataset,
  timeRange,
  plotRange,
  resultCount,
  isAggregate = false,
  staticMode = false,
  title,
  urlRarityView,
  onUrlRarityViewChange,
  isAssetMode = false,
  onClearAssetFilter,
  assetFilterActive = false,
  assetContext,
}: TimelineVisualizationProps) {
  // `view=rarity` URL param stickies the Rarity tab across share-links. Absent param
  // or any other value keeps the default Timeline view. Asset mode always starts in
  // prevalence and ignores the URL (the asset detail route owns its own URL shape).
  const [searchParams, setSearchParams] = useSearchParams();
  const urlControlled = onUrlRarityViewChange !== undefined;
  const urlWantsRarity = urlControlled ? urlRarityView === true : searchParams.get('view') === 'rarity';
  const [mode, setMode] = useState<VisualizationMode>(
    isAssetMode || urlWantsRarity ? 'prevalence' : 'timeline'
  );
  const [scatterData, setScatterData] = useState<PrevalenceScatterData | null>(null);
  // NAN-1701: user explicitly loaded rarity for a large (>4h) window. (The
  // ceiling-dropped count for the badge comes from extractedData.droppedCount.)
  const [rarityManualLoad, setRarityManualLoad] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const lastFetchedKeyRef = useRef<string | null>(null);
  // Track the max host count for server-side re-fetch in asset mode
  // Default high so the chart isn't empty — analysts can drag down to focus on rare artifacts
  const [assetMaxHostCount, setAssetMaxHostCount] = useState(10000);

  // Sync mode when isAssetMode changes (useState initializer only runs on mount)
  useEffect(() => {
    setMode(isAssetMode ? 'prevalence' : urlWantsRarity ? 'prevalence' : 'timeline');
    // urlWantsRarity intentionally omitted from deps — we only want this to sync on
    // isAssetMode transitions. URL→mode is already handled by the initializer, and
    // mode→URL is handled below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isAssetMode]);

  // Sync mode → URL (skip for asset mode, which doesn't own the search URL).
  useEffect(() => {
    if (isAssetMode) return;
    if (urlControlled) {
      const wantRarity = mode === 'prevalence';
      if (wantRarity !== (urlRarityView === true)) onUrlRarityViewChange?.(wantRarity);
      return;
    }
    const current = searchParams.get('view');
    const desired = mode === 'prevalence' ? 'rarity' : null;
    if (current === desired) return;
    const next = new URLSearchParams(searchParams);
    if (desired) next.set('view', desired);
    else next.delete('view');
    setSearchParams(next, { replace: true });
  }, [mode, isAssetMode, searchParams, setSearchParams, urlControlled, urlRarityView, onUrlRarityViewChange]);

  const { mutate: fetchScatterData } = usePrevalenceScatterData();
  // In-window observation paths differ per schema profile (NAN-4931).
  const { isOcsf, ready: schemaReady } = useSchemaFieldMap();
  // Stable ref for fetchScatterData — useMutation returns a new function identity
  // every render (because .bind() creates a new ref), which would cascade into
  // loadScatterData getting a new identity → trigger effect re-firing → double fetch.
  const fetchScatterDataRef = useRef(fetchScatterData);
  fetchScatterDataRef.current = fetchScatterData;

  // Extract artifacts WITH timestamps from search results.
  //
  // NAN-1689: the default results view is fetched with `table_view=true` (a slim
  // ~11-column projection for fast load) which PRUNES process_hash/file_hash/
  // domain columns — so the slim `results` almost never yield artifacts and the
  // Rarity view would be permanently empty. We keep the table view slim (perf)
  // and instead fetch a full-field page on demand when Rarity is opened and the
  // slim rows carry no artifacts, then extract from that.
  const internalSuffixes = useInternalDomains();
  const slimExtracted = useMemo(
    () => extractArtifactsWithTimestamps(results, internalSuffixes),
    [results, internalSuffixes],
  );
  // NAN-6140: the slim projection still carries `dst_endpoint.hostname`, so
  // domains alone do not prove the rows are full: only a hash (never in the
  // slim projection) does. Domain-only slim rows still trigger the full fetch;
  // they are shown meanwhile and kept if that fetch fails or finds nothing.
  const slimHasArtifacts = slimExtracted.hashes.length > 0;

  // Stable identity for the current query + window. The on-demand fetch below is
  // keyed on this so a previous query's rows are NEVER reused for a newer one
  // (fetches are async — the query can change before one resolves).
  const artifactFetchKey = useMemo(
    () =>
      _query && timeRange?.start && timeRange?.end
        ? `${dataset ?? 'logs'}|${_query}|${timeRange.start}|${timeRange.end}`
        : null,
    [_query, timeRange, dataset],
  );

  const [fetchedArtifacts, setFetchedArtifacts] = useState<{ key: string; rows: SearchResult[] } | null>(null);
  const [artifactFetchLoading, setArtifactFetchLoading] = useState(false);
  const artifactFetchKeyRef = useRef<string | null>(null);

  useEffect(() => {
    // Only needed when Rarity is open, the slim rows lack artifacts, and this is
    // a normal (non-asset) query we can re-run. Asset mode fetches its own
    // artifact summaries via `assetContext`.
    if (mode !== 'prevalence' || isAssetMode || slimHasArtifacts || !artifactFetchKey) return;
    if (artifactFetchKeyRef.current === artifactFetchKey) return; // already fetched/attempted
    artifactFetchKeyRef.current = artifactFetchKey;
    setArtifactFetchLoading(true);
    let cancelled = false;
    api
      .search({
        query: _query!,
        time_range: timeRange!,
        limit: 500,
        table_view: false, // full projection so process_hash/file_hash/domains are present
        skip_field_stats: true,
        skip_histogram: true,
        ...(dataset && dataset !== 'logs' ? { dataset } : {}),
      })
      .then((resp) => {
        if (cancelled) return;
        const rows: SearchResult[] = (resp.results || [])
          .filter((r): r is Record<string, unknown> => r != null && typeof r === 'object')
          .map((r, i) => ({
            id: `rarity-${i}`,
            timestamp: parseTimestampAsUTC(r.timestamp as string | undefined),
            source: resultRowSource(r),
            fields: r,
          }));
        setFetchedArtifacts({ key: artifactFetchKey, rows });
      })
      .catch(() => {
        if (cancelled) return;
        // Reset the key so a transient failure can be retried (e.g. by toggling
        // back to Rarity) rather than wedging the tab until the query changes.
        if (artifactFetchKeyRef.current === artifactFetchKey) artifactFetchKeyRef.current = null;
      })
      .finally(() => {
        if (!cancelled) setArtifactFetchLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [mode, isAssetMode, slimHasArtifacts, artifactFetchKey, _query, timeRange, dataset]);

  // Only trust fetched rows that belong to the CURRENT query + window; a stale
  // set from a prior query is ignored (→ empty until the new fetch resolves).
  const hasAnyExtracted = (e: ReturnType<typeof extractArtifactsWithTimestamps>) =>
    e.hashes.length > 0 ||
    e.domains.length > 0 ||
    e.registeredDomains.length > 0 ||
    e.ips.length > 0 ||
    e.srcIps.length > 0 ||
    e.webSrcIps.length > 0 ||
    e.processes.length > 0 ||
    e.parentChildProcesses.length > 0;

  const extractedData = useMemo(() => {
    if (slimHasArtifacts) return slimExtracted;
    const fresh =
      fetchedArtifacts && fetchedArtifacts.key === artifactFetchKey ? fetchedArtifacts.rows : [];
    const full = extractArtifactsWithTimestamps(fresh, internalSuffixes);
    // Domain-only slim rows: keep them until (or unless) the full fetch adds more.
    return hasAnyExtracted(full) ? full : slimExtracted;
  }, [slimHasArtifacts, slimExtracted, fetchedArtifacts, artifactFetchKey, internalSuffixes]);
  const hasArtifacts = hasAnyExtracted(extractedData);

  // NAN-1700 progressive render: pending scatter points derived purely from the
  // extracted occurrences (event time + count), with no prevalence yet. Shown
  // immediately at their event times on the baseline while the (slow) rarity
  // lookup runs; the enriched `scatterData` replaces them when it lands and the
  // dots animate up to their real rarity Y / color. Search mode only — asset
  // mode gets its per-event points straight from the backend.
  const pendingScatterData = useMemo<PrevalenceScatterData | null>(() => {
    if (isAssetMode) return null;
    if (
      !extractedData.hashOccurrences.length &&
      !extractedData.domainOccurrences.length &&
      !extractedData.registeredDomainOccurrences.length &&
      !extractedData.ipOccurrences.length &&
      !extractedData.srcIpOccurrences.length &&
      !extractedData.webSrcIpOccurrences.length &&
      !extractedData.processOccurrences.length &&
      !extractedData.parentChildOccurrences.length
    ) {
      return null;
    }
    const toPending = (
      occs: ArtifactOccurrence[],
      artifactType: PrevalenceScatterArtifactType,
    ): PrevalenceScatterData['hashPoints'] =>
      occs.map((occ) => ({
        artifact: occ.artifact,
        artifactType,
        hostCount: 0,
        firstSeen: occ.eventTimestamp,
        lastSeen: occ.eventTimestamp,
        totalOccurrences: occ.occurrenceCount,
        isRare: false,
        prevalenceScore: 0,
        envFirstSeen: undefined,
        pending: true,
      }));
    return {
      hashPoints: toPending(extractedData.hashOccurrences, 'hash'),
      domainPoints: toPending(extractedData.domainOccurrences, 'domain'),
      registeredDomainPoints: toPending(extractedData.registeredDomainOccurrences, 'registered_domain'),
      ipPoints: toPending(extractedData.ipOccurrences, 'ip'),
      srcIpPoints: toPending(extractedData.srcIpOccurrences, 'src_ip'),
      webSrcIpPoints: toPending(extractedData.webSrcIpOccurrences, 'web_src_ip'),
      processPoints: toPending(extractedData.processOccurrences, 'process_name'),
      parentChildPoints: toPending(extractedData.parentChildOccurrences, 'parent_child_process'),
      rarityThreshold: 3,
    };
  }, [extractedData, isAssetMode]);

  // The picker window, as a numeric [start, end] (ms), or null if unusable.
  const pickerRange = useMemo<[number, number] | null>(() => {
    const range = plotRange ?? timeRange;
    if (range?.start && range?.end) {
      const start = new Date(range.start).getTime();
      const end = new Date(range.end).getTime();
      if (!isNaN(start) && !isNaN(end)) {
        return [start, end];
      }
    }
    return null;
  }, [plotRange, timeRange]);

  // NAN-1701: search-window duration (hours) — rarity auto-populates only when
  // this is small; larger windows are gated behind an explicit load.
  const searchWindowHours = useMemo(
    () => (pickerRange ? (pickerRange[1] - pickerRange[0]) / 3_600_000 : null),
    [pickerRange],
  );
  // True while a >RARITY_AUTO_MAX_HOURS window hasn't been explicitly loaded.
  const rarityGatedByWindow =
    !isAssetMode &&
    !rarityManualLoad &&
    searchWindowHours != null &&
    searchWindowHours > RARITY_AUTO_MAX_HOURS;

  // The actual extent of the histogram buckets (ms), or null if no data.
  const dataExtent = useMemo<[number, number] | null>(() => {
    if (timelineData.length === 0) return null;
    let min = Infinity;
    let max = -Infinity;
    for (const d of timelineData) {
      if (d.timestamp < min) min = d.timestamp;
      if (d.timestamp > max) max = d.timestamp;
    }
    return Number.isFinite(min) && Number.isFinite(max) ? [min, max] : null;
  }, [timelineData]);

  // Effective rendered window = the picker range UNIONED with the histogram
  // extent (NAN-1454). An in-query `earliest=`/`latest=` modifier widens the
  // window the backend actually queries beyond the time picker; the histogram
  // is computed over that broadened window (the backend zero-fills the whole
  // adjusted range), so without the union the numeric XAxis clips every bar
  // outside the picker domain and the timeline looks empty even though data
  // came back. A normal search keeps the histogram inside the picker, so the
  // union is a no-op and the chart renders exactly as before.
  const effectiveRange = useMemo<[number, number] | null>(() => {
    if (pickerRange && dataExtent) {
      return [
        Math.min(pickerRange[0], dataExtent[0]),
        Math.max(pickerRange[1], dataExtent[1]),
      ];
    }
    return pickerRange ?? dataExtent;
  }, [pickerRange, dataExtent]);

  // X-axis domain:
  // - In static mode (timechart results): use data range for proper visualization
  // - In normal mode: use the effective window so the chart spans the data
  const xDomain: [number, number] | ['dataMin', 'dataMax'] = useMemo(() => {
    // In static mode, use the actual data range
    if (staticMode) {
      return ['dataMin', 'dataMax'];
    }
    if (effectiveRange) {
      return timelinePlotDomain(chartType, pickerRange, effectiveRange)!;
    }
    return ['dataMin', 'dataMax'];
  }, [effectiveRange, staticMode, chartType, pickerRange]);

  // The window the axis labels describe: the data extent for a timechart
  // (static mode), else the effective query window, else a 24h default.
  const axisWindow = useMemo<[number, number]>(() => {
    if (staticMode && timelineData.length >= 2) {
      const start = timelineData[0].timestamp;
      const end = timelineData[timelineData.length - 1].timestamp;
      return end > start ? [start, end] : [start, start + 24 * 60 * 60 * 1000];
    }
    if (effectiveRange) return effectiveRange;
    const now = Date.now();
    return [now - 24 * 60 * 60 * 1000, now];
  }, [effectiveRange, staticMode, timelineData]);

  // Evenly spaced X-axis ticks; calendar-stepped on long windows (NAN-5320).
  const xAxisTicks = useMemo(() => {
    if (!Array.isArray(xDomain) || xDomain.length !== 2) return undefined;
    const [start, end] = xDomain;
    if (typeof start !== 'number' || typeof end !== 'number') return undefined;
    const ticks = timelineAxisTicks(start, end);
    return ticks.length > 0 ? ticks : undefined;
  }, [xDomain]);

  const formatAxisLabel = useCallback(
    (timestamp: number): string => formatTimelineAxisLabel(timestamp, axisWindow[0], axisWindow[1]),
    [axisWindow],
  );

  // Calculate bucket interval for tooltip display
  const bucketInterval = useMemo(() => calculateBucketInterval(timelineData), [timelineData]);

  // Raw counts at the query edges; partial connections are dashed and faded.
  const plotData = useMemo<TimelinePlotPoint[]>(
    () =>
      buildTimelinePlotData(timelineData, {
        bucketMs: bucketInterval,
        domain: timelinePlotDomain(chartType, pickerRange, effectiveRange),
        window: pickerRange,
        chartType,
        staticMode,
      }),
    [timelineData, bucketInterval, effectiveRange, pickerRange, chartType, staticMode],
  );

  const seriesData = useMemo(
    () => staticMode ? plotData : timelineSeriesData(plotData, chartType, timelinePlotDomain(chartType, pickerRange, effectiveRange)),
    [plotData, chartType, pickerRange, effectiveRange, staticMode],
  );

  // Chart mouse events report the plotted point; Search.tsx's click / drag
  // zoom expects the bucket START, so translate before forwarding.
  const handleChartClick = useCallback(
    (e: unknown) => {
      const timestamp = resolveBucketStart(seriesData, e as Parameters<typeof resolveBucketStart>[1]);
      if (timestamp !== undefined) onTimelineClick({ activePayload: [{ payload: { timestamp } }] });
    },
    [onTimelineClick, seriesData],
  );
  const handleChartMouseDown = useCallback(
    (e: unknown) =>
      onMouseDown({ activeLabel: resolveBucketStart(seriesData, e as Parameters<typeof resolveBucketStart>[1]) }),
    [onMouseDown, seriesData],
  );
  const handleChartMouseMove = useCallback(
    (e: unknown) =>
      onMouseMove({ activeLabel: resolveBucketStart(seriesData, e as Parameters<typeof resolveBucketStart>[1]) }),
    [onMouseMove, seriesData],
  );

  // Drag highlight: refArea{Left,Right} are bucket starts — cover the whole
  // selected buckets (start of the earlier → end of the later), clamped.
  const refArea = useMemo<[number, number] | null>(() => {
    if (refAreaLeft == null || refAreaRight == null) return null;
    const a = Number(refAreaLeft);
    const b = Number(refAreaRight);
    if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
    let x1 = Math.min(a, b);
    let x2 = Math.max(a, b) + bucketInterval;
    if (effectiveRange) {
      x1 = Math.max(x1, effectiveRange[0]);
      x2 = Math.min(x2, effectiveRange[1]);
    }
    return [x1, x2];
  }, [refAreaLeft, refAreaRight, bucketInterval, effectiveRange]);

  // Partial buckets have the same dots as the rest of the series.
  const renderLineDot = useCallback(
    (props: { cx?: number; cy?: number; index?: number; payload?: TimelinePlotPoint }) => {
      const { cx, cy, index, payload } = props;
      if (cx == null || cy == null || !payload) {
        return <g key={`dot-${index}`} />;
      }
      return (
        <circle
          key={`dot-${index}`}
          cx={cx}
          cy={cy}
          r={3}
          fill="var(--primary)"
          fillOpacity={payload.partial ? 0.5 : 1}
        />
      );
    },
    [],
  );

  // Tooltip time: date once the window spans days, year once it crosses one.
  const formatTooltipTime = useCallback(
    (timestamp: number): string => formatTimelineTooltipTime(timestamp, axisWindow[0], axisWindow[1]),
    [axisWindow],
  );

  const tooltipContent = useMemo(
    () => <HistogramTooltip bucketInterval={bucketInterval} formatTime={formatTooltipTime} />,
    [bucketInterval, formatTooltipTime],
  );

  // NAN-5950: recharts' ReferenceArea re-registers itself in the chart store
  // (removeArea + addArea) on EVERY render it gets. Built once per data / drag
  // change, the same elements are reused and React skips re-rendering them.
  const partialSpanAreas = useMemo(
    () =>
      plotData
        .filter(p => p.partialSpan)
        .map(p => (
          <ReferenceArea key={p.timestamp} x1={p.partialSpan![0]} x2={p.partialSpan![1]} strokeOpacity={0} fill="var(--primary)" fillOpacity={0.06} />
        )),
    [plotData],
  );
  const dragArea = useMemo(
    () =>
      !staticMode && refArea ? (
        <ReferenceArea x1={refArea[0]} x2={refArea[1]} strokeOpacity={0.3} fill="var(--primary)" fillOpacity={0.2} />
      ) : null,
    [staticMode, refArea],
  );

  // Helper: build scatter points from per-event artifact occurrences.
  // One dot per event, positioned at the event's actual timestamp.
  const buildScatterPoints = useCallback((
    occurrences: ApiArtifactOccurrence[],
    prevalenceMap: Map<string, BaselinePrevalence>,
    artifactType: PrevalenceScatterArtifactType,
  ): PrevalenceScatterData['hashPoints'] => {
    return occurrences
      .map((occ) => {
        const prevalence = prevalenceMap.get(occ.artifact.toLowerCase());
        const eventTs = parseTimestampAsUTC(occ.timestamp);
        return {
          artifact: occ.artifact,
          artifactType,
          // NAN-1699: a prevalence miss is NOT a rare artifact — it means we have
          // no baseline for it (untracked, or agg lag), so don't fabricate
          // rare-on-1-host (that mislabeled ~157 common Windows binaries as rare).
          // host_count 0 / not-rare = "unbaselined"; the backend now returns real
          // counts for common artifacts so genuine misses are the exception.
          hostCount: prevalence?.hostCount ?? 0,
          firstSeen: eventTs,
          lastSeen: eventTs,
          totalOccurrences: 1,
          isRare: prevalence?.isRare ?? false,
          prevalenceScore: prevalence?.prevalenceScore ?? 0,
          // No event-time fallback: novelty ("new to env") must key off a REAL
          // env-first-seen, never the occurrence time (which is always "now").
          envFirstSeen: prevalence?.envFirstSeen,
        };
      });
  }, []);

  // Fetch scatter data when panel is opened and artifacts change
  const loadScatterData = useCallback(async (maxHostCountOverride?: number) => {
    // In asset mode, use the dedicated endpoint that does server-side prevalence filtering
    if (isAssetMode && assetContext && timeRange) {
      const effectiveMaxHostCount = maxHostCountOverride ?? assetMaxHostCount;
      const assetKey = JSON.stringify({
        asset: true,
        ...assetContext,
        timeRange,
        maxHostCount: effectiveMaxHostCount,
      });
      if (assetKey === lastFetchedKeyRef.current) return;

      setIsLoading(true);
      setError(null);

      try {
        // Single call: backend does summary → prevalence lookup → filter → per-event occurrences
        const response = await api.getAssetArtifacts({
          identifier_field: assetContext.identifier_field,
          identifier_value: assetContext.identifier_value,
          identities: assetContext.identities,
          time_range: timeRange,
          max_host_count: effectiveMaxHostCount,
        });

        // Build prevalence lookup maps from the included prevalence metadata
        // (prevalence is unfiltered — covers ALL artifacts for slider range)
        // Asset mode keeps the backend's verdict verbatim: it has no in-window
        // fallback, and its window is the asset's own (not the relative
        // scatter window), so the search-mode miss normalization does not apply.
        const toAssetPrevalenceMap = (points: typeof response.hash_prevalence | undefined) => {
          const map = new Map<string, BaselinePrevalence>();
          for (const p of points ?? []) {
            map.set(p.artifact.toLowerCase(), {
              hostCount: p.host_count, isRare: p.is_rare,
              prevalenceScore: p.prevalence_score, totalOccurrences: p.total_occurrences,
              envFirstSeen: new Date(p.first_seen),
            });
          }
          return map;
        };
        const hashPrevalenceMap = toAssetPrevalenceMap(response.hash_prevalence);
        const domainPrevalenceMap = toAssetPrevalenceMap(response.domain_prevalence);
        const ipPrevalenceMap = toAssetPrevalenceMap(response.ip_prevalence);
        const regDomainPrevalenceMap = toAssetPrevalenceMap(response.registered_domain_prevalence);
        const srcIpPrevalenceMap = toAssetPrevalenceMap(response.src_ip_prevalence);
        const webSrcIpPrevalenceMap = toAssetPrevalenceMap(response.web_src_ip_prevalence);
        const processPrevalenceMap = toAssetPrevalenceMap(response.process_prevalence);
        const parentChildPrevalenceMap = toAssetPrevalenceMap(response.parent_child_prevalence);

        // Build scatter points — one dot per event at its actual timestamp
        // (occurrences are filtered by max_host_count, may be empty)
        const hashPoints = buildScatterPoints(response.hashes, hashPrevalenceMap, 'hash');
        const domainPoints = buildScatterPoints(response.domains, domainPrevalenceMap, 'domain');
        const ipPoints = buildScatterPoints(response.ips ?? [], ipPrevalenceMap, 'ip');
        const registeredDomainPoints = buildScatterPoints(
          response.registered_domains ?? [],
          regDomainPrevalenceMap,
          'registered_domain',
        );
        const srcIpPoints = buildScatterPoints(response.src_ips ?? [], srcIpPrevalenceMap, 'src_ip');
        const webSrcIpPoints = buildScatterPoints(response.web_src_ips ?? [], webSrcIpPrevalenceMap, 'web_src_ip');
        const processPoints = buildScatterPoints(response.processes ?? [], processPrevalenceMap, 'process_name');
        const parentChildPoints = buildScatterPoints(
          response.parent_child_processes ?? [],
          parentChildPrevalenceMap,
          'parent_child_process',
        );

        // Compute max host count from ALL prevalence data (unfiltered) for slider range
        const allPrevalence = [
          ...response.hash_prevalence,
          ...response.domain_prevalence,
          ...(response.ip_prevalence ?? []),
          ...(response.registered_domain_prevalence ?? []),
          ...(response.src_ip_prevalence ?? []),
          ...(response.web_src_ip_prevalence ?? []),
          ...(response.process_prevalence ?? []),
          ...(response.parent_child_prevalence ?? []),
        ];
        const allHostCounts = allPrevalence.map(p => p.host_count);
        const maxArtifactHostCount = allHostCounts.length > 0 ? Math.max(...allHostCounts) : undefined;
        const totalUnfilteredArtifacts = allPrevalence.length;

        setScatterData({
          hashPoints,
          domainPoints,
          ipPoints,
          registeredDomainPoints,
          srcIpPoints,
          webSrcIpPoints,
          processPoints,
          parentChildPoints,
          rarityThreshold: response.rarity_threshold,
          maxArtifactHostCount,
          totalUnfilteredArtifacts: totalUnfilteredArtifacts > 0 ? totalUnfilteredArtifacts : undefined,
        });
        lastFetchedKeyRef.current = assetKey;
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load prevalence data');
        lastFetchedKeyRef.current = null;
      } finally {
        setIsLoading(false);
      }
      return;
    }

    // Non-asset mode: use artifacts extracted from search results
    if (!hasArtifacts) {
      setScatterData(null);
      return;
    }
    // NAN-5662: the in-window fallback picks its paths and host identity from
    // the schema profile. Until the profile is known it would query the UDM
    // names (which match nothing on OCSF), and the dedup key below would then
    // pin that wrong answer. Wait; this re-runs when the profile resolves.
    if (!schemaReady) return;

    // Dedup: skip if we already fetched for this exact artifact set + window.
    // (NAN-1700: window MUST be in the key — the request is windowed, so a window
    // change with the same artifacts would otherwise be skipped and show stale
    // rarity.)
    const currentKey = JSON.stringify({
      hashes: extractedData.hashes,
      domains: extractedData.domains,
      registeredDomains: extractedData.registeredDomains,
      ips: extractedData.ips,
      srcIps: extractedData.srcIps,
      webSrcIps: extractedData.webSrcIps,
      processes: extractedData.processes,
      parentChildProcesses: extractedData.parentChildProcesses,
      window: timeWindow,
      ocsf: isOcsf,
    });
    if (currentKey === lastFetchedKeyRef.current) {
      return;
    }

    // NAN-1700: new artifact set/window — drop the previous (now stale) enriched
    // data so the pending points render immediately for THIS search instead of
    // the old dots lingering until the new fetch lands.
    setScatterData(null);
    setIsLoading(true);
    setError(null);

    try {
      // NAN-1701: batch the prevalence lookup into MAX_BULK-sized chunks so the
      // full (already ceiling-capped, at extraction) artifact set gets complete
      // coverage — an analyst must see every artifact, not the first 50. Combine
      // all 8 buckets, chunk to the 100/request limit, fetch with a bounded
      // concurrency pool, and merge.
      const tagged: Array<[PrevalenceScatterArtifactType, string]> = [
        ...extractedData.hashes.map((v): [PrevalenceScatterArtifactType, string] => ['hash', v]),
        ...extractedData.domains.map((v): [PrevalenceScatterArtifactType, string] => ['domain', v]),
        ...extractedData.registeredDomains.map((v): [PrevalenceScatterArtifactType, string] => ['registered_domain', v]),
        ...extractedData.ips.map((v): [PrevalenceScatterArtifactType, string] => ['ip', v]),
        ...extractedData.srcIps.map((v): [PrevalenceScatterArtifactType, string] => ['src_ip', v]),
        ...extractedData.webSrcIps.map((v): [PrevalenceScatterArtifactType, string] => ['web_src_ip', v]),
        ...extractedData.processes.map((v): [PrevalenceScatterArtifactType, string] => ['process_name', v]),
        ...extractedData.parentChildProcesses.map((v): [PrevalenceScatterArtifactType, string] => ['parent_child_process', v]),
      ];
      const chunks: Array<Array<[PrevalenceScatterArtifactType, string]>> = [];
      for (let i = 0; i < tagged.length; i += RARITY_BATCH_SIZE) chunks.push(tagged.slice(i, i + RARITY_BATCH_SIZE));

      const chunkResponses = await mapLimit(chunks, RARITY_MAX_CONCURRENT, (chunk) =>
        fetchScatterDataRef.current({
          artifacts: {
            hashes: chunk.filter(([t]) => t === 'hash').map(([, v]) => v),
            domains: chunk.filter(([t]) => t === 'domain').map(([, v]) => v),
            ips: chunk.filter(([t]) => t === 'ip').map(([, v]) => v),
            registered_domains: chunk.filter(([t]) => t === 'registered_domain').map(([, v]) => v),
            src_ips: chunk.filter(([t]) => t === 'src_ip').map(([, v]) => v),
            web_src_ips: chunk.filter(([t]) => t === 'web_src_ip').map(([, v]) => v),
            processes: chunk.filter(([t]) => t === 'process_name').map(([, v]) => v),
            parent_child_processes: chunk.filter(([t]) => t === 'parent_child_process').map(([, v]) => v),
          },
          window: timeWindow,
        }),
      );
      const response = {
        hash_points: chunkResponses.flatMap((r) => r.hash_points ?? []),
        domain_points: chunkResponses.flatMap((r) => r.domain_points ?? []),
        ip_points: chunkResponses.flatMap((r) => r.ip_points ?? []),
        registered_domain_points: chunkResponses.flatMap((r) => r.registered_domain_points ?? []),
        src_ip_points: chunkResponses.flatMap((r) => r.src_ip_points ?? []),
        web_src_ip_points: chunkResponses.flatMap((r) => r.web_src_ip_points ?? []),
        process_points: chunkResponses.flatMap((r) => r.process_points ?? []),
        parent_child_points: chunkResponses.flatMap((r) => r.parent_child_points ?? []),
        rarity_threshold: chunkResponses[0]?.rarity_threshold ?? 3,
      };

      // Build lookup maps for prevalence data (host_count, is_rare, env first_seen, etc.).
      // host_count null = unknown (prevalence still warming / partial for this
      // window): no entry, left unbaselined rather than plotted as a zero.
      // NAN-5662: a host_count 0 MISS is normalized to not-rare with no env
      // first-seen (the backend placeholder says is_rare + first_seen=now);
      // only the in-window observation below may call a miss rare.
      const toPrevalenceMap = (points: typeof response.hash_points) => {
        const map = new Map<string, BaselinePrevalence>();
        for (const p of points) {
          const baseline = baselineFromScatterPoint(p);
          if (baseline) map.set(p.artifact.toLowerCase(), baseline);
        }
        return map;
      };
      const hashPrevalenceMap = toPrevalenceMap(response.hash_points);
      const domainPrevalenceMap = toPrevalenceMap(response.domain_points);
      const ipPrevalenceMap = toPrevalenceMap(response.ip_points);
      const regDomainPrevalenceMap = toPrevalenceMap(response.registered_domain_points);
      const srcIpPrevalenceMap = toPrevalenceMap(response.src_ip_points);
      const webSrcIpPrevalenceMap = toPrevalenceMap(response.web_src_ip_points);
      const processPrevalenceMap = toPrevalenceMap(response.process_points);
      const parentChildPrevalenceMap = toPrevalenceMap(response.parent_child_points);

      // G22 / NAN-2361 layer 1: artifacts the baseline has nothing for get
      // their distinct-host count from the searched window instead.
      const unbaselined = (list: string[], map: Map<string, { hostCount: number }>) =>
        list.filter((a) => !((map.get(a)?.hostCount ?? 0) > 0));
      const observed = await fetchInWindowObservations(
        timeRange,
        unbaselined(extractedData.hashes, hashPrevalenceMap),
        unbaselined(extractedData.domains, domainPrevalenceMap),
        isOcsf,
      );
      const rarityThreshold = response.rarity_threshold;
      const withObservation = <T extends { hostCount: number; isRare: boolean }>(artifact: string, point: T): T & { inWindow?: boolean } =>
        applyInWindowObservation(point, observed.get(artifact), rarityThreshold);

      const mapKindPoints = (
        occurrences: ArtifactOccurrence[],
        prevalenceMap: Map<string, BaselinePrevalence>,
        artifactType: PrevalenceScatterArtifactType,
        applyObs = false,
      ): PrevalenceScatterData['hashPoints'] =>
        occurrences.map((occ) => {
          const prevalence = prevalenceMap.get(occ.artifact);
          const base = {
            artifact: occ.artifact,
            artifactType,
            hostCount: prevalence?.hostCount ?? 0,
            firstSeen: occ.eventTimestamp,
            lastSeen: occ.eventTimestamp,
            totalOccurrences: occ.occurrenceCount,
            isRare: prevalence?.isRare ?? false,
            prevalenceScore: prevalence?.prevalenceScore ?? 0,
            // NAN-1699: no event-time fallback — "new to env" must key off a REAL
            // env-first-seen, not the occurrence time, or every miss looks new.
            envFirstSeen: prevalence?.envFirstSeen,
          };
          return applyObs ? withObservation(occ.artifact, base) : base;
        });

      // Merge per-event timestamps (from extractedData) with environment-wide
      // prevalence stats (from API). X-axis uses event timestamps
      // so the scatter spreads across the search timeframe.
      const hashPoints = mapKindPoints(extractedData.hashOccurrences, hashPrevalenceMap, 'hash', true);
      const domainPoints = mapKindPoints(extractedData.domainOccurrences, domainPrevalenceMap, 'domain', true);
      const ipPoints = mapKindPoints(extractedData.ipOccurrences, ipPrevalenceMap, 'ip');
      // Only plot spool-tracked extended kinds when the backend returned points for
      // that kind, avoiding false hostCount: 0 ghost dots and untracked filter chips
      // on ClickHouse deployments that only track hashes, domains, and dest IPs.
      const registeredDomainPoints =
        response.registered_domain_points.length > 0
          ? mapKindPoints(extractedData.registeredDomainOccurrences, regDomainPrevalenceMap, 'registered_domain')
          : [];
      const srcIpPoints =
        response.src_ip_points.length > 0
          ? mapKindPoints(extractedData.srcIpOccurrences, srcIpPrevalenceMap, 'src_ip')
          : [];
      const webSrcIpPoints =
        response.web_src_ip_points.length > 0
          ? mapKindPoints(extractedData.webSrcIpOccurrences, webSrcIpPrevalenceMap, 'web_src_ip')
          : [];
      const processPoints =
        response.process_points.length > 0
          ? mapKindPoints(extractedData.processOccurrences, processPrevalenceMap, 'process_name')
          : [];
      const parentChildPoints =
        response.parent_child_points.length > 0
          ? mapKindPoints(
              extractedData.parentChildOccurrences,
              parentChildPrevalenceMap,
              'parent_child_process',
            )
          : [];

      setScatterData({
        hashPoints,
        domainPoints,
        ipPoints,
        registeredDomainPoints,
        srcIpPoints,
        webSrcIpPoints,
        processPoints,
        parentChildPoints,
        rarityThreshold,
      });
      lastFetchedKeyRef.current = currentKey;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load prevalence data');
      // NAN-1700: DON'T mark the key as fetched on failure, or the Retry button
      // (and a later re-open) hit the dedup guard and can never recover — mirror
      // the asset path which nulls it. More visible now that prefetch can fail in
      // the background before the analyst ever opens Rarity.
      lastFetchedKeyRef.current = null;
      setMode('timeline');
    } finally {
      setIsLoading(false);
    }
  // Note: fetchScatterData accessed via stable ref (fetchScatterDataRef) to avoid
  // cascading identity changes from useMutation on every render
  }, [extractedData, hasArtifacts, timeWindow, isAssetMode, assetContext, timeRange, buildScatterPoints, assetMaxHostCount, isOcsf, schemaReady]);

  // NAN-1700: PREFETCH prevalence as soon as a search yields artifacts — not
  // gated on the Rarity tab being open. The agg lookup can take a while, so
  // firing it non-blocking (fire-and-forget; results render independently) means
  // the scatter is already warm by the time the analyst switches to it, instead
  // of making them wait then. `loadScatterData`'s lastFetchedKeyRef dedups, so
  // this runs once per unique artifact-set/window. Still skip when the whole
  // timeline card is collapsed (nothing to warm for a hidden card).
  useEffect(() => {
    if (collapsed) return;
    // In asset mode, load when assetContext is available (artifacts come from backend)
    if (isAssetMode && assetContext) {
      loadScatterData();
    } else if (!isAssetMode && hasArtifacts) {
      // NAN-1701: don't auto-load rarity for large search windows — wait for the
      // explicit "Load rarity" click (rarityGatedByWindow).
      if (rarityGatedByWindow) return;
      loadScatterData();
    }
  }, [hasArtifacts, collapsed, loadScatterData, isAssetMode, assetContext, rarityGatedByWindow]);

  // NAN-1701: a new search / window resets the explicit-load opt-in, so a fresh
  // large-window search re-prompts instead of silently reusing the prior consent.
  useEffect(() => {
    setRarityManualLoad(false);
  }, [extractedData]);

  const handleArtifactClick = useCallback((artifact: string, artifactType: PrevalenceScatterArtifactType, timestamp?: Date) => {
    if (onArtifactFilter) onArtifactFilter(artifact, artifactType, timestamp);
    // In asset mode, stay on prevalence view (scrolling happens in AssetView)
    if (!isAssetMode) {
      setMode('timeline');
    }
  }, [onArtifactFilter, isAssetMode]);

  // In asset mode, slider changes trigger a server-side re-fetch
  // (debouncing is handled at the PrevalenceScatterPlot component level)
  const handleMaxHostCountChange = useCallback((newMax: number) => {
    if (!isAssetMode) return;
    setAssetMaxHostCount(newMax);
    lastFetchedKeyRef.current = null; // Force re-fetch
    loadScatterData(newMax);
  }, [isAssetMode, loadScatterData]);

  const handleSelectionChange = useCallback((selectedArtifacts: string[]) => {
    if (onSelectionFilter) onSelectionFilter(selectedArtifacts);
  }, [onSelectionFilter]);

  const allScatterPts = useMemo(
    () => (scatterData ? allScatterPoints(scatterData) : []),
    [scatterData],
  );
  const totalScatterArtifacts = allScatterPts.length;
  const rareCount = useMemo(
    () => allScatterPts.filter((p) => p.isRare).length,
    [allScatterPts],
  );

  return (
    <Card className="search-workspace-section bg-card border border-border rounded-lg">
      <CardContent className={collapsed ? "p-2 px-3.5" : "px-3.5 pt-2 pb-2"}>
        <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px] tracking-[0.12em] uppercase text-muted-foreground font-semibold">
          <div className="flex items-center gap-2 cursor-pointer min-w-0" onClick={onToggleCollapsed}>
            <div className="flex items-center gap-1.5 text-primary min-w-0">
              {mode === 'timeline' ? <LineChartIcon className="w-[12px] h-[12px] shrink-0"/> : <Fingerprint className="w-[12px] h-[12px] shrink-0"/>}
              <span className="truncate">{title || (mode === 'timeline' ? 'Event Stream' : 'Artifact Rarity')}</span>
              {!collapsed && mode === 'timeline' && !staticMode && (
                <span className="text-muted-foreground/50 font-medium normal-case tracking-[0.02em] ml-1.5 hidden md:inline truncate">
                  drag to zoom · bucket {formatBucketLabel(timelineData)}
                </span>
              )}
              {!collapsed && mode === 'prevalence' && scatterData && (
                <span className="text-muted-foreground/50 font-medium normal-case tracking-[0.02em] ml-1.5 hidden md:inline truncate">
                  <Term id="prevalence">prevalence</Term> across {totalScatterArtifacts.toLocaleString()} artifacts
                </span>
              )}
            </div>
            {mode === 'prevalence' && scatterData && (
              <Badge variant="outline" className="border-border text-muted-foreground text-[9.5px] tracking-[0.08em] font-medium h-[18px] px-1.5 py-0 ml-2">
                {totalScatterArtifacts} artifacts
              </Badge>
            )}
            {mode === 'prevalence' && rareCount > 0 && (
              <Badge variant="outline" className="bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30 text-[9.5px] tracking-[0.08em] font-medium h-[18px] px-1.5 py-0">
                <AlertTriangle className="w-2.5 h-2.5 mr-1" />{rareCount} rare
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {/* Chart type (bars/line/area) — compact icon toggle; only when
                stream mode is active + card expanded. Matches mockup's
                `streamMode` 2-button toggle, extended to 3 options. */}
            {!collapsed && mode === 'timeline' && (
              <div className="inline-flex items-center rounded-md border border-border bg-foreground/[0.03] p-0.5">
                <button
                  onClick={(e) => { e.stopPropagation(); onChartTypeChange('bar'); }}
                  aria-label="Bar chart"
                  className={cn(
                    'w-6 h-[22px] flex items-center justify-center rounded-sm transition-colors',
                    chartType === 'bar'
                      ? 'bg-primary/10 text-primary'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <ChartColumn className="w-[11px] h-[11px]" />
                </button>
                <button
                  onClick={(e) => { e.stopPropagation(); onChartTypeChange('line'); }}
                  aria-label="Line chart"
                  className={cn(
                    'w-6 h-[22px] flex items-center justify-center rounded-sm transition-colors',
                    chartType === 'line'
                      ? 'bg-primary/10 text-primary'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <TrendingUp className="w-[11px] h-[11px]" />
                </button>
                <button
                  onClick={(e) => { e.stopPropagation(); onChartTypeChange('area'); }}
                  aria-label="Area chart"
                  className={cn(
                    'w-6 h-[22px] flex items-center justify-center rounded-sm transition-colors',
                    chartType === 'area'
                      ? 'bg-primary/10 text-primary'
                      : 'text-muted-foreground hover:text-foreground'
                  )}
                >
                  <Activity className="w-[11px] h-[11px]" />
                </button>
              </div>
            )}
            {/* Stream/Rarity tabs — shadcn Tabs with mockup overrides.
                Hidden in static mode; disabled Rarity when no artifacts. */}
            {!staticMode && (
              <Tabs
                value={mode === 'timeline' ? 'stream' : 'rarity'}
                // NAN-1689: Rarity is available whenever a search has run — opening
                // it fetches full-field artifacts on demand (the slim table_view
                // rows can't be relied on to carry hashes/domains).
                onValueChange={(v) => setMode(v === 'stream' ? 'timeline' : 'prevalence')}
                onClick={(e) => e.stopPropagation()}
              >
                <TabsList className="h-auto rounded-md p-0.5 bg-foreground/[0.03] border border-border gap-0">
                  <TabsTrigger
                    value="stream"
                    data-testid="timeline-tab-stream"
                    className="h-auto rounded-sm py-0.5 px-2.5 text-[10.5px] tracking-[0.06em] gap-1.5 font-medium normal-case data-[state=active]:bg-primary/10 data-[state=active]:text-primary data-[state=inactive]:text-muted-foreground hover:text-foreground data-[state=active]:hover:text-primary"
                  >
                    <ChartColumn className="w-[11px] h-[11px]" />
                    <span className="hidden md:inline">Event Stream</span>
                  </TabsTrigger>
                  <TabsTrigger
                    value="rarity"
                    data-testid="timeline-tab-rarity"
                    disabled={!hasSearched && !isAssetMode}
                    title={
                      artifactFetchLoading
                        ? 'Finding artifacts…'
                        : !hasSearched && !isAssetMode
                          ? 'Run a search to see artifact rarity'
                          : 'Artifact Rarity'
                    }
                    className="h-auto rounded-sm py-0.5 px-2.5 text-[10.5px] tracking-[0.06em] gap-1.5 font-medium normal-case data-[state=active]:bg-primary/10 data-[state=active]:text-primary data-[state=inactive]:text-muted-foreground hover:text-foreground data-[state=active]:hover:text-primary"
                  >
                    <Fingerprint className="w-[11px] h-[11px]" />
                    <span className="hidden md:inline">Rarity</span>
                  </TabsTrigger>
                </TabsList>
              </Tabs>
            )}
            {/* Zoom controls — stream mode + expanded + interactive. Mockup
                doesn't show these but they're existing Search functionality. */}
            {!collapsed && mode === 'timeline' && !staticMode && (
              <div className="flex items-center gap-0.5">
                <button onClick={(e) => { e.stopPropagation(); onZoomIn(); }} className="p-1 rounded-sm transition-colors text-muted-foreground hover:text-foreground hover:bg-foreground/5" title="Zoom in"><ZoomIn className="w-[11px] h-[11px]" /></button>
                <button onClick={(e) => { e.stopPropagation(); onZoomOut(); }} className="p-1 rounded-sm transition-colors text-muted-foreground hover:text-foreground hover:bg-foreground/5" title="Zoom out"><ZoomOut className="w-[11px] h-[11px]" /></button>
                <button onClick={(e) => { e.stopPropagation(); onResetZoom(); }} className="p-1 rounded-sm transition-colors text-muted-foreground hover:text-foreground hover:bg-foreground/5" title="Reset"><RotateCcw className="w-[11px] h-[11px]" /></button>
              </div>
            )}
            {mode === 'prevalence' && isLoading && <LoadingIcon variant="sweep" className="w-3.5 h-3.5 text-muted-foreground" />}
            {isAssetMode && assetFilterActive && onClearAssetFilter && (
              <button
                onClick={(e) => { e.stopPropagation(); onClearAssetFilter(); }}
                className="flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-primary/10 text-primary hover:bg-primary/20 transition-colors"
              >
                <X className="w-3 h-3" />
                Clear scope
              </button>
            )}
            {/* Count label — only shown on Rarity (`N unique`), since Results
                already displays the event count in its header. */}
            {mode === 'prevalence' && (
              <span className="font-mono text-[11px] tracking-wide font-medium text-muted-foreground normal-case ml-1">
                <b className="text-foreground font-semibold tabular-nums">
                  {totalScatterArtifacts}
                </b>{' '}
                unique
              </span>
            )}
          </div>
        </div>
        {!collapsed && (
          <div className="mt-2">
            {mode === 'timeline' ? (
              <div className="select-none" style={{ userSelect: 'none' }} tabIndex={-1}>
                {resultCount !== undefined && shouldWarnRowShortfall({ eventCount, resultCount, isAggregate }) && (
                  <p className="text-xs font-mono text-muted-foreground mb-2 flex items-center gap-1">
                    <AlertTriangle className="w-3 h-3" />Stream sees {eventCount.toLocaleString()} hits; table returned {resultCount.toLocaleString()} rows
                  </p>
                )}
                {/* hl-chart: scoped target for the search-complete reveal
                    sweep (index.css, gated by .hl-wipe on the page root) */}
                <div data-testid="timeline-chart" className="hl-chart relative">
                <ResponsiveContainer width="100%" height={132}>
                  {chartType === 'bar' ? (
                    <BarChart
                      data={plotData}
                      barCategoryGap="5%"
                      onClick={staticMode ? undefined : handleChartClick}
                      onMouseDown={staticMode ? undefined : handleChartMouseDown}
                      onMouseMove={staticMode ? undefined : handleChartMouseMove}
                      onMouseUp={staticMode ? undefined : onMouseUp}
                      onMouseLeave={staticMode ? undefined : onMouseUp}
                      style={staticMode ? CHART_STYLE_STATIC : CHART_STYLE_DRAG}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                      <XAxis dataKey="x" type="number" domain={xDomain} ticks={xAxisTicks} tickFormatter={formatAxisLabel} stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} minTickGap={50} tick={AXIS_TICK} allowDataOverflow={true} />
                      <YAxis stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} width={55} tickFormatter={formatYAxisTick} tick={AXIS_TICK} />
                      <Tooltip content={tooltipContent} cursor={BAR_TOOLTIP_CURSOR} />
                      <Bar dataKey="events" fill="var(--primary)" radius={0} minPointSize={BAR_MIN_POINT_SIZE} />
                      {partialSpanAreas}
                      {dragArea}
                    </BarChart>
                  ) : chartType === 'line' ? (
                    <LineChart
                      data={seriesData}
                      onClick={staticMode ? undefined : handleChartClick}
                      onMouseDown={staticMode ? undefined : handleChartMouseDown}
                      onMouseMove={staticMode ? undefined : handleChartMouseMove}
                      onMouseUp={staticMode ? undefined : onMouseUp}
                      onMouseLeave={staticMode ? undefined : onMouseUp}
                      style={staticMode ? CHART_STYLE_STATIC : CHART_STYLE_DRAG}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                      <XAxis dataKey="x" type="number" domain={xDomain} ticks={xAxisTicks} tickFormatter={formatAxisLabel} stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} minTickGap={30} tick={AXIS_TICK} allowDataOverflow={true} />
                      <YAxis stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} width={55} tickFormatter={formatYAxisTick} tick={AXIS_TICK} />
                      <Tooltip content={tooltipContent} />
                      <Line type="linear" dataKey="solid" stroke="var(--primary)" strokeWidth={2} dot={renderLineDot} activeDot={LINE_ACTIVE_DOT} />
                      <Line type="linear" dataKey="leadingPartial" stroke="var(--primary)" strokeOpacity={0.5} strokeDasharray="3 3" strokeWidth={2} dot={renderLineDot} activeDot={LINE_ACTIVE_DOT} />
                      <Line type="linear" dataKey="trailingPartial" stroke="var(--primary)" strokeOpacity={0.5} strokeDasharray="3 3" strokeWidth={2} dot={renderLineDot} activeDot={LINE_ACTIVE_DOT} />
                      {dragArea}
                    </LineChart>
                  ) : (
                    <AreaChart
                      data={seriesData}
                      onClick={staticMode ? undefined : handleChartClick}
                      onMouseDown={staticMode ? undefined : handleChartMouseDown}
                      onMouseMove={staticMode ? undefined : handleChartMouseMove}
                      onMouseUp={staticMode ? undefined : onMouseUp}
                      onMouseLeave={staticMode ? undefined : onMouseUp}
                      style={staticMode ? CHART_STYLE_STATIC : CHART_STYLE_DRAG}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                      <XAxis dataKey="x" type="number" domain={xDomain} ticks={xAxisTicks} tickFormatter={formatAxisLabel} stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} minTickGap={30} tick={AXIS_TICK} allowDataOverflow={true} />
                      <YAxis stroke={CHART_AXIS_LINE} fontSize={10} tickLine={false} axisLine={false} width={55} tickFormatter={formatYAxisTick} tick={AXIS_TICK} />
                      <Tooltip content={tooltipContent} />
                      <Area type="linear" dataKey="solid" stroke="var(--primary)" strokeWidth={2} fill="var(--primary)" fillOpacity={0.2} />
                      <Area type="linear" dataKey="leadingPartial" stroke="var(--primary)" strokeWidth={2} strokeOpacity={0.5} strokeDasharray="3 3" fill="var(--primary)" fillOpacity={0.07} />
                      <Area type="linear" dataKey="trailingPartial" stroke="var(--primary)" strokeWidth={2} strokeOpacity={0.5} strokeDasharray="3 3" fill="var(--primary)" fillOpacity={0.07} />
                      {dragArea}
                    </AreaChart>
                  )}
                </ResponsiveContainer>
                </div>
              </div>
            ) : (
              <div>
                {error ? (
                  <div className="flex items-center justify-center py-8 text-red-700 dark:text-red-400 text-sm">
                    <AlertTriangle className="w-4 h-4 mr-2" />{error}
                    <Button variant="ghost" size="sm" onClick={() => loadScatterData()} className="ml-4 text-muted-foreground hover:text-primary"><RefreshCw className="w-3 h-3" />Retry query</Button>
                  </div>
                ) : rarityGatedByWindow ? (
                  // NAN-1701: large window — don't auto-score; require an explicit
                  // load. Gate on rarityGatedByWindow alone (not `&& !scatterData`)
                  // so a prior small-window search's stale dots don't linger here.
                  <div className="flex flex-col items-center justify-center py-8 gap-2 text-center px-4">
                    <div className="text-muted-foreground text-sm">Rarity auto-loads for windows ≤ {RARITY_AUTO_MAX_HOURS}h</div>
                    <div className="text-muted-foreground/70 text-xs max-w-md">
                      This search spans <span className="font-mono">{searchWindowHours != null ? (searchWindowHours >= 24 ? `${Math.round(searchWindowHours / 24)}d` : `${Math.round(searchWindowHours)}h`) : ''}</span>; scoring a wide window is heavier.
                    </div>
                    {/* Only flip the opt-in flag — the prefetch effect (which depends
                        on rarityGatedByWindow) fires the single load, so we don't
                        double-fetch by also calling loadScatterData() here. */}
                    <Button variant="outline" size="sm" onClick={() => setRarityManualLoad(true)} className="mt-1"><Fingerprint className="w-3 h-3" />Load rarity anyway</Button>
                  </div>
                ) : (scatterData ?? pendingScatterData) ? (
                  // NAN-1700: render immediately with pending points (event-time
                  // positions) and let the enriched scatterData animate the rarity
                  // in when it lands — no full-panel spinner blocking the view.
                  <>
                    {extractedData.droppedCount > 0 && (
                      <div className="text-[10px] text-amber-400/80 text-center pb-1">
                        showing first {RARITY_MAX_ARTIFACTS.toLocaleString()} of {(RARITY_MAX_ARTIFACTS + extractedData.droppedCount).toLocaleString()} artifacts; narrow the window to score the rest
                      </div>
                    )}
                    <PrevalenceScatterPlot data={(scatterData ?? pendingScatterData)!} onArtifactClick={handleArtifactClick} onSelectionChange={handleSelectionChange} height={180} loading={isLoading} timeRange={timeRange} onMaxHostCountChange={isAssetMode ? handleMaxHostCountChange : undefined} />
                  </>
                ) : (isLoading || artifactFetchLoading) ? (
                  <div className="flex items-center justify-center py-8 text-muted-foreground text-sm"><LoadingIcon variant="sweep" className="w-4 h-4 mr-2" />Loading rarity index...</div>
                ) : (
                  <div className="flex items-center justify-center py-8 text-muted-foreground text-sm">No rarity data available</div>
                )}
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// NAN-5950 (Sentry NANO-FRONTEND-3): memoized so a Search page re-render
// that changes none of its props (every keystroke in the query editor) does
// not re-render the chart. Search.tsx passes only stable props. The crash was
// "Maximum update depth exceeded", thrown from recharts' animation frame
// while the analyst typed during the bar animation.
export const TimelineVisualization = memo(TimelineVisualizationImpl);
