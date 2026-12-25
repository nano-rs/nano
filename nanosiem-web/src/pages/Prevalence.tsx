// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-563 — Runtime Prevalence (analytical) page. Ported to Wave 18+ dense aesthetic.
 *
 * Source of truth: design-ref/prevalence.html.
 * Eyebrow + 20px H1 + meta line; flat KPI tiles; flat filter bar; flat heatmap card
 * (wraps the existing PrevalenceExplorerHeatmap unchanged); flat artifacts table with
 * mono uppercase header strip and a 4-card facet grid in the expanded row.
 *
 * NOT to be confused with PrevalenceSettings.tsx (the rarity-thresholds admin page
 * shipped in Wave 20 as NAN-554 / #833).
 */

import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { useState, useEffect, useCallback, useMemo, useRef, Fragment } from 'react';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { prevalenceDrilldownFragment } from '@/lib/prevalence/pivot';
import { downloadPrevalenceExport } from '@/lib/prevalence/export';
import { useToast } from '@/hooks/use-toast';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import {
  AlertOctagon,
  ArrowDownLeft,
  ArrowUpRight,
  GitBranch,
  Hash,
  Globe,
  Layers,
  Server,
  RefreshCw,
  Search,
  Clock,
  ShieldAlert,
  Download,
  ChevronLeft,
  ChevronRight,
  ChevronDown,
  Terminal,
  User,
  Cpu,
  Tag,
  Wifi,
  MapPin,
  Filter,
  Grid as GridIcon,
  FileText,
  ShieldCheck,
  Store,
  Activity,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useArtifactExplorer, useArtifactDetail, useArtifactLookup } from '@/hooks/use-api';
import { formatUTCCompact, formatRelativeCompact, buildHeatmapDays, expandPackedDaily } from '@/lib/date-utils';
import { trailingWindowTitle } from '@/lib/time-range';
import { PrevalenceExplorerHeatmap } from '@/components/prevalence';
import {
  PREVALENCE_STATUS_POLL_MS,
  UNKNOWN_HOSTS_LABEL,
  HOST_COUNT_BASELINE_LABEL,
  prevalenceStatusLabel,
  shouldPollPrevalence,
} from '@/lib/prevalence/coverageStatus';
import {
  detectArtifact,
  detectBulkArtifacts,
  artifactKindLabel,
  type DetectedArtifact,
} from '@/lib/prevalence-detect';
import type { PrevalenceData, PrevalenceArtifactType } from '@/lib/api/types';
import { X } from 'lucide-react';
import { RuleActivityHeatmap } from '@/components/detection/RuleActivityHeatmap';
import type {
  ArtifactExplorerItem,
  ArtifactInlineContext,
  ArtifactProcessEntry,
} from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { Term } from '@/components/ui/term';

type TimeWindow = '1h' | '24h' | '7d' | '30d';
type ArtifactTypeFilter =
  | 'all'
  | 'hash'
  | 'domain'
  | 'registered_domain'
  | 'ip'
  | 'src_ip'
  | 'web_src_ip'
  | 'process_name'
  | 'parent_child_process';
type RiskFilter = 'all' | 'rare' | 'new';

const VALID_TIME_WINDOWS: ReadonlySet<string> = new Set<TimeWindow>(['1h', '24h', '7d', '30d']);
const VALID_ARTIFACT_TYPES: ReadonlySet<string> = new Set<ArtifactTypeFilter>([
  'all',
  'hash',
  'domain',
  'registered_domain',
  'ip',
  'src_ip',
  'web_src_ip',
  'process_name',
  'parent_child_process',
]);
const VALID_RISK_FILTERS: ReadonlySet<string> = new Set<RiskFilter>(['all', 'rare', 'new']);

function parseTimeWindow(raw: string | null): TimeWindow {
  return raw && VALID_TIME_WINDOWS.has(raw) ? (raw as TimeWindow) : '1h';
}

function parseArtifactType(raw: string | null): ArtifactTypeFilter {
  return raw && VALID_ARTIFACT_TYPES.has(raw) ? (raw as ArtifactTypeFilter) : 'all';
}

function parseRiskFilter(raw: string | null): RiskFilter {
  return raw && VALID_RISK_FILTERS.has(raw) ? (raw as RiskFilter) : 'all';
}

function parsePageIndex(raw: string | null): number {
  if (!raw) return 0;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n >= 1 ? n - 1 : 0;
}

const PAGE_SIZE = 50;
const NEW_ARTIFACT_WINDOW_MS = 24 * 60 * 60 * 1000;

const TIME_LABELS: Record<TimeWindow, string> = {
  '1h': 'Last 1 hour',
  '24h': 'Last 24 hours',
  '7d': 'Last 7 days',
  '30d': 'Last 30 days',
};

// NAN-3884: the pill stays relative; the resolved window is its hover text.
const TIME_WINDOW_MS: Record<TimeWindow, number> = {
  '1h': 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

const TYPE_LABELS: Record<ArtifactTypeFilter, string> = {
  all: 'All types',
  hash: 'File hashes',
  domain: 'Domains',
  registered_domain: 'Registered domains',
  ip: 'Dest IPs',
  src_ip: 'Source IPs',
  web_src_ip: 'Web source IPs',
  process_name: 'Processes',
  parent_child_process: 'Parent → Child',
};

const RISK_LABELS: Record<RiskFilter, string> = {
  all: 'All risk',
  rare: 'Rare',
  new: 'New',
};

function getArtifactTypeDisplay(type: string): { label: string; icon: typeof Hash } {
  switch (type) {
    case 'hash_md5':
    case 'hash_sha256':
    case 'hash_unknown':
    case 'hash':
      return { label: 'Hash', icon: Hash };
    case 'domain':
    case 'subdomain':
      return { label: 'Domain', icon: Globe };
    case 'registered_domain':
      return { label: 'eTLD+1', icon: Layers };
    case 'ip_address':
    case 'ip_address_private':
    case 'ip':
      return { label: 'Dest IP', icon: ArrowUpRight };
    case 'src_ip':
      return { label: 'Source IP', icon: ArrowDownLeft };
    case 'web_src_ip':
      return { label: 'Web IP', icon: Wifi };
    case 'process_name':
      return { label: 'Process', icon: Terminal };
    case 'parent_child_process':
      return { label: 'Parent → Child', icon: GitBranch };
    default:
      return { label: 'Host', icon: Server };
  }
}

function Eyebrow({ icon: Icon, children }: { icon: typeof GridIcon; children: React.ReactNode }) {
  return (
    <SectionLabel as="div" className="flex items-center gap-1.5">
      <Icon className="h-3 w-3 shrink-0" strokeWidth={1.5} aria-hidden="true" />
      {children}
    </SectionLabel>
  );
}

type KpiTone = 'danger' | 'warn' | 'brand';

function KpiTile({
  label,
  value,
  sub,
  icon: Icon,
  tone,
  loading,
  approximate = false,
}: {
  label: string;
  value: number;
  sub: string;
  icon: typeof AlertOctagon;
  tone: KpiTone;
  loading: boolean;
  /** Count is a floor over a capped fetch buffer — render as `N+`. */
  approximate?: boolean;
}) {
  const toneClasses =
    tone === 'danger'
      ? { fg: 'text-destructive', bg: 'bg-destructive/10', border: 'border-destructive/30' }
      : tone === 'warn'
        ? { fg: 'text-warning', bg: 'bg-warning/10', border: 'border-warning/30' }
        : { fg: 'text-primary', bg: 'bg-primary/10', border: 'border-primary/30' };

  return (
    <div className="flex items-start gap-3 rounded-md border border-border bg-card px-4 py-3.5 transition-colors hover:border-border/80">
      <div className="min-w-0 flex-1">
        <SectionLabel as="div">{label}</SectionLabel>
        <div
          className={cn('mt-1.5 font-semibold tabular-nums tracking-tight', toneClasses.fg)}
          style={{ fontSize: '32px', lineHeight: '1.05' }}
          title={
            approximate && !loading
              ? 'At least this many. There are more than nano can count here, so this is a lower bound.'
              : undefined
          }
        >
          {loading ? (
            <span className="text-muted-foreground/40">—</span>
          ) : (
            <>
              {value.toLocaleString()}
              {approximate && <span className="text-muted-foreground/70">+</span>}
            </>
          )}
        </div>
        <div className="mt-1 text-[11.5px] text-muted-foreground">{sub}</div>
      </div>
      <div
        className={cn(
          'flex h-9 w-9 shrink-0 items-center justify-center rounded-md border',
          toneClasses.border,
          toneClasses.bg,
        )}
      >
        <Icon className={cn('h-4 w-4', toneClasses.fg)} strokeWidth={1.5} aria-hidden="true" />
      </div>
    </div>
  );
}

function FilterPill({
  icon: Icon,
  value,
  options,
  onChange,
  ariaLabel,
  title,
}: {
  icon: typeof Clock;
  value: string;
  options: { value: string; label: string }[];
  onChange: (v: string) => void;
  ariaLabel: string;
  title?: string;
}) {
  const current = options.find((o) => o.value === value)?.label ?? value;
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger
        aria-label={ariaLabel}
        title={title}
        className="h-9 w-auto gap-1.5 rounded-md border border-border bg-card px-3 text-[12px] font-medium text-muted-foreground hover:bg-card/70 hover:text-foreground focus:ring-0 focus:ring-offset-0 [&>span]:flex [&>span]:items-center [&>span]:gap-1.5"
      >
        <SelectValue>
          <Icon className="h-3 w-3 text-muted-foreground" />
          <span className="whitespace-nowrap">{current}</span>
        </SelectValue>
      </SelectTrigger>
      <SelectContent>
        {options.map((opt) => (
          <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
            {opt.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function TagChip({ kind }: { kind: 'rare' | 'new' }) {
  const tone =
    kind === 'rare'
      ? 'border-destructive/30 bg-destructive/10 text-destructive'
      : 'border-primary/30 bg-primary/10 text-primary';
  return (
    <span
      className={cn(
        'inline-flex items-center rounded-sm border px-1.5 py-0.5 text-[10.5px] font-medium leading-none',
        tone,
      )}
    >
      {kind === 'rare' ? 'Rare' : 'New'}
    </span>
  );
}

function TypePill({ artifactType }: { artifactType: string }) {
  const info = getArtifactTypeDisplay(artifactType);
  const Icon = info.icon;
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap text-[11px] text-muted-foreground">
      <Icon className="h-3 w-3 shrink-0 text-muted-foreground/70" strokeWidth={1.5} aria-hidden="true" />
      {info.label}
    </span>
  );
}

// ============================================================================
// NAN-849 — inline subtitle rendering
//
// Every prevalence row now carries an optional `context` payload populated by
// the backend in a single bulk pass (see PrevalenceService::enrich_explorer_items).
// We render a single muted line beneath the artifact value so the row is
// scannable without expanding. Format varies by artifact_type — see the
// per-type helpers below. Missing fields degrade gracefully.
// ============================================================================

function truncate(s: string, max = 80): string {
  if (s.length <= max) return s;
  return s.slice(0, max - 1) + '…';
}

function formatHostsUsersParts(
  hosts: number,
  users: number | undefined,
): string[] {
  const hostStr = `${hosts.toLocaleString()} ${hosts === 1 ? 'host' : 'hosts'}`;
  if (users == null || users === 0) return [hostStr];
  return [hostStr, `${users.toLocaleString()} ${users === 1 ? 'user' : 'users'}`];
}

/** Build the inline subtitle parts for a prevalence row. Returns an empty list
 *  when there is no meaningful context to surface — the row renders without a
 *  subtitle rather than reserving empty vertical space. */
function buildSubtitleParts(artifact: ArtifactExplorerItem): string[] {
  const ctx: ArtifactInlineContext | undefined = artifact.context;
  const hostCount = artifact.host_count;

  // Hash artifacts: top file_name is the truer identity than process_name.
  // When the top process is a wrapper (svchost et al.), promote the
  // process+command-line summary because the file_name will repeat the
  // wrapper's DLL host name many times.
  if (artifact.artifact_type.startsWith('hash')) {
    if (ctx?.top_process_is_wrapper && ctx.top_process_name) {
      const cmd = ctx.top_command_line ? ` (${truncate(ctx.top_command_line, 48)})` : '';
      return [`${ctx.top_process_name}${cmd}`, ...formatHostsUsersParts(hostCount, ctx.user_count)];
    }
    if (ctx?.top_file_name) {
      return [ctx.top_file_name, ...formatHostsUsersParts(hostCount, ctx.user_count)];
    }
    return [];
  }

  // Process / parent->child artifacts: top command line or file name + host/user counts.
  if (
    artifact.artifact_type === 'process_name' ||
    artifact.artifact_type === 'parent_child_process'
  ) {
    const summary = formatHostsUsersParts(hostCount, ctx?.user_count);
    if (ctx?.top_command_line) {
      return [truncate(ctx.top_command_line, 56), ...summary];
    }
    if (ctx?.top_file_name) {
      return [ctx.top_file_name, ...summary];
    }
    return ctx?.top_source_type ? [...summary, ctx.top_source_type] : summary;
  }

  // IP artifacts (dst IP, src IP, web src IP): country + ASN org. Fall back gracefully when partial.
  if (
    artifact.artifact_type.startsWith('ip_address') ||
    artifact.artifact_type === 'src_ip' ||
    artifact.artifact_type === 'web_src_ip'
  ) {
    const parts: string[] = [];
    if (ctx?.country) parts.push(ctx.country);
    if (ctx?.asn || ctx?.asn_org) {
      const asnLabel = ctx.asn ? `AS${ctx.asn}` : '';
      const org = ctx.asn_org ?? '';
      parts.push([asnLabel, org].filter(Boolean).join(' ').trim());
    }
    if (parts.length === 0) {
      // Private or un-geolocated IPs — surface host/user counts + source type.
      const left = formatHostsUsersParts(hostCount, ctx?.user_count);
      return ctx?.top_source_type ? [...left, ctx.top_source_type] : left;
    }
    return parts;
  }

  // Domain / subdomain / registered domain (eTLD+1).
  if (
    artifact.artifact_type === 'domain' ||
    artifact.artifact_type === 'subdomain' ||
    artifact.artifact_type === 'registered_domain'
  ) {
    const left = formatHostsUsersParts(hostCount, ctx?.user_count);
    return ctx?.top_source_type ? [...left, ctx.top_source_type] : left;
  }

  // User / host / asset (fallthrough) — count + top source_type.
  const base = formatHostsUsersParts(hostCount, ctx?.user_count);
  return ctx?.top_source_type ? [...base, ctx.top_source_type] : base;
}

function StandalonePrevalenceChrome() {
  useDocumentTitle('Prevalence');
  useBreadcrumbTitle('Prevalence');
  return null;
}

export function Prevalence({ embedded = false }: { embedded?: boolean } = {}) {
  return (
    <>
      {!embedded && <StandalonePrevalenceChrome />}
      <PrevalenceContent embedded={embedded} />
    </>
  );
}

export function PrevalenceContent({ embedded = false }: { embedded?: boolean } = {}) {
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  // NAN-6140: the export endpoint needs prevalence:export; hide the button
  // rather than offering a download that only ever 403s.
  const { hasPermission } = useAuth();
  const canExport = hasPermission('prevalence:export');
  // Default to 1h — narrows the per-load aggregate scan to the most useful
  // triage window. 24h / 7d / 30d are still selectable from the dropdown.
  const [timeWindow, setTimeWindow] = useState<TimeWindow>(() =>
    embedded ? '1h' : parseTimeWindow(searchParams.get('window')),
  );
  const [artifactTypeFilter, setArtifactTypeFilter] = useState<ArtifactTypeFilter>(() =>
    embedded ? 'all' : parseArtifactType(searchParams.get('type')),
  );
  const [riskFilter, setRiskFilter] = useState<RiskFilter>(() =>
    embedded ? 'all' : parseRiskFilter(searchParams.get('risk')),
  );
  const initialQuery = embedded ? '' : (searchParams.get('q') ?? '');
  const [searchQuery, setSearchQuery] = useState(initialQuery);
  const [debouncedSearch, setDebouncedSearch] = useState(initialQuery);
  const [page, setPage] = useState(() =>
    embedded ? 0 : parsePageIndex(searchParams.get('page')),
  );
  const [expandedRows, setExpandedRows] = useState<Set<string>>(new Set());

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchQuery), 300);
    return () => clearTimeout(timer);
  }, [searchQuery]);

  const didMountFilters = useRef(false);
  useEffect(() => {
    if (!didMountFilters.current) {
      didMountFilters.current = true;
      return;
    }
    setPage(0);
  }, [timeWindow, artifactTypeFilter, riskFilter, debouncedSearch]);

  // Sync active filters to URL searchParams (`replace: true`) so views survive
  // refresh and link sharing. Disabled in embedded mode so host pages own URL.
  // Keep `searchParams` in a ref so external URL updates aren't overwritten by stale state.
  const searchParamsRef = useRef(searchParams);
  searchParamsRef.current = searchParams;
  useEffect(() => {
    if (embedded) return;
    const current = searchParamsRef.current;
    const next = new URLSearchParams(current);
    if (timeWindow !== '1h') next.set('window', timeWindow);
    else next.delete('window');
    if (artifactTypeFilter !== 'all') next.set('type', artifactTypeFilter);
    else next.delete('type');
    if (riskFilter !== 'all') next.set('risk', riskFilter);
    else next.delete('risk');
    const trimmed = debouncedSearch.trim();
    if (trimmed && !trimmed.includes('\n') && trimmed.length <= 512) {
      next.set('q', trimmed);
    } else {
      next.delete('q');
    }
    if (page > 0) next.set('page', String(page + 1));
    else next.delete('page');

    if (next.toString() !== current.toString()) {
      setSearchParams(next, { replace: true });
    }
  }, [embedded, timeWindow, artifactTypeFilter, riskFilter, debouncedSearch, page, setSearchParams]);

  // NAN-871: derive page mode from the debounced input so the same bar serves
  // browse / single-artifact lookup / bulk-paste lookup. `bulkDetected` only
  // populates when ≥2 valid artifacts are detected (paste-style); a single
  // valid artifact routes through `singleDetected`. When the user has explicitly
  // scoped the Explorer table via `artifactTypeFilter` (e.g. Processes, Src IPs,
  // Web Src IPs) or typed an executable basename (`powershell.exe`), default to
  // `browse` so substring filtering works across Explorer rows while offering
  // one-click toggling between direct lookup and Explorer table filtering.
  const [modeOverride, setModeOverride] = useState<{ key: string; mode: 'browse' | 'lookup' } | null>(null);
  const trimmedSearch = debouncedSearch.trim();
  const modeOverrideKey = `${trimmedSearch}|${artifactTypeFilter}`;
  const effectiveModeOverride = modeOverride?.key === modeOverrideKey ? modeOverride.mode : null;
  const bulkDetected = useMemo(
    () => detectBulkArtifacts(debouncedSearch),
    [debouncedSearch],
  );
  const singleDetected = useMemo<DetectedArtifact | null>(
    () => (bulkDetected.length >= 2 ? null : detectArtifact(trimmedSearch)),
    [trimmedSearch, bulkDetected],
  );
  const mode: 'browse' | 'lookup' | 'bulk' =
    bulkDetected.length >= 2
      ? 'bulk'
      : singleDetected
        ? effectiveModeOverride ??
          (artifactTypeFilter !== 'all' || singleDetected.kind === 'process_name' ? 'browse' : 'lookup')
        : 'browse';

  const clearSearch = useCallback(() => {
    setSearchQuery('');
    setDebouncedSearch('');
    setModeOverride(null);
  }, []);

  const { data, loading, error, refetch } = useArtifactExplorer({
    window: timeWindow,
    type: artifactTypeFilter === 'all' ? undefined : artifactTypeFilter,
    risk_level: riskFilter === 'all' ? undefined : riskFilter,
    // Only forward the search term in browse mode — in lookup/bulk we drive
    // results from the point-lookup endpoints below.
    search: mode === 'browse' ? (debouncedSearch || undefined) : undefined,
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
  });

  // Header stats for lookup/bulk modes. `useArtifactLookup` resolves to null
  // when artifacts is null/empty so the request short-circuits in browse mode.
  const lookupArtifacts =
    mode === 'lookup' && singleDetected
      ? [singleDetected.value]
      : mode === 'bulk'
        ? bulkDetected.map((d) => d.value)
        : null;
  const { data: lookupData, loading: lookupLoading, error: lookupError } = useArtifactLookup(
    lookupArtifacts,
    undefined,
  );

  const schemaMap = useSchemaFieldMap();
  const handleDrilldown = useCallback(
    (artifact: ArtifactExplorerItem) => {
      // NAN-4903: none until the schema profile is known (error toast instead).
      if (!schemaMap.ready) return schemaMap.guard(() => {})();
      // NAN-5704: on OCSF, every column the prevalence baseline counted this
      // artifact from, over the page's window; legacy UDM is unchanged.
      navigate(`/search#${prevalenceDrilldownFragment(schemaMap, artifact.artifact_type, artifact.artifact, timeWindow)}`);
    },
    [navigate, schemaMap, timeWindow],
  );

  const toggleRow = useCallback((key: string) => {
    setExpandedRows((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }, []);

  const rareCount = data?.rare_count ?? 0;
  const newCount = data?.new_count ?? 0;
  const highRiskCount = data?.high_risk_asset_count ?? 0;
  // P6: headline counts are floors when the fleet exceeds the fetch buffer.
  const countsApproximate = data?.counts_approximate ?? false;
  const artifacts = data?.artifacts ?? [];
  // Warming / stale / partial snapshot (NAN-4902 lane E): an empty list while
  // warming is "not yet", not "nothing rare".
  const snapshotStatus = prevalenceStatusLabel(data?.product_state);
  const pollSnapshot = shouldPollPrevalence(data?.product_state);
  useEffect(() => {
    if (!pollSnapshot) return;
    const timer = window.setTimeout(() => void refetch(), PREVALENCE_STATUS_POLL_MS);
    return () => window.clearTimeout(timer);
  }, [data, pollSnapshot, refetch]);
  const total = data?.total ?? 0;
  const totalPages = total > 0 ? Math.max(1, Math.ceil(total / PAGE_SIZE)) : 1;
  const heatmapArtifacts = artifacts.slice(0, 20);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{
        window?: TimeWindow;
        artifact_type?: ArtifactTypeFilter;
        risk?: RiskFilter;
        search?: string;
      }>({
        name: 'prevalence.filter',
        description: 'Filter the prevalence explorer by time window, artifact kind (all 8 kinds), risk level (rare/new), or search query.',
        params: {
          window: { type: 'enum', description: 'Time window', values: ['1h', '24h', '7d', '30d'] },
          artifact_type: {
            type: 'enum',
            description: 'Artifact kind filter',
            values: ['all', 'hash', 'domain', 'registered_domain', 'ip', 'src_ip', 'web_src_ip', 'process_name', 'parent_child_process'],
          },
          risk: { type: 'enum', description: 'Rarity/novelty filter', values: ['all', 'rare', 'new'] },
          search: { type: 'string', description: 'Artifact search or lookup term (empty clears)', maxLength: 512 },
        },
        permission: 'prevalence:view',
        mutates: false,
        run: async (p) => {
          if (p.window !== undefined) setTimeWindow(p.window);
          if (p.artifact_type !== undefined) setArtifactTypeFilter(p.artifact_type);
          if (p.risk !== undefined) setRiskFilter(p.risk);
          if (p.search !== undefined) {
            setSearchQuery(p.search);
            setDebouncedSearch(p.search);
          }
          return { summary: 'Updated prevalence filters' };
        },
      }),
    ],
    [],
  );

  usePivtPage({
    icon: 'Gauge',
    getContext: () => ({
      pageKey: 'prevalence',
      title: 'Prevalence Explorer',
      facts: [
        { label: 'window', value: TIME_LABELS[timeWindow] },
        { label: 'kind', value: TYPE_LABELS[artifactTypeFilter] },
        { label: 'risk', value: RISK_LABELS[riskFilter] },
        { label: 'artifacts', value: `${total.toLocaleString()} total, ${rareCount.toLocaleString()} rare, ${newCount.toLocaleString()} new` },
        ...(debouncedSearch ? [{ label: 'search', value: `${mode}: ${debouncedSearch}` }] : []),
      ],
      data: {
        mode,
        filters: {
          window: timeWindow,
          artifact_type: artifactTypeFilter,
          risk_level: riskFilter,
          search: debouncedSearch || null,
        },
        available_kinds: [
          'hash',
          'domain',
          'registered_domain',
          'ip',
          'src_ip',
          'web_src_ip',
          'process_name',
          'parent_child_process',
        ],
        counts: {
          total,
          rare: rareCount,
          new: newCount,
          high_risk_assets: highRiskCount,
          approximate: countsApproximate,
        },
        snapshot_status: snapshotStatus ?? null,
        artifacts: artifacts.slice(0, 15).map((a) => ({
          artifact: a.artifact,
          type: a.artifact_type,
          host_count: a.host_count,
          total_occurrences: a.total_occurrences,
          first_seen: a.first_seen,
          last_seen: a.last_seen,
          is_rare: a.is_rare,
          context: buildSubtitleParts(a).join(', ') || null,
        })),
        lookup_results:
          lookupData && mode !== 'browse'
            ? (lookupData.data ?? [])
                .slice(0, 10)
                .map((info) => ({
                  artifact: info.artifact,
                  type: info.artifact_type,
                  host_count: info.host_count,
                  total_occurrences: info.total_occurrences,
                  is_rare: info.is_rare,
                  first_seen: info.first_seen ?? null,
                }))
            : null,
      },
    }),
    actions: pivtActions,
    suggestions: [
      "What's the rarest or newest artifact on screen?",
      'Spot suspicious parent-child processes or unusual network targets',
      'Which artifacts here warrant a deeper Search pivot?',
    ],
  });

  // NAN-6140: fetched with the session's credentials and saved as a file;
  // `window.open` sent no bearer and hid every 401 / 403 / 500.
  const { toast } = useToast();
  const [exporting, setExporting] = useState(false);
  const onExport = useCallback(async () => {
    setExporting(true);
    try {
      await downloadPrevalenceExport({ window: timeWindow, type: artifactTypeFilter });
    } catch (e) {
      toast({
        title: 'Export failed',
        description: e instanceof Error ? e.message : String(e),
        variant: 'destructive',
      });
    } finally {
      setExporting(false);
    }
  }, [timeWindow, artifactTypeFilter, toast]);

  return (
    <TooltipProvider delayDuration={300}>
    <div className={cn('flex flex-col', embedded ? 'pt-3 pb-4' : 'px-6 pt-5 pb-6')}>
      {/* Header */}
      {embedded ? (
        <div className="flex items-center justify-between gap-3">
          <div className="font-mono text-[10.5px] text-muted-foreground">
            Fleet-wide artifact rarity across hashes, domains, IPs, and processes
          </div>
          {data && (
            <MetaRow
              className="tabular-nums"
              items={[
                <span
                  key="indicators"
                  title={
                    countsApproximate
                      ? 'At least this many. There are more than nano can count here, so this is a lower bound.'
                      : undefined
                  }
                >
                  <span className="font-medium text-foreground">
                    {total.toLocaleString()}
                    {countsApproximate && '+'}
                  </span>{' '}
                  indicators
                </span>,
              ]}
            />
          )}
        </div>
      ) : (
        <PageHeader
          breadcrumb={<><Term id="prevalence">Prevalence</Term> index</>}
          title="What's running across your fleet"
          description="Spot rare processes, domains, hashes, and network artifacts across your environment."
          meta={
            data ? (
              <MetaRow
                className="tabular-nums"
                items={[
                  <span
                    key="indicators"
                    title={
                      countsApproximate
                        ? 'At least this many. There are more than nano can count here, so this is a lower bound.'
                        : undefined
                    }
                  >
                    <span className="font-medium text-foreground">
                      {total.toLocaleString()}
                      {countsApproximate && '+'}
                    </span>{' '}
                    indicators
                  </span>,
                ]}
              />
            ) : undefined
          }
        />
      )}

      {/* KPI strip */}
      <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
        <KpiTile
          label="Rare artifacts"
          value={rareCount}
          sub="Below rarity threshold"
          icon={AlertOctagon}
          tone="danger"
          loading={loading && !data}
          approximate={countsApproximate}
        />
        <KpiTile
          label="New artifacts (24h)"
          value={newCount}
          sub="First seen in last 24 hours"
          icon={Activity}
          tone="brand"
          loading={loading && !data}
          approximate={countsApproximate}
        />
        {/* NAN-5326: `high_risk_asset_count` counts ARTIFACTS (rare + seen in
            24h), not hosts — 4 artifacts on 1 host read "4 assets". */}
        <KpiTile
          label="High-risk artifacts"
          value={highRiskCount}
          sub="Rare + active in last 24h"
          icon={ShieldAlert}
          tone="warn"
          loading={loading && !data}
          approximate={countsApproximate}
        />
      </div>

      {/* Filter bar */}
      <div className="mt-4 flex items-center gap-2.5">
        <div className="relative flex h-9 min-w-0 flex-1 items-center gap-2 rounded-md border border-border bg-card/40 px-3 transition-colors focus-within:bg-card/80 hover:bg-card/70">
          <Search className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
          <input
            // NAN-871: in bulk mode the raw paste value contains newlines that
            // a single-line `<input>` can't faithfully render — show the
            // placeholder ("N artifacts pasted") instead so the user gets a
            // truthful indicator. The actual paste lives in `searchQuery`
            // state and drives the bulk results table below.
            value={mode === 'bulk' ? '' : searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onPaste={(e) => {
              // NAN-871: when ≥2 newline-separated artifacts are pasted, swap
              // the search input wholesale instead of letting the browser drop
              // a multi-line blob into a single-line `<input>`. Mode-derivation
              // upstream picks up the bulk shape. Single-line pastes fall
              // through to default behavior (LookupTableView precedent).
              const text = e.clipboardData.getData('text/plain');
              if (!text.includes('\n')) return;
              const detected = detectBulkArtifacts(text);
              if (detected.length >= 2) {
                e.preventDefault();
                setSearchQuery(text);
              }
            }}
            placeholder={
              mode === 'browse'
                ? 'Search hashes, domains, IPs, processes, or paste parent->child…'
                : mode === 'lookup'
                  ? 'Looking up artifact…'
                  : `${bulkDetected.length} artifacts pasted. Looking up…`
            }
            className="flex-1 bg-transparent text-[13px] text-foreground outline-none placeholder:text-muted-foreground"
          />
          {(mode !== 'browse' || searchQuery.length > 0) && (
            <button
              type="button"
              onClick={clearSearch}
              aria-label="Clear search"
              className="flex h-5 w-5 shrink-0 items-center justify-center rounded text-muted-foreground transition-colors hover:bg-foreground/10 hover:text-foreground"
            >
              <X className="h-3 w-3" />
            </button>
          )}
        </div>
        {mode === 'browse' ? (
          <>
            {singleDetected && (
              <button
                type="button"
                onClick={() => setModeOverride({ key: modeOverrideKey, mode: 'lookup' })}
                className="flex h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-card px-3 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground"
              >
                <Search className="h-3.5 w-3.5" />
                Run direct lookup
              </button>
            )}
            <FilterPill
              icon={Clock}
              value={timeWindow}
              options={(Object.entries(TIME_LABELS) as [TimeWindow, string][]).map(([value, label]) => ({ value, label }))}
              onChange={(v) => setTimeWindow(v as TimeWindow)}
              ariaLabel="Time window"
              title={trailingWindowTitle(TIME_WINDOW_MS[timeWindow])}
            />
            <FilterPill
              icon={Filter}
              value={artifactTypeFilter}
              options={(Object.entries(TYPE_LABELS) as [ArtifactTypeFilter, string][]).map(([value, label]) => ({ value, label }))}
              onChange={(v) => setArtifactTypeFilter(v as ArtifactTypeFilter)}
              ariaLabel="Artifact type"
            />
            <FilterPill
              icon={ShieldAlert}
              value={riskFilter}
              options={(Object.entries(RISK_LABELS) as [RiskFilter, string][]).map(([value, label]) => ({ value, label }))}
              onChange={(v) => setRiskFilter(v as RiskFilter)}
              ariaLabel="Risk filter"
            />
            <button
              type="button"
              onClick={() => refetch()}
              disabled={loading}
              aria-label="Refresh"
              className="flex h-9 w-9 items-center justify-center rounded-md border border-border bg-card text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground disabled:opacity-50"
            >
              {loading ? <LoadingIcon className="h-3.5 w-3.5" /> : <RefreshCw className="h-3.5 w-3.5" />}
            </button>
            {canExport && (
            <button
              type="button"
              onClick={() => void onExport()}
              disabled={exporting}
              className="flex h-9 items-center gap-1.5 rounded-md border border-border bg-card px-3 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground disabled:opacity-50"
            >
              {exporting ? <LoadingIcon className="h-3.5 w-3.5" /> : <Download className="h-3.5 w-3.5" />}
              Export
            </button>
            )}
          </>
        ) : (
          <>
            {mode === 'lookup' && (
              <button
                type="button"
                onClick={() => setModeOverride({ key: modeOverrideKey, mode: 'browse' })}
                className="flex h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-card px-3 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground"
              >
                <Filter className="h-3.5 w-3.5" />
                Filter Explorer table instead
              </button>
            )}
            <button
              type="button"
              onClick={clearSearch}
              className="flex h-9 items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-card px-3 text-[12px] font-medium text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground"
            >
              <X className="h-3.5 w-3.5" />
              Clear search
            </button>
          </>
        )}
      </div>

      {/* NAN-871: lookup / bulk modes replace the browse experience entirely
          (heatmap + KPI table). `Clear search` returns to browse. */}
      {mode === 'lookup' && singleDetected && (
        <ArtifactLookupCard
          detected={singleDetected}
          lookupData={lookupData?.data?.[0]}
          lookupStatus={prevalenceStatusLabel(lookupData?.product_state)}
          lookupLoading={lookupLoading}
          lookupError={lookupError}
          timeWindow={timeWindow}
          onDrilldown={handleDrilldown}
          onBrowseTable={() => setModeOverride({ key: modeOverrideKey, mode: 'browse' })}
        />
      )}

      {mode === 'bulk' && (
        <BulkLookupTable
          detected={bulkDetected}
          lookupData={lookupData?.data ?? []}
          lookupLoading={lookupLoading}
          lookupError={lookupError}
          onSelectRow={(artifact) => {
            setSearchQuery(artifact);
            setDebouncedSearch(artifact);
            setModeOverride({ key: `${artifact.trim()}|${artifactTypeFilter}`, mode: 'lookup' });
          }}
        />
      )}

      {/* Heatmap card */}
      {mode === 'browse' && heatmapArtifacts.length > 0 && (
        <div className="mt-4 overflow-hidden rounded-md border border-border bg-card">
          <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
            <Eyebrow icon={GridIcon}>Artifact prevalence (per host)</Eyebrow>
            <span className="flex-1" />
            <MetaRow
              className="gap-x-3 text-[11px] tabular-nums"
              items={[
                <span key="count">
                  <span className="text-foreground">{heatmapArtifacts.length}</span> artifacts
                </span>,
                <span key="days">
                  <span className="text-foreground">30</span> days
                </span>,
                <span key="bucket">
                  Bucket <span className="font-mono text-foreground">1d</span>
                </span>,
              ]}
            />
            <div className="ml-2 flex items-center gap-1.5 text-[10.5px] text-muted-foreground">
              <span>Less</span>
              {[0.05, 0.25, 0.5, 0.75, 1].map((v, i) => (
                <span
                  key={i}
                  className="h-3 w-3 rounded-sm"
                  style={{
                    background:
                      v < 0.06
                        ? 'oklch(0.25 0 0)'
                        : `oklch(0.6 ${0.06 + v * 0.12} 250 / ${0.2 + v * 0.8})`,
                  }}
                />
              ))}
              <span>More</span>
            </div>
          </div>
          <div className="px-4 py-3">
            <PrevalenceExplorerHeatmap
              artifacts={heatmapArtifacts}
              timeWindow={timeWindow}
              onArtifactClick={handleDrilldown}
            />
          </div>
          <div className="flex items-center gap-4 border-t border-border bg-card/40 px-4 py-2 text-[11px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-destructive" />
              Rare
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-primary" />
              Common
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                className="h-2 w-2 rounded-sm border border-border"
                style={{ background: 'oklch(0.25 0 0)' }}
              />
              No activity
            </span>
            <span className="flex-1" />
            <MetaRow className="gap-x-3 text-[10.5px]" items={['Log scale', 'Per-host normalized']} />
          </div>
        </div>
      )}

      {/* Artifacts table */}
      {mode === 'browse' && (
      <div className="mt-4 overflow-hidden rounded-md border border-border bg-card">
        <div className="flex items-center gap-3 border-b border-border px-4 py-3">
          <div className="flex items-center gap-2">
            <Eyebrow icon={Hash}>Artifacts</Eyebrow>
            <span className="text-[11px] tabular-nums text-muted-foreground">{total.toLocaleString()}</span>
          </div>
          <span className="flex-1" />
          <div className="flex items-center gap-1 text-[11px] text-muted-foreground tabular-nums">
            <span>Page</span>
            <span className="text-foreground">{page + 1}</span>
            <span>/</span>
            <span>{totalPages}</span>
            <button
              type="button"
              onClick={() => setPage(Math.max(0, page - 1))}
              disabled={page === 0 || loading}
              aria-label="Previous page"
              className="ml-2 flex h-6 w-6 items-center justify-center rounded-md border border-border text-muted-foreground transition-colors hover:bg-foreground/5 hover:text-foreground disabled:opacity-40 disabled:hover:bg-transparent"
            >
              <ChevronLeft className="h-3 w-3" />
            </button>
            <button
              type="button"
              onClick={() => setPage(page + 1)}
              disabled={!data?.has_more || loading}
              aria-label="Next page"
              className="flex h-6 w-6 items-center justify-center rounded-md border border-border text-muted-foreground transition-colors hover:bg-foreground/5 hover:text-foreground disabled:opacity-40 disabled:hover:bg-transparent"
            >
              <ChevronRight className="h-3 w-3" />
            </button>
          </div>
        </div>

        {/* Column header strip */}
        <div
          className="grid items-center border-b border-border bg-card/40 text-[11px] font-medium text-muted-foreground"
          style={{ gridTemplateColumns: '20px minmax(0,1fr) 124px 80px 80px 130px 130px 200px' }}
        >
          <div className="px-2 py-2" />
          <div className="px-2 py-2"><Term id="artifact">Artifact</Term></div>
          <div className="px-2 py-2">Type</div>
          <div className="px-2 py-2 text-right"><Term id="prevalence-hosts">Hosts</Term></div>
          <div className="px-2 py-2 text-right">Count</div>
          <div className="px-2 py-2">First seen</div>
          <div className="px-2 py-2">Last seen</div>
          <div className="px-2 py-2">Activity (28d)</div>
        </div>

        {/* Body */}
        {error ? (
          <div className="px-4 py-12 text-center text-[12px] text-destructive">
            <AlertOctagon className="mx-auto mb-2 h-5 w-5" strokeWidth={1.5} />
            <p>{error.message}</p>
          </div>
        ) : loading && !data ? (
          <div className="px-4 py-12 text-center text-[12px] text-muted-foreground">
            <LoadingIcon className="mx-auto mb-2 h-5 w-5" />
            <p>Loading artifacts…</p>
          </div>
        ) : artifacts.length === 0 ? (
          <div className="px-4 py-12 text-center text-[12px] text-muted-foreground">
            <Search className="mx-auto mb-2 h-5 w-5 opacity-50" />
            <p role={snapshotStatus ? 'status' : undefined}>{snapshotStatus ?? 'No artifacts found'}</p>
          </div>
        ) : (
          <div className="divide-y divide-border">
            {snapshotStatus && (
              <p role="status" className="px-3 py-2 text-[11px] text-muted-foreground">
                {snapshotStatus}
              </p>
            )}
            {artifacts.map((artifact) => {
              const key = `${artifact.artifact}|${artifact.artifact_type}`;
              const isExpanded = expandedRows.has(key);
              return (
                <Fragment key={key}>
                  <ArtifactRow
                    artifact={artifact}
                    isExpanded={isExpanded}
                    onToggle={() => toggleRow(key)}
                    onDrilldown={handleDrilldown}
                  />
                  {isExpanded && (
                    <div className="border-t border-border bg-card/40 px-3 pt-3 pb-4">
                      <ExpandedArtifactDetail
                        artifact={artifact}
                        timeWindow={timeWindow}
                        onDrilldown={handleDrilldown}
                      />
                    </div>
                  )}
                </Fragment>
              );
            })}
          </div>
        )}
      </div>
      )}
    </div>
    </TooltipProvider>
  );
}

function ArtifactRow({
  artifact,
  isExpanded,
  onToggle,
  onDrilldown,
}: {
  artifact: ArtifactExplorerItem;
  isExpanded: boolean;
  onToggle: () => void;
  onDrilldown: (artifact: ArtifactExplorerItem) => void;
}) {
  const heatmapDays = useMemo(
    () => buildHeatmapDays(expandPackedDaily(artifact.daily_counts, artifact.daily_start)),
    [artifact.daily_counts, artifact.daily_start],
  );
  const isNew = useMemo(() => {
    const ageMs = Date.now() - new Date(artifact.first_seen).getTime();
    return ageMs < NEW_ARTIFACT_WINDOW_MS;
  }, [artifact.first_seen]);
  // NAN-849: single-line scannable subtitle. Built from the bulk `context`
  // shipped with each list row — no per-row fetch.
  const subtitleParts = useMemo(() => buildSubtitleParts(artifact), [artifact]);
  const subtitleTitle = subtitleParts.join(', ');

  return (
    <div
      role="button"
      tabIndex={0}
      onClick={onToggle}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          onToggle();
        }
      }}
      className="group grid cursor-pointer items-center text-[12px] transition-colors hover:bg-foreground/[0.025]"
      style={{ gridTemplateColumns: '20px minmax(0,1fr) 124px 80px 80px 130px 130px 200px' }}
    >
      <div className="px-2 py-2 text-muted-foreground">
        <ChevronDown className={cn('h-3 w-3 transition-transform', isExpanded ? '' : '-rotate-90')} />
      </div>
      <div className="flex min-w-0 flex-col justify-center gap-0.5 px-2 py-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <Tooltip>
            <TooltipTrigger asChild>
              <span className="truncate font-mono text-[12px] text-foreground">{artifact.artifact}</span>
            </TooltipTrigger>
            <TooltipContent side="top" align="start">
              <p className="max-w-[500px] break-all font-mono text-[11px]">{artifact.artifact}</p>
            </TooltipContent>
          </Tooltip>
          {artifact.is_rare && <TagChip kind="rare" />}
          {isNew && <TagChip kind="new" />}
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onDrilldown(artifact);
            }}
            aria-label="Search events"
            className="rounded-sm opacity-0 transition-opacity focus-visible:opacity-100 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary group-hover:opacity-100"
          >
            <Search className="h-3 w-3 text-muted-foreground hover:text-foreground" />
          </button>
        </div>
        {subtitleParts.length > 0 && (
          <div
            className="flex min-w-0 items-center gap-3 overflow-hidden text-[10.5px] text-muted-foreground/80"
            title={subtitleTitle}
          >
            {subtitleParts.map((part, idx) => (
              <span key={idx} className={idx === 0 ? 'truncate' : 'shrink-0 whitespace-nowrap tabular-nums'}>
                {part}
              </span>
            ))}
          </div>
        )}
      </div>
      <div className="px-2 py-2">
        <TypePill artifactType={artifact.artifact_type} />
      </div>
      <div className="px-2 py-2 text-right font-mono tabular-nums text-foreground">
        {artifact.host_count.toLocaleString()}
      </div>
      <div className="px-2 py-2 text-right font-mono tabular-nums text-foreground">
        {artifact.total_occurrences.toLocaleString()}
      </div>
      <div className="min-w-0 truncate px-2 py-2 font-mono text-[11px] text-muted-foreground">
        <Tooltip>
          <TooltipTrigger asChild>
            <span>{formatRelativeCompact(artifact.first_seen)}</span>
          </TooltipTrigger>
          <TooltipContent>
            <p>{formatUTCCompact(artifact.first_seen)}</p>
          </TooltipContent>
        </Tooltip>
      </div>
      <div className="min-w-0 truncate px-2 py-2 font-mono text-[11px] text-muted-foreground">
        <Tooltip>
          <TooltipTrigger asChild>
            <span>{formatRelativeCompact(artifact.last_seen)}</span>
          </TooltipTrigger>
          <TooltipContent>
            <p>{formatUTCCompact(artifact.last_seen)}</p>
          </TooltipContent>
        </Tooltip>
      </div>
      <div className="px-2 py-2">
        <RuleActivityHeatmap data={heatmapDays} />
      </div>
    </div>
  );
}

function FacetCard({
  icon: Icon,
  title,
  rows,
  mono,
}: {
  icon: typeof Server;
  title: string;
  rows: { name: string; meta?: string; value: number }[];
  mono?: boolean;
}) {
  return (
    <div className="rounded-md border border-border bg-card">
      <div className="flex items-center gap-1.5 border-b border-border px-2.5 py-1.5">
        <Icon className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
        <SectionLabel as="div">{title}</SectionLabel>
      </div>
      <div className="max-h-[200px] overflow-y-auto px-2 py-1.5">
        {rows.length === 0 ? (
          <div className="px-1 py-1 text-[11px] text-muted-foreground/60">none</div>
        ) : (
          rows.map((row, i) => (
            <div key={i} className="flex items-center gap-2 py-0.5">
              <div className="min-w-0 flex-1">
                <div
                  className={cn(
                    'truncate text-[11.5px] text-foreground',
                    mono && 'font-mono',
                  )}
                >
                  {row.name}
                </div>
                {row.meta && (
                  <div className="truncate font-mono text-[10px] text-muted-foreground/70">{row.meta}</div>
                )}
              </div>
              <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                {row.value.toLocaleString()}
              </span>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

function ExpandedArtifactDetail({
  artifact,
  timeWindow,
  onDrilldown,
}: {
  artifact: ArtifactExplorerItem;
  timeWindow: string;
  onDrilldown: (artifact: ArtifactExplorerItem) => void;
}) {
  const { data: detail, loading, error: detailError } = useArtifactDetail(
    artifact.artifact,
    timeWindow,
    artifact.artifact_type,
  );

  if (loading) {
    return (
      <div className="flex items-center justify-center py-6">
        <LoadingIcon className="h-4 w-4 text-primary" />
        <span className="ml-2 text-[11px] text-muted-foreground">Loading context…</span>
      </div>
    );
  }

  if (detailError) {
    return <PrevalenceErrorState title="Could not load artifact detail" error={detailError} />;
  }

  if (!detail) {
    return <div className="px-2 py-4 text-[11.5px] text-muted-foreground">No detail data available</div>;
  }

  const isHash = artifact.artifact_type.startsWith('hash');
  const isProcess =
    artifact.artifact_type === 'process_name' ||
    artifact.artifact_type === 'parent_child_process';
  const isIp =
    artifact.artifact_type.startsWith('ip_address') ||
    artifact.artifact_type === 'src_ip' ||
    artifact.artifact_type === 'web_src_ip';
  const isDomain =
    artifact.artifact_type === 'domain' ||
    artifact.artifact_type === 'subdomain' ||
    artifact.artifact_type === 'registered_domain';

  const cards: React.ReactNode[] = [];

  // NAN-849: for hashes, top_file_names is rendered FIRST because file_name
  // is the on-disk identity (`tiledatamodelsvc.dll`) — the truer answer for
  // "what is this thing?" than the running image, which is frequently a
  // wrapper like svchost.exe.
  if ((isHash || isProcess) && detail.top_file_names && detail.top_file_names.length > 0) {
    cards.push(
      <FacetCard
        key="file-names"
        icon={FileText}
        title={`File names (${detail.top_file_names.length})`}
        rows={detail.top_file_names.map((f) => ({ name: f.file_name, value: f.count }))}
        mono
      />,
    );
  }

  if (detail.top_hosts.length > 0) {
    cards.push(
      <FacetCard
        key="hosts"
        icon={Server}
        title={`Top hosts (${detail.top_hosts.length})`}
        rows={detail.top_hosts.map((h) => ({ name: h.host, value: h.count }))}
        mono
      />,
    );
  }

  if (detail.top_users.length > 0) {
    cards.push(
      <FacetCard
        key="users"
        icon={User}
        title={`Top users (${detail.top_users.length})`}
        rows={detail.top_users.map((u) => ({ name: u.user, value: u.count }))}
        mono
      />,
    );
  }

  if (detail.source_types.length > 0) {
    cards.push(
      <FacetCard
        key="sources"
        icon={Tag}
        title="Log sources"
        rows={detail.source_types.map((s) => ({ name: s.source_type, value: s.count }))}
        mono
      />,
    );
  }

  // NAN-849: process context with wrapper-grouping. Render for hashes,
  // process_name, and parent_child_process artifacts.
  if ((isHash || isProcess) && detail.processes && detail.processes.length > 0) {
    cards.push(
      <ProcessContextCard key="processes" processes={detail.processes} />,
    );
  }

  if ((isIp || isDomain) && detail.network && detail.network.length > 0) {
    cards.push(
      <FacetCard
        key="network"
        icon={Wifi}
        title={`Network context (${detail.network.length})`}
        rows={detail.network.map((n) => ({
          name: `${n.protocol}/${n.dest_port}`,
          value: n.count,
        }))}
        mono
      />,
    );
  }

  if ((isIp || isDomain) && detail.geo && detail.geo.length > 0) {
    cards.push(
      <FacetCard
        key="geo"
        icon={MapPin}
        title={`Geo / ASN (${detail.geo.length})`}
        rows={detail.geo.map((g) => ({
          name: g.country,
          meta: g.asn || 'Unknown ASN',
          value: g.count,
        }))}
      />,
    );
  }

  // NAN-849: threat-intel from configured IOC enrichments. When nothing is
  // returned we surface a small marketplace promotion below the cards
  // (rendered separately so it doesn't compete with real cards for layout).
  const hasThreatIntel = (detail.threat_intel?.length ?? 0) > 0;
  if (hasThreatIntel) {
    cards.push(
      <FacetCard
        key="threat-intel"
        icon={ShieldCheck}
        title={`Threat intelligence (${detail.threat_intel!.length})`}
        rows={detail.threat_intel!.map((t) => ({
          name: t.verdict,
          meta: t.source + (t.score != null ? ` (confidence ${t.score})` : ''),
          value: 1,
        }))}
        mono
      />,
    );
  }

  // NAN-849: marketplace promotion when no threat-intel verdict is
  // attached. The data-path is wired — empty just means "no feed matched"
  // or "no relevant feed is configured for this artifact_type". The link
  // to /marketplace is the actionable next step.
  const showMarketplacePromo = !hasThreatIntel;

  return (
    <div className="space-y-3">
      {cards.length === 0 ? (
        <p className="px-1 py-2 text-[11.5px] text-muted-foreground">No detail data found for this artifact</p>
      ) : (
        <div
          className="grid gap-3"
          style={{ gridTemplateColumns: `repeat(${Math.min(cards.length, 4)}, minmax(0, 1fr))` }}
        >
          {cards}
        </div>
      )}
      {showMarketplacePromo && (
        <a
          href="/marketplace"
          className="flex items-center gap-2 rounded-md border border-dashed border-border bg-card/40 px-3 py-2 text-[11.5px] text-muted-foreground transition-colors hover:border-border hover:bg-card/70 hover:text-foreground"
        >
          <Store className="h-3.5 w-3.5 text-muted-foreground/80" />
          <span className="flex-1 truncate">
            Connect AbuseIPDB, GreyNoise or VirusTotal for reputation
          </span>
          <ChevronRight className="h-3 w-3 text-muted-foreground/70" />
        </a>
      )}
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onDrilldown(artifact);
        }}
        className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[11.5px] text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground"
      >
        <Search className="h-3 w-3" />
        Search events
      </button>
    </div>
  );
}

// ============================================================================
// NAN-849 — ProcessContextCard
//
// Renders the per-hash process rows. Wrapper rows (svchost.exe, rundll32.exe,
// powershell.exe, etc.) are grouped under a single sub-heading so that 10
// `svchost.exe` rows read as "one host, many services" rather than 10
// identical-looking entries. Non-wrapper rows render flat the same way they
// always have.
// ============================================================================

function ProcessContextCard({ processes }: { processes: ArtifactProcessEntry[] }) {
  // Group consecutive wrapper-process rows that share the same image name.
  // The CH query orders rows DESC by count, so wrappers cluster naturally
  // when present.
  type Group =
    | { kind: 'flat'; row: ArtifactProcessEntry }
    | { kind: 'wrapper'; processName: string; rows: ArtifactProcessEntry[] };

  const groups: Group[] = [];
  for (const p of processes) {
    if (p.is_wrapper) {
      const last = groups[groups.length - 1];
      if (last && last.kind === 'wrapper' && last.processName.toLowerCase() === p.process_name.toLowerCase()) {
        last.rows.push(p);
        continue;
      }
      groups.push({ kind: 'wrapper', processName: p.process_name, rows: [p] });
    } else {
      groups.push({ kind: 'flat', row: p });
    }
  }

  return (
    <div className="rounded-md border border-border bg-card">
      <div className="flex items-center gap-1.5 border-b border-border px-2.5 py-1.5">
        <Cpu className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} aria-hidden="true" />
        <SectionLabel as="div">Process context ({processes.length})</SectionLabel>
      </div>
      <div className="max-h-[260px] overflow-y-auto px-2 py-1.5">
        {groups.map((g, i) =>
          g.kind === 'flat' ? (
            <ProcessRow key={`flat-${i}`} row={g.row} />
          ) : (
            <div key={`wrap-${i}`} className="my-1 first:mt-0">
              <div className="px-1 pb-0.5 text-[10.5px] font-medium text-muted-foreground">
                <span className="font-mono">{g.processName}</span>: split by command line ({g.rows.length})
              </div>
              <div className="border-l border-border/60 pl-2">
                {g.rows.map((r, j) => (
                  <ProcessRow key={`wrap-${i}-${j}`} row={r} />
                ))}
              </div>
            </div>
          ),
        )}
      </div>
    </div>
  );
}

function ProcessRow({ row }: { row: ArtifactProcessEntry }) {
  return (
    <div className="flex items-center gap-2 py-0.5">
      <div className="min-w-0 flex-1">
        <div className="truncate font-mono text-[11.5px] text-foreground">{row.process_name}</div>
        {row.command_line && (
          <div className="truncate font-mono text-[10px] text-muted-foreground/70" title={row.command_line}>
            {row.command_line}
          </div>
        )}
      </div>
      <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
        {row.count.toLocaleString()}
      </span>
    </div>
  );
}

// ============================================================================
// NAN-871 — Smart lookup mode (single artifact + bulk)
// ============================================================================

/** Adapt a `PrevalenceData` row from `/api/prevalence/bulk` into the
 * `ArtifactExplorerItem` shape `ExpandedArtifactDetail` / `handleDrilldown`
 * expect. Daily counts aren't fetched by the bulk endpoint — leave empty so
 * the heatmap-driven sparkline gracefully renders as zero activity. */
function explorerItemFromLookup(
  detected: DetectedArtifact,
  data: PrevalenceData | undefined,
): ArtifactExplorerItem {
  return {
    artifact: detected.value,
    artifact_type: data?.artifact_type ?? detected.kind,
    host_count: data?.host_count ?? 0,
    total_occurrences: data?.total_occurrences ?? 0,
    first_seen: data?.first_seen ?? '',
    last_seen: data?.last_seen ?? '',
    is_rare: data?.is_rare ?? false,
    prevalence_score: data?.prevalence_score ?? 0,
    daily_counts: [],
    daily_start: '',
  };
}

function TypeChip({ kind }: { kind: PrevalenceArtifactType }) {
  return (
    <span className="inline-flex h-5 items-center text-[11px] font-medium text-muted-foreground">
      {artifactKindLabel(kind)}
    </span>
  );
}

/**
 * NAN-6140: a failed prevalence request, said plainly. A 403 / 500 must never
 * read as "Not seen in this environment" or an empty result.
 */
function PrevalenceErrorState({ title, error }: { title: string; error: Error }) {
  return (
    <div role="alert" className="px-4 py-8 text-center text-[12px]">
      <AlertOctagon className="mx-auto mb-2 h-5 w-5 text-destructive" />
      <p className="text-destructive">{title}</p>
      <p className="mt-1 font-mono text-[11px] text-muted-foreground">{error.message}</p>
    </div>
  );
}

function ArtifactLookupCard({
  detected,
  lookupData,
  lookupStatus,
  lookupLoading,
  lookupError,
  timeWindow,
  onDrilldown,
  onBrowseTable,
}: {
  detected: DetectedArtifact;
  lookupData: PrevalenceData | undefined;
  lookupStatus: string | null;
  lookupLoading: boolean;
  /** NAN-6140: a failed lookup (403 / 500) is an error, never "Not seen". */
  lookupError?: Error | null;
  timeWindow: string;
  onDrilldown: (artifact: ArtifactExplorerItem) => void;
  onBrowseTable?: () => void;
}) {
  const item = useMemo(
    () => explorerItemFromLookup(detected, lookupData),
    [detected, lookupData],
  );
  const seen = (lookupData?.host_count ?? 0) > 0;
  // `host_count: null`: not found while prevalence does not cover the window.
  const unknown = lookupData != null && lookupData.host_count == null;

  return (
    <div className="mt-4 overflow-hidden rounded-md border border-border bg-card">
      {/* Header strip */}
      <div className="flex flex-wrap items-center gap-3 border-b border-border px-4 py-3">
        <TypeChip kind={lookupData?.artifact_type ?? detected.kind} />
        <div className="min-w-0 flex-1">
          <div className="truncate font-mono text-[13px] text-foreground">{detected.value}</div>
          <div className="mt-0.5 text-[11px] text-muted-foreground">
            {lookupLoading ? (
              'Looking up…'
            ) : lookupError ? (
              <span className="text-destructive">Lookup failed</span>
            ) : seen ? (
              <MetaRow
                className="gap-x-3 text-[11px] tabular-nums"
                items={[
                  <span key="hosts">
                    <span className="text-foreground" title={HOST_COUNT_BASELINE_LABEL}>
                      {(lookupData?.host_count ?? 0).toLocaleString()}
                    </span>{' '}
                    {lookupData?.host_count === 1 ? 'host' : 'hosts'}
                  </span>,
                  <span key="events">
                    <span className="text-foreground">
                      {(lookupData?.total_occurrences ?? 0).toLocaleString()}
                    </span>{' '}
                    {lookupData?.total_occurrences === 1 ? 'event' : 'events'}
                  </span>,
                  lookupData?.first_seen && (
                    <span key="first">
                      First <span className="font-mono text-foreground">{formatUTCCompact(lookupData.first_seen)}</span>
                    </span>
                  ),
                  lookupData?.last_seen && (
                    <span key="last">
                      Last <span className="font-mono text-foreground">{formatRelativeCompact(lookupData.last_seen)}</span>
                    </span>
                  ),
                ]}
              />
            ) : unknown ? (
              <span className="text-muted-foreground/70" title={lookupStatus ?? undefined}>
                {UNKNOWN_HOSTS_LABEL}
              </span>
            ) : (
              <span className="text-muted-foreground/70">Not seen in this environment</span>
            )}
          </div>
        </div>
        {lookupData?.is_rare && <TagChip kind="rare" />}
        <button
          type="button"
          onClick={() => onDrilldown(item)}
          disabled={!seen}
          className="inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[11.5px] text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground disabled:cursor-not-allowed disabled:opacity-40 disabled:hover:bg-card disabled:hover:text-muted-foreground"
        >
          <Search className="h-3 w-3" />
          Search events
        </button>
      </div>

      {/* Body: facet grid when seen, empty state when not */}
      <div className="px-3 pt-3 pb-4">
        {lookupLoading ? (
          <div className="flex items-center justify-center py-6">
            <LoadingIcon className="h-4 w-4 text-primary" />
            <span className="ml-2 text-[11px] text-muted-foreground">Looking up artifact…</span>
          </div>
        ) : lookupError ? (
          <PrevalenceErrorState title="Could not look up this artifact" error={lookupError} />
        ) : seen ? (
          <ExpandedArtifactDetail
            artifact={item}
            timeWindow={timeWindow}
            onDrilldown={onDrilldown}
          />
        ) : (
          <div className="px-4 py-10 text-center text-[12px] text-muted-foreground">
            <Search className="mx-auto mb-2 h-5 w-5 opacity-50" />
            <p>Not seen in this environment</p>
            <p className="mt-1 text-[11px] text-muted-foreground/70">No record in the retention window.</p>
            {onBrowseTable && (
              <button
                type="button"
                onClick={onBrowseTable}
                className="mt-3 inline-flex h-7 items-center gap-1.5 rounded-md border border-border bg-card px-2.5 text-[11.5px] text-muted-foreground transition-colors hover:bg-card/70 hover:text-foreground"
              >
                <Filter className="h-3 w-3" />
                Filter Explorer table for {detected.value}
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function BulkLookupTable({
  detected,
  lookupData,
  lookupLoading,
  lookupError,
  onSelectRow,
}: {
  detected: DetectedArtifact[];
  lookupData: PrevalenceData[];
  lookupLoading: boolean;
  /** NAN-6140: a failed lookup is shown as an error, not a column of "—". */
  lookupError?: Error | null;
  onSelectRow: (artifact: string) => void;
}) {
  // Index the API response by artifact value so we can pair each row in the
  // pasted list with its prevalence stats. The bulk endpoint may return rows
  // in a different order than the input — keying preserves the user's order.
  const byArtifact = useMemo(() => {
    const m = new Map<string, PrevalenceData>();
    for (const row of lookupData) m.set(row.artifact.toLowerCase(), row);
    return m;
  }, [lookupData]);

  return (
    <div className="mt-4 overflow-hidden rounded-md border border-border bg-card">
      <div className="flex items-center gap-2 border-b border-border px-4 py-3">
        <Eyebrow icon={Hash}>Bulk lookup</Eyebrow>
        <span className="text-[11px] tabular-nums text-muted-foreground">
          {detected.length.toLocaleString()} artifacts
        </span>
      </div>

      {/* Column header strip — mirrors the rare-artifacts table grid */}
      <div
        className="grid items-center border-b border-border bg-card/40 text-[11px] font-medium text-muted-foreground"
        style={{ gridTemplateColumns: 'minmax(0,1fr) 110px 80px 80px 140px 140px 80px' }}
      >
        <div className="px-3 py-2"><Term id="artifact">Artifact</Term></div>
        <div className="px-2 py-2">Type</div>
        <div className="px-2 py-2 text-right"><Term id="prevalence-hosts">Hosts</Term></div>
        <div className="px-2 py-2 text-right">Events</div>
        <div className="px-2 py-2">First seen</div>
        <div className="px-2 py-2">Last seen</div>
        <div className="px-2 py-2 text-right"><Term id="rare">Rare</Term></div>
      </div>

      {lookupLoading ? (
        <div className="px-4 py-12 text-center text-[12px] text-muted-foreground">
          <LoadingIcon className="mx-auto mb-2 h-5 w-5" />
          <p>Looking up artifacts…</p>
        </div>
      ) : lookupError ? (
        <PrevalenceErrorState title="Could not look up these artifacts" error={lookupError} />
      ) : (
        <div className="divide-y divide-border">
          {detected.map((d, i) => {
            const row = byArtifact.get(d.value.toLowerCase());
            const seen = (row?.host_count ?? 0) > 0;
            // `host_count: null` = unknown (prevalence still warming / partial).
            const unknown = row != null && row.host_count == null;
            return (
              <button
                key={`${d.value}-${i}`}
                type="button"
                onClick={() => onSelectRow(d.value)}
                className="grid w-full items-center text-left transition-colors hover:bg-card/40"
                style={{ gridTemplateColumns: 'minmax(0,1fr) 110px 80px 80px 140px 140px 80px' }}
              >
                <div className="truncate px-3 py-2 font-mono text-[12px] text-foreground" title={d.value}>
                  {d.value}
                </div>
                <div className="px-2 py-2">
                  <TypeChip kind={row?.artifact_type ?? d.kind} />
                </div>
                <div className="px-2 py-2 text-right font-mono text-[11.5px] tabular-nums text-foreground">
                  {seen ? (
                    (row?.host_count ?? 0).toLocaleString()
                  ) : unknown ? (
                    <span className="text-muted-foreground/60" title={UNKNOWN_HOSTS_LABEL}>
                      ?
                    </span>
                  ) : (
                    <span className="text-muted-foreground/60">—</span>
                  )}
                </div>
                <div className="px-2 py-2 text-right font-mono text-[11.5px] tabular-nums text-muted-foreground">
                  {seen ? (row?.total_occurrences ?? 0).toLocaleString() : <span className="text-muted-foreground/60">—</span>}
                </div>
                <div className="px-2 py-2 font-mono text-[11px] text-muted-foreground">
                  {seen && row?.first_seen ? formatUTCCompact(row.first_seen) : <span className="text-muted-foreground/60">—</span>}
                </div>
                <div className="px-2 py-2 font-mono text-[11px] text-muted-foreground">
                  {seen && row?.last_seen ? formatRelativeCompact(row.last_seen) : <span className="text-muted-foreground/60">—</span>}
                </div>
                <div className="px-2 py-2 text-right">
                  {row?.is_rare ? (
                    <TagChip kind="rare" />
                  ) : (
                    <span className="text-[11px] text-muted-foreground/60">—</span>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
