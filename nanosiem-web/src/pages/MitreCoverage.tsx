// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-516 / NAN-5850 / NAN-6152: unified MITRE ATT&CK coverage page.
// Kill-Chain Rows default view (tactic accordion + inline Technique Inspector
// Card), Gaps queue, and Plan sources / Telemetry planner. Every filter stays
// synced in the URL so any view is shareable, and `?tab=matrix` remains a
// supported alias for the Kill-Chain Rows default tab.
//
// Open core: no hunt layer. Hunts / Both views, hunt window, Start a hunt, and
// Run recon are hidden via capability + permission gates.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  AlertTriangle,
  ChevronDown,
  Download,
  Search as SearchIcon,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { catalogEmptyPhase } from '@/components/mitre/catalog-phase';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuth } from '@/contexts/AuthContext';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import { api } from '@/lib/api';
import {
  useMitreCoverage,
  useMitreData,
  useMitreQuarantine,
  type MitreQuarantinedMapping,
  type MitreSyncState,
} from '@/hooks/useMitreData';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { InfoTip } from '@/components/ui/info-tip';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { SectionLabel } from '@/components/ui/section-label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';

import { orderTactics } from '@/lib/mitre-tactics';
import { KillChainRows } from '@/components/mitre/KillChainRows';
import { buildTenantFeeds } from '@/components/mitre/coverage-planner-model';
import { TechniqueDetailSheet } from '@/components/mitre/TechniqueDetailSheet';
import { GapsTable } from '@/components/mitre/GapsTable';
import { TelemetryTab } from '@/components/mitre/TelemetryTab';
import {
  buildAttackNavigatorLayer,
  buildTechniqueCsv,
  downloadTextFile,
  printCoverageReport,
} from '@/components/mitre/mitre-export';
import {
  type TechniqueCoverage,
  ALL_RULE_MODES,
  countRulesByStatus,
  summarizeTechniqueCoverage,
} from '@/components/mitre/types';
import {
  type CoverageTab,
  type CoverageView,
  type GapKind,
  type HuntWindow,
  type KillChainGroup,
  type TechniqueLayers,
  type UnifiedCoverageState,
  DEFAULT_HUNT_WINDOW,
  GAP_KINDS,
  HUNT_WINDOWS,
  RULE_MODES,
  RULE_SEVERITIES,
  activeKillChainGroup,
  classesForGroup,
  countClasses,
  effectiveView,
  filterKey,
  gapLabel,
  hasNarrowingFilters,
  inGapQueue,
  isDimmed,
  matchesUnifiedFilters,
  parseCoverageParams,
  searchHaystack,
  techniqueLayers,
  techniqueSourceTypes,
  viewFellBack,
  writeCoverageParams,
} from '@/components/mitre/layers';
import { useHuntTechniqueCoverage } from '@/enterprise/hooks/use-hunt-technique-coverage';
import {
  CoverageHuntsSection,
  CoverageTechniqueBindings,
  CoverageTelemetryEnterprise,
  ReconMeta,
  ReconResultProvider,
  RunReconButton,
  useCoverageHuntActions,
} from '@/enterprise/components/coverage';
import { openPivtPanel } from '@/enterprise/components/pivt/commands/router';

// ----------------------------------------------------------------------------
// Unmapped-rules banner (NAN-1918).
// ----------------------------------------------------------------------------

function DroppedMappingsBanner({ mappings }: { mappings: MitreQuarantinedMapping[] }) {
  const [expanded, setExpanded] = useState(false);
  if (mappings.length === 0) return null;

  return (
    <div
      className="mx-4 sm:mx-5 mt-3 border border-warning/35 bg-warning/10 rounded-md"
      data-testid="dropped-mappings-banner"
    >
      <div className="flex items-start gap-2 px-3 py-2">
        <AlertTriangle className="w-4 h-4 mt-[1px] shrink-0 text-warning" strokeWidth={1.5} />
        <div className="min-w-0 flex-1">
          <p className="text-[12px] leading-snug">
            <span className="font-medium">
              {mappings.length} {mappings.length === 1 ? 'rule has' : 'rules have'} no ATT&amp;CK
              mapping
            </span>
            <span className="text-muted-foreground">
              {': '}an ATT&amp;CK catalog update removed{' '}
              {mappings.length === 1 ? 'its tag' : 'their tags'}, so the coverage figure below
              leaves {mappings.length === 1 ? 'it' : 'them'} out.
            </span>
          </p>
          <button
            type="button"
            onClick={() => setExpanded((open) => !open)}
            className="mt-1 text-[11px] text-muted-foreground hover:text-foreground underline underline-offset-2"
          >
            {expanded ? 'Hide' : 'Show'} affected rules
          </button>
          {expanded && (
            <ul className="mt-2 space-y-1 border-t border-warning/25 pt-2">
              {mappings.map((mapping) => (
                <li
                  key={mapping.id}
                  className="flex flex-wrap items-baseline gap-x-2.5 text-[11px]"
                >
                  <span className="font-mono text-[10.5px]">
                    {mapping.rule_name ?? mapping.rule_id ?? 'Rule name hidden'}
                  </span>
                  <span className="text-muted-foreground">was</span>
                  <span className="font-mono text-[10.5px] text-muted-foreground">
                    {[...mapping.original_tactics, ...mapping.original_techniques].join(' ') || '-'}
                  </span>
                  <span className="text-muted-foreground">{mapping.reason}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

// ----------------------------------------------------------------------------
// Toolbar search + filters popover + export menu.
// ----------------------------------------------------------------------------

const VIEW_LABEL: Record<CoverageView, string> = {
  detections: 'Detections',
  hunts: 'Hunts',
  both: 'Both',
  gaps: 'Highlight gaps',
};

const CHIP =
  'h-7 px-2.5 rounded-md border text-[11.5px] inline-flex items-center gap-1 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';

const SEARCH_DEBOUNCE_MS = 200;

function SearchInput({
  value,
  onCommit,
  placeholder,
}: {
  value: string;
  onCommit: (q: string) => void;
  placeholder: string;
}) {
  const [text, setText] = useState(value);
  const committed = useRef(value);

  useEffect(() => {
    if (value !== committed.current) {
      committed.current = value;
      setText(value);
    }
  }, [value]);

  useEffect(() => {
    if (text === committed.current) return undefined;
    const t = window.setTimeout(() => {
      committed.current = text;
      onCommit(text);
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(t);
  }, [text, onCommit]);

  return (
    <div className="relative flex items-center w-full sm:w-[250px] h-[34px] rounded-md border border-input-border bg-input px-2.5 gap-2 focus-within:border-primary/60 focus-within:ring-1 focus-within:ring-ring">
      <SearchIcon
        className="w-3.5 h-3.5 shrink-0 text-muted-foreground"
        strokeWidth={1.5}
        aria-hidden="true"
      />
      <input
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={placeholder}
        aria-label="Find a technique"
        data-testid="coverage-filter-q"
        className="flex-1 min-w-0 bg-transparent border-0 outline-none text-[12.5px] text-foreground placeholder:text-muted-foreground"
      />
      {text && (
        <button
          type="button"
          aria-label="Clear search"
          onClick={() => {
            setText('');
            committed.current = '';
            onCommit('');
          }}
          className="text-muted-foreground hover:text-foreground rounded-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
        >
          <X className="w-3.5 h-3.5" strokeWidth={1.5} />
        </button>
      )}
    </div>
  );
}

function toggled<T>(set: Set<T>, value: T): Set<T> {
  const next = new Set(set);
  if (next.has(value)) next.delete(value);
  else next.add(value);
  return next;
}

interface FiltersPopoverProps {
  tab: CoverageTab;
  state: UnifiedCoverageState;
  view: CoverageView;
  huntLayer: boolean;
  tactics: { id: string; name: string }[];
  sourceTypes: string[];
  activeFilterCount: number;
  update: (patch: Partial<UnifiedCoverageState>) => void;
  onResetFilters: () => void;
}

function FiltersPopover({
  tab,
  state,
  view,
  huntLayer,
  tactics,
  sourceTypes,
  activeFilterCount,
  update,
  onResetFilters,
}: FiltersPopoverProps) {
  const views: CoverageView[] = huntLayer
    ? ['detections', 'hunts', 'both', 'gaps']
    : ['detections', 'gaps'];
  const isGapsTab = tab === 'gaps';

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="sm"
          data-testid="coverage-filters-trigger"
          className={cn(
            'h-[34px] px-3 text-[12.5px] gap-1.5',
            activeFilterCount > 0 && 'border-primary/60',
          )}
        >
          <SlidersHorizontal className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
          <span>Filters</span>
          {activeFilterCount > 0 && (
            <span
              className="font-mono text-[11px] text-primary tabular-nums"
              data-testid="coverage-filters-count"
            >
              {activeFilterCount}
            </span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align="end"
        className="w-[340px] max-w-[calc(100vw-2rem)] p-3.5 space-y-3.5"
        data-testid="coverage-filters"
      >
        <div className="flex items-center justify-between gap-2">
          <span className="text-[12.5px] font-semibold text-foreground">Filter coverage</span>
          {activeFilterCount > 0 && (
            <button
              type="button"
              onClick={onResetFilters}
              data-testid="coverage-filters-reset"
              className="text-[11.5px] text-primary hover:underline"
            >
              Reset all
            </button>
          )}
        </div>

        {/* Rule mode */}
        <div className="space-y-1.5">
          <SectionLabel as="div">Rule mode</SectionLabel>
          <div
            className="flex flex-wrap gap-1.5"
            data-testid="coverage-filter-mode"
            role="group"
            aria-label="Rule mode"
          >
            {RULE_MODES.map((m) => {
              const on = state.modes.has(m);
              return (
                <button
                  key={m}
                  type="button"
                  aria-pressed={on}
                  data-testid={`coverage-filter-mode-${m}`}
                  onClick={() => update({ modes: toggled(state.modes, m) })}
                  className={cn(
                    CHIP,
                    'font-mono text-[11px]',
                    on
                      ? 'border-primary/60 bg-primary/10 text-foreground'
                      : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                  )}
                >
                  {m}
                </button>
              );
            })}
          </div>
        </div>

        {/* Severity */}
        <div className="space-y-1.5">
          <SectionLabel as="div">Rule severity</SectionLabel>
          <div
            className="flex flex-wrap gap-1.5"
            data-testid="coverage-filter-severity"
            role="group"
            aria-label="Rule severity"
          >
            {RULE_SEVERITIES.map((sev) => {
              const on = state.severities.has(sev);
              return (
                <button
                  key={sev}
                  type="button"
                  aria-pressed={on}
                  data-testid={`coverage-filter-severity-${sev}`}
                  onClick={() => update({ severities: toggled(state.severities, sev) })}
                  className={cn(
                    CHIP,
                    'capitalize',
                    on
                      ? 'border-primary/60 bg-primary/10 text-foreground'
                      : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                  )}
                >
                  {sev}
                </button>
              );
            })}
          </div>
        </div>

        {/* Coverage view (matrix/kill-chain only) */}
        {!isGapsTab && (
          <div className="space-y-1.5">
            <SectionLabel as="div">View mode</SectionLabel>
            <div
              className="flex flex-wrap gap-1.5"
              role="radiogroup"
              aria-label="Coverage view"
            >
              {views.map((v) => (
                <button
                  key={v}
                  type="button"
                  role="radio"
                  aria-checked={view === v}
                  data-testid={`coverage-view-${v}`}
                  onClick={() => update({ view: v })}
                  className={cn(
                    CHIP,
                    view === v
                      ? 'border-primary/60 bg-secondary text-foreground font-medium'
                      : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                  )}
                >
                  {VIEW_LABEL[v]}
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Gap kinds (when highlighting gaps or on Gaps tab) */}
        {(isGapsTab || view === 'gaps') && (
          <div className="space-y-1.5">
            <SectionLabel as="div">Gap kind</SectionLabel>
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Gap kind">
              {GAP_KINDS.map((g) => {
                const on = state.gaps.has(g);
                return (
                  <button
                    key={g}
                    type="button"
                    aria-pressed={on}
                    data-testid={`coverage-gap-chip-${g}`}
                    onClick={() => update({ gaps: toggled(state.gaps, g as GapKind) })}
                    className={cn(
                      CHIP,
                      on
                        ? 'border-warning/60 bg-warning/10 text-foreground'
                        : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                    )}
                  >
                    {gapLabel(g, huntLayer)}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Hunt window (enterprise only) */}
        {huntLayer && (
          <div className="space-y-1.5">
            <SectionLabel as="div">Hunt window</SectionLabel>
            <div
              className="flex flex-wrap gap-1.5"
              role="radiogroup"
              aria-label="Hunted in last"
              data-testid="coverage-filter-hunted"
            >
              {HUNT_WINDOWS.map((d) => (
                <button
                  key={d}
                  type="button"
                  role="radio"
                  aria-checked={state.hunted === d}
                  data-testid={`coverage-filter-hunted-${d}`}
                  onClick={() => update({ hunted: d as HuntWindow })}
                  className={cn(
                    CHIP,
                    'font-mono text-[11px]',
                    state.hunted === d
                      ? 'border-primary/60 bg-secondary text-foreground font-medium'
                      : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                  )}
                >
                  Last {d}d
                </button>
              ))}
            </div>
          </div>
        )}

        {/* Tactic */}
        <div className="space-y-1.5">
          <SectionLabel as="div">Tactic</SectionLabel>
          <Select
            value={state.tactic ?? '__all__'}
            onValueChange={(val) => update({ tactic: val === '__all__' ? null : val })}
          >
            <SelectTrigger
              className="h-8 text-[12px]"
              aria-label="Tactic"
              data-testid="coverage-filter-tactic"
            >
              <SelectValue placeholder="All tactics" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">All tactics</SelectItem>
              {tactics.map((t) => (
                <SelectItem key={t.id} value={t.id}>
                  {t.id} {t.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {/* Log source */}
        <div className="space-y-1.5">
          <SectionLabel as="div">
            Log source{' '}
            {state.sources.size > 0 && (
              <span className="font-mono text-[10.5px] text-primary">
                ({state.sources.size})
              </span>
            )}
          </SectionLabel>
          <div
            className="max-h-[160px] overflow-y-auto overscroll-contain rounded-md border border-border bg-background/60 p-1.5 space-y-1"
            data-testid="coverage-filter-source"
          >
            {sourceTypes.length === 0 ? (
              <div className="px-2 py-1 text-[11.5px] text-muted-foreground">
                No source types reported
              </div>
            ) : (
              sourceTypes.map((s) => {
                const checked = state.sources.has(s);
                return (
                  <label
                    key={s}
                    className="flex items-center gap-2 px-1.5 py-1 rounded-sm hover:bg-secondary/60 cursor-pointer"
                  >
                    <Checkbox
                      checked={checked}
                      onCheckedChange={() => update({ sources: toggled(state.sources, s) })}
                    />
                    <span className="font-mono text-[11px] text-foreground truncate">{s}</span>
                  </label>
                );
              })
            )}
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}

// ----------------------------------------------------------------------------
// Boot / seed window empty state.
// ----------------------------------------------------------------------------

const CATALOG_SYNC_POLL_MS = 10_000;

function CatalogEmptyState({
  syncState,
  catalogError,
  catalogLoading,
  onRetry,
}: {
  syncState: MitreSyncState | null;
  catalogError: string | null;
  catalogLoading: boolean;
  onRetry: () => void;
}) {
  const phase = catalogEmptyPhase(syncState, catalogError, catalogLoading);
  const syncing = phase === 'syncing';

  return (
    <div className="flex-1 flex items-center justify-center p-8">
      <div className="max-w-[460px] text-center flex flex-col items-center gap-3">
        {syncing ? (
          <>
            <LoadingIcon variant="sweep" className="w-8 h-8 text-muted-foreground" />
            <div className="text-[14px] font-semibold text-foreground">
              ATT&amp;CK catalog syncing…
            </div>
            <div className="text-[11.5px] text-muted-foreground leading-relaxed">
              Usually under a minute on first boot.
            </div>
          </>
        ) : (
          <>
            <AlertTriangle className="w-8 h-8 text-warning" strokeWidth={1.5} />
            <div className="text-[14px] font-semibold text-foreground">
              {phase === 'error'
                ? 'Could not load the ATT&CK catalog'
                : 'ATT&CK catalog unavailable'}
            </div>
            <div className="text-[11.5px] text-muted-foreground leading-relaxed">
              {phase === 'error'
                ? 'The catalog request failed. Retry, or check that the API is reachable.'
                : 'Not populated yet. Air-gapped or egress-restricted deployments must seed it first.'}
            </div>
            {catalogError || syncState?.last_error ? (
              <div
                role="alert"
                className="text-[10.5px] font-mono text-destructive break-words max-w-full"
              >
                {catalogError ?? syncState?.last_error}
              </div>
            ) : null}
            <Button variant="outline" size="sm" onClick={onRetry} className="h-7 text-[11.5px]">
              Retry
            </Button>
          </>
        )}
      </div>
    </div>
  );
}

// ----------------------------------------------------------------------------
// Page.
// ----------------------------------------------------------------------------

const ALL_MODES_FILTERS = { severity: [] as string[], mode: [...ALL_RULE_MODES] };

const TAB_LABEL: Record<CoverageTab, string> = {
  matrix: 'Kill chain',
  gaps: 'Gaps',
  telemetry: 'Sources',
};

export function MitreCoverage() {
  return (
    <ReconResultProvider>
      <MitreCoverageBody />
    </ReconResultProvider>
  );
}

function MitreCoverageBody() {
  useDocumentTitle('MITRE ATT&CK Coverage');
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const huntLayer = Boolean(capabilities.hunts) && hasPermission('hunts:view');

  const canCreateRule = hasPermission('detections:create');
  const canViewSources = hasPermission('log_sources:view');
  const canOnboard = hasPermission('log_sources:create');

  const [params, setParams] = useSearchParams();
  const state = useMemo(() => parseCoverageParams(params), [params]);
  const view = effectiveView(state.view, huntLayer);
  const fellBack = viewFellBack(state.view, huntLayer);

  const setParamsRef = useRef(setParams);
  setParamsRef.current = setParams;
  const update = useCallback((patch: Partial<UnifiedCoverageState>) => {
    setParamsRef.current(
      (prev) => writeCoverageParams({ ...parseCoverageParams(prev), ...patch }, prev),
      { replace: true },
    );
  }, []);

  const filterParams = filterKey(state);
  const filterState = useMemo(
    () => parseCoverageParams(new URLSearchParams(filterParams)),
    [filterParams],
  );

  const { data, loading, error, refetch: refetchCoverage } = useMitreCoverage(ALL_MODES_FILTERS);
  const {
    data: catalogData,
    loading: catalogLoading,
    error: catalogError,
    refetch: refetchCatalog,
  } = useMitreData();
  const retryLoad = useCallback(() => {
    void refetchCoverage?.();
    void refetchCatalog?.();
  }, [refetchCoverage, refetchCatalog]);

  const { mappings: quarantined } = useMitreQuarantine();
  const droppedMappings = useMemo(
    () => quarantined.filter((mapping) => mapping.repaired_at === null),
    [quarantined],
  );
  const hunts = useHuntTechniqueCoverage(state.hunted, huntLayer);
  const huntActions = useCoverageHuntActions();

  // Actual onboarded log sources + active onboarding feeds for Kill chain, Gaps, and Sources.
  const canFetchLogSources = canViewSources && typeof api.listLogSources === 'function';
  const logSourcesQuery = useQuery({
    queryKey: ['mitre-coverage', 'log-sources'],
    queryFn: async () => {
      try {
        return await api.listLogSources();
      } catch {
        return [];
      }
    },
    enabled: canFetchLogSources,
    staleTime: 60_000,
  });

  const canFetchOnboarding =
    canViewSources && typeof api.sourceOnboarding?.list === 'function';
  const onboardingQuery = useQuery({
    queryKey: ['mitre-coverage', 'source-onboarding'],
    queryFn: async () => {
      try {
        return await api.sourceOnboarding.list();
      } catch {
        return null;
      }
    },
    enabled: canFetchOnboarding,
    staleTime: 60_000,
  });

  const tenantFeeds = useMemo(
    () =>
      buildTenantFeeds({
        logSources: logSourcesQuery.data ?? [],
        onboardingItems: onboardingQuery.data?.items ?? [],
      }),
    [logSourcesQuery.data, onboardingQuery.data?.items],
  );

  const onboardedFeedCount = useMemo(
    () => tenantFeeds.filter((f) => f.origin === 'onboarded').length,
    [tenantFeeds],
  );
  const onboardingFeedCount = tenantFeeds.length - onboardedFeedCount;

  const techniques = useMemo(() => data?.techniques ?? [], [data?.techniques]);
  const tactics = useMemo(() => data?.tactics ?? [], [data?.tactics]);
  const techniqueById = useMemo(
    () => new Map(techniques.map((t) => [t.technique_id, t])),
    [techniques],
  );
  const tacticsById = useMemo(() => new Map(tactics.map((t) => [t.tactic_id, t])), [tactics]);

  const factsById = useMemo(() => {
    const now = Date.now();
    const map = new Map<string, TechniqueLayers>();
    techniques.forEach((t) => {
      map.set(
        t.technique_id,
        techniqueLayers(
          t,
          huntLayer ? hunts.data?.get(t.technique_id) ?? null : null,
          state.hunted,
          now,
        ),
      );
    });
    return map;
  }, [techniques, huntLayer, hunts.data, state.hunted]);

  const subsByParent = useMemo(() => {
    const map = new Map<string, TechniqueCoverage[]>();
    techniques
      .filter((t) => t.is_subtechnique && t.parent_id)
      .forEach((t) => {
        const list = map.get(t.parent_id!) ?? [];
        list.push(t);
        map.set(t.parent_id!, list);
      });
    return map;
  }, [techniques]);

  const coverageStats = useMemo(() => summarizeTechniqueCoverage(techniques), [techniques]);
  const ruleStatusCounts = useMemo(() => countRulesByStatus(techniques), [techniques]);
  const counts = useMemo(() => countClasses(factsById.values()), [factsById]);
  const total = data?.summary.total_techniques ?? coverageStats.total;

  const coveredTechniqueIds = useMemo(() => {
    const set = new Set<string>();
    factsById.forEach((f, id) => {
      if (f.live > 0) set.add(id.toUpperCase());
    });
    return set;
  }, [factsById]);

  const huntStats = useMemo(() => {
    let hunted = 0;
    let findings = 0;
    let ideas = 0;
    factsById.forEach((f) => {
      if (f.h === 'hunted') hunted += 1;
      findings += f.findings;
      ideas += f.layer?.rule_ideas.ready ?? 0;
    });
    return { hunted, findings, ideas };
  }, [factsById]);

  const searchIndex = useMemo(() => {
    const map = new Map<string, { sourceTypes: string[]; haystack: string }>();
    techniques.forEach((t) => {
      const layer = huntLayer ? hunts.data?.get(t.technique_id) ?? null : null;
      map.set(t.technique_id, {
        sourceTypes: techniqueSourceTypes(t),
        haystack: searchHaystack(t, layer),
      });
    });
    return map;
  }, [techniques, huntLayer, hunts.data]);

  const allSourceTypes = useMemo(() => {
    const set = new Set<string>();
    searchIndex.forEach((entry) => entry.sourceTypes.forEach((s) => set.add(s)));
    return set;
  }, [searchIndex]);

  const sourceTypes = useMemo(
    () => [...new Set([...allSourceTypes, ...filterState.sources])].sort(),
    [allSourceTypes, filterState.sources],
  );

  const tacticOptions = useMemo(
    () => orderTactics(tactics).map((t) => ({ id: t.tactic_id, name: t.tactic_name })),
    [tactics],
  );

  const matches = useCallback(
    (t: TechniqueCoverage) => {
      const facts = factsById.get(t.technique_id);
      if (!facts) return false;
      return matchesUnifiedFilters(
        t,
        { ...filterState, tactic: null },
        { layer: facts.layer, facts, ...searchIndex.get(t.technique_id) },
      );
    },
    [factsById, filterState, searchIndex],
  );

  const dimmed = useCallback(
    (f: TechniqueLayers) => isDimmed(view, filterState.gaps, f),
    [view, filterState.gaps],
  );

  const gapRows = useMemo(
    () =>
      techniques
        .map((technique) => ({ technique, facts: factsById.get(technique.technique_id)! }))
        .filter(
          ({ technique, facts }) =>
            facts &&
            matchesUnifiedFilters(technique, filterState, {
              layer: facts.layer,
              facts,
              ...searchIndex.get(technique.technique_id),
            }) &&
            inGapQueue(filterState.gaps, facts),
        ),
    [techniques, factsById, filterState, searchIndex],
  );

  const actionPerms = useMemo(
    () => ({ createRule: canCreateRule, viewSources: canViewSources, onboard: canOnboard }),
    [canCreateRule, canViewSources, canOnboard],
  );
  const regressed = useMemo(
    () => new Set(huntLayer ? hunts.recon?.regressed_to_blind ?? [] : []),
    [huntLayer, hunts.recon],
  );

  const selected = state.tech ? techniqueById.get(state.tech) ?? null : null;
  const parentOfSelected =
    selected?.is_subtechnique && selected.parent_id
      ? techniqueById.get(selected.parent_id) ?? null
      : null;
  const panelSubs = subsByParent.get((parentOfSelected ?? selected)?.technique_id ?? '') ?? [];
  const selectedFacts = selected ? factsById.get(selected.technique_id) : undefined;

  const openTechnique = useCallback(
    (_tacticId: string, techniqueId: string) => update({ tech: techniqueId }),
    [update],
  );
  const closePanel = useCallback(
    (open: boolean) => {
      if (!open) update({ tech: null });
    },
    [update],
  );

  const activeGroup = useMemo(
    () => activeKillChainGroup(state.classes, huntLayer),
    [state.classes, huntLayer],
  );

  const handleToggleGroup = useCallback(
    (group: KillChainGroup) => {
      if (activeGroup === group) {
        update({ classes: new Set() });
      } else {
        update({ classes: new Set(classesForGroup(group, huntLayer)) });
      }
    },
    [activeGroup, huntLayer, update],
  );

  const activeFilterCount =
    state.modes.size +
    state.severities.size +
    state.sources.size +
    state.gaps.size +
    (state.tactic ? 1 : 0) +
    (state.view ? 1 : 0) +
    (huntLayer && state.hunted !== DEFAULT_HUNT_WINDOW ? 1 : 0);

  const handleResetFilters = useCallback(() => {
    update({
      view: null,
      modes: new Set(),
      severities: new Set(),
      sources: new Set(),
      tactic: null,
      hunted: DEFAULT_HUNT_WINDOW,
      gaps: new Set(),
      classes: new Set(),
    });
  }, [update]);

  const version =
    catalogData?.sync_state?.release_version ?? catalogData?.last_sync?.version ?? null;

  const handleExportNavigator = useCallback(() => {
    const layer = buildAttackNavigatorLayer({
      techniques,
      factsById,
      tacticsById,
      huntLayer,
      version,
    });
    downloadTextFile(
      'nano-mitre-attack-navigator.json',
      JSON.stringify(layer, null, 2),
      'application/json',
    );
  }, [techniques, factsById, tacticsById, huntLayer, version]);

  const handleExportCsv = useCallback(() => {
    const csv = buildTechniqueCsv({
      techniques,
      factsById,
      tacticsById,
      huntLayer,
      version,
    });
    downloadTextFile('nano-mitre-techniques.csv', csv, 'text/csv;charset=utf-8');
  }, [techniques, factsById, tacticsById, huntLayer, version]);

  const pivtActions = useMemo(
    () => [
      definePivtAction<{ tab?: CoverageTab; view?: CoverageView; search?: string }>({
        name: 'mitre.filter',
        description:
          'Switch the MITRE coverage tab (matrix, gaps, telemetry), layer view, or search query.',
        params: {
          tab: { type: 'enum', description: 'Coverage tab', values: ['matrix', 'gaps', 'telemetry'] },
          view: {
            type: 'enum',
            description: 'Coverage layer view',
            values: huntLayer ? ['detections', 'hunts', 'both', 'gaps'] : ['detections', 'gaps'],
          },
          search: {
            type: 'string',
            description: 'Technique/tactic/source search text (empty clears)',
            maxLength: 200,
          },
        },
        permission: 'detections:view',
        mutates: false,
        run: async (p) => {
          const patch: Partial<UnifiedCoverageState> = {};
          if (p.tab !== undefined) patch.tab = p.tab;
          if (p.view !== undefined) patch.view = p.view;
          if (p.search !== undefined) patch.q = p.search;
          update(patch);
          return { summary: 'Updated MITRE coverage view' };
        },
      }),
    ],
    [huntLayer, update],
  );

  usePivtPage({
    icon: 'Grid',
    getContext: () => ({
      pageKey: 'mitre-coverage',
      title: selected
        ? `MITRE ${selected.technique_id} ${selected.technique_name}`
        : 'MITRE ATT&CK Coverage',
      entity: selected
        ? { kind: 'mitre_technique', id: selected.technique_id, name: selected.technique_name }
        : undefined,
      facts: [
        {
          label: 'coverage',
          value: `${coverageStats.percentage}% (${coverageStats.covered}/${total} techniques)`,
        },
        { label: 'view', value: `${TAB_LABEL[state.tab]} (${VIEW_LABEL[view]})` },
        {
          label: 'gaps',
          value: `${counts.huntable} ready without rule, ${counts.noTelemetry} rule without telemetry`,
        },
        ...(selected
          ? [{ label: 'selected', value: `${selected.technique_id} ${selected.technique_name}` }]
          : []),
      ],
      data: {
        tab: state.tab,
        view,
        hunt_layer: huntLayer,
        filters: { q: state.q || null, tactic: state.tactic ?? null, gaps: state.gaps },
        summary: {
          live_rule_pct: coverageStats.percentage,
          covered_techniques: coverageStats.covered,
          total_techniques: total,
          class_counts: counts,
          hunt_stats: huntLayer ? huntStats : null,
          dropped_mappings: droppedMappings.length,
        },
        selected_technique: selected
          ? {
              technique_id: selected.technique_id,
              technique_name: selected.technique_name,
              rule_count: selected.rule_count,
              coverage_class: selectedFacts?.cls ?? null,
            }
          : null,
        top_gaps: gapRows.slice(0, 15).map(({ technique, facts }) => ({
          technique_id: technique.technique_id,
          technique_name: technique.technique_name,
          rule_count: technique.rule_count,
          coverage_class: facts.cls,
        })),
      },
    }),
    actions: pivtActions,
    suggestions: selected
      ? [
          `Draft a detection for ${selected.technique_id} (${selected.technique_name})`,
          'What telemetry do we need for this technique?',
        ]
      : [
          "What's my highest-impact coverage gap?",
          'Which rules have no telemetry backing them?',
        ],
  });

  const catalogSyncing =
    !error &&
    !loading &&
    techniques.length === 0 &&
    catalogEmptyPhase(catalogData?.sync_state ?? null, catalogError, catalogLoading) === 'syncing';
  useEffect(() => {
    if (!catalogSyncing) return;
    const t = setInterval(retryLoad, CATALOG_SYNC_POLL_MS);
    return () => clearInterval(t);
  }, [catalogSyncing, retryLoad]);

  if (error) {
    return (
      <Card className="border-destructive/30 bg-destructive/10">
        <CardContent className="p-6" role="alert">
          <p className="text-destructive">Failed to load MITRE coverage data: {error}</p>
          <Button onClick={retryLoad} className="mt-4">
            Retry
          </Button>
        </CardContent>
      </Card>
    );
  }

  if (!loading && techniques.length === 0) {
    return (
      <div className="flex flex-col h-full min-h-0 -m-3">
        <CatalogEmptyState
          syncState={catalogData?.sync_state ?? null}
          catalogError={catalogError}
          catalogLoading={catalogLoading}
          onRetry={retryLoad}
        />
      </div>
    );
  }

  const tab = state.tab;

  return (
    <div
      className="flex h-full min-h-0 -m-3"
      data-testid="mitre-coverage-page"
      data-view={view}
      data-hunt-layer={huntLayer ? 'on' : 'off'}
    >
      <section className="flex-1 min-w-0 flex flex-col overflow-hidden">
        {/* Header + calm toolbar */}
        <div className="shrink-0 px-4 sm:px-5 pt-4">
          <PageHeader
            title={
              <>
                <Term id="mitre-attack">MITRE ATT&amp;CK</Term> coverage
              </>
            }
            meta={
              <MetaRow className="gap-x-3.5 text-[11px]" data-testid="coverage-meta">
                {version && <span className="font-mono text-foreground/80">{version}</span>}
                {canFetchLogSources && logSourcesQuery.isSuccess && (
                  <span>
                    <span className="font-mono text-foreground/80 tabular-nums">
                      {onboardedFeedCount}
                    </span>{' '}
                    {onboardedFeedCount === 1 ? 'source' : 'sources'} connected
                  </span>
                )}
                {onboardingFeedCount > 0 && (
                  <span>
                    <span className="font-mono text-foreground/80 tabular-nums">
                      {onboardingFeedCount}
                    </span>{' '}
                    onboarding
                  </span>
                )}
                {data?.summary.total_rules_with_mitre != null && (
                  <span>
                    <span className="font-mono text-foreground/80 tabular-nums">
                      {data.summary.total_rules_with_mitre}
                    </span>{' '}
                    rules mapped
                  </span>
                )}
                <span data-testid="mitre-rule-status-counts" className="inline-flex items-center gap-2.5">
                  <span data-testid="mitre-review-count" className="tabular-nums">
                    {ruleStatusCounts.review} in review
                  </span>
                  <span data-testid="mitre-disabled-count" className="tabular-nums">
                    {ruleStatusCounts.disabled} disabled
                  </span>
                  <InfoTip label="About in review and disabled" variant="inline">
                    In review counts rules in Staging mode. Disabled counts paused rules. Neither
                    counts toward coverage.
                  </InfoTip>
                </span>
                {huntLayer && (
                  <span>
                    hunts in last{' '}
                    <span className="font-mono text-foreground/80 tabular-nums">
                      {state.hunted}d
                    </span>
                  </span>
                )}
                {huntLayer && <ReconMeta recon={hunts.recon} />}
                {huntLayer && hunts.error && (
                  <span className="text-warning">hunt layer unavailable</span>
                )}
              </MetaRow>
            }
            actions={
              <div
                className="flex flex-wrap items-center gap-2"
                data-mitre-print-hide="true"
              >
                {tab !== 'telemetry' && (
                  <>
                    <SearchInput
                      value={state.q}
                      onCommit={(q) => update({ q })}
                      placeholder="Find T1059, PowerShell..."
                    />
                    <FiltersPopover
                      tab={tab}
                      state={state}
                      view={view}
                      huntLayer={huntLayer}
                      tactics={tacticOptions}
                      sourceTypes={sourceTypes}
                      activeFilterCount={activeFilterCount}
                      update={update}
                      onResetFilters={handleResetFilters}
                    />
                  </>
                )}

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      data-testid="coverage-export-menu"
                      className="h-[34px] px-3 text-[12.5px] gap-1.5"
                    >
                      <Download
                        className="w-3.5 h-3.5 text-muted-foreground"
                        strokeWidth={1.5}
                        aria-hidden="true"
                      />
                      <span>Export</span>
                      <ChevronDown
                        className="w-3.5 h-3.5 text-muted-foreground"
                        strokeWidth={1.5}
                        aria-hidden="true"
                      />
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-[264px] p-1.5">
                    <DropdownMenuItem
                      data-testid="coverage-export-navigator"
                      onSelect={handleExportNavigator}
                      className="flex flex-col items-start gap-0.5 py-2 px-2.5 cursor-pointer"
                    >
                      <span className="text-[12.5px] font-medium text-foreground">
                        ATT&amp;CK Navigator layer
                      </span>
                      <span className="text-[11px] text-muted-foreground">
                        JSON, opens in MITRE&apos;s Navigator
                      </span>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      data-testid="coverage-export-csv"
                      onSelect={handleExportCsv}
                      className="flex flex-col items-start gap-0.5 py-2 px-2.5 cursor-pointer"
                    >
                      <span className="text-[12.5px] font-medium text-foreground">
                        Technique list
                      </span>
                      <span className="text-[11px] text-muted-foreground">
                        CSV with status and log sources
                      </span>
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      data-testid="coverage-export-print"
                      onSelect={printCoverageReport}
                      className="flex flex-col items-start gap-0.5 py-2 px-2.5 cursor-pointer"
                    >
                      <span className="text-[12.5px] font-medium text-foreground">
                        Print / PDF view
                      </span>
                      <span className="text-[11px] text-muted-foreground">
                        Print-friendly coverage report
                      </span>
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>

                {huntLayer ? <RunReconButton /> : null}
              </div>
            }
          />
          {fellBack && (
            <div
              className="mt-1.5 text-[11px] text-muted-foreground"
              data-testid="coverage-view-fallback"
            >
              Hunt coverage needs Hunts access. Showing detections.
            </div>
          )}
        </div>

        {/* Navigation tabs */}
        <div
          className="shrink-0 mt-3 flex items-center gap-1 border-b border-border px-4 sm:px-5"
          role="tablist"
          data-mitre-print-hide="true"
        >
          {(['matrix', 'gaps', 'telemetry'] as CoverageTab[]).map((t) => (
            <button
              key={t}
              type="button"
              role="tab"
              aria-selected={tab === t}
              data-testid={`coverage-tab-${t}`}
              onClick={() => update({ tab: t })}
              className={cn(
                'h-8 px-3 -mb-px text-[12.5px] border-b-2 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                tab === t
                  ? 'text-foreground border-primary font-medium'
                  : 'text-muted-foreground border-transparent hover:text-foreground',
              )}
            >
              {TAB_LABEL[t]}
              {t === 'gaps' && (
                <span className="ml-1.5 font-mono text-[11px] text-muted-foreground tabular-nums">
                  {gapRows.length}
                </span>
              )}
            </button>
          ))}
        </div>

        <DroppedMappingsBanner mappings={droppedMappings} />

        {/* Gaps tab quick gap-kind strip */}
        {tab === 'gaps' && (
          <div
            className="shrink-0 flex flex-wrap items-center gap-2 px-4 sm:px-5 py-2.5 border-b border-border"
            role="group"
            aria-label="Gap kind"
          >
            {GAP_KINDS.map((g) => {
              const on = state.gaps.has(g);
              return (
                <button
                  key={g}
                  type="button"
                  aria-pressed={on}
                  data-testid={`coverage-gap-chip-${g}`}
                  onClick={() => update({ gaps: toggled(state.gaps, g as GapKind) })}
                  className={cn(
                    CHIP,
                    on
                      ? 'border-warning/60 bg-warning/10 text-foreground'
                      : 'border-border text-muted-foreground hover:text-foreground hover:bg-secondary/60',
                  )}
                >
                  {gapLabel(g, huntLayer)}
                </button>
              );
            })}
          </div>
        )}

        {loading ? (
          <div className="flex-1 flex items-center justify-center">
            <LoadingIcon variant="sweep" className="w-8 h-8 text-muted-foreground" />
          </div>
        ) : tab === 'matrix' ? (
          <KillChainRows
            tactics={tactics}
            techniques={techniques}
            factsById={factsById}
            counts={counts}
            coveragePct={coverageStats.percentage}
            coveredCount={coverageStats.covered}
            totalCount={total}
            activeGroup={activeGroup}
            onToggleGroup={handleToggleGroup}
            matches={matches}
            filtersActive={hasNarrowingFilters(filterState)}
            searchQuery={state.q}
            tacticFilter={state.tactic}
            isDimmed={dimmed}
            huntLayer={huntLayer}
            selectedId={state.tech}
            regressed={regressed}
            feeds={tenantFeeds}
            actionPerms={actionPerms}
            onOpenFullDetails={openTechnique}
            onStartHunt={huntLayer ? huntActions.huntFirst : null}
          />
        ) : tab === 'gaps' ? (
          <GapsTable
            rows={gapRows}
            huntLayer={huntLayer}
            days={state.hunted}
            selectedId={state.tech}
            feeds={tenantFeeds}
            actionPerms={actionPerms}
            regressed={regressed}
            onOpenTechnique={openTechnique}
          />
        ) : (
          <TelemetryTab
            tactics={tactics}
            techniques={techniques}
            feeds={tenantFeeds}
            coveredTechniqueIds={coveredTechniqueIds}
            canOnboard={canOnboard}
            onConnectFeed={(feed) =>
              navigate(
                `/ingestion/log-sources/new?source=${encodeURIComponent(feed.onboardingSourceKey)}`,
              )
            }
            enterpriseSection={huntLayer ? <CoverageTelemetryEnterprise /> : null}
          />
        )}
      </section>

      <TechniqueDetailSheet
        open={selected !== null}
        onOpenChange={closePanel}
        technique={selected}
        parentTechnique={parentOfSelected}
        subs={panelSubs}
        tacticsById={tacticsById}
        factsById={factsById}
        huntLayer={huntLayer}
        onSelectTechnique={(id) => update({ tech: id })}
        actionPerms={actionPerms}
        regressed={selected ? regressed.has(selected.technique_id) : false}
        huntsSection={
          selected && huntLayer ? (
            <CoverageHuntsSection
              technique={selected}
              layer={selectedFacts?.layer ?? null}
              days={state.hunted}
              onNewHunt={huntActions.huntFirst}
            />
          ) : null
        }
        telemetryExtra={
          selected && huntLayer ? (
            <CoverageTechniqueBindings
              sourceTypes={[
                ...new Set((selected.data_sources ?? []).flatMap((d) => d.source_types ?? [])),
              ]}
            />
          ) : null
        }
        onDraftFromFindings={
          selected && huntActions.draftFromFindings
            ? () =>
                huntActions.draftFromFindings?.(
                  selected,
                  selectedFacts?.layer ?? null,
                  state.hunted,
                )
            : null
        }
        onHuntFirst={huntActions.huntFirst}
        onGenerateAi={
          selected && capabilities.melod && hasPermission('melod:detection')
            ? () =>
                openPivtPanel(
                  `@detection A rule for ATT&CK ${selected.technique_id} ${selected.technique_name}.`,
                )
            : null
        }
      />
      {huntActions.dialogs}
    </div>
  );
}

export default MitreCoverage;
