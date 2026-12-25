// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { api } from '@/lib/api';
import type { BaselineEpisodeSummary } from '@/lib/api/baselines';
import type { BaselinesUnusualSnapshot } from '@/pages/baselines/baselinesPivt';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { useToast } from '@/hooks/use-toast';
import { formatRelativeCompact, formatUTCCompact } from '@/lib/date-utils';
import { cn } from '@/lib/utils';
import { EpisodeDetailSheet } from './EpisodeDetailSheet';
import {
  FAMILY_OPTIONS,
  STATUS_OPTIONS,
  WINDOW_OPTIONS,
  familyLabel,
  formatBaselineCoverageSummary,
  formatBenignChecksLabel,
  formatEpisodeStatusLabel,
  formatSurpriseNumber,
  formatUnusualLabel,
  isLowCoverage,
} from './helpers';

const PAGE_SIZE = 50;

const ALL_STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  ...STATUS_OPTIONS,
  { value: 'auto_suppressed', label: 'Auto-handled' },
];

interface SubjectEpisodeGroup {
  key: string;
  subject: string;
  lead: BaselineEpisodeSummary;
  episodes: BaselineEpisodeSummary[];
}

function isMutedEpisode(ep: BaselineEpisodeSummary): boolean {
  return (
    ep.status === 'resolved' ||
    ep.status === 'dismissed' ||
    Boolean(ep.autoSuppressedByAi) ||
    ep.triageVerdict === 'auto_suppressed'
  );
}

function episodeSignalRank(ep: BaselineEpisodeSummary): number {
  if (ep.status === 'escalated') return 3;
  if (!isMutedEpisode(ep)) return 2;
  return 1;
}

function groupEpisodesBySubject(items: BaselineEpisodeSummary[]): SubjectEpisodeGroup[] {
  const byKey = new Map<string, SubjectEpisodeGroup>();
  const ordered: SubjectEpisodeGroup[] = [];

  for (const ep of items) {
    const rawSubject = ep.primarySubject || ep.id;
    const key = rawSubject.trim().toLowerCase();
    const existing = byKey.get(key);
    if (!existing) {
      const group: SubjectEpisodeGroup = {
        key,
        subject: rawSubject,
        lead: ep,
        episodes: [ep],
      };
      byKey.set(key, group);
      ordered.push(group);
    } else {
      existing.episodes.push(ep);
    }
  }

  for (const group of ordered) {
    if (group.episodes.length <= 1) continue;
    let best = group.episodes[0];
    for (const candidate of group.episodes.slice(1)) {
      const candRank = episodeSignalRank(candidate);
      const bestRank = episodeSignalRank(best);
      if (
        candRank > bestRank ||
        (candRank === bestRank && candidate.maxSurpriseBits > best.maxSurpriseBits)
      ) {
        best = candidate;
      }
    }
    group.lead = best;
  }

  return ordered;
}

function EpisodeSummaryCard({
  episode,
  groupEpisodes,
  loading,
  onSelectEpisode,
  onClose,
  onInspectFull,
}: {
  episode: BaselineEpisodeSummary | null;
  groupEpisodes: BaselineEpisodeSummary[];
  loading: boolean;
  onSelectEpisode: (ep: BaselineEpisodeSummary) => void;
  onClose: () => void;
  onInspectFull: () => void;
}) {
  const currentIdx =
    episode && groupEpisodes.length > 1
      ? groupEpisodes.findIndex((e) => e.id === episode.id)
      : -1;

  if (loading && !episode) {
    return (
      <aside
        aria-label="Episode summary"
        data-testid="episode-inspector-card"
        className="w-full shrink-0 rounded-lg border border-border bg-card/70 p-4 lg:w-[310px] xl:w-[340px]"
      >
        <div className="flex items-center justify-between gap-2 pb-3 border-b border-border/60">
          <span className="text-[13px] font-medium text-muted-foreground">Loading episode...</span>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close episode summary"
            className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
          >
            <X className="h-3.5 w-3.5" strokeWidth={1.5} />
          </button>
        </div>
        <div className="flex items-center gap-2 py-8 text-[12px] text-muted-foreground">
          <LoadingIcon className="h-3.5 w-3.5" />
          Loading episode details...
        </div>
      </aside>
    );
  }

  if (!episode) return null;

  const unusualLabel = formatUnusualLabel(episode);
  const statusLabel = formatEpisodeStatusLabel(episode);
  const isEscalated =
    episode.status === 'escalated' &&
    !episode.autoSuppressedByAi &&
    episode.triageVerdict !== 'auto_suppressed';
  const attributedRoute =
    episode.frontDoorAttribution?.status === 'attributed' && episode.frontDoorAttribution.route
      ? `${episode.frontDoorAttribution.vhost ?? ''}${episode.frontDoorAttribution.route}`
      : null;
  const familiesText =
    episode.families.length > 0 ? episode.families.map(familyLabel).join(', ') : '-';
  const baselineText = formatBaselineCoverageSummary(episode.coverage, episode.activeDays);
  const checksText = formatBenignChecksLabel(episode.benignChecks);
  const tierLabel =
    episode.entityTier === 'tier0'
      ? 'Tier-0'
      : episode.entityTier === 'tier1'
        ? 'Tier-1'
        : null;
  const fusedCount = episode.fusedSignalCount ?? 0;

  return (
    <aside
      aria-label={`Episode summary for ${episode.primarySubject}`}
      data-testid="episode-inspector-card"
      className="w-full shrink-0 rounded-lg border border-border bg-card/70 p-4 lg:w-[310px] xl:w-[340px]"
    >
      {/* Header: Subject + close */}
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-3">
        <h2
          className="min-w-0 break-all text-[15px] font-semibold leading-snug text-foreground"
          title={episode.primarySubject}
        >
          {episode.primarySubject}
        </h2>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close episode summary"
          data-testid="episode-inspector-close"
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.5} />
        </button>
      </div>

      {/* Headline + optional front-door correlation */}
      <div className="mt-3">
        <div className="text-[13px] font-medium text-foreground" title={episode.title}>
          {unusualLabel}
        </div>
        {attributedRoute && (
          <div className="mt-2" data-testid="episode-inspector-correlation">
            <div className="text-[11.5px] text-muted-foreground">Correlated with</div>
            <div
              className="mt-0.5 break-all font-mono text-[11.5px] text-foreground/85"
              title={`${episode.frontDoorAttribution?.method ?? ''} ${attributedRoute}`.trim()}
            >
              {attributedRoute}
            </div>
          </div>
        )}
      </div>

      {/* Key-value facts */}
      <dl className="mt-4 grid grid-cols-[96px_1fr] gap-y-2 text-[12px]">
        <dt className="text-muted-foreground">Status</dt>
        <dd
          data-testid="episode-inspector-status"
          className={cn(
            'min-w-0',
            isEscalated ? 'text-destructive' : 'text-foreground',
          )}
        >
          {isEscalated ? (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-destructive" aria-hidden="true" />
              {statusLabel}
            </span>
          ) : (
            statusLabel
          )}
        </dd>

        <dt className="text-muted-foreground">Surprise</dt>
        <dd className="font-mono text-[12px] tabular-nums text-foreground">
          {formatSurpriseNumber(episode.maxSurpriseBits)} bits
        </dd>

        <dt className="text-muted-foreground">Signals</dt>
        <dd className="font-mono text-[12px] tabular-nums text-foreground">
          {episode.deviationCount.toLocaleString()}
        </dd>

        <dt className="text-muted-foreground">Privileged</dt>
        <dd className="text-foreground">{episode.privileged ? 'Yes' : 'No'}</dd>

        <dt className="text-muted-foreground">Family</dt>
        <dd className="min-w-0 text-foreground">{familiesText}</dd>

        <dt className="text-muted-foreground">Baseline</dt>
        <dd
          data-testid="episode-inspector-baseline"
          className={cn(
            'min-w-0 tabular-nums',
            isLowCoverage(episode.coverage, episode.activeDays)
              ? 'text-amber-600 dark:text-amber-400'
              : 'text-foreground',
          )}
        >
          {baselineText}
        </dd>

        <dt className="text-muted-foreground">Checks</dt>
        <dd className="min-w-0 text-foreground">{checksText}</dd>

        {tierLabel && (
          <>
            <dt className="text-muted-foreground">Tier</dt>
            <dd
              data-testid="episode-inspector-tier"
              className={cn(
                'font-medium',
                episode.entityTier === 'tier0'
                  ? 'text-destructive'
                  : 'text-amber-600 dark:text-amber-400',
              )}
            >
              {tierLabel}
            </dd>
          </>
        )}

        {episode.entityCohort && (
          <>
            <dt className="text-muted-foreground">Cohort</dt>
            <dd
              data-testid="episode-inspector-cohort"
              className="min-w-0 truncate font-mono text-[11.5px] text-foreground"
              title={episode.entityCohort}
            >
              {episode.entityCohort}
            </dd>
          </>
        )}

        {fusedCount > 0 && (
          <>
            <dt className="text-muted-foreground">Fused</dt>
            <dd
              data-testid="episode-inspector-fused"
              className="font-mono text-[12px] tabular-nums text-foreground"
            >
              {fusedCount} signal{fusedCount === 1 ? '' : 's'}
            </dd>
          </>
        )}

        {episode.shadow && (
          <>
            <dt className="text-muted-foreground">Lane</dt>
            <dd className="text-muted-foreground">Shadow soak</dd>
          </>
        )}
      </dl>

      {/* Multi-episode subject switcher */}
      {groupEpisodes.length > 1 && currentIdx >= 0 && (
        <div
          data-testid="episode-group-switcher"
          className="mt-4 flex items-center justify-between border-t border-border/60 pt-3 text-[11.5px] text-muted-foreground"
        >
          <span className="tabular-nums">
            Episode {currentIdx + 1} of {groupEpisodes.length}
          </span>
          <div className="flex items-center gap-1">
            <button
              type="button"
              aria-label="Previous episode for subject"
              disabled={currentIdx <= 0}
              onClick={() => onSelectEpisode(groupEpisodes[currentIdx - 1])}
              className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-35"
            >
              <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
            <button
              type="button"
              aria-label="Next episode for subject"
              disabled={currentIdx >= groupEpisodes.length - 1}
              onClick={() => onSelectEpisode(groupEpisodes[currentIdx + 1])}
              className="inline-flex h-6 w-6 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-accent hover:text-foreground disabled:opacity-35"
            >
              <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
            </button>
          </div>
        </div>
      )}

      {/* Full details trigger */}
      <div className="mt-4 border-t border-border/60 pt-3">
        <Button
          type="button"
          size="sm"
          variant="outline"
          data-testid="episode-inspect-full-btn"
          onClick={onInspectFull}
          className="h-8 w-full text-[12px]"
        >
          Inspect full details
        </Button>
      </div>
    </aside>
  );
}

interface UnusualActivityTabProps {
  /** Optional episode UUID from `/baselines?episode=<id>` deep link. */
  selectedEpisodeId?: string | null;
  onSelectedEpisodeChange?: (episodeId: string | null) => void;
  /** Optional controlled shadow soak toggle (managed inside Controls sheet). */
  includeShadow?: boolean;
  onIncludeShadowChange?: (includeShadow: boolean) => void;
  /** Optional controlled status filter (e.g. triggered from Controls sheet). */
  statusFilter?: string;
  onStatusFilterChange?: (status: string) => void;
  /** Notifies parent once episode counts load for the tab strip & Controls sheet. */
  onLoadedCounts?: (counts: { total: number; shadowCount: number }) => void;
  onOpenDefinitions?: () => void;
  onOpenControls?: () => void;
  /** Optional read-only state snapshot callback for pivt page awareness. */
  onStateChange?: (snapshot: BaselinesUnusualSnapshot) => void;
}

export function UnusualActivityTab({
  selectedEpisodeId: controlledEpisodeId,
  onSelectedEpisodeChange,
  includeShadow: controlledIncludeShadow,
  onIncludeShadowChange,
  statusFilter: controlledStatus,
  onStatusFilterChange,
  onLoadedCounts,
  onOpenDefinitions,
  onOpenControls,
  onStateChange,
}: UnusualActivityTabProps = {}) {
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [family, setFamily] = useState<string>('all');
  const [localStatus, setLocalStatus] = useState<string>('all');
  const [subjectInput, setSubjectInput] = useState('');
  const [debouncedSubject, setDebouncedSubject] = useState('');
  const [windowHours, setWindowHours] = useState<number>(168);
  const [localIncludeShadow, setLocalIncludeShadow] = useState<boolean>(false);
  const [page, setPage] = useState(0);
  const [localEpisode, setLocalEpisode] = useState<BaselineEpisodeSummary | null>(null);
  const [detailSheetOpen, setDetailSheetOpen] = useState(false);

  const isControlledEpisode = controlledEpisodeId !== undefined;
  const includeShadow = controlledIncludeShadow ?? localIncludeShadow;
  const status = controlledStatus ?? localStatus;
  const setStatus = (next: string) => {
    setLocalStatus(next);
    onStatusFilterChange?.(next);
  };

  useEffect(() => {
    if (controlledIncludeShadow !== undefined) {
      setLocalIncludeShadow(controlledIncludeShadow);
    }
  }, [controlledIncludeShadow]);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSubject(subjectInput.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [subjectInput]);

  useEffect(() => {
    setPage(0);
  }, [family, status, debouncedSubject, windowHours, includeShadow]);

  const queryParams = {
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
    include_shadow: includeShadow,
    status: status === 'all' ? undefined : status,
    family: family === 'all' ? undefined : family,
    subject: debouncedSubject || undefined,
    window_hours: windowHours,
  };

  const episodesQuery = useQuery({
    queryKey: ['baselines', 'episodes', queryParams],
    queryFn: ({ signal }) => api.baselines.listEpisodes(queryParams, signal),
    placeholderData: (prev) => prev,
  });

  const healthQuery = useQuery({
    queryKey: ['baselines', 'health', 30],
    queryFn: ({ signal }) =>
      typeof api.baselines.getHealth === 'function'
        ? api.baselines.getHealth(30, signal)
        : Promise.resolve(null),
    staleTime: 60_000,
  });

  const moveToShadowMutation = useMutation({
    mutationFn: (relation: string) => {
      const slug = relation.replace(/^custom\./, '');
      return api.baselines.updateDefinition(slug, { shadow: true });
    },
    onSuccess: (_updated, relation) => {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'definitions'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'episodes'] });
      toast({
        title: 'Moved to shadow',
        description: `${relation} is now in shadow soak mode.`,
      });
    },
    onError: (err, relation) => {
      toast({
        title: `Could not move ${relation} to shadow`,
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const data = episodesQuery.data;
  const health = healthQuery.data ?? null;
  const noisyLiveRelations = (health?.byRelation ?? []).filter(
    (r) =>
      !r.shadow &&
      (r.recommendedShadowDemotion === true ||
        (r.recommendedShadowDemotion === undefined && r.noisy)),
  );
  const showNoisyNotice = noisyLiveRelations.length > 0;
  const items = useMemo(() => data?.items ?? [], [data?.items]);
  const total = data?.total ?? 0;
  const shadowCount = data?.shadowCount ?? 0;
  const totalPages = total > 0 ? Math.max(1, Math.ceil(total / PAGE_SIZE)) : 1;

  const subjectGroups = useMemo(() => groupEpisodesBySubject(items), [items]);

  const activeEpisodeId = isControlledEpisode
    ? (controlledEpisodeId ?? null)
    : (localEpisode?.id ?? null);

  const selectedFromList: BaselineEpisodeSummary | null = useMemo(
    () =>
      activeEpisodeId
        ? (items.find((ep) => ep.id === activeEpisodeId) ??
          (localEpisode?.id === activeEpisodeId ? localEpisode : null))
        : null,
    [activeEpisodeId, items, localEpisode],
  );

  // Hydrate deep-linked episodes not present on the current page (shares cache with EpisodeDetailSheet).
  const deepLinkedQuery = useQuery({
    queryKey: ['baselines', 'episode', activeEpisodeId],
    queryFn: ({ signal }) => api.baselines.getEpisode(activeEpisodeId!, signal),
    enabled: Boolean(activeEpisodeId) && !selectedFromList,
  });

  const selectedEpisode: BaselineEpisodeSummary | null =
    selectedFromList ?? deepLinkedQuery.data?.episode ?? null;

  const selectedGroupEpisodes: BaselineEpisodeSummary[] = useMemo(() => {
    if (!selectedEpisode) return [];
    const key = (selectedEpisode.primarySubject || selectedEpisode.id).trim().toLowerCase();
    const match = subjectGroups.find((g) => g.key === key);
    return match ? match.episodes : [selectedEpisode];
  }, [selectedEpisode, subjectGroups]);

  useEffect(() => {
    if (!activeEpisodeId) {
      setDetailSheetOpen(false);
    }
  }, [activeEpisodeId]);

  useEffect(() => {
    if (!data || !onLoadedCounts) return;
    onLoadedCounts({ total: data.total, shadowCount: data.shadowCount });
  }, [data, onLoadedCounts]);

  useEffect(() => {
    if (!onStateChange) return;
    onStateChange({
      filters: {
        family,
        status,
        subject: debouncedSubject,
        windowHours,
        includeShadow,
      },
      episodes: items,
      total,
      shadowCount,
      baselineVersion: data?.baselineVersion ?? null,
      selectedEpisodeId: activeEpisodeId,
      selectedEpisode,
      health,
    });
  }, [
    onStateChange,
    family,
    status,
    debouncedSubject,
    windowHours,
    includeShadow,
    items,
    total,
    shadowCount,
    data?.baselineVersion,
    activeEpisodeId,
    selectedEpisode,
    health,
  ]);

  const selectEpisode = (ep: BaselineEpisodeSummary | null) => {
    setLocalEpisode(ep);
    if (!ep) setDetailSheetOpen(false);
    onSelectedEpisodeChange?.(ep ? ep.id : null);
  };

  const handleRowSelect = (group: SubjectEpisodeGroup) => {
    const isGroupSelected = Boolean(
      activeEpisodeId && group.episodes.some((ep) => ep.id === activeEpisodeId),
    );
    if (isGroupSelected) {
      selectEpisode(null);
    } else {
      selectEpisode(group.lead);
    }
  };

  const showControlsDot = includeShadow || showNoisyNotice;
  const topNoisy = noisyLiveRelations[0] ?? null;

  return (
    <div className="flex flex-col gap-4 pt-4" data-testid="baselines-unusual-tab">
      {/* Single calm toolbar row */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
          {/* Subject search */}
          <div className="relative flex h-8 w-full min-w-[180px] max-w-[300px] items-center gap-2 rounded-md border border-border bg-card px-2.5 focus-within:border-primary/50">
            <Search className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
            <input
              type="text"
              value={subjectInput}
              onChange={(e) => setSubjectInput(e.target.value)}
              placeholder="Filter by subject"
              aria-label="Filter episodes by subject"
              className="w-full bg-transparent text-[12px] text-foreground outline-none placeholder:text-muted-foreground"
            />
            {subjectInput && (
              <button
                type="button"
                onClick={() => {
                  setSubjectInput('');
                  setDebouncedSubject('');
                }}
                aria-label="Clear subject filter"
                className="text-muted-foreground hover:text-foreground"
              >
                <X className="h-3 w-3" strokeWidth={1.5} />
              </button>
            )}
          </div>

          {/* Family select */}
          <Select value={family} onValueChange={setFamily}>
            <SelectTrigger
              aria-label="Signal family filter"
              className="h-8 w-auto min-w-[120px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {FAMILY_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {/* Status select */}
          <Select value={status} onValueChange={setStatus}>
            <SelectTrigger
              aria-label="Status filter"
              className="h-8 w-auto min-w-[120px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {ALL_STATUS_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={opt.value} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>

          {/* Time window select */}
          <Select
            value={String(windowHours)}
            onValueChange={(v) => setWindowHours(Number(v))}
          >
            <SelectTrigger
              aria-label="Time window"
              className="h-8 w-auto min-w-[96px] gap-2 bg-card px-2.5 text-[12px]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {WINDOW_OPTIONS.map((opt) => (
                <SelectItem key={opt.value} value={String(opt.value)} className="text-[12px]">
                  {opt.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        {/* Right controls: ghost Controls trigger + ghost Refresh icon */}
        <div className="flex shrink-0 items-center gap-1">
          {onOpenControls ? (
            <button
              type="button"
              data-testid="baselines-controls-btn"
              onClick={onOpenControls}
              className="inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" strokeWidth={1.5} />
              Controls
              {showControlsDot && (
                <span
                  aria-hidden="true"
                  data-testid="baselines-controls-indicator"
                  className={cn(
                    'h-1.5 w-1.5 rounded-full',
                    showNoisyNotice ? 'bg-amber-500' : 'bg-primary',
                  )}
                />
              )}
            </button>
          ) : (
            onIncludeShadowChange && (
              <button
                type="button"
                aria-pressed={includeShadow}
                onClick={() => onIncludeShadowChange(!includeShadow)}
                data-testid="baselines-show-shadow-toggle"
                className="inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground"
              >
                Shadow ({shadowCount})
              </button>
            )
          )}

          <button
            type="button"
            onClick={() => void episodesQuery.refetch()}
            disabled={episodesQuery.isFetching}
            aria-label="Refresh episodes"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground disabled:opacity-50"
          >
            <RefreshCw
              className={cn('h-3.5 w-3.5', episodesQuery.isFetching && 'animate-spin')}
              strokeWidth={1.5}
            />
          </button>
        </div>
      </div>

      {/* Single calm calibration attention line (ONLY when live relations drop below 40% precision) */}
      {showNoisyNotice && topNoisy && (
        <div
          role="status"
          data-testid="baselines-noisy-health-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.05] px-3 py-1.5 text-[12px]"
        >
          <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5 text-amber-800 dark:text-amber-300">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" strokeWidth={1.5} />
            <span>
              Low 30d precision on{' '}
              <span className="font-mono text-foreground">{topNoisy.relation}</span> (
              <span className="font-mono tabular-nums">
                {topNoisy.precision != null ? Math.round(topNoisy.precision * 100) : 0}%
              </span>
              ,{' '}
              <span className="font-mono tabular-nums">
                {topNoisy.confirmed}/{topNoisy.ruledTotal}
              </span>
              )
              {noisyLiveRelations.length > 1
                ? ` and ${noisyLiveRelations.length - 1} more below 40%`
                : ''}
              .
            </span>
          </div>
          <div className="flex shrink-0 items-center gap-3">
            <button
              type="button"
              disabled={
                moveToShadowMutation.isPending &&
                moveToShadowMutation.variables === topNoisy.relation
              }
              data-testid={`noisy-move-shadow-${topNoisy.relation}`}
              onClick={() => moveToShadowMutation.mutate(topNoisy.relation)}
              className="inline-flex items-center gap-1 text-[12px] font-medium text-foreground underline-offset-2 hover:underline disabled:opacity-50"
            >
              {moveToShadowMutation.isPending &&
                moveToShadowMutation.variables === topNoisy.relation && (
                  <LoadingIcon className="h-3 w-3" />
                )}
              Move to shadow
            </button>
            {onOpenDefinitions ? (
              <button
                type="button"
                data-testid="noisy-banner-tune-btn"
                onClick={onOpenDefinitions}
                className="text-[12px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
              >
                Review
              </button>
            ) : (
              <Link
                to="/baselines?tab=definitions"
                data-testid="noisy-banner-tune-btn"
                className="text-[12px] text-muted-foreground underline-offset-2 hover:text-foreground hover:underline"
              >
                Review
              </Link>
            )}
          </div>
        </div>
      )}

      {/* Main split: open 5-column table + inline right-hand summary card */}
      <div className="flex flex-col gap-5 lg:flex-row lg:items-start">
        <div className="min-w-0 flex-1">
          {episodesQuery.isLoading ? (
            <div className="flex items-center justify-center gap-2 py-16 text-[12px] text-muted-foreground">
              <LoadingIcon className="h-4 w-4" />
              Loading unusual activity...
            </div>
          ) : episodesQuery.isError ? (
            <div
              role="alert"
              className="flex flex-col items-center justify-center gap-2 px-4 py-12 text-center"
            >
              <div className="text-[13px] font-medium text-destructive">
                Could not load baseline episodes
              </div>
              <div className="font-mono text-[11.5px] text-muted-foreground">
                {episodesQuery.error instanceof Error
                  ? episodesQuery.error.message
                  : String(episodesQuery.error)}
              </div>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => void episodesQuery.refetch()}
                className="mt-1 h-7 text-[11.5px]"
              >
                Retry
              </Button>
            </div>
          ) : subjectGroups.length === 0 ? (
            <div className="px-4 py-16 text-center">
              <div className="text-[13px] font-medium text-foreground">
                No unusual episodes in this window
              </div>
              <div className="mt-1 text-[12px] text-muted-foreground">
                {shadowCount > 0 && !includeShadow
                  ? `${shadowCount} shadow soak episode${shadowCount === 1 ? '' : 's'} hidden. Open Controls to show shadow episodes.`
                  : 'Try adjusting the family, status, subject, or time window filters.'}
              </div>
            </div>
          ) : (
            <>
              <div
                className="overflow-x-auto"
                tabIndex={0}
                role="region"
                aria-label="Unusual activity episodes"
              >
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-border/70 text-[11.5px] font-normal text-muted-foreground">
                      <th className="py-2.5 pl-2 pr-3 font-normal">Subject</th>
                      <th className="px-3 py-2.5 font-normal">Unusual</th>
                      <th className="px-3 py-2.5 text-right font-normal whitespace-nowrap">
                        Surprise, bits
                      </th>
                      <th className="px-3 py-2.5 font-normal">Status</th>
                      <th className="py-2.5 pl-3 pr-2 text-right font-normal whitespace-nowrap">
                        Last seen
                      </th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50 border-b border-border/50">
                    {subjectGroups.map((group) => {
                      const ep = group.lead;
                      const isSelected = Boolean(
                        activeEpisodeId &&
                          group.episodes.some((item) => item.id === activeEpisodeId),
                      );
                      const muted = isMutedEpisode(ep);
                      const lowCov = isLowCoverage(ep.coverage, ep.activeDays);
                      const unusualLabel = formatUnusualLabel(ep);
                      const statusLabel = formatEpisodeStatusLabel(ep);
                      const isEscalated =
                        ep.status === 'escalated' &&
                        !ep.autoSuppressedByAi &&
                        ep.triageVerdict !== 'auto_suppressed';

                      return (
                        <tr
                          key={group.key}
                          tabIndex={0}
                          data-testid="baseline-episode-row"
                          data-selected={isSelected ? 'true' : 'false'}
                          onClick={() => handleRowSelect(group)}
                          onKeyDown={(e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              handleRowSelect(group);
                            }
                          }}
                          className={cn(
                            'cursor-pointer transition-colors focus-visible:bg-primary/[0.08] focus-visible:outline-none',
                            isSelected
                              ? 'bg-primary/[0.09] hover:bg-primary/[0.11]'
                              : 'hover:bg-foreground/[0.03]',
                          )}
                        >
                          <td className="max-w-[300px] py-3 pl-2 pr-3">
                            <div className="flex min-w-0 items-baseline gap-2.5">
                              <span
                                className={cn(
                                  'truncate text-[13px]',
                                  muted
                                    ? 'font-normal text-muted-foreground'
                                    : 'font-medium text-foreground',
                                )}
                                title={group.subject}
                              >
                                {group.subject}
                              </span>
                              {group.episodes.length > 1 && (
                                <span
                                  data-testid="episode-group-count"
                                  className="shrink-0 text-[11.5px] font-normal tabular-nums text-muted-foreground"
                                >
                                  {group.episodes.length} episodes
                                </span>
                              )}
                            </div>
                          </td>

                          <td className="max-w-[260px] px-3 py-3">
                            <span
                              className={cn(
                                'block truncate text-[13px]',
                                muted ? 'text-muted-foreground/80' : 'text-foreground/75',
                              )}
                              title={ep.title}
                            >
                              {unusualLabel}
                            </span>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 text-right font-mono text-[12.5px] tabular-nums">
                            <span
                              title={
                                lowCov
                                  ? 'Low baseline coverage: interpret surprise cautiously'
                                  : `Max surprise: ${ep.maxSurpriseBits.toFixed(2)} bits`
                              }
                              className={cn(
                                muted || lowCov
                                  ? 'text-muted-foreground'
                                  : 'font-medium text-foreground',
                              )}
                            >
                              {formatSurpriseNumber(ep.maxSurpriseBits)}
                            </span>
                          </td>

                          <td className="whitespace-nowrap px-3 py-3 text-[12.5px]">
                            {isEscalated ? (
                              <span className="inline-flex items-center gap-1.5 text-destructive">
                                <span
                                  className="h-1.5 w-1.5 shrink-0 rounded-full bg-destructive"
                                  aria-hidden="true"
                                />
                                {statusLabel}
                              </span>
                            ) : (
                              <span
                                className={cn(
                                  muted ? 'text-muted-foreground' : 'text-foreground/80',
                                )}
                              >
                                {statusLabel}
                              </span>
                            )}
                          </td>

                          <td
                            className="whitespace-nowrap py-3 pl-3 pr-2 text-right text-[12px] tabular-nums text-muted-foreground"
                            title={formatUTCCompact(ep.lastSeen)}
                          >
                            {formatRelativeCompact(ep.lastSeen)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              {/* Quiet footer */}
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 px-2 text-[11.5px] text-muted-foreground">
                <div className="flex items-center gap-3">
                  <span className="tabular-nums" data-testid="episodes-count-footer">
                    {items.length.toLocaleString()} of {total.toLocaleString()} episode
                    {total === 1 ? '' : 's'}
                  </span>
                  {total > PAGE_SIZE && (
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        disabled={page === 0}
                        onClick={() => setPage((p) => Math.max(0, p - 1))}
                        aria-label="Previous page"
                        className="inline-flex h-6 items-center gap-0.5 rounded-sm px-1.5 text-foreground transition-colors hover:bg-accent disabled:opacity-35"
                      >
                        <ChevronLeft className="h-3.5 w-3.5" strokeWidth={1.5} />
                        Prev
                      </button>
                      <span className="font-mono text-[11px] tabular-nums">
                        {page + 1}/{totalPages}
                      </span>
                      <button
                        type="button"
                        disabled={page + 1 >= totalPages}
                        onClick={() => setPage((p) => p + 1)}
                        aria-label="Next page"
                        className="inline-flex h-6 items-center gap-0.5 rounded-sm px-1.5 text-foreground transition-colors hover:bg-accent disabled:opacity-35"
                      >
                        Next
                        <ChevronRight className="h-3.5 w-3.5" strokeWidth={1.5} />
                      </button>
                    </div>
                  )}
                </div>
                <span>Ordered by correlated deviation</span>
              </div>
            </>
          )}
        </div>

        {/* Inline right-hand summary inspector card */}
        {activeEpisodeId && (
          <EpisodeSummaryCard
            episode={selectedEpisode}
            groupEpisodes={selectedGroupEpisodes}
            loading={deepLinkedQuery.isLoading}
            onSelectEpisode={(ep) => selectEpisode(ep)}
            onClose={() => selectEpisode(null)}
            onInspectFull={() => setDetailSheetOpen(true)}
          />
        )}
      </div>

      {/* Full episode drilldown sheet (opened on demand via "Inspect full details") */}
      <EpisodeDetailSheet
        episode={selectedEpisode}
        episodeId={activeEpisodeId}
        open={detailSheetOpen && Boolean(activeEpisodeId)}
        onOpenChange={setDetailSheetOpen}
      />
    </div>
  );
}
