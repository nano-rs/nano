// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Briefcase,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  FileCode2,
  Globe,
  Layers,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from 'lucide-react';
import { api } from '@/lib/api';
import type {
  ActiveVerificationStep,
  BaselineEpisodeSummary,
  BaselineHydratedExemplar,
  FusedRuleSignal,
  RecordBaselineRulingRequest,
} from '@/lib/api/baselines';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Button } from '@/components/ui/button';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { PivtIcon } from '@/components/icons/PivtIcon';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { formatUTCCompact } from '@/lib/date-utils';
import { nplExactEquals } from '@/lib/npl-quote';
import { cn } from '@/lib/utils';
import {
  BenignCheckOutcomePill,
  CoverageBadge,
  CoverageBanner,
  PrivilegedBadge,
  ShadowBadge,
  StatusBadge,
} from './coverage';
import {
  benignCheckLabel,
  buildDeviationSearchUrl,
  buildDeviationsRuleEditorUrl,
  buildExemplarSearchUrl,
  familyLabel,
  formatEpisodeTitle,
  formatFrontDoorTier,
  formatMetric,
  formatSurpriseBits,
  humanRelationLabel,
  isLowCoverage,
} from './helpers';

interface EpisodeDetailSheetProps {
  episode: BaselineEpisodeSummary | null;
  /** Optional episode UUID for direct `/baselines?episode=<id>` deep-linking when not on the current page. */
  episodeId?: string | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onUpdated?: () => void;
}

const DEFAULT_VISIBLE_MEASUREMENTS = 6;
const SUPPRESSION_TTL_OPTIONS = [7, 30, 90] as const;

function snapSuppressionTtl(raw: number | null | undefined): number {
  if (raw == null || !Number.isFinite(raw)) return 30;
  if (raw <= 10) return 7;
  if (raw <= 45) return 30;
  return 90;
}

function formatNoiseCategory(category: string): string {
  return category.trim().replace(/[_-]+/g, ' ');
}

function formatBenignCheckName(checkType: string): string {
  if (checkType === 'agent_suppression') {
    return 'Auto-suppressed by pivt';
  }
  return benignCheckLabel(checkType);
}

function ExemplarRow({ exemplar }: { exemplar: BaselineHydratedExemplar }) {
  const [expanded, setExpanded] = useState(false);
  const entries = exemplar.fields ? Object.entries(exemplar.fields) : [];

  return (
    <div className="border-b border-border/60 last:border-b-0">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full items-center gap-2 px-3 py-1.5 text-left transition-colors hover:bg-foreground/[0.03]"
      >
        {expanded ? (
          <ChevronDown className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        ) : (
          <ChevronRight className="h-3 w-3 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        )}
        <span className="shrink-0 font-mono text-[10.5px] tabular-nums text-muted-foreground">
          {exemplar.timestamp ? formatUTCCompact(exemplar.timestamp) : '-'}
        </span>
        {exemplar.sourceType && (
          <span className="shrink-0 font-mono text-[10.5px] text-muted-foreground">
            {exemplar.sourceType}
          </span>
        )}
        {exemplar.classUid != null && (
          <span className="shrink-0 font-mono text-[10px] text-muted-foreground/70">
            ocsf:{exemplar.classUid}
          </span>
        )}
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-foreground">
          {exemplar.summary || exemplar.eventUid}
        </span>
      </button>
      {expanded && (
        <div className="border-t border-border/50 bg-background/60 px-3 py-2 font-mono text-[10.5px]">
          <div className="mb-1 text-muted-foreground">
            uid: <span className="text-foreground">{exemplar.eventUid}</span>
          </div>
          {entries.length > 0 ? (
            <dl className="grid grid-cols-[minmax(120px,auto)_1fr] gap-x-3 gap-y-0.5">
              {entries.map(([k, v]) => (
                <div key={k} className="contents">
                  <dt className="truncate text-muted-foreground">{k}</dt>
                  <dd className="break-all text-foreground">
                    {typeof v === 'string' ? v : JSON.stringify(v)}
                  </dd>
                </div>
              ))}
            </dl>
          ) : (
            <div className="text-muted-foreground">No projected fields returned.</div>
          )}
        </div>
      )}
    </div>
  );
}

/** Deduplicate consecutive / repeated process chain nodes while keeping chronological order. */
function summarizeProcessChain(
  steps: Array<{ parent: string; process: string }>,
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const st of steps) {
    const label = st.process.replace(/^dns_callback:/i, '').replace(/^ssrf_egress:/i, '');
    if (!label || seen.has(label)) continue;
    seen.add(label);
    out.push(label);
    if (out.length >= 6) break;
  }
  return out;
}

export function EpisodeDetailSheet({
  episode,
  episodeId: explicitEpisodeId,
  open,
  onOpenChange,
  onUpdated,
}: EpisodeDetailSheetProps) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { hasPermission } = useAuth();
  const { edition, capabilities } = useCapabilities();
  const { toast } = useToast();

  const [rulingReason, setRulingReason] = useState('');
  const [suppressionTtlDays, setSuppressionTtlDays] = useState<number>(30);
  const [prefilledProposalKey, setPrefilledProposalKey] = useState<string | null>(null);
  const [showAllMeasurements, setShowAllMeasurements] = useState(false);
  const [showMathDetails, setShowMathDetails] = useState(false);
  const [showActiveVerification, setShowActiveVerification] = useState(false);
  const [createdCase, setCreatedCase] = useState<{ episodeId: string; caseId: string } | null>(null);
  const [draftedRule, setDraftedRule] = useState<{
    episodeId: string;
    ruleId: string;
    name: string;
    baselineVersion: number;
  } | null>(null);

  const episodeId = episode?.id ?? explicitEpisodeId ?? null;

  const detailQuery = useQuery({
    queryKey: ['baselines', 'episode', episodeId],
    queryFn: ({ signal }) => api.baselines.getEpisode(episodeId!, signal),
    enabled: open && Boolean(episodeId),
  });

  const activeEpisode = detailQuery.data?.episode ?? episode;
  const measurements = detailQuery.data?.measurements ?? [];
  const exemplars = detailQuery.data?.hydratedExemplars ?? [];
  const baselineVersion = detailQuery.data?.baselineVersion ?? measurements[0]?.baselineVersion ?? 1;
  const proposedSuppression = detailQuery.data?.proposedSuppression ?? null;
  const suggestedMitreTechniques = detailQuery.data?.suggestedMitreTechniques ?? [];
  const effectiveTier = detailQuery.data?.entityTier ?? activeEpisode?.entityTier ?? null;
  const effectiveCohort = detailQuery.data?.entityCohort ?? activeEpisode?.entityCohort ?? null;
  const fusedSignals: FusedRuleSignal[] = detailQuery.data?.fusedSignals ?? [];
  const activeVerificationSteps: ActiveVerificationStep[] =
    detailQuery.data?.activeVerificationSteps ?? [];
  const calibrationRulingsUsed = detailQuery.data?.calibrationRulingsUsed ?? null;
  const agentSuppressionId = detailQuery.data?.agentSuppressionId ?? null;
  const isAutoHandled = Boolean(
    activeEpisode?.autoSuppressedByAi ||
      activeEpisode?.triageVerdict === 'auto_suppressed' ||
      agentSuppressionId,
  );

  // Pre-fill suppression TTL and reason once per episode when an AI enterprise
  // noise suggestion arrives (without overwriting text the analyst already typed).
  useEffect(() => {
    if (!open || !episodeId || !proposedSuppression) return;
    const key = `${episodeId}:${proposedSuppression.noiseCategory ?? ''}:${proposedSuppression.reason ?? ''}:${proposedSuppression.ttlDays ?? ''}`;
    if (prefilledProposalKey === key) return;
    setPrefilledProposalKey(key);
    if (proposedSuppression.ttlDays != null) {
      setSuppressionTtlDays(snapSuppressionTtl(proposedSuppression.ttlDays));
    }
    if (proposedSuppression.reason && !rulingReason.trim()) {
      setRulingReason(proposedSuppression.reason);
    }
  }, [open, episodeId, proposedSuppression, prefilledProposalKey, rulingReason]);

  const recommendedRuleQuery =
    detailQuery.data?.recommendedRuleQuery ||
    (activeEpisode
      ? `${nplExactEquals('deviation.subject', activeEpisode.primarySubject)} deviation.surprise_bits>=6`
      : '');

  const sortedMeasurements = useMemo(
    () => [...measurements].sort((a, b) => b.surpriseBits - a.surpriseBits),
    [measurements],
  );
  const visibleMeasurements = showAllMeasurements
    ? sortedMeasurements
    : sortedMeasurements.slice(0, DEFAULT_VISIBLE_MEASUREMENTS);

  const effectiveCaseId =
    (createdCase?.episodeId === episodeId ? createdCase.caseId : null) ??
    activeEpisode?.caseId ??
    null;
  const effectiveRuleId =
    (draftedRule?.episodeId === episodeId ? draftedRule.ruleId : null) ??
    activeEpisode?.suggestedRuleId ??
    null;

  const canPromoteCase = Boolean(capabilities.cases) && hasPermission('cases:create');
  const canCreateRule = hasPermission('detections:create');
  const canRecordRuling =
    hasPermission('alerts:close') ||
    hasPermission('detections:edit') ||
    hasPermission('cases:close') ||
    hasPermission('hunts:manage');
  const canCreateSuppression = canRecordRuling && (edition === 'enterprise' || Boolean(capabilities.hunts));

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ['baselines', 'episodes'] });
    void queryClient.invalidateQueries({ queryKey: ['baselines', 'health'] });
    if (episodeId) {
      void queryClient.invalidateQueries({ queryKey: ['baselines', 'episode', episodeId] });
    }
    onUpdated?.();
  };

  const rulingMutation = useMutation({
    mutationFn: (payload: RecordBaselineRulingRequest) => {
      if (!episodeId) return Promise.reject(new Error('No episode selected'));
      return api.baselines.recordRuling(episodeId, payload);
    },
    onSuccess: (res, vars) => {
      setRulingReason('');
      invalidate();
      if (res.suppressionId) {
        const ttl = vars.suppressionTtlDays ?? suppressionTtlDays;
        toast({
          title: 'Marked benign & suppressed',
          description: `Suppressed for ${ttl}d across Baselines and Hunts.`,
        });
      } else {
        toast({
          title: 'Ruling recorded',
          description: `Marked as ${res.verdict.replace(/_/g, ' ')} (${res.status}).`,
        });
      }
    },
    onError: (err) => {
      toast({
        title: 'Could not record ruling',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const draftRuleMutation = useMutation({
    mutationFn: () => {
      if (!episodeId) return Promise.reject(new Error('No episode selected'));
      return api.baselines.draftRule(episodeId, {
        mode: 'staging',
      });
    },
    onSuccess: (res) => {
      if (episodeId) {
        setDraftedRule({
          episodeId,
          ruleId: res.ruleId,
          name: res.name,
          baselineVersion: res.baselineVersion,
        });
      }
      invalidate();
      const mitreHint =
        res.mitreTechniques && res.mitreTechniques.length > 0
          ? ` · MITRE: ${res.mitreTechniques.join(', ')}`
          : '';
      toast({
        title: 'Staging rule drafted',
        description: `${res.name} pinned to dataset=${res.dataset} (v${res.baselineVersion})${mitreHint}.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Could not draft rule',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const promoteCaseMutation = useMutation({
    mutationFn: () => {
      if (!episodeId) return Promise.reject(new Error('No episode selected'));
      return api.baselines.promoteCase(episodeId, {
        title: activeEpisode?.title,
        severity: activeEpisode?.privileged ? 'high' : 'medium',
      });
    },
    onSuccess: (res) => {
      if (episodeId) {
        setCreatedCase({ episodeId, caseId: res.caseId });
      }
      invalidate();
      toast({
        title: 'Promoted to case',
        description: `Case ${res.caseId} created from baseline episode.`,
      });
    },
    onError: (err) => {
      toast({
        title: 'Could not promote to case',
        description: err instanceof Error ? err.message : String(err),
        variant: 'destructive',
      });
    },
  });

  const busy = rulingMutation.isPending || draftRuleMutation.isPending || promoteCaseMutation.isPending;

  const allExemplarUids = [
    ...exemplars.map((e) => e.eventUid),
    ...measurements.flatMap((m) => m.exemplarEventUids ?? []),
  ];

  const handleOpenInRuleEditor = () => {
    if (!activeEpisode) return;
    navigate(
      buildDeviationsRuleEditorUrl({
        title: activeEpisode.title,
        query: recommendedRuleQuery,
        baselineVersion,
        description: `Behavioral deviation rule drafted from ${activeEpisode.primarySubject} (${activeEpisode.families.join(', ')}).`,
      }),
    );
  };

  const checks = activeEpisode?.benignChecks ?? [];
  const confirmedChecks = checks.filter((c) => c.outcome === 'confirmed').length;
  const refutedChecks = checks.filter((c) => c.outcome === 'refuted').length;
  const unavailableChecks = checks.length - confirmedChecks - refutedChecks;

  const benignSummaryLabel =
    checks.length === 0
      ? 'No automated checks recorded'
      : confirmedChecks > 0
        ? `${confirmedChecks} benign explanation${confirmedChecks === 1 ? '' : 's'} matched`
        : `No benign explanation (${refutedChecks} not matched${unavailableChecks > 0 ? `, ${unavailableChecks} no data` : ''})`;

  const fd = activeEpisode?.frontDoorAttribution ?? null;
  const chainSummary = fd ? summarizeProcessChain(fd.processChain) : [];

  return (
    <DetailSheet
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          setCreatedCase(null);
          setDraftedRule(null);
          setRulingReason('');
          setSuppressionTtlDays(30);
          setPrefilledProposalKey(null);
          setShowAllMeasurements(false);
          setShowMathDetails(false);
          setShowActiveVerification(false);
        }
        onOpenChange(next);
      }}
      size="lg"
      data-testid="baseline-episode-detail-sheet"
      breadcrumb={['Baselines', 'Unusual activity', activeEpisode?.primarySubject ?? '…']}
      title={activeEpisode ? formatEpisodeTitle(activeEpisode.title) : 'Baseline episode'}
      meta={
        activeEpisode ? (
          <>
            <span className="text-foreground">{activeEpisode.primarySubject}</span>
            <span>{activeEpisode.primarySubjectKind}</span>
            <span>{formatSurpriseBits(activeEpisode.maxSurpriseBits)} max</span>
            <span>{activeEpisode.deviationCount} signals</span>
            <span>last {formatUTCCompact(activeEpisode.lastSeen)}</span>
          </>
        ) : null
      }
      actions={
        activeEpisode ? (
          <div className="flex flex-wrap items-center gap-2">
            {effectiveTier === 'tier0' && (
              <span
                data-testid="episode-detail-tier0-badge"
                title="Tier-0 crown-jewel asset"
                className="inline-flex h-5 items-center gap-1 whitespace-nowrap rounded-sm border border-destructive/40 bg-destructive/10 px-1.5 font-mono text-[10px] font-semibold text-destructive"
              >
                <ShieldAlert className="h-3 w-3" strokeWidth={1.5} />
                Tier-0
              </span>
            )}
            {effectiveTier === 'tier1' && (
              <span
                data-testid="episode-detail-tier1-badge"
                title="Tier-1 elevated asset"
                className="inline-flex h-5 items-center whitespace-nowrap rounded-sm border border-amber-500/40 bg-amber-500/10 px-1.5 font-mono text-[10px] font-medium text-amber-700 dark:text-amber-300"
              >
                Tier-1
              </span>
            )}
            {effectiveCohort && (
              <span
                data-testid="episode-detail-cohort-chip"
                className="inline-flex h-5 items-center whitespace-nowrap rounded-sm border border-border bg-muted/50 px-1.5 font-mono text-[10px] text-muted-foreground"
              >
                {effectiveCohort}
              </span>
            )}
            {isAutoHandled &&
              (agentSuppressionId ? (
                <Link
                  to={`/hunts/knowledge?tab=suppressions&q=${encodeURIComponent(agentSuppressionId)}`}
                  data-testid="episode-detail-suppression-link"
                  onClick={() => onOpenChange(false)}
                  className="inline-flex h-5 items-center gap-1 whitespace-nowrap rounded-sm border border-primary/35 bg-primary/10 px-1.5 text-[10.5px] font-medium text-primary hover:bg-primary/15"
                >
                  <span data-testid="episode-detail-auto-handled-pill">Auto-handled by pivt</span>
                  <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
                </Link>
              ) : (
                <span
                  data-testid="episode-detail-auto-handled-pill"
                  className="inline-flex h-5 items-center whitespace-nowrap rounded-sm border border-primary/35 bg-primary/10 px-1.5 text-[10.5px] font-medium text-primary"
                >
                  Auto-handled by pivt
                </span>
              ))}
            <StatusBadge status={activeEpisode.status} />
            <CoverageBadge coverage={activeEpisode.coverage} activeDays={activeEpisode.activeDays} />
            {activeEpisode.privileged && <PrivilegedBadge />}
            {activeEpisode.shadow && <ShadowBadge />}
          </div>
        ) : null
      }
      footer={
        activeEpisode ? (
          <div className="flex w-full flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {effectiveCaseId && (
                <Link
                  to={`/cases/${encodeURIComponent(effectiveCaseId)}`}
                  data-testid="episode-case-link"
                  className="inline-flex h-7 items-center gap-1 rounded-sm border border-primary/30 bg-primary/10 px-2 font-mono text-[11px] text-primary hover:bg-primary/15"
                >
                  <Briefcase className="h-3 w-3" strokeWidth={1.5} />
                  Case {effectiveCaseId}
                  <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
                </Link>
              )}
              {effectiveRuleId && (
                <Link
                  to={`/rules/editor/${encodeURIComponent(effectiveRuleId)}`}
                  data-testid="episode-drafted-rule-link"
                  className="inline-flex h-7 items-center gap-1 rounded-sm border border-border bg-background px-2 font-mono text-[11px] text-foreground hover:bg-accent"
                >
                  <FileCode2 className="h-3 w-3" strokeWidth={1.5} />
                  Open drafted rule
                  <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
                </Link>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {canCreateRule && (
                <>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 text-[11.5px]"
                    disabled={busy || detailQuery.isLoading}
                    onClick={handleOpenInRuleEditor}
                    data-testid="episode-open-rule-editor"
                  >
                    <FileCode2 className="h-3 w-3" strokeWidth={1.5} />
                    Open in Rule Editor
                  </Button>
                  {!effectiveRuleId && (
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1 text-[11.5px]"
                      disabled={busy}
                      onClick={() => draftRuleMutation.mutate()}
                      data-testid="episode-draft-rule"
                    >
                      {draftRuleMutation.isPending && <LoadingIcon className="h-3 w-3" />}
                      Draft rule
                    </Button>
                  )}
                </>
              )}
              {canPromoteCase && !effectiveCaseId && (
                <Button
                  type="button"
                  size="sm"
                  className="h-7 gap-1 text-[11.5px]"
                  disabled={busy}
                  onClick={() => promoteCaseMutation.mutate()}
                  data-testid="episode-promote-case"
                >
                  {promoteCaseMutation.isPending ? (
                    <LoadingIcon className="h-3 w-3" />
                  ) : (
                    <Briefcase className="h-3 w-3" strokeWidth={1.5} />
                  )}
                  Promote to case
                </Button>
              )}
            </div>
          </div>
        ) : null
      }
    >
      {!activeEpisode ? (
        detailQuery.isLoading ? (
          <div
            data-testid="episode-detail-loading"
            className="flex items-center justify-center gap-2 py-12 font-mono text-[11.5px] text-muted-foreground"
          >
            <LoadingIcon className="h-4 w-4" />
            Loading baseline episode…
          </div>
        ) : detailQuery.isError ? (
          <div
            role="alert"
            data-testid="episode-detail-error"
            className="rounded-md border border-destructive/30 bg-destructive/[0.05] px-4 py-4 font-mono text-[11.5px] text-destructive"
          >
            Could not load baseline episode:{' '}
            {detailQuery.error instanceof Error
              ? detailQuery.error.message
              : String(detailQuery.error)}
          </div>
        ) : null
      ) : (
        <div className="flex flex-col gap-4">
          {/* Coverage caveat — ONLY shown when history is none or thin */}
          <CoverageBanner
            coverage={activeEpisode.coverage}
            activeDays={activeEpisode.activeDays}
            subject={activeEpisode.primarySubject}
          />

          {/* Quiet context bar: categories, sources, and pivots (zero extra card boxes) */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2.5 font-mono text-[10.5px] text-muted-foreground">
            <div className="flex flex-wrap items-center gap-2">
              <span>{activeEpisode.families.map(familyLabel).join(' · ')}</span>
              {activeEpisode.originSourceTypes.length > 0 && (
                <>
                  <span className="opacity-40">·</span>
                  <span>
                    via <span className="text-foreground/85">{activeEpisode.originSourceTypes.join(', ')}</span>
                  </span>
                </>
              )}
              {suggestedMitreTechniques.length > 0 && (
                <>
                  <span className="opacity-40">·</span>
                  <span data-testid="episode-suggested-mitre" title="Suggested MITRE ATT&CK techniques for drafted rules">
                    MITRE <span className="text-foreground/85">{suggestedMitreTechniques.slice(0, 4).join(', ')}</span>
                  </span>
                </>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                to={`/baselines?tab=baselines&subject=${encodeURIComponent(activeEpisode.primarySubject)}`}
                onClick={() => onOpenChange(false)}
                className="text-muted-foreground transition-colors hover:text-foreground"
              >
                Normal for entity →
              </Link>
              <Link
                to={buildDeviationSearchUrl(activeEpisode)}
                data-testid="episode-search-deviations-link"
                className="inline-flex items-center gap-1 text-primary/90 transition-colors hover:text-primary hover:underline"
              >
                <Search className="h-3 w-3" strokeWidth={1.5} />
                Search deviations
              </Link>
            </div>
          </div>

          {/* Reverse Front-Door Attribution — calm, structured 3-step kill-chain */}
          {fd && (
            <section
              aria-label="Reverse front-door attribution"
              data-testid="episode-front-door-attribution"
              className="rounded-md border border-border bg-card/50 p-3.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase tracking-[0.1em] text-foreground/90">
                  <Globe className="h-3.5 w-3.5 text-primary" strokeWidth={1.5} />
                  Front-door attribution
                </div>
                <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px] text-muted-foreground">
                  <span className="text-foreground/85">
                    {fd.status === 'attributed'
                      ? formatFrontDoorTier(fd.tier)
                      : fd.status.replace(/_/g, ' ')}
                  </span>
                  {fd.status === 'attributed' && (
                    <>
                      <span className="opacity-40">·</span>
                      <span className="tabular-nums text-foreground">
                        {Math.round(fd.confidence * 100)}% conf
                      </span>
                    </>
                  )}
                  {fd.scannersFiltered > 0 && (
                    <>
                      <span className="opacity-40">·</span>
                      <span className="tabular-nums">
                        {fd.scannersFiltered} scanners filtered
                      </span>
                    </>
                  )}
                </div>
              </div>

              {fd.status === 'attributed' && (
                <dl className="mt-3 grid grid-cols-[64px_1fr] gap-x-3 gap-y-1.5 font-mono text-[11.5px]">
                  <dt className="text-[10.5px] text-muted-foreground">Edge</dt>
                  <dd className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-foreground">
                    <span className="font-medium">
                      {fd.attackerIps.slice(0, 3).join(', ') || 'edge'}
                    </span>
                    <span className="text-muted-foreground">→</span>
                    <span className="break-all text-primary">
                      {fd.method} {fd.vhost}
                      {fd.route}
                    </span>
                  </dd>

                  <dt className="text-[10.5px] text-muted-foreground">Origin</dt>
                  <dd className="text-foreground">
                    {activeEpisode.primarySubject}
                    {fd.webWorker ? ` (${fd.webWorker})` : ''}
                  </dd>

                  {chainSummary.length > 0 && (
                    <>
                      <dt className="text-[10.5px] text-muted-foreground">Activity</dt>
                      <dd className="flex flex-wrap items-center gap-1.5 text-foreground/90">
                        {chainSummary.map((item, idx) => (
                          <span key={`${item}-${idx}`} className="inline-flex items-center gap-1.5">
                            {idx > 0 && <span className="text-muted-foreground/60">→</span>}
                            <span className="break-all rounded-sm bg-foreground/[0.06] px-1.5 py-0.5 text-[11px]">
                              {item}
                            </span>
                          </span>
                        ))}
                      </dd>
                    </>
                  )}
                </dl>
              )}

              <p className="mt-2.5 text-[11.5px] leading-relaxed text-muted-foreground">
                {fd.evidenceSummary}
              </p>

              {fd.ambiguousCandidates && fd.ambiguousCandidates.length > 0 && (
                <div className="mt-2.5 space-y-1 border-t border-border/50 pt-2 font-mono text-[10.5px]">
                  <div className="text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                    Top tied candidates
                  </div>
                  {fd.ambiguousCandidates.map((cand, idx) => (
                    <div key={`${cand.clientIp}-${idx}`} className="flex flex-wrap items-center gap-2 text-muted-foreground">
                      <span className="text-foreground">{cand.clientIp}</span>
                      <span>
                        {cand.method} {cand.vhost}
                        {cand.route}
                      </span>
                      <span className="ml-auto tabular-nums">
                        {cand.lagMs}ms · score {cand.score.toFixed(1)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {/* pivt triage summary card */}
          {(activeEpisode.triageSummary ||
            activeEpisode.triageVerdict ||
            calibrationRulingsUsed != null ||
            activeVerificationSteps.length > 0) && (
            <section
              aria-label="pivt triage summary"
              data-testid="episode-pivt-triage"
              className="rounded-md border border-border bg-card/40 p-3"
            >
              <div className="flex flex-wrap items-center gap-2 pb-1.5">
                <PivtIcon className="h-3.5 w-3.5 text-primary" />
                <span className="text-[11px] font-semibold text-foreground/90">
                  pivt triage
                </span>
                {activeEpisode.triageVerdict && (
                  <span className="font-mono text-[10.5px] text-muted-foreground">
                    {activeEpisode.triageVerdict.replace(/_/g, ' ')}
                  </span>
                )}
                {effectiveCaseId && (
                  <Link
                    to={`/cases/${encodeURIComponent(effectiveCaseId)}`}
                    className="ml-auto font-mono text-[10.5px] text-primary hover:underline"
                  >
                    Case {effectiveCaseId} →
                  </Link>
                )}
              </div>
              {calibrationRulingsUsed != null && (
                <div
                  data-testid="episode-calibration-rulings"
                  className="mb-1.5 font-mono text-[10.5px] tabular-nums text-muted-foreground"
                >
                  Calibration: {calibrationRulingsUsed} prior ruling
                  {calibrationRulingsUsed === 1 ? '' : 's'}
                </div>
              )}
              {activeEpisode.triageSummary && (
                <p className="whitespace-pre-wrap text-[12px] leading-relaxed text-foreground/90">
                  {activeEpisode.triageSummary}
                </p>
              )}
              {activeVerificationSteps.length > 0 && (
                <div className="mt-2.5 border-t border-border/60 pt-2">
                  <button
                    type="button"
                    aria-expanded={showActiveVerification}
                    data-testid="episode-active-verification-toggle"
                    onClick={() => setShowActiveVerification((v) => !v)}
                    className="flex w-full items-center justify-between gap-2 text-left text-[11px] font-medium text-foreground/85 hover:text-foreground"
                  >
                    <span className="inline-flex items-center gap-1.5">
                      {showActiveVerification ? (
                        <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                      )}
                      Active verification ({activeVerificationSteps.length}{' '}
                      {activeVerificationSteps.length === 1 ? 'check' : 'checks'})
                    </span>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {showActiveVerification ? 'Hide' : 'Inspect'}
                    </span>
                  </button>
                  {showActiveVerification && (
                    <ul
                      data-testid="episode-active-verification-list"
                      className="mt-2 divide-y divide-border/50 rounded-sm border border-border/70 bg-background/60"
                    >
                      {activeVerificationSteps.map((step, idx) => {
                        const rowCount =
                          step.rows ?? step.rows_returned ?? step.rowsReturned ?? null;
                        return (
                          <li
                            key={`${step.kind}-${idx}`}
                            data-testid="episode-active-verification-step"
                            className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 px-2.5 py-1.5 text-[11px]"
                          >
                            <span className="font-mono font-medium text-foreground">
                              {step.kind}
                            </span>
                            <span
                              className={cn(
                                'font-mono text-[10px]',
                                step.status === 'ok' || step.status === 'confirmed'
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : step.status === 'error' || step.status === 'failed'
                                    ? 'text-destructive'
                                    : 'text-muted-foreground',
                              )}
                            >
                              {step.status}
                            </span>
                            {rowCount != null && (
                              <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                                {rowCount} row{rowCount === 1 ? '' : 's'}
                              </span>
                            )}
                            {step.summary && (
                              <span className="min-w-0 flex-1 text-muted-foreground">
                                {step.summary}
                              </span>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </div>
              )}
            </section>
          )}

          {/* Fused weak-signal detection matches */}
          {fusedSignals.length > 0 && (
            <section
              aria-label="Fused detection signals"
              data-testid="episode-fused-signals"
              className="rounded-md border border-border bg-card/30"
            >
              <div className="flex items-center justify-between gap-2 border-b border-border/70 px-3 py-2">
                <div className="flex items-center gap-1.5">
                  <Layers className="h-3.5 w-3.5 text-muted-foreground" strokeWidth={1.5} />
                  <span className="text-[11px] font-semibold text-foreground/90">
                    Fused detection signals
                  </span>
                </div>
                <span className="font-mono text-[10.5px] tabular-nums text-muted-foreground">
                  {fusedSignals.length}
                </span>
              </div>
              <ul className="divide-y divide-border/50">
                {fusedSignals.map((sig, idx) => (
                  <li
                    key={`${sig.ruleId}-${sig.eventUid}-${idx}`}
                    data-testid="episode-fused-signal-row"
                    className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 text-[11.5px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-foreground">{sig.ruleName}</span>
                        <span className="rounded-sm border border-border bg-background px-1 font-mono text-[10px] text-muted-foreground">
                          {sig.severity}
                        </span>
                        {sig.sourceType && (
                          <span className="font-mono text-[10px] text-muted-foreground">
                            {sig.sourceType}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 font-mono text-[10px] text-muted-foreground">
                        uid: {sig.eventUid}
                      </div>
                    </div>
                    <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                      {sig.matchedAt ? formatUTCCompact(sig.matchedAt) : '-'}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* Unusual signals — clean 4-column summary with progressive disclosure for raw math */}
          <section aria-label="Observed versus expected measurements" className="rounded-md border border-border bg-card/30">
            <div className="flex items-center justify-between gap-2 border-b border-border/70 px-3 py-2">
              <div className="flex items-center gap-2">
                <span className="font-mono text-[10.5px] font-semibold uppercase tracking-[0.1em] text-foreground/85">
                  Unusual signals
                </span>
                <span className="font-mono text-[10px] tabular-nums text-muted-foreground">
                  {measurements.length}
                </span>
              </div>
              {measurements.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowMathDetails((v) => !v)}
                  className="font-mono text-[10px] text-muted-foreground transition-colors hover:text-foreground"
                >
                  {showMathDetails ? 'Hide math' : 'Math details'}
                </button>
              )}
            </div>
            {detailQuery.isLoading ? (
              <div className="flex items-center gap-2 px-3 py-4 font-mono text-[11px] text-muted-foreground">
                <LoadingIcon className="h-3.5 w-3.5" />
                Loading signals…
              </div>
            ) : detailQuery.isError ? (
              <div role="alert" className="px-3 py-3 font-mono text-[11px] text-destructive">
                Could not load episode detail:{' '}
                {detailQuery.error instanceof Error ? detailQuery.error.message : String(detailQuery.error)}
              </div>
            ) : measurements.length === 0 ? (
              <div className="px-3 py-3 text-[11.5px] text-muted-foreground">
                No individual deviation measurements returned for this episode.
              </div>
            ) : (
              <>
                <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Episode measurements">
                  <table className="w-full border-collapse text-left">
                    <thead>
                      <tr className="border-b border-border/60 bg-background/40 font-mono text-[9.5px] uppercase tracking-[0.08em] text-muted-foreground">
                        <th className="px-3 py-1.5 font-semibold">Signal</th>
                        <th className="px-2 py-1.5 text-right font-semibold">Seen</th>
                        <th className="px-2 py-1.5 text-right font-semibold">Normal</th>
                        <th className="px-3 py-1.5 text-right font-semibold">Surprise</th>
                        {showMathDetails && (
                          <>
                            <th className="px-2 py-1.5 text-right font-semibold">Peer</th>
                            <th className="px-2 py-1.5 text-right font-semibold">EWMA</th>
                            <th className="px-2 py-1.5 text-right font-semibold">Perp</th>
                            <th className="px-2 py-1.5 text-right font-semibold">Days</th>
                          </>
                        )}
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-border/50 font-mono text-[11px]">
                      {visibleMeasurements.map((m) => {
                        const lowCov = isLowCoverage(m.coverage, m.activeDays);
                        const showSubject =
                          m.subject.trim().toLowerCase() !==
                          activeEpisode.primarySubject.trim().toLowerCase();
                        return (
                          <tr key={m.deviationUid} className="hover:bg-foreground/[0.02]">
                            <td className="max-w-[340px] px-3 py-1.5">
                              <div className="truncate text-foreground" title={m.object}>
                                {showSubject && (
                                  <span className="text-muted-foreground">{m.subject} → </span>
                                )}
                                {m.object}
                              </div>
                              <div className="flex items-center gap-1.5 text-[10px] text-muted-foreground">
                                <span title={m.relation}>
                                  {showMathDetails ? m.relation : humanRelationLabel(m.relation)}
                                </span>
                                {m.parserQuarantined && (
                                  <span
                                    title="Parser version changed recently (quarantined from auto-escalation)"
                                    className="text-amber-600 dark:text-amber-400"
                                  >
                                    parser quarantined
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-foreground">
                              {formatMetric(m.observed)}
                            </td>
                            <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-muted-foreground">
                              {formatMetric(m.expected)}
                            </td>
                            <td
                              className={cn(
                                'whitespace-nowrap px-3 py-1.5 text-right tabular-nums',
                                lowCov ? 'text-muted-foreground' : 'font-medium text-foreground',
                              )}
                            >
                              {formatSurpriseBits(m.surpriseBits)}
                            </td>
                            {showMathDetails && (
                              <>
                                <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-muted-foreground">
                                  {formatMetric(m.peerExpected)}
                                </td>
                                <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-muted-foreground">
                                  {m.fastLaneEwma > 0 ? formatMetric(m.fastLaneEwma) : '-'}
                                </td>
                                <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-muted-foreground">
                                  {m.lexicalPerplexityBits > 0
                                    ? formatSurpriseBits(m.lexicalPerplexityBits)
                                    : '-'}
                                </td>
                                <td className="whitespace-nowrap px-2 py-1.5 text-right tabular-nums text-muted-foreground">
                                  {m.activeDays}d
                                </td>
                              </>
                            )}
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {sortedMeasurements.length > DEFAULT_VISIBLE_MEASUREMENTS && (
                  <button
                    type="button"
                    onClick={() => setShowAllMeasurements((v) => !v)}
                    className="flex w-full items-center justify-center gap-1 border-t border-border/60 py-1.5 font-mono text-[10.5px] text-muted-foreground transition-colors hover:bg-foreground/[0.02] hover:text-foreground"
                  >
                    {showAllMeasurements
                      ? 'Show top 6 signals'
                      : `Show all ${sortedMeasurements.length} signals`}
                  </button>
                )}
              </>
            )}
          </section>

          {/* Hydrated exemplar events — real logs right behind the signals */}
          <section aria-label="Hydrated exemplar events" className="rounded-md border border-border bg-card/30">
            <div className="flex items-center justify-between border-b border-border/70 px-3 py-2">
              <span className="font-mono text-[10.5px] font-semibold uppercase tracking-[0.1em] text-foreground/85">
                Evidence events ({exemplars.length})
              </span>
              <Link
                to={buildExemplarSearchUrl(allExemplarUids, activeEpisode.primarySubject)}
                data-testid="episode-search-exemplars-link"
                className="inline-flex items-center gap-1 font-mono text-[10.5px] text-primary/90 hover:text-primary hover:underline"
              >
                <Search className="h-3 w-3" strokeWidth={1.5} />
                Open in Search
              </Link>
            </div>
            {detailQuery.isLoading ? (
              <div className="px-3 py-3 font-mono text-[11px] text-muted-foreground">
                Hydrating evidence events…
              </div>
            ) : exemplars.length === 0 ? (
              <div className="px-3 py-2.5 text-[11.5px] text-muted-foreground">
                No exemplar events hydrated. Use &ldquo;Open in Search&rdquo; to inspect raw logs.
              </div>
            ) : (
              <div>
                {exemplars.map((ex) => (
                  <ExemplarRow key={ex.eventUid} exemplar={ex} />
                ))}
              </div>
            )}
          </section>

          {/* Automated benign checks — collapsed by default unless a benign check actually matched */}
          <details
            open={confirmedChecks > 0}
            aria-label="Server-verified benign checks"
            className="group rounded-md border border-border bg-card/30"
          >
            <summary className="flex cursor-pointer list-none items-center justify-between gap-2 px-3 py-2 select-none hover:bg-foreground/[0.02]">
              <div className="flex min-w-0 items-center gap-2">
                <ChevronRight
                  className="h-3.5 w-3.5 shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
                  strokeWidth={1.5}
                />
                <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
                <span className="font-mono text-[10.5px] font-semibold uppercase tracking-[0.1em] text-foreground/85">
                  Automated checks
                </span>
                <span className="truncate font-mono text-[10.5px] text-muted-foreground">
                  · {benignSummaryLabel}
                </span>
              </div>
              <span className="shrink-0 font-mono text-[10px] tabular-nums text-muted-foreground">
                {checks.length}
              </span>
            </summary>
            {checks.length === 0 ? (
              <div className="border-t border-border/60 px-3 py-2.5 text-[11.5px] text-muted-foreground">
                No automated benign checks recorded for this episode.
              </div>
            ) : (
              <div className="divide-y divide-border/50 border-t border-border/60">
                {checks.map((chk, idx) => (
                  <div
                    key={`${chk.checkType}-${idx}`}
                    data-testid="episode-benign-check-row"
                    className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5 px-3 py-1.5 text-[11.5px]"
                  >
                    <BenignCheckOutcomePill outcome={chk.outcome} />
                    <span className="font-mono text-[11px] font-medium text-foreground">
                      {formatBenignCheckName(chk.checkType)}
                    </span>
                    <span className="min-w-0 flex-1 text-muted-foreground">{chk.summary}</span>
                  </div>
                ))}
              </div>
            )}
          </details>

          {/* Human ruling controls */}
          <section aria-label="Analyst ruling" className="rounded-md border border-border bg-card/30 p-3">
            <div className="mb-2 flex items-center justify-between gap-2">
              <span className="font-mono text-[10.5px] font-semibold uppercase tracking-[0.1em] text-foreground/85">
                Analyst ruling
              </span>
              <span className="font-mono text-[10px] text-muted-foreground">
                {canRecordRuling
                  ? 'feeds evals and future benign checks'
                  : 'read-only'}
              </span>
            </div>

            {proposedSuppression && (proposedSuppression.noiseCategory || proposedSuppression.reason) && (
              <div
                data-testid="episode-enterprise-noise-suggestion"
                className="mb-2.5 rounded-sm border border-border bg-background/80 px-2.5 py-2"
              >
                <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                  <span className="font-semibold uppercase tracking-[0.08em] text-foreground">
                    Enterprise noise suggestion
                  </span>
                  {proposedSuppression.noiseCategory && (
                    <span
                      data-testid="episode-noise-category-badge"
                      className="rounded-sm border border-border bg-card px-1.5 py-0.5 text-foreground"
                    >
                      {formatNoiseCategory(proposedSuppression.noiseCategory)}
                    </span>
                  )}
                  {proposedSuppression.ttlDays != null && (
                    <span className="tabular-nums text-muted-foreground">
                      suggested TTL: {proposedSuppression.ttlDays}d
                    </span>
                  )}
                </div>
                {proposedSuppression.reason && (
                  <p className="mt-1 text-[11.5px] leading-snug text-muted-foreground">
                    {proposedSuppression.reason}
                  </p>
                )}
              </div>
            )}

            <div className="flex flex-col gap-2">
              <input
                type="text"
                value={rulingReason}
                onChange={(e) => setRulingReason(e.target.value)}
                disabled={busy || !canRecordRuling}
                placeholder={
                  canRecordRuling
                    ? 'Optional note, noise rationale, or change ticket reference…'
                    : 'Insufficient permission to record analyst rulings'
                }
                aria-label="Ruling reason"
                className="h-7 w-full rounded-sm border border-border bg-background px-2.5 text-[12px] text-foreground outline-none placeholder:text-muted-foreground focus:border-primary/50 disabled:cursor-not-allowed disabled:opacity-50"
              />
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11.5px] hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-400"
                  disabled={busy || !canRecordRuling}
                  title={
                    !canRecordRuling
                      ? 'Requires alerts:close, detections:edit, cases:close, or hunts:manage permission'
                      : undefined
                  }
                  onClick={() =>
                    canRecordRuling &&
                    rulingMutation.mutate({
                      verdict: 'true_positive',
                      reason: rulingReason.trim() || undefined,
                    })
                  }
                  data-testid="ruling-true-positive"
                >
                  True positive
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11.5px] hover:border-emerald-500/40 hover:bg-emerald-500/10 hover:text-emerald-400"
                  disabled={busy || !canRecordRuling}
                  title={
                    !canRecordRuling
                      ? 'Requires alerts:close, detections:edit, cases:close, or hunts:manage permission'
                      : undefined
                  }
                  onClick={() =>
                    canRecordRuling &&
                    rulingMutation.mutate({
                      verdict: 'benign',
                      reason: rulingReason.trim() || undefined,
                    })
                  }
                  data-testid="ruling-benign"
                >
                  Benign
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 text-[11.5px]"
                  disabled={busy || !canRecordRuling}
                  title={
                    !canRecordRuling
                      ? 'Requires alerts:close, detections:edit, cases:close, or hunts:manage permission'
                      : undefined
                  }
                  onClick={() =>
                    canRecordRuling &&
                    rulingMutation.mutate({
                      verdict: 'needs_review',
                      reason: rulingReason.trim() || undefined,
                    })
                  }
                  data-testid="ruling-needs-review"
                >
                  Needs review
                </Button>
              </div>

              {canCreateSuppression && (
                <div className="flex flex-wrap items-center gap-2 border-t border-border/60 pt-2">
                  <div
                    role="group"
                    aria-label="Suppression TTL"
                    className="inline-flex items-center rounded-sm border border-border bg-background p-0.5"
                  >
                    {SUPPRESSION_TTL_OPTIONS.map((days) => {
                      const active = suppressionTtlDays === days;
                      return (
                        <button
                          key={days}
                          type="button"
                          aria-pressed={active}
                          disabled={busy}
                          onClick={() => setSuppressionTtlDays(days)}
                          data-testid={`suppression-ttl-${days}d`}
                          className={cn(
                            'h-6 rounded-sm px-2 font-mono text-[10.5px] tabular-nums transition-colors',
                            active
                              ? 'bg-primary/15 font-semibold text-primary'
                              : 'text-muted-foreground hover:text-foreground',
                          )}
                        >
                          {days}d
                        </button>
                      );
                    })}
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1.5 text-[11.5px] hover:border-emerald-500/40 hover:bg-emerald-500/10 hover:text-emerald-400"
                    disabled={busy}
                    onClick={() =>
                      rulingMutation.mutate({
                        verdict: 'benign',
                        reason: rulingReason.trim() || undefined,
                        createSuppression: true,
                        suppressionTtlDays,
                        suppressionReason: rulingReason.trim() || undefined,
                        noiseCategory: proposedSuppression?.noiseCategory ?? undefined,
                      })
                    }
                    data-testid="ruling-benign-suppress"
                  >
                    <ShieldOff className="h-3 w-3" strokeWidth={1.5} />
                    Mark benign &amp; suppress ({suppressionTtlDays}d)
                  </Button>
                  <span className="font-mono text-[10px] text-muted-foreground">
                    suppresses Baselines &amp; Hunts
                  </span>
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </DetailSheet>
  );
}
