// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6164 — redesigned per-rule Matches page at /rules/:id/matches.
//
// Calm, scannable layout matching the redesigned Rules landing page:
// breadcrumb + mono rule title + meta row + plain description, open borderless
// 28-day metrics & single bar chart (omitted when the rule has never matched),
// inline line-numbered nPL Logic, and single-open accordion Matches with
// "Mostly from" entity filter chips.

import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { AlertTriangle, ChevronRight, MoreHorizontal } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { usePivtPage } from '@/contexts/pivt-page';
import { searchPivotAction } from './alerts/alertsPivt';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useBreadcrumbTitle } from '@/hooks/useBreadcrumbTitle';
import {
  useAlerts,
  useDetection,
  useDetectionMatches,
  useDetectionStats,
  useTodayCounts,
  useRuleDispositionStats,
  usePauseDetection,
  useResumeDetection,
  usePromoteDetection,
  useDemoteDetection,
} from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import { api } from '@/lib/api';
import type { DetectionMatch, DetectionRule, DispositionStatsResponse } from '@/lib/api/types';

import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

import { AssociateCaseButton } from '@/components/alerts/AssociateCaseButton';
import { RuleLogicBlock } from '@/components/alerts/RuleLogicBlock';
import {
  extractAlertFacts,
  formatRuleSchedule,
  severityLabel,
  severityTextClass,
} from '@/components/alerts/alertHeadline';
import { matchSearchUrl } from '@/components/matches/search-window';
import { buildActivity28, buildMatchView, type MatchView } from '@/components/matches/helpers';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import { ruleMatchSearchQuery } from '@/components/matches/search-query';
import { copyText } from '@/lib/clipboard';

const PAGE_SIZE = 100;
// Fallback alert <-> match correlation when the backend sent no `alert_id`.
const ALERT_PROXIMITY_MS = 60_000;
const DAY_MS = 24 * 60 * 60 * 1000;

function alertMillis(createdAt: string): number {
  return new Date(createdAt.endsWith('Z') ? createdAt : `${createdAt}Z`).getTime();
}

function fmtShortUtcTime(d: Date): string {
  const h = String(d.getUTCHours()).padStart(2, '0');
  const m = String(d.getUTCMinutes()).padStart(2, '0');
  return `${h}:${m}`;
}

function fmtFullUtc(d: Date): string {
  return `${d.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
}

function ruleModeDisplay(rule: DetectionRule): string {
  if (rule.archived) return 'Archived';
  switch (rule.mode) {
    case 'alerting':
      return 'Alerting';
    case 'live':
      return 'Live, not alerting';
    case 'staging':
      return 'Staging';
    case 'paused':
      return 'Paused';
    default:
      return rule.mode;
  }
}

function todayComparisonText(activity28d: number[], todayCount: number): string {
  if (activity28d.length >= 15) {
    const prior = activity28d.slice(activity28d.length - 15, activity28d.length - 1);
    const sum = prior.reduce((a, b) => a + b, 0);
    const avg = sum / prior.length;
    if (avg > 0) {
      const ratio = todayCount / avg;
      if (ratio >= 1.25) return 'More than most days';
      if (ratio <= 0.75) return 'Fewer than most days';
      return 'About typical';
    }
  }
  return todayCount > 0 ? 'First activity in 14 days' : 'None so far today';
}

function matchSummaryFacts(view: MatchView): { primary: string; secondary: string } {
  const countLabel = `${view.eventCount.toLocaleString()} event${view.eventCount === 1 ? '' : 's'}`;
  if (view.isAggregate && view.events[0]) {
    const first = view.events[0];
    const numericPairs: Array<[string, number]> = [];
    for (const [k, v] of Object.entries(first)) {
      if (k.startsWith('_')) continue;
      if (typeof v === 'number' && Number.isFinite(v) && v > 0 && !k.includes('time') && k !== 'class_uid' && k !== 'status_id') {
        numericPairs.push([k.replace(/_/g, ' '), v]);
      }
    }
    if (numericPairs.length >= 2) {
      return {
        primary: `${numericPairs[0][1].toLocaleString()} ${numericPairs[0][0]}`,
        secondary: `${numericPairs[1][1].toLocaleString()} ${numericPairs[1][0]}`,
      };
    }
    if (numericPairs.length === 1) {
      return {
        primary: `${numericPairs[0][1].toLocaleString()} ${numericPairs[0][0]}`,
        secondary: view.topActionName || view.aggregateHighlight || '',
      };
    }
  }
  return {
    primary: countLabel,
    secondary: view.topActionName || view.aggregateHighlight || '',
  };
}

export function Matches() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();

  const canEdit = hasPermission('detections:edit');
  const canManageLifecycle = hasPermission('detections:promote');
  const canCreateCase = capabilities.cases && hasPermission('cases:create');

  const { data: apiRule, loading: ruleLoading, error: ruleError, refetch: refetchRule } = useDetection(id);
  const {
    data: matchesData,
    loading: matchesLoading,
    error: matchesError,
  } = useDetectionMatches(id, { limit: PAGE_SIZE });
  const { data: apiAlerts } = useAlerts({ rule_id: id });
  const { data: statsData } = useDetectionStats(28);
  const { data: todayCounts } = useTodayCounts();
  const { data: dispositionStats } = useRuleDispositionStats(apiRule?.id, 28) as {
    data: DispositionStatsResponse | null;
  };

  const { mutate: pauseDetection, loading: pausing } = usePauseDetection();
  const { mutate: resumeDetection, loading: resuming } = useResumeDetection();
  const { mutate: promoteDetection, loading: promoting } = usePromoteDetection();
  const { mutate: demoteDetection, loading: demoting } = useDemoteDetection();
  const lifecyclePending = pausing || resuming || promoting || demoting;

  useDocumentTitle(apiRule ? `${apiRule.name} Matches` : 'Matches', [apiRule?.id]);
  useBreadcrumbTitle(apiRule?.name ?? null);

  // Deep link: `?match=<id>` opens that row inline.
  const [searchParams, setSearchParams] = useSearchParams();
  const openMatchId = searchParams.get('match');
  const setOpenMatchId = useCallback(
    (matchId: string | null) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (matchId) next.set('match', matchId);
          else next.delete('match');
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const [entityFilter, setEntityFilter] = useState<string | null>(null);
  const [extraMatches, setExtraMatches] = useState<DetectionMatch[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);

  // Quick case-creation dialog for matches without an associated alert (enterprise-gated).
  const [createCaseMatch, setCreateCaseMatch] = useState<MatchView | null>(null);
  const [newCaseTitle, setNewCaseTitle] = useState('');
  const [creatingCase, setCreatingCase] = useState(false);

  useEffect(() => {
    setExtraMatches([]);
    setEntityFilter(null);
  }, [id]);

  const { resolveEntityType, schema } = useSchemaEntityMap();
  const isOcsf = schema !== 'udm';

  const views: MatchView[] = useMemo(() => {
    const seen = new Set<string>();
    const out: MatchView[] = [];
    for (const m of [...(matchesData?.matches || []), ...extraMatches]) {
      if (seen.has(m.id)) continue;
      seen.add(m.id);
      out.push(buildMatchView(m, resolveEntityType, isOcsf));
    }
    return out;
  }, [matchesData, extraMatches, resolveEntityType, isOcsf]);

  const totalMatches = matchesData?.total ?? views.length;
  const hasMore = views.length < totalMatches;

  const handleLoadMore = useCallback(async () => {
    if (!id || loadingMore) return;
    setLoadingMore(true);
    try {
      const offset = (matchesData?.matches?.length ?? 0) + extraMatches.length;
      const page = await api.getDetectionMatches(id, { limit: PAGE_SIZE, offset });
      setExtraMatches((prev) => [...prev, ...(page.matches || [])]);
    } catch {
      toast({ title: 'Could not load more matches', variant: 'destructive' });
    } finally {
      setLoadingMore(false);
    }
  }, [id, loadingMore, matchesData, extraMatches.length, toast]);

  // Match -> Alert correlation: exact `alert_id` first, then 60s proximity fallback.
  const linkedAlertByMatchId = useMemo(() => {
    const map = new Map<string, { id: string }>();
    for (const v of views) {
      if (v.alertId) {
        map.set(v.id, { id: v.alertId });
        continue;
      }
      const near = apiAlerts?.find(
        (a) => Math.abs(alertMillis(a.created_at) - v.detectedAt.getTime()) < ALERT_PROXIMITY_MS,
      );
      if (near) {
        map.set(v.id, { id: near.id });
      }
    }
    return map;
  }, [views, apiAlerts]);

  // Top firing identities for the "Mostly from" filter row.
  const topEntities = useMemo(() => {
    const counts = new Map<string, { id: string; label: string; count: number }>();
    for (const v of views) {
      if (v.entity.id === 'unknown' || !v.entity.label || v.entity.label === 'unknown') continue;
      const existing = counts.get(v.entity.id);
      if (existing) existing.count += 1;
      else counts.set(v.entity.id, { id: v.entity.id, label: v.entity.label, count: 1 });
    }
    return [...counts.values()].sort((a, b) => b.count - a.count).slice(0, 5);
  }, [views]);

  const visibleViews = useMemo(
    () => (entityFilter ? views.filter((v) => v.entity.id === entityFilter) : views),
    [views, entityFilter],
  );

  const activity28d = useMemo(() => {
    if (!id) return Array(28).fill(0) as number[];
    const stats = statsData?.[id];
    const today = todayCounts?.[id] ?? 0;
    return buildActivity28(stats, today);
  }, [id, statsData, todayCounts]);

  const sum28d = useMemo(() => activity28d.reduce((a, b) => a + b, 0), [activity28d]);
  const total28d = sum28d > 0 ? sum28d : totalMatches;
  const todayCount = activity28d[activity28d.length - 1] ?? 0;
  const maxBar = useMemo(() => Math.max(...activity28d, 1), [activity28d]);

  const alerts24h = useMemo(() => {
    if (!apiAlerts || apiAlerts.length === 0) return 0;
    const cutoff = Date.now() - DAY_MS;
    return apiAlerts.filter((a) => alertMillis(a.created_at) >= cutoff).length;
  }, [apiAlerts]);

  const fpMetrics = useMemo(() => {
    const closedAlerts = (apiAlerts ?? []).filter((a) => a.status === 'closed');
    if (closedAlerts.length > 0) {
      const fp = closedAlerts.filter((a) => a.disposition === 'false_positive').length;
      return {
        count: fp,
        subline: `Of ${closedAlerts.length.toLocaleString()} alert${closedAlerts.length === 1 ? '' : 's'} closed`,
      };
    }
    if (dispositionStats && dispositionStats.total > 0) {
      return {
        count: dispositionStats.false_positive,
        subline: `Of ${dispositionStats.total.toLocaleString()} match${dispositionStats.total === 1 ? '' : 'es'} reviewed`,
      };
    }
    return {
      count: 0,
      subline: 'Of 0 alerts closed',
    };
  }, [apiAlerts, dispositionStats]);

  const isNeverMatched = !matchesLoading && !matchesError && views.length === 0 && total28d === 0;

  const handleTogglePause = useCallback(async () => {
    if (!apiRule || !canManageLifecycle || lifecyclePending) return;
    try {
      if (apiRule.mode === 'paused') {
        const updated = await resumeDetection({ id: apiRule.id, expectedMode: apiRule.mode });
        toast({ title: 'Rule resumed', description: `Detection returned to ${updated.mode}.` });
      } else {
        await pauseDetection({ id: apiRule.id, expectedMode: apiRule.mode });
        toast({ title: 'Rule paused' });
      }
      refetchRule();
    } catch {
      toast({ title: 'Error', description: 'Failed to update rule.', variant: 'destructive' });
    }
  }, [apiRule, canManageLifecycle, lifecyclePending, pauseDetection, resumeDetection, refetchRule, toast]);

  const handleToggleAlerting = useCallback(async () => {
    if (!apiRule || !canManageLifecycle || lifecyclePending || apiRule.mode === 'paused') return;
    try {
      const updated =
        apiRule.mode === 'alerting'
          ? await demoteDetection({ id: apiRule.id, expectedMode: apiRule.mode })
          : await promoteDetection({ id: apiRule.id, expectedMode: apiRule.mode });
      if (updated.mode === 'alerting') {
        toast({ title: 'Rule mode: alerting', description: 'Alert generation is enabled.' });
      } else if (updated.mode === 'live') {
        toast({
          title: 'Rule mode: live',
          description: 'Matches are recorded without generating alerts.',
        });
      } else {
        toast({ title: `Rule mode: ${updated.mode}` });
      }
      refetchRule();
    } catch {
      toast({ title: 'Error', description: 'Failed to update rule mode.', variant: 'destructive' });
    }
  }, [apiRule, canManageLifecycle, lifecyclePending, promoteDetection, demoteDetection, refetchRule, toast]);

  const handleCopyRuleId = useCallback(async () => {
    if (!apiRule) return;
    if (await copyText(apiRule.id)) {
      toast({ title: 'Rule ID copied', description: apiRule.id });
    } else {
      toast({ title: 'Copy failed', description: 'Clipboard unavailable.', variant: 'destructive' });
    }
  }, [apiRule, toast]);

  const handleOpenInSearch = useCallback(
    (view: MatchView) => {
      if (!apiRule) return;
      const q = ruleMatchSearchQuery(
        apiRule.query,
        view.events,
        view.entity,
        schema === 'ocsf',
        apiRule.dataset,
      );
      navigate(matchSearchUrl(q, view, apiRule.lookback_minutes));
    },
    [apiRule, navigate, schema],
  );

  const handleCreateCaseFromMatch = useCallback(async () => {
    if (!createCaseMatch || !apiRule || !newCaseTitle.trim()) return;
    setCreatingCase(true);
    try {
      const res = await api.createCase({
        title: newCaseTitle.trim(),
        description: `Opened from rule ${apiRule.name} match at ${fmtFullUtc(createCaseMatch.detectedAt)}.`,
        severity: apiRule.severity,
      });
      toast({
        title: `Created CASE-${res.case.case_number}`,
        description: res.case.title,
      });
      setCreateCaseMatch(null);
      setNewCaseTitle('');
      navigate(`/cases/${res.case.id}`);
    } catch {
      toast({ title: 'Could not create case', variant: 'destructive' });
    } finally {
      setCreatingCase(false);
    }
  }, [apiRule, createCaseMatch, navigate, newCaseTitle, toast]);

  const pivotAction = useMemo(() => [searchPivotAction(navigate)], [navigate]);
  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'matches',
      title: `Rule matches: ${apiRule?.name ?? id ?? ''}`,
      entity: apiRule ? { kind: 'rule', id: apiRule.id, name: apiRule.name } : undefined,
      facts: apiRule
        ? [
            { label: 'mode', value: apiRule.mode },
            { label: 'severity', value: apiRule.severity },
            { label: 'matches', value: String(total28d) },
            { label: 'alerts_24h', value: String(alerts24h) },
          ]
        : [],
      selection: openMatchId ? { kind: 'match', ids: [openMatchId] } : undefined,
      data: apiRule
        ? {
            rule_query: apiRule.query,
            matches: views.slice(0, 10).map((v) => ({
              id: v.id,
              detected_at: v.detectedAt.toISOString(),
              severity: v.severity,
              status: v.status,
              entity: v.entity,
              alerted: linkedAlertByMatchId.has(v.id),
            })),
          }
        : undefined,
    }),
    actions: pivotAction,
    suggestions: ['Summarize these matches by entity', 'Is this rule noisy?'],
  });

  if (ruleLoading) {
    return (
      <div className="p-12 flex items-center justify-center">
        <LoadingIcon variant="tail" className="w-6 h-6 text-muted-foreground" />
      </div>
    );
  }

  if (ruleError || !apiRule) {
    return (
      <div className="w-full px-6 pt-5 pb-6">
        <div className="max-w-[520px] rounded-md border border-destructive/30 bg-destructive/[0.05] p-5 flex flex-col gap-2">
          <div className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="w-4 h-4" strokeWidth={1.5} />
            <span className="text-[13px] font-medium">Detection rule not found</span>
          </div>
          <p className="text-[12px] text-muted-foreground">
            {ruleError?.message || 'This rule may have been deleted or the ID is invalid.'}
          </p>
          <div className="pt-1">
            <Button variant="outline" size="sm" asChild>
              <Link to="/rules">Back to rules</Link>
            </Button>
          </div>
        </div>
      </div>
    );
  }

  const archived = Boolean(apiRule.archived);
  const lifecycle = canManageLifecycle && !archived;
  const editUrl =
    apiRule.kind === 'retro_hunt'
      ? `/rules/retro-hunt/${apiRule.id}`
      : `/rules/editor/${apiRule.id}`;
  const testPastDataUrl =
    apiRule.kind === 'retro_hunt'
      ? `/rules/retro-hunt/${apiRule.id}`
      : `/rules/editor/${apiRule.id}?test=1`;

  return (
    <div className="w-full px-6 pt-5 pb-6">
      {/* Header + Actions */}
      <div className="flex flex-wrap items-start gap-3 sm:gap-5">
        <h1 className="flex-1 min-w-[240px] font-mono text-[20px] leading-[26px] font-semibold tracking-tight text-foreground break-words">
          {apiRule.name}
        </h1>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {canEdit && !archived && (
            <Button variant="outline" asChild className="h-8 px-3 text-[13px]">
              <Link to={editUrl}>Edit</Link>
            </Button>
          )}
          {lifecycle && (apiRule.mode === 'live' || apiRule.mode === 'alerting') && (
            <Button
              variant="outline"
              onClick={handleTogglePause}
              disabled={lifecyclePending}
              className="h-8 px-3 text-[13px]"
            >
              Pause
            </Button>
          )}
          {lifecycle && apiRule.mode === 'paused' && (
            <Button
              variant="default"
              onClick={handleTogglePause}
              disabled={lifecyclePending}
              className="h-8 px-3 text-[13px]"
            >
              Set live
            </Button>
          )}
          {lifecycle && apiRule.mode === 'staging' && (
            <Button
              variant="default"
              onClick={handleToggleAlerting}
              disabled={lifecyclePending}
              className="h-8 px-3 text-[13px]"
            >
              Set live
            </Button>
          )}
          {lifecycle && apiRule.mode === 'live' && (
            <Button
              variant={isNeverMatched ? 'outline' : 'default'}
              onClick={handleToggleAlerting}
              disabled={lifecyclePending}
              className="h-8 px-3 text-[13px]"
            >
              Start alerting
            </Button>
          )}
          {lifecycle && apiRule.mode === 'alerting' && (
            <Button
              variant="outline"
              onClick={handleToggleAlerting}
              disabled={lifecyclePending}
              className="h-8 px-3 text-[13px]"
            >
              Stop alerting
            </Button>
          )}

          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                size="icon"
                aria-label="More actions"
                className="h-8 w-8"
              >
                <MoreHorizontal className="h-4 w-4" strokeWidth={1.5} />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              <DropdownMenuItem density="compact" onSelect={() => void handleCopyRuleId()}>
                Copy rule ID
              </DropdownMenuItem>
              {!archived && (
                <DropdownMenuItem density="compact" onSelect={() => navigate(testPastDataUrl)}>
                  Test on past data
                </DropdownMenuItem>
              )}
              <DropdownMenuItem
                density="compact"
                onSelect={() =>
                  navigate(
                    matchSearchUrl(apiRule.query, null, apiRule.lookback_minutes, apiRule.dataset),
                  )
                }
              >
                Open rule in search
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Meta Row */}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]">
        <span className={severityTextClass(apiRule.severity)}>
          {severityLabel(apiRule.severity)}
        </span>
        <span className="text-muted-foreground">{ruleModeDisplay(apiRule)}</span>
        <span className="text-muted-foreground">{formatRuleSchedule(apiRule)}</span>
        <span className="text-muted-foreground">{apiRule.author?.trim() || 'No owner'}</span>
      </div>

      {/* Description */}
      {apiRule.description && (
        <p className="mt-3 max-w-[680px] text-[13px] leading-[1.55] text-muted-foreground">
          {apiRule.description}
        </p>
      )}

      {/* Open Borderless Stats & 28-day Bar Chart (omitted when rule has never matched) */}
      {!isNeverMatched && !matchesLoading && (
        <>
          <div
            data-testid="matches-stats-strip"
            className="mt-6 grid grid-cols-2 lg:grid-cols-4 gap-x-8 gap-y-4"
          >
            <div>
              <div className="flex items-baseline gap-1.5">
                <span
                  data-testid="matches-total"
                  className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground"
                >
                  {total28d.toLocaleString()}
                </span>
                <span className="text-[13px] text-foreground">
                  match{total28d === 1 ? '' : 'es'}
                </span>
              </div>
              <div className="mt-0.5 text-[12px] text-muted-foreground">In 28 days</div>
            </div>

            <div>
              <div className="flex items-baseline gap-1.5">
                <span className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground">
                  {todayCount.toLocaleString()}
                </span>
                <span className="text-[13px] text-foreground">today</span>
              </div>
              <div className="mt-0.5 text-[12px] text-muted-foreground">
                {todayComparisonText(activity28d, todayCount)}
              </div>
            </div>

            <div>
              <div className="flex items-baseline gap-1.5">
                <span
                  data-testid="matches-alerts-24h"
                  className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground"
                >
                  {alerts24h.toLocaleString()}
                </span>
                <span className="text-[13px] text-foreground">
                  alert{alerts24h === 1 ? '' : 's'}
                </span>
              </div>
              <div className="mt-0.5 text-[12px] text-muted-foreground">In the last 24 hours</div>
            </div>

            <div>
              <div className="flex items-baseline gap-1.5">
                <span
                  data-testid="matches-fp-count"
                  className="text-[20px] leading-[26px] font-semibold tabular-nums text-foreground"
                >
                  {fpMetrics.count.toLocaleString()}
                </span>
                <span className="text-[13px] text-foreground">
                  false positive{fpMetrics.count === 1 ? '' : 's'}
                </span>
              </div>
              <div className="mt-0.5 text-[12px] text-muted-foreground">{fpMetrics.subline}</div>
            </div>
          </div>

          {/* 28-day Bar Chart */}
          <div className="mt-6">
            <div
              role="img"
              data-testid="matches-28d-chart"
              aria-label={`Matches per day for 28 days, ${total28d.toLocaleString()} total, ${todayCount.toLocaleString()} today`}
              className="h-[68px] flex items-end gap-1"
            >
              {activity28d.map((count, idx) => {
                const isToday = idx === activity28d.length - 1;
                const heightPx =
                  count === 0 ? 2 : Math.max(4, Math.round((count / maxBar) * 68));
                const daysAgo = activity28d.length - 1 - idx;
                const label =
                  daysAgo === 0
                    ? `Today: ${count.toLocaleString()} match${count === 1 ? '' : 'es'}`
                    : `${daysAgo} day${daysAgo === 1 ? '' : 's'} ago: ${count.toLocaleString()} match${count === 1 ? '' : 'es'}`;
                return (
                  <span
                    key={idx}
                    title={label}
                    style={{ height: `${heightPx}px` }}
                    className={cn(
                      'flex-1 rounded-t-[1px] transition-opacity',
                      count === 0
                        ? 'bg-border'
                        : isToday
                          ? 'bg-primary'
                          : 'bg-muted-foreground/55',
                    )}
                  />
                );
              })}
            </div>
            <div className="mt-1.5 flex items-center justify-between text-[11.5px] text-muted-foreground">
              <span>28 days ago</span>
              <span>Today</span>
            </div>
          </div>
        </>
      )}

      {/* Logic Section (inline on page, not in a tab) */}
      <section className="mt-7">
        <div className="border-b border-border pb-2 flex items-baseline gap-3">
          <h2 className="text-[13.5px] font-semibold text-foreground">Logic</h2>
        </div>
        <div className="pt-3">
          <RuleLogicBlock code={apiRule.query} />
        </div>
      </section>

      {/* Matches Section */}
      <section className="mt-7">
        <div className="border-b border-border pb-2 flex flex-wrap items-baseline gap-3">
          <h2 className="text-[13.5px] font-semibold text-foreground">Matches</h2>
          {!isNeverMatched && !matchesLoading && (
            <span className="text-[12px] text-muted-foreground">Newest first</span>
          )}
        </div>

        {matchesLoading && views.length === 0 ? (
          <div className="py-10 flex items-center justify-center">
            <LoadingIcon variant="tail" className="w-5 h-5 text-muted-foreground" />
          </div>
        ) : matchesError ? (
          <div className="mt-4 rounded-md border border-destructive/30 bg-destructive/[0.05] p-4 text-[13px] text-destructive">
            {matchesError.message || 'Could not load matches for this rule.'}
          </div>
        ) : isNeverMatched ? (
          <div data-testid="matches-never-matched" className="py-5 max-w-[580px]">
            <div className="text-[14px] leading-5 font-medium text-foreground">
              This rule has never matched
            </div>
            <p className="mt-1 mb-4 text-[13px] leading-[1.55] text-muted-foreground">
              Either no activity has met the conditions yet, or the rule or its data source needs
              adjustment. Test it on past data before you start alerting.
            </p>
            {!archived && (
              <Button asChild className="h-8 px-3 text-[13px]">
                <Link to={testPastDataUrl}>Test on past data</Link>
              </Button>
            )}
          </div>
        ) : (
          <>
            {/* "Mostly from" clickable identity filter chips */}
            {topEntities.length > 0 && (
              <div
                data-testid="matches-mostly-from"
                className="py-2.5 flex flex-wrap items-center gap-1.5"
              >
                <span className="mr-1 text-[12px] text-muted-foreground">Mostly from</span>
                {topEntities.map((ent) => {
                  const active = entityFilter === ent.id;
                  return (
                    <button
                      key={ent.id}
                      type="button"
                      aria-pressed={active}
                      onClick={() => setEntityFilter((cur) => (cur === ent.id ? null : ent.id))}
                      className={cn(
                        'h-7 px-2.5 rounded-md border text-[12px] inline-flex items-center transition-colors',
                        active
                          ? 'border-primary bg-muted text-foreground'
                          : 'border-border bg-transparent text-foreground hover:bg-muted/50',
                      )}
                    >
                      <span className="font-mono text-[12px]">{ent.label}</span>
                      <span className="ml-1.5 text-muted-foreground tabular-nums">{ent.count}</span>
                    </button>
                  );
                })}
              </div>
            )}

            {/* Single-open inline accordion rows */}
            <div className="overflow-x-auto">
              <div className="min-w-[740px] border-t border-border">
                {visibleViews.length === 0 ? (
                  <div className="py-6 text-[13px] text-muted-foreground">
                    No matches for the selected entity.{' '}
                    <button
                      type="button"
                      onClick={() => setEntityFilter(null)}
                      className="text-primary hover:underline"
                    >
                      Clear filter
                    </button>
                  </div>
                ) : (
                  visibleViews.map((view) => {
                    const isOpen = openMatchId === view.id;
                    const linkedAlert = linkedAlertByMatchId.get(view.id);
                    const summary = matchSummaryFacts(view);
                    const facts = isOpen ? extractAlertFacts(view.events, 6) : [];
                    const identityLabel =
                      view.entity.id !== 'unknown' && view.entity.label
                        ? view.entity.label
                        : 'Event match';

                    return (
                      <div
                        key={view.id}
                        data-testid="match-row"
                        data-match-id={view.id}
                        className={cn(
                          'border-b border-border transition-colors',
                          isOpen ? 'bg-card' : 'hover:bg-muted/30',
                        )}
                      >
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setOpenMatchId(isOpen ? null : view.id)}
                          className="w-full min-h-[46px] py-2 px-2.5 text-left grid grid-cols-[72px_minmax(0,1fr)_minmax(120px,168px)_minmax(130px,200px)_96px_20px] items-center gap-2 text-[13px]"
                        >
                          <span
                            className="font-mono text-[12px] tabular-nums text-muted-foreground"
                            title={fmtFullUtc(view.detectedAt)}
                          >
                            {fmtShortUtcTime(view.detectedAt)}
                          </span>
                          <span className="font-mono text-[12px] text-foreground truncate">
                            {identityLabel}
                          </span>
                          <span className="text-[12.5px] text-foreground truncate">{summary.primary}</span>
                          <span className="text-[12.5px] text-muted-foreground truncate">{summary.secondary}</span>
                          <span className="text-warning text-[12px]">
                            {linkedAlert ? 'Alert raised' : ''}
                          </span>
                          <ChevronRight
                            aria-hidden="true"
                            strokeWidth={1.5}
                            className={cn(
                              'h-3.5 w-3.5 text-muted-foreground transition-transform justify-self-end',
                              isOpen && 'rotate-90',
                            )}
                          />
                        </button>

                        {isOpen && (
                          <div
                            data-testid="match-row-detail"
                            className="px-5 pb-4 pl-[82px]"
                          >
                            {facts.length > 0 ? (
                              <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-10">
                                {facts.map((fact) => (
                                  <div
                                    key={`${fact.label}:${fact.field ?? fact.value}`}
                                    className="flex gap-3 py-2 border-b border-border/60 min-w-0"
                                  >
                                    <dt className="w-[92px] shrink-0 text-[12px] text-muted-foreground">
                                      {fact.label}
                                    </dt>
                                    <dd className="min-w-0 flex-1 font-mono text-[12px] leading-5 text-foreground break-words whitespace-pre-line">
                                      {fact.value}
                                    </dd>
                                  </div>
                                ))}
                              </dl>
                            ) : (
                              <p className="py-2 text-[12.5px] text-muted-foreground">
                                No structured fields stored for this match.
                              </p>
                            )}

                            <div className="mt-3 flex flex-wrap items-center gap-4 text-[12.5px]">
                              <button
                                type="button"
                                onClick={() => handleOpenInSearch(view)}
                                className="min-h-7 p-0 text-primary hover:underline"
                              >
                                Open in search
                              </button>
                              {linkedAlert && (
                                <Link
                                  to={`/alerts/${linkedAlert.id}`}
                                  className="min-h-7 inline-flex items-center text-primary hover:underline"
                                >
                                  Open alert
                                </Link>
                              )}
                              {capabilities.cases && linkedAlert && (
                                <AssociateCaseButton
                                  alertId={linkedAlert.id}
                                  variant="link"
                                  label="Add to case"
                                />
                              )}
                              {canCreateCase && !linkedAlert && (
                                <button
                                  type="button"
                                  data-testid="match-add-to-case"
                                  onClick={() => {
                                    setCreateCaseMatch(view);
                                    setNewCaseTitle(
                                      identityLabel !== 'Event match'
                                        ? `${apiRule.name} (${identityLabel})`
                                        : apiRule.name,
                                    );
                                  }}
                                  className="min-h-7 p-0 text-primary hover:underline"
                                >
                                  Add to case
                                </button>
                              )}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </div>
            </div>

            {hasMore && (
              <div className="mt-3">
                <button
                  type="button"
                  onClick={() => void handleLoadMore()}
                  disabled={loadingMore}
                  className="min-h-7 text-[12.5px] text-primary hover:underline disabled:opacity-50 inline-flex items-center gap-1.5"
                >
                  {loadingMore && <LoadingIcon variant="tail" className="h-3.5 w-3.5" />}
                  Show all {totalMatches.toLocaleString()}
                </button>
              </div>
            )}
          </>
        )}
      </section>

      {/* Create case from un-alerted match (enterprise-gated) */}
      <Dialog
        open={createCaseMatch != null}
        onOpenChange={(open) => {
          if (!open) setCreateCaseMatch(null);
        }}
      >
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">Create case from match</DialogTitle>
            <DialogDescription className="text-[12px]">
              This match did not raise an alert. Start a new case to track investigation work.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="match-case-title" className="text-[12px]">
              Case title
            </Label>
            <Input
              id="match-case-title"
              value={newCaseTitle}
              onChange={(e) => setNewCaseTitle(e.target.value)}
              placeholder="Case title"
            />
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setCreateCaseMatch(null)}
            >
              Cancel
            </Button>
            <Button
              size="sm"
              disabled={creatingCase || !newCaseTitle.trim()}
              onClick={() => void handleCreateCaseFromMatch()}
            >
              Create case
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

export default Matches;
