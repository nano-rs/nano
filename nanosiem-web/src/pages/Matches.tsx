// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-483 — redesigned per-rule Matches page at /rules/:id/matches.
//
// Port of design-ref/matches.html + shadcn/matches-*.jsx into the real app
// against the live detection-matches API. The old visuals lived at
// DetectionMatches.tsx (kept importable for the sunset PR).

import { useEffect, useMemo, useState, useCallback } from 'react';
import { usePivtPage } from '@/contexts/pivt-page';
import { searchPivotAction } from './alerts/alertsPivt';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import {
  useAlerts,
  useDetection,
  useDetectionMatches,
  useDetectionStats,
  useTodayCounts,
  usePauseDetection,
  useResumeDetection,
  usePromoteDetection,
  useDemoteDetection,
} from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import { api } from '@/lib/api';
import type { DetectionMatch } from '@/lib/api/types';

import { MatchesHero } from '@/components/matches/MatchesHero';
import { MatchesList } from '@/components/matches/MatchesList';
import { MatchesDetail } from '@/components/matches/MatchesDetail';
import { matchSearchUrl } from '@/components/matches/search-window';
import { LogicTab } from '@/components/matches/LogicTab';
import { buildMatchView, buildActivity28, type MatchView } from '@/components/matches/helpers';
import { useSchemaEntityMap } from '@/hooks/useSchemaEntityMap';
import { ruleMatchSearchQuery } from '@/components/matches/search-query';

type TabId = 'matches' | 'logic';

const PAGE_SIZE = 100;
// Fallback alert ↔ match correlation when the backend sent no `alert_id`.
const ALERT_PROXIMITY_MS = 60_000;

function alertMillis(createdAt: string): number {
  return new Date(createdAt.endsWith('Z') ? createdAt : `${createdAt}Z`).getTime();
}

export function Matches() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { toast } = useToast();
  const { hasPermission } = useAuth();
  const canEdit = hasPermission('detections:edit');
  const canManageLifecycle = hasPermission('detections:promote');

  const { data: apiRule, loading: ruleLoading, error: ruleError, refetch: refetchRule } = useDetection(id);
  const {
    data: matchesData,
    loading: matchesLoading,
    error: matchesError,
    refetch: refetchMatches,
  } = useDetectionMatches(id, { limit: PAGE_SIZE });
  const { data: apiAlerts } = useAlerts({ rule_id: id });
  const { data: statsData } = useDetectionStats(28);
  const { data: todayCounts } = useTodayCounts();
  const { mutate: pauseDetection, loading: pausing } = usePauseDetection();
  const { mutate: resumeDetection, loading: resuming } = useResumeDetection();
  const { mutate: promoteDetection, loading: promoting } = usePromoteDetection();
  const { mutate: demoteDetection, loading: demoting } = useDemoteDetection();
  const lifecyclePending = pausing || resuming || promoting || demoting;

  useDocumentTitle(apiRule ? `${apiRule.name} Matches` : 'Matches', [apiRule?.id]);

  // Deep links: `?tab=logic` and `?match=<id>` (replace, not push).
  const [searchParams, setSearchParams] = useSearchParams();
  const activeTab: TabId = searchParams.get('tab') === 'logic' ? 'logic' : 'matches';
  const selectedId = searchParams.get('match');
  const setParam = useCallback((key: string, value: string | null) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      if (value) next.set(key, value);
      else next.delete(key);
      return next;
    }, { replace: true });
  }, [setSearchParams]);
  const setActiveTab = useCallback((t: TabId) => setParam('tab', t === 'matches' ? null : t), [setParam]);
  const setSelectedId = useCallback((m: string | null) => setParam('match', m), [setParam]);

  const [filter, setFilter] = useState<'all' | 'alerts'>('all');
  const [entityFilter, setEntityFilter] = useState<string | null>(null);

  // "Load more": pages after the first, fetched by offset and appended.
  const [extraMatches, setExtraMatches] = useState<DetectionMatch[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  useEffect(() => { setExtraMatches([]); }, [id]);
  // Review / disposition changes, applied on top of every loaded page.
  const [overrides, setOverrides] = useState<Record<string, Partial<DetectionMatch>>>({});
  const [dispositionRefreshKey, setDispositionRefreshKey] = useState(0);

  // NAN-1296: schema-aware entity classification for match entities, so any
  // promoted entity field (UDM or OCSF) resolves without a hardcoded list.
  const { resolveEntityType, schema } = useSchemaEntityMap();
  const isOcsf = schema !== 'udm';
  const views: MatchView[] = useMemo(() => {
    const seen = new Set<string>();
    const out: MatchView[] = [];
    for (const m of [...(matchesData?.matches || []), ...extraMatches]) {
      if (seen.has(m.id)) continue;
      seen.add(m.id);
      const patched = overrides[m.id] ? { ...m, ...overrides[m.id] } : m;
      out.push(buildMatchView(patched, resolveEntityType, isOcsf));
    }
    return out;
  }, [matchesData, extraMatches, overrides, resolveEntityType, isOcsf]);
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

  const handleMatchMutated = useCallback((matchId: string, patch: Partial<DetectionMatch>) => {
    setOverrides((prev) => ({ ...prev, [matchId]: { ...prev[matchId], ...patch } }));
    if (patch.disposition !== undefined) setDispositionRefreshKey((k) => k + 1);
    void refetchMatches?.();
  }, [refetchMatches]);

  // Match ids that generated alerts: the backend's exact `alert_id` join
  // first; for matches without one, timestamp proximity (<60s between
  // `alert.created_at` and `match.detected_at`) as a visual fallback.
  const alertedMatchIds = useMemo(() => {
    const out = new Set<string>();
    for (const v of views) {
      if (v.alertId) {
        out.add(v.id);
        continue;
      }
      const near = apiAlerts?.some((a) => Math.abs(alertMillis(a.created_at) - v.detectedAt.getTime()) < ALERT_PROXIMITY_MS);
      if (near) out.add(v.id);
    }
    return out;
  }, [views, apiAlerts]);
  const alertsGenerated = matchesData?.alerts_total ?? apiAlerts?.length ?? 0;

  // The list the analyst can see (entity + Alerts filters): the selection
  // always comes from it, defaulting to its first row.
  const visibleViews = useMemo(() => views.filter((v) =>
    (!entityFilter || v.entity.id === entityFilter)
    && (filter !== 'alerts' || alertedMatchIds.has(v.id))), [views, entityFilter, filter, alertedMatchIds]);
  const selected = useMemo(
    () => (selectedId ? visibleViews.find((v) => v.id === selectedId) : undefined) ?? visibleViews[0] ?? null,
    [visibleViews, selectedId],
  );
  const effectiveSelectedId = selected?.id ?? null;

  const linkedAlert = useMemo(() => {
    if (!selected) return undefined;
    if (selected.alertId) {
      return apiAlerts?.find((a) => a.id === selected.alertId) ?? { id: selected.alertId, rule_name: undefined };
    }
    return apiAlerts?.find((a) => Math.abs(alertMillis(a.created_at) - selected.detectedAt.getTime()) < ALERT_PROXIMITY_MS);
  }, [selected, apiAlerts]);

  const activity28d = useMemo(() => {
    if (!id) return Array(28).fill(0);
    const stats = statsData?.[id];
    const today = todayCounts?.[id] ?? 0;
    return buildActivity28(stats, today);
  }, [id, statsData, todayCounts]);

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
      const updated = apiRule.mode === 'alerting'
        ? await demoteDetection({ id: apiRule.id, expectedMode: apiRule.mode })
        : await promoteDetection({ id: apiRule.id, expectedMode: apiRule.mode });
      if (updated.mode === 'alerting') {
        toast({ title: 'Rule mode: alerting', description: 'Alert generation is enabled.' });
      } else if (updated.mode === 'live') {
        toast({ title: 'Rule mode: live', description: 'Matches are recorded without generating alerts.' });
      } else {
        toast({ title: `Rule mode: ${updated.mode}` });
      }
      refetchRule();
    } catch {
      toast({ title: 'Error', description: 'Failed to update rule mode.', variant: 'destructive' });
    }
  }, [apiRule, canManageLifecycle, lifecyclePending, promoteDetection, demoteDetection, refetchRule, toast]);

  const handleOpenInSearch = useCallback((view: MatchView) => {
    if (!apiRule) return;
    const q = ruleMatchSearchQuery(apiRule.query, view.events, view.entity, schema === 'ocsf', apiRule.dataset);
    navigate(matchSearchUrl(q, view, apiRule.lookback_minutes));
  }, [apiRule, navigate, schema]);

  // NAN-5588: pivt knows the rule and its recent matches (context only; rule
  // changes and match dispositions come with the Rules adapter).
  const pivotAction = useMemo(() => [searchPivotAction(navigate)], [navigate]);
  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'matches',
      title: `Rule matches · ${apiRule?.name ?? id ?? ''}`,
      entity: apiRule ? { kind: 'rule', id: apiRule.id, name: apiRule.name } : undefined,
      facts: apiRule
        ? [
            { label: 'mode', value: apiRule.mode },
            { label: 'severity', value: apiRule.severity },
            { label: 'matches', value: String(views.length) },
            { label: 'alerts', value: String(alertsGenerated) },
          ]
        : [],
      selection: effectiveSelectedId ? { kind: 'match', ids: [effectiveSelectedId] } : undefined,
      data: apiRule
        ? {
            rule_query: apiRule.query,
            matches: views.slice(0, 10).map((v) => ({
              id: v.id,
              detected_at: v.detectedAt.toISOString(),
              severity: v.severity,
              status: v.status,
              entity: v.entity,
              alerted: alertedMatchIds.has(v.id),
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
        <LoadingIcon className="w-6 h-6 text-muted-foreground" />
      </div>
    );
  }

  if (ruleError || !apiRule) {
    return (
      <div className="p-8 max-w-[520px] mx-auto">
        <div className="rounded-lg border border-destructive/30 bg-destructive/[0.05] p-5 flex flex-col gap-2">
          <div className="flex items-center gap-2 text-destructive">
            <AlertTriangle className="w-4 h-4" strokeWidth={2} />
            <span className="text-[13px] font-medium">Detection rule not found</span>
          </div>
          <p className="text-[11.5px] text-muted-foreground">
            {ruleError?.message || 'This rule may have been deleted or the id is invalid.'}
          </p>
          <div>
            <Link
              to="/rules"
              className="h-7 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-foreground/5 inline-flex items-center gap-1.5"
            >
              Back to rules
            </Link>
          </div>
        </div>
      </div>
    );
  }

  const tabs: Array<{ id: TabId; label: string; count?: number }> = [
    { id: 'matches', label: 'Matches', count: totalMatches },
    { id: 'logic',   label: 'Rule logic' },
  ];

  return (
    <div
      className="flex flex-col min-h-0"
      style={{ containerType: 'inline-size' }}
    >
      <div className="pt-3 pb-4 shrink-0">
        <MatchesHero
          rule={apiRule}
          views={views}
          totalMatches={totalMatches}
          alertsGenerated={alertsGenerated}
          hourlyToday={matchesData?.hourly_today}
          onSelectEntity={(entityId) => setEntityFilter((cur) => (cur === entityId ? null : entityId))}
          activeEntityId={entityFilter}
          dispositionRefreshKey={dispositionRefreshKey}
          activity28d={activity28d}
          onTogglePause={handleTogglePause}
          onToggleAlerting={handleToggleAlerting}
          canEdit={canEdit}
          canManageLifecycle={canManageLifecycle}
          lifecyclePending={lifecyclePending}
        />
      </div>

      {/* Tab bar — sticky. The scroll container has p-3, which leaves a
          12px region above where sticky `top-0` pins. Other panes (the
          MatchesDetail right column has no sticky of its own) would scroll
          content through that region. Pin at `-top-3` and add matching `pt-3`
          so the bar's box extends up into and covers the padding. */}
      <div
        className="border-b border-border flex items-center gap-0 shrink-0 sticky -top-3 z-20 backdrop-blur pt-3"
        style={{ background: 'color-mix(in srgb, var(--background) 88%, transparent)' }}
      >
        {tabs.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setActiveTab(t.id)}
            className={cn(
              'h-9 px-3 text-[12px] flex items-center gap-1.5 border-b-2 -mb-px transition-colors',
              activeTab === t.id
                ? 'border-primary text-primary'
                : 'border-transparent text-muted-foreground hover:text-foreground',
            )}
          >
            {t.label}
            {t.count !== undefined && (
              <span
                className={cn(
                  'font-mono text-[10px] tabular-nums rounded px-[5px] py-[1px]',
                  activeTab === t.id
                    ? 'bg-primary/15 text-primary'
                    : 'text-muted-foreground/70',
                )}
              >
                {t.count}
              </span>
            )}
          </button>
        ))}
      </div>

      {/* Tab content */}
      <div className="flex-1 min-h-0">
        {activeTab === 'matches' ? (
          <div className="grid grid-cols-[380px_1fr] @max-[900px]:grid-cols-1 min-h-[560px]">
            <MatchesList
              views={views}
              selectedId={effectiveSelectedId}
              onSelect={setSelectedId}
              filter={filter}
              onFilterChange={setFilter}
              alertedMatchIds={alertedMatchIds}
              loading={matchesLoading}
              entityFilter={entityFilter}
              onClearEntityFilter={() => setEntityFilter(null)}
              hasMore={hasMore}
              loadingMore={loadingMore}
              onLoadMore={handleLoadMore}
              totalMatches={totalMatches}
              error={matchesError ? (matchesError.message || 'The matches request failed.') : null}
            />
            <MatchesDetail
              view={selected}
              alertGenerated={selected ? alertedMatchIds.has(selected.id) : false}
              linkedAlertId={linkedAlert?.id}
              linkedAlertTitle={linkedAlert?.rule_name}
              onOpenInSearch={handleOpenInSearch}
              onRunRuleQuery={(view) => navigate(matchSearchUrl(apiRule.query, view, apiRule.lookback_minutes, apiRule.dataset))}
              ruleId={apiRule?.id}
              ruleName={apiRule.name}
              canEdit={canEdit}
              onMatchMutated={handleMatchMutated}
              resolveEntityType={resolveEntityType}
            />
          </div>
        ) : (
          <LogicTab rule={apiRule} match={selected} canEdit={canEdit} />
        )}
      </div>
    </div>
  );
}

export default Matches;
