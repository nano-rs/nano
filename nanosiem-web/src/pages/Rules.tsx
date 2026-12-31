// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-6163: redesigned /rules landing page.
// Spacious typographic header, 4 borderless stat blocks, single-row filter bar,
// inline bulk selection bar, and grouped rule list with single-open accordion.

import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle } from 'lucide-react';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import {
  useDetections,
  useDetectionStats,
  useTodayCounts,
  useAlertCounts,
  useAlertVelocity,
  useFleetHealth,
  useSchedulingLag,
} from '@/hooks/use-api';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { openPivtPanel } from '@/enterprise/components/pivt/commands/router';
import { useToast } from '@/hooks/use-toast';
import { api } from '@/lib/api';
import type { DetectionRule } from '@/lib/api/types';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import {
  InspectorCard,
  InspectorFactGrid,
  InspectorField,
  MasterDetailLayout,
} from '@/components/ui/inspector-card';
import { Skeleton } from '@/components/ui/skeleton';
import { formatRuleSchedule } from '@/components/alerts/alertHeadline';
import { cn } from '@/lib/utils';

import {
  bandOf,
  buildActivitySeries,
  buildRuleView,
  LANDING_GROUPS,
  reconcileLastMatchLabel,
  ruleEditPath,
  ruleHasTactic,
  ruleMatchesSearch,
  ruleTactics,
  SEV_META,
  TACTIC_CHIPS,
  tacticLabel,
  type BandId,
  type SeverityKey,
} from '@/components/rules/helpers';
import { RulesOverview } from '@/components/rules/RulesOverview';
import {
  RulesFilterBar,
  type RulesModeFilter,
  type RulesSevFilter,
} from '@/components/rules/RulesFilterBar';
import { RulesBulkBar } from '@/components/rules/RulesBulkBar';
import { RuleListGroup, type RuleListGroupItem } from '@/components/rules/RuleListGroup';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { MAX_CONTEXT_RULES, ruleLifecycleActions, ruleRow, ruleSummary } from './rules/rulesPivt';

const VALID_SEV = new Set<RulesSevFilter>(['all', 'critical', 'high', 'medium', 'low', 'info']);
const VALID_MODE = new Set<RulesModeFilter>(['all', 'scheduled', 'real-time']);
const STANDARD_TACTICS = TACTIC_CHIPS.slice(1);

function parseSevParam(raw: string | null): RulesSevFilter {
  if (!raw) return 'all';
  const norm = raw.trim().toLowerCase() as RulesSevFilter;
  return VALID_SEV.has(norm) ? norm : 'all';
}

function parseModeParam(raw: string | null): RulesModeFilter {
  if (!raw) return 'all';
  const norm = raw.trim().toLowerCase() as RulesModeFilter;
  return VALID_MODE.has(norm) ? norm : 'all';
}

function parseTacticParam(raw: string | null): string {
  const trimmed = raw?.trim();
  if (!trimmed || trimmed.toLowerCase() === 'all' || trimmed.toLowerCase() === 'all tactics') {
    return 'all';
  }
  const normalized = tacticLabel(trimmed);
  const canonical = STANDARD_TACTICS.find((c) => c.toLowerCase() === normalized.toLowerCase());
  return canonical ?? normalized;
}

const RULE_SEVERITY_TEXT: Record<SeverityKey, string> = {
  critical: 'text-destructive',
  high: 'text-warning',
  medium: 'text-foreground/85',
  low: 'text-muted-foreground',
  info: 'text-muted-foreground',
};

function formatDetectionStatusLabel(status: DetectionRule['mode']): string {
  switch (status) {
    case 'alerting':
      return 'Alerting';
    case 'live':
      return 'Live';
    case 'staging':
      return 'Staging';
    case 'paused':
      return 'Paused';
    default:
      return status;
  }
}

function RuleInspectorCard({
  item,
  canEdit,
  canPromote,
  modeUpdating,
  onClose,
  onSetMode,
  onInspectFull,
}: {
  item: RuleListGroupItem;
  canEdit: boolean;
  canPromote: boolean;
  modeUpdating: boolean;
  onClose: () => void;
  onSetMode: (id: string, mode: 'live' | 'paused') => void;
  onInspectFull: () => void;
}) {
  const rule = item.view;
  const sevLabel = SEV_META[rule.severity]?.label ?? 'Info';
  const scheduleLabel = formatRuleSchedule(rule.raw);
  const activityTotal = rule.activity.reduce((sum, n) => sum + n, 0);
  const matches30d = Math.max(activityTotal, rule.matchCount);
  const tactics = ruleTactics(rule.raw);
  const techniques = rule.raw.mitre_techniques ?? [];
  const mitreText = [...tactics, ...techniques].filter(Boolean).join(', ');
  const isInactive = rule.detectionStatus === 'staging' || rule.detectionStatus === 'paused';
  const toggleLabel =
    rule.detectionStatus === 'paused'
      ? 'Resume'
      : rule.detectionStatus === 'staging'
        ? 'Set live'
        : 'Pause';
  const matchesHref = `/rules/${encodeURIComponent(rule.id)}/matches`;

  return (
    <InspectorCard
      title={rule.name}
      titleMono
      titleTooltip={rule.name}
      badge={
        <span className={cn('text-[11.5px] font-medium', RULE_SEVERITY_TEXT[rule.severity])}>
          {sevLabel}
        </span>
      }
      subtitle={
        rule.raw.description?.trim() ? (
          <span className="line-clamp-2">{rule.raw.description.trim()}</span>
        ) : undefined
      }
      onClose={onClose}
      closeTestId="rule-inspector-close"
      onInspectFull={onInspectFull}
      inspectFullTestId="rule-inspect-full-btn"
      data-testid="rule-inspector-card"
      actions={
        <>
          {canPromote && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={modeUpdating}
              data-testid="rule-inspector-mode-btn"
              onClick={() => onSetMode(rule.id, isInactive ? 'live' : 'paused')}
              className="h-8 flex-1 text-[12px]"
            >
              {toggleLabel}
            </Button>
          )}
          {canEdit && (
            <Button
              asChild
              size="sm"
              variant="outline"
              className="h-8 flex-1 text-[12px]"
            >
              <Link to={ruleEditPath(rule)} data-testid="rule-inspector-edit-link">
                Edit rule
              </Link>
            </Button>
          )}
          <Button
            asChild
            size="sm"
            variant="outline"
            className="h-8 flex-1 text-[12px]"
          >
            <Link to={matchesHref} data-testid="rule-inspector-matches-link">
              Matches
            </Link>
          </Button>
        </>
      }
    >
      <InspectorFactGrid>
        <InspectorField
          label="Mode"
          valueTestId="rule-inspector-mode"
          value={formatDetectionStatusLabel(rule.detectionStatus)}
        />
        <InspectorField
          label="Severity"
          valueClassName={RULE_SEVERITY_TEXT[rule.severity]}
          value={sevLabel}
        />
        <InspectorField label="Schedule" value={scheduleLabel} />
        <InspectorField
          label="30d matches"
          mono
          valueTestId="rule-inspector-matches"
          value={matches30d.toLocaleString()}
        />
        <InspectorField
          label="Last fire"
          tabular={item.lastMatchHasMatched}
          value={item.lastMatchLabel}
        />
        <InspectorField
          label="MITRE"
          truncate
          title={mitreText || undefined}
          value={mitreText || '-'}
        />
        <InspectorField
          hidden={!rule.owner}
          label="Owner"
          truncate
          value={rule.owner}
        />
      </InspectorFactGrid>
    </InspectorCard>
  );
}

function RulesLoadingSkeleton() {
  return (
    <div className="mt-6 flex flex-col" aria-busy="true" aria-label="Loading detection rules">
      <div className="pb-2 border-b border-input-border">
        <Skeleton className="h-4 w-44" />
      </div>
      {[0, 1, 2, 3, 4].map((idx) => (
        <div
          key={idx}
          className="min-h-[52px] py-2 border-b border-border flex items-center justify-between gap-6"
        >
          <div className="flex flex-col gap-1.5 flex-1 max-w-[380px]">
            <Skeleton className="h-3.5 w-60" />
            <Skeleton className="h-3 w-32" />
          </div>
          <Skeleton className="h-4 w-[152px]" />
          <Skeleton className="h-3.5 w-16" />
          <Skeleton className="h-3.5 w-14" />
        </div>
      ))}
    </div>
  );
}

export function Rules() {
  useDocumentTitle('Detection rules');
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { toast } = useToast();

  const canCreate = hasPermission('detections:create');
  const canEdit = hasPermission('detections:edit');
  const canPromote = hasPermission('detections:promote');
  const canDelete = hasPermission('detections:delete');
  const canBulk = canPromote || canDelete;
  const canSearch = hasPermission('search:execute');
  // NAN-5709: the Repositories page and its API gate on rule_repositories:view.
  const canViewRepositories = hasPermission('rule_repositories:view');
  // NAN-4595: drafting rules from a narrative runs in the pivt panel.
  const { capabilities } = useCapabilities();
  const canDraftWithPivt =
    canCreate &&
    capabilities.melod &&
    canSearch &&
    hasPermission('melod:chat') &&
    hasPermission('melod:detection');

  // All interactive filters sync into URL searchParams (?q=, ?severity=, ?tactic=,
  // ?mode=, ?ids=). Legacy ?sev= bookmarks are also accepted on read and migrated
  // to ?severity= on write.
  const [searchParams, setSearchParams] = useSearchParams();
  const idFilter = useMemo(() => {
    const raw = searchParams.get('ids');
    const ids = raw ? raw.split(',').map((v) => v.trim()).filter(Boolean) : [];
    return ids.length ? new Set(ids) : null;
  }, [searchParams]);
  const severity = useMemo(
    () => parseSevParam(searchParams.get('severity') ?? searchParams.get('sev')),
    [searchParams],
  );
  const mode = useMemo(() => parseModeParam(searchParams.get('mode')), [searchParams]);
  const tactic = useMemo(() => parseTacticParam(searchParams.get('tactic')), [searchParams]);
  const query = searchParams.get('q') ?? '';

  const updateFilterParams = useCallback(
    (patch: {
      severity?: RulesSevFilter;
      mode?: RulesModeFilter;
      tactic?: string;
      q?: string;
      clearIds?: boolean;
    }) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (patch.severity !== undefined) {
            next.delete('sev');
            if (patch.severity === 'all') next.delete('severity');
            else next.set('severity', patch.severity);
          }
          if (patch.mode !== undefined) {
            if (patch.mode === 'all') next.delete('mode');
            else next.set('mode', patch.mode);
          }
          if (patch.tactic !== undefined) {
            if (!patch.tactic || patch.tactic === 'all') next.delete('tactic');
            else next.set('tactic', patch.tactic);
          }
          if (patch.q !== undefined) {
            if (patch.q === '') next.delete('q');
            else next.set('q', patch.q);
          }
          if (patch.clearIds) {
            next.delete('ids');
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const setSeverity = useCallback((v: RulesSevFilter) => updateFilterParams({ severity: v }), [updateFilterParams]);
  const setMode = useCallback((v: RulesModeFilter) => updateFilterParams({ mode: v }), [updateFilterParams]);
  const setTactic = useCallback((v: string) => updateFilterParams({ tactic: v }), [updateFilterParams]);
  const setQuery = useCallback((v: string) => updateFilterParams({ q: v }), [updateFilterParams]);
  const clearIdFilter = useCallback(() => updateFilterParams({ clearIds: true }), [updateFilterParams]);
  const clearDropdownFilters = useCallback(
    () => updateFilterParams({ severity: 'all', mode: 'all', tactic: 'all', q: '' }),
    [updateFilterParams],
  );
  const clearAllFilters = useCallback(
    () => updateFilterParams({ severity: 'all', mode: 'all', tactic: 'all', q: '', clearIds: true }),
    [updateFilterParams],
  );

  const { data: apiRules, loading, error: rulesError, refetch } = useDetections();
  const { data: stats } = useDetectionStats(28);
  const { data: todayCounts, refetch: refetchTodayCounts } = useTodayCounts();
  // NAN-1541: scope alert counts/velocity to security detections so observability
  // monitor alerts never leak into this page.
  const { data: alertCounts } = useAlertCounts(['detection']);
  const { data: alertVelocity } = useAlertVelocity(24, ['detection']);
  const { data: fleetHealth } = useFleetHealth();
  const { data: schedulingLag } = useSchedulingLag();

  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkUpdating, setBulkUpdating] = useState(false);
  const [modeUpdatingId, setModeUpdatingId] = useState<string | null>(null);
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);

  const rules: DetectionRule[] = useMemo(() => apiRules || [], [apiRules]);

  // Prune any selected IDs that are no longer present after a refresh/delete.
  useEffect(() => {
    if (!apiRules) return;
    const liveIds = new Set(apiRules.map((r) => r.id));
    setSelected((prev) => {
      let changed = false;
      const next = new Set<string>();
      prev.forEach((id) => {
        if (liveIds.has(id)) next.add(id);
        else changed = true;
      });
      return changed ? next : prev;
    });
  }, [apiRules]);

  // Build reconciled row items once with a single frozen timestamp so header
  // stats and group buckets always agree on the firing/active/silent boundaries.
  const items: RuleListGroupItem[] = useMemo(() => {
    const now = new Date();
    return rules.map((r) => {
      const todayCount = todayCounts?.[r.id] ?? 0;
      const dailyStats = stats?.[r.id];
      const activity = buildActivitySeries(dailyStats, todayCount, 28, now);
      const view = buildRuleView(r, todayCount, activity);
      const band = bandOf(r, now, { todayCount, dailyStats });
      const last = reconcileLastMatchLabel(r, todayCount, dailyStats, now);
      return {
        view,
        band,
        lastMatchLabel: last.label,
        lastMatchHasMatched: last.hasMatched,
      };
    });
  }, [rules, todayCounts, stats]);

  // Standard 12 MITRE tactics plus any extra tactic present on loaded rules or URL.
  const tacticOptions = useMemo(() => {
    const out = [...STANDARD_TACTICS];
    const seen = new Set(out.map((t) => t.toLowerCase()));
    const add = (label: string) => {
      const key = label.toLowerCase();
      if (label && !seen.has(key)) {
        seen.add(key);
        out.push(label);
      }
    };
    rules.forEach((r) => ruleTactics(r).forEach(add));
    if (tactic !== 'all') add(tactic);
    return out;
  }, [rules, tactic]);

  // Hundreds of rows: let the search box take the next key before they redraw.
  const filterQuery = useDeferredValue(query);
  const filteredItems = useMemo(() => {
    const needle = filterQuery.trim().toLowerCase();
    return items.filter(({ view }) => {
      if (idFilter && !idFilter.has(view.id)) return false;
      if (severity !== 'all' && view.severity !== severity) return false;
      if (mode !== 'all' && view.mode !== mode) return false;
      if (tactic !== 'all' && !ruleHasTactic(view.raw, tactic)) return false;
      if (needle && !ruleMatchesSearch(view, needle)) return false;
      return true;
    });
  }, [items, idFilter, severity, mode, tactic, filterQuery]);

  const grouped = useMemo(() => {
    const byBand: Record<BandId, RuleListGroupItem[]> = {
      firing: [],
      active: [],
      silent: [],
      staging: [],
      disabled: [],
    };
    filteredItems.forEach((item) => {
      byBand[item.band].push(item);
    });
    return byBand;
  }, [filteredItems]);

  const visibleGroups = useMemo(
    () =>
      LANDING_GROUPS.map((group) => ({ group, items: grouped[group.id] })).filter(
        (entry) => entry.items.length > 0,
      ),
    [grouped],
  );

  const bandsByRuleId = useMemo(() => {
    const map = new Map<string, BandId>();
    for (const item of items) map.set(item.view.id, item.band);
    return map;
  }, [items]);

  // Fleet stats computed over the full rule set (reconciled with todayCounts + stats).
  const statsSummary = useMemo(() => {
    let liveCount = 0;
    let stagingCount = 0;
    let pausedCount = 0;
    let firingCount = 0;
    let silentCount = 0;
    for (const item of items) {
      const m = item.view.detectionStatus;
      if (m === 'live' || m === 'alerting') liveCount += 1;
      else if (m === 'staging') stagingCount += 1;
      else if (m === 'paused') pausedCount += 1;
      if (item.band === 'firing') firingCount += 1;
      else if (item.band === 'silent') silentCount += 1;
    }
    return { liveCount, stagingCount, pausedCount, firingCount, silentCount };
  }, [items]);

  const toggleSelect = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  const toggleExpand = useCallback((id: string) => {
    setExpandedId((prev) => (prev === id ? null : id));
  }, []);

  const refresh = useCallback(() => {
    refetch();
    refetchTodayCounts();
  }, [refetch, refetchTodayCounts]);

  // Silent keyboard shortcuts: `/` focuses search; `c` creates a new rule.
  // Ignored while typing in an input/textarea/select/contentEditable or with modifiers.
  const searchRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (
        t &&
        (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)
      ) {
        return;
      }
      if (e.key === '/') {
        e.preventDefault();
        searchRef.current?.focus();
      } else if ((e.key === 'c' || e.key === 'C') && canCreate) {
        e.preventDefault();
        navigate('/rules/editor/new');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [canCreate, navigate]);

  const bulkSetMode = async (targetMode: 'live' | 'paused', label: string) => {
    if (selected.size === 0) return;
    setBulkUpdating(true);
    try {
      const result = await api.bulkUpdateRules({
        rule_ids: Array.from(selected),
        mode: targetMode,
      });
      const parts: string[] = [];
      if (result.updated > 0) parts.push(`${result.updated} ${label}`);
      if (result.skipped > 0) parts.push(`${result.skipped} skipped`);
      if (result.failed.length > 0) parts.push(`${result.failed.length} failed`);
      toast({
        title: 'Bulk update complete',
        description: parts.join(', '),
        variant: result.failed.length > 0 ? 'destructive' : 'default',
      });
      setSelected(new Set());
      refetch();
    } catch {
      toast({ title: 'Error', description: 'Failed to update rules.', variant: 'destructive' });
    } finally {
      setBulkUpdating(false);
    }
  };

  const confirmDelete = async () => {
    const ids = Array.from(selected);
    if (ids.length === 0) return;
    setBulkUpdating(true);
    try {
      const results = await Promise.allSettled(ids.map((id) => api.deleteDetection(id)));
      const ok = results.filter((r) => r.status === 'fulfilled').length;
      const failed = results.length - ok;
      const parts: string[] = [];
      if (ok > 0) parts.push(`${ok} removed`);
      if (failed > 0) parts.push(`${failed} failed`);
      toast({
        title: failed > 0 ? 'Delete partial' : 'Deleted',
        description: parts.join(', '),
        variant: failed > 0 ? 'destructive' : 'default',
      });
      setSelected(new Set());
      refetch();
    } catch {
      toast({ title: 'Error', description: 'Failed to delete rules.', variant: 'destructive' });
    } finally {
      setBulkUpdating(false);
      setDeleteConfirmOpen(false);
    }
  };

  const setRuleMode = useCallback(
    async (id: string, targetMode: 'live' | 'paused') => {
      if (modeUpdatingId === id) return;
      setModeUpdatingId(id);
      try {
        const result = await api.bulkUpdateRules({ rule_ids: [id], mode: targetMode });
        if (result?.failed?.length > 0) {
          toast({
            title: 'Error',
            description: result.failed[0]?.error || 'Failed to update rule.',
            variant: 'destructive',
          });
          return;
        }
        toast({
          title: 'Rule updated',
          description: targetMode === 'live' ? 'Rule set to live.' : 'Rule paused.',
        });
        refetch();
      } catch {
        toast({ title: 'Error', description: 'Failed to update rule.', variant: 'destructive' });
      } finally {
        setModeUpdatingId((curr) => (curr === id ? null : curr));
      }
    },
    [modeUpdatingId, refetch, toast],
  );

  const hasDropdownFilters =
    severity !== 'all' || mode !== 'all' || tactic !== 'all' || query.trim() !== '';

  // NAN-5592: what pivt knows and may do on /rules (visible rules, filters,
  // open or selected rule, and confirmed single-step lifecycle transitions).
  const visibleExpandedId =
    expandedId && filteredItems.some((item) => item.view.id === expandedId) ? expandedId : null;
  const visibleRuleIds = useMemo(
    () => visibleGroups.flatMap((entry) => entry.items.map((item) => item.view.id)),
    [visibleGroups],
  );
  const inspectedRuleItem = useMemo(
    () => (visibleExpandedId ? filteredItems.find((item) => item.view.id === visibleExpandedId) ?? null : null),
    [filteredItems, visibleExpandedId],
  );
  const focusedRuleId = visibleExpandedId ?? (selected.size === 1 ? Array.from(selected)[0] : null);
  const pivtActions = useMemo(
    () => [
      ...ruleLifecycleActions({
        visible: () => filteredItems.map((item) => item.view.raw),
        focused: () => focusedRuleId,
        onChanged: refetch,
      }),
      definePivtAction<{
        severity?: RulesSevFilter;
        tactic?: string;
        mode?: RulesModeFilter;
        name?: string;
      }>({
        name: 'rules.filter',
        description: 'Filter the rule list by severity, tactic, mode, and/or a search string.',
        params: {
          severity: {
            type: 'enum',
            description: 'Rule severity',
            values: ['all', 'critical', 'high', 'medium', 'low', 'info'],
          },
          tactic: { type: 'string', description: 'MITRE tactic name (or "all" to clear)', maxLength: 100 },
          mode: { type: 'enum', description: 'Execution mode', values: ['all', 'scheduled', 'real-time'] },
          name: { type: 'string', description: 'Search query (empty clears)', maxLength: 200 },
        },
        permission: 'detections:view',
        mutates: false,
        preview: (p) => ({
          summary: 'Filter the list',
          rows: [
            ['severity', p.severity ?? severity],
            ['tactic', p.tactic ?? tactic],
            ['mode', p.mode ?? mode],
            ['search', p.name ?? query],
          ],
        }),
        run: async (p) => {
          updateFilterParams({
            ...(p.severity !== undefined ? { severity: p.severity } : {}),
            ...(p.tactic !== undefined ? { tactic: parseTacticParam(p.tactic) } : {}),
            ...(p.mode !== undefined ? { mode: p.mode } : {}),
            ...(p.name !== undefined ? { q: p.name } : {}),
          });
          return { summary: 'Filtered' };
        },
      }),
    ],
    [filteredItems, focusedRuleId, refetch, severity, tactic, mode, query, updateFilterParams],
  );

  const focusedRule = focusedRuleId ? rules.find((r) => r.id === focusedRuleId) : undefined;
  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'rules',
      title: 'Detection rules',
      facts: [
        { label: 'showing', value: `${filteredItems.length} of ${rules.length}` },
        {
          label: 'filters',
          value: [
            severity !== 'all' ? severity : '',
            mode !== 'all' ? mode : '',
            tactic !== 'all' ? tactic : '',
            query ? `"${query}"` : '',
          ]
            .filter(Boolean)
            .join(', '),
        },
        { label: 'firing', value: String(statsSummary.firingCount) },
        ...(focusedRule ? [{ label: 'open', value: focusedRule.name }] : []),
      ],
      entity: focusedRule ? { kind: 'rule', id: focusedRule.id, name: focusedRule.name } : undefined,
      selection:
        selected.size > 0 ? { kind: 'rule', ids: Array.from(selected).slice(0, 20) } : undefined,
      data: {
        counts: {
          total: rules.length,
          showing: filteredItems.length,
          firing: statsSummary.firingCount,
          silent: statsSummary.silentCount,
        },
        filters: { severity, schedule: mode, tactic, name: query },
        open_rule: focusedRule
          ? { ...ruleSummary(focusedRule), query: focusedRule.query.slice(0, 500) }
          : null,
        rules: filteredItems
          .slice(0, MAX_CONTEXT_RULES)
          .map((item) => ruleRow(item.view.raw, item.view.today)),
      },
    }),
    actions: pivtActions,
    suggestions: ['Which rules are noisiest?', 'Which staging rules look ready to go live?'],
  });

  const deleteCount = selected.size;
  const deletePlural = deleteCount === 1 ? '' : 's';

  return (
    <div className="w-full px-1 sm:px-6 pt-5 pb-6">
      {/* Header row */}
      <div className="flex flex-wrap items-center gap-x-2 gap-y-2.5">
        <h1 className="flex-1 basis-[240px] m-0 text-[20px] font-semibold leading-tight tracking-tight text-foreground">
          Detection rules
        </h1>
        {canViewRepositories && (
          <Link
            to="/rules/repositories"
            className="px-2 py-1.5 text-[13px] leading-5 text-fg-2 hover:text-foreground transition-colors rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Repositories
          </Link>
        )}
        {canCreate && (
          <Link
            to="/rules/retro-hunt/new"
            className="pl-2 pr-3 py-1.5 text-[13px] leading-5 text-fg-2 hover:text-foreground transition-colors rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Retro-hunt
          </Link>
        )}
        {canDraftWithPivt && (
          <button
            type="button"
            onClick={() => openPivtPanel('@detection ')}
            className="h-8 px-3 rounded-md border border-input-border bg-transparent text-[13px] text-foreground hover:bg-card/60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Draft with pivt
          </button>
        )}
        {canCreate && (
          <Link
            to="/rules/editor/new"
            className="h-8 px-3 rounded-md bg-primary text-primary-foreground hover:bg-primary/90 text-[13px] font-medium inline-flex items-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            New rule
          </Link>
        )}
      </div>

      {/* 4-card overview stack: fleet dot matrix, firing velocity, silent review, fleet health */}
      <RulesOverview
        rules={rules}
        bandsByRuleId={bandsByRuleId}
        silentCount={statsSummary.silentCount}
        alerts24h={alertCounts?.total ?? 0}
        velocity={alertVelocity}
        fleetHealth={fleetHealth}
        schedulingLag={schedulingLag}
        activeSeverity={severity}
        onSelectSeverity={(s) => setSeverity(severity === s ? 'all' : s)}
        onReviewSilent={() => navigate('/rules/tuning?tab=silent')}
      />

      {/* Single-row filter bar */}
      <RulesFilterBar
        searchRef={searchRef}
        query={query}
        onQueryChange={setQuery}
        severity={severity}
        onSeverityChange={setSeverity}
        tactic={tactic}
        tacticOptions={tacticOptions}
        onTacticChange={setTactic}
        mode={mode}
        onModeChange={setMode}
        hasActiveFilters={hasDropdownFilters}
        onClearFilters={clearDropdownFilters}
        pivtFilterCount={idFilter?.size ?? 0}
        onClearPivtFilter={clearIdFilter}
      />

      {/* Inline bulk selection bar */}
      {canBulk && selected.size > 0 && (
        <RulesBulkBar
          count={selected.size}
          disabled={bulkUpdating}
          onSetLive={canPromote ? () => void bulkSetMode('live', 'set live') : undefined}
          onPause={canPromote ? () => void bulkSetMode('paused', 'paused') : undefined}
          onDelete={canDelete ? () => setDeleteConfirmOpen(true) : undefined}
          onClear={() => setSelected(new Set())}
        />
      )}

      {/* Initial loading state */}
      {loading && !apiRules && <RulesLoadingSkeleton />}

      {/* Error state */}
      {rulesError && !apiRules && (
        <div
          role="alert"
          className="mt-6 py-8 flex flex-col items-center justify-center gap-2 text-center"
        >
          <AlertTriangle className="w-5 h-5 text-destructive" strokeWidth={1.5} />
          <div className="text-[14px] font-medium text-foreground">Could not load rules</div>
          <div className="font-mono text-[12px] text-muted-foreground break-all max-w-[520px]">
            {rulesError.message}
          </div>
          <button
            type="button"
            onClick={refresh}
            className="mt-2 h-8 px-3 rounded-md border border-input-border text-[13px] text-foreground hover:bg-card/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            Retry
          </button>
        </div>
      )}

      {/* Grouped rule list + inline right-hand InspectorCard */}
      {visibleGroups.length > 0 && (
        <MasterDetailLayout
          itemIds={visibleRuleIds}
          selectedId={visibleExpandedId}
          onSelectId={setExpandedId}
          onCloseInspector={() => setExpandedId(null)}
          keyboardEnabled={!deleteConfirmOpen}
          inspector={
            inspectedRuleItem ? (
              <div className="lg:mt-6">
                <RuleInspectorCard
                  item={inspectedRuleItem}
                  canEdit={canEdit}
                  canPromote={canPromote}
                  modeUpdating={modeUpdatingId === inspectedRuleItem.view.id}
                  onClose={() => setExpandedId(null)}
                  onSetMode={setRuleMode}
                  onInspectFull={() =>
                    navigate(
                      canEdit
                        ? ruleEditPath(inspectedRuleItem.view)
                        : `/rules/${encodeURIComponent(inspectedRuleItem.view.id)}/matches`,
                    )
                  }
                />
              </div>
            ) : null
          }
        >
          <div className="-mx-3 w-[calc(100%+1.5rem)] overflow-x-auto px-3">
            <div className="min-w-[640px]">
              {visibleGroups.map((entry, idx) => (
                <RuleListGroup
                  key={entry.group.id}
                  group={entry.group}
                  items={entry.items}
                  showColumnHeaders={idx === 0}
                  expandedId={expandedId}
                  modeUpdatingId={modeUpdatingId}
                  selected={selected}
                  selectable={canBulk}
                  canEdit={canEdit}
                  canPromote={canPromote}
                  canSearch={canSearch}
                  onToggleExpand={toggleExpand}
                  onToggleSelect={toggleSelect}
                  onSetMode={setRuleMode}
                />
              ))}
            </div>
          </div>
        </MasterDetailLayout>
      )}

      {/* Empty states */}
      {!loading && !(rulesError && !apiRules) && filteredItems.length === 0 && (
        rules.length > 0 ? (
          <p className="mt-6 text-[13px] leading-5 text-fg-2">
            No rules match.{' '}
            <button
              type="button"
              onClick={clearAllFilters}
              className="min-h-[24px] text-primary hover:underline underline-offset-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
            >
              Clear filters
            </button>
          </p>
        ) : (
          <div className="mt-6 py-8 flex flex-col items-start gap-1">
            <p className="m-0 text-[14px] font-medium text-foreground">No detection rules yet</p>
            <p className="m-0 text-[13px] text-muted-foreground">
              Create a rule or import a rule repository to start detecting threats.
            </p>
          </div>
        )
      )}

      {/* Confirm dialog for bulk delete */}
      <ConfirmDialog
        open={deleteConfirmOpen}
        onOpenChange={setDeleteConfirmOpen}
        variant="danger"
        title={`Delete ${deleteCount} rule${deletePlural}?`}
        description={
          <>
            The selected detection rule{deletePlural} stop running immediately and move to
            Archived. Their matches, alerts and signal logs are kept and stay linked to them.
          </>
        }
        confirmLabel={`Delete ${deleteCount} rule${deletePlural}`}
        loading={bulkUpdating}
        onConfirm={confirmDelete}
      />
    </div>
  );
}

export default Rules;
