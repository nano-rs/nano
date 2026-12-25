// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-482 — redesigned /rules dashboard.
//
// Port of design-ref/rules.html + shadcn/rules-*.jsx into the real app against
// the live detection API. The old visuals lived at Detections.tsx (kept in-tree
// under a legacy export until a sunset PR).

import { Term } from '@/components/ui/term';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { AlertTriangle, Plus, RefreshCw, Search as SearchIcon, Database, ShieldAlert, History, X } from 'lucide-react';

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
import type { DailyStat, DetectionRule } from '@/lib/api/types';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';

import { BANDS, TACTIC_CHIPS, bandOf, buildRuleView, ruleHasTactic, tacticLabel, type BandId, type SeverityKey } from '@/components/rules/helpers';
import { RulesOverview } from '@/components/rules/RulesOverview';
import { SegmentedSev, FilterSelect, TacticChips } from '@/components/rules/RulesToolbarChips';
import { RuleRow, Chk } from '@/components/rules/RuleRow';
import { BandHeader } from '@/components/rules/BandHeader';
import { BulkActionBar } from '@/components/rules/BulkActionBar';
import { definePivtAction, usePivtPage } from '@/contexts/pivt-page';
import { MAX_CONTEXT_RULES, ruleLifecycleActions, ruleRow, ruleSummary } from './rules/rulesPivt';

// Activity strip — 28 days of match counts from the per-rule stats endpoint.
function buildActivity(stats: DailyStat[] | undefined, todayCount: number, days = 28): number[] {
  const byDate = new Map(stats?.map((s) => [s.date, s.match_count]) || []);
  const today = new Date();
  const todayStr = today.toISOString().split('T')[0];
  const out: number[] = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(today);
    d.setDate(d.getDate() - i);
    const iso = d.toISOString().split('T')[0];
    out.push(iso === todayStr ? todayCount : byDate.get(iso) || 0);
  }
  return out;
}

type SevFilter = 'all' | SeverityKey;
type ModeFilter = 'all' | 'scheduled' | 'real-time';
type StatusFilter = 'all' | 'live' | 'staging' | 'disabled';

const VALID_SEV = new Set<SevFilter>(['all', 'critical', 'high', 'medium', 'low', 'info']);
const VALID_MODE = new Set<ModeFilter>(['all', 'scheduled', 'real-time']);
const VALID_STATUS = new Set<StatusFilter>(['all', 'live', 'staging', 'disabled']);

function parseSevParam(raw: string | null): SevFilter {
  if (!raw) return 'all';
  const norm = raw.trim().toLowerCase() as SevFilter;
  return VALID_SEV.has(norm) ? norm : 'all';
}

function parseModeParam(raw: string | null): ModeFilter {
  if (!raw) return 'all';
  const norm = raw.trim().toLowerCase() as ModeFilter;
  return VALID_MODE.has(norm) ? norm : 'all';
}

function parseStatusParam(raw: string | null): StatusFilter {
  if (!raw) return 'all';
  const norm = raw.trim().toLowerCase() as StatusFilter;
  return VALID_STATUS.has(norm) ? norm : 'all';
}

function parseTacticParam(raw: string | null): string {
  const trimmed = raw?.trim();
  if (!trimmed) return 'All tactics';
  const normalized = tacticLabel(trimmed);
  const canonical = TACTIC_CHIPS.find((c) => c.toLowerCase() === normalized.toLowerCase());
  return canonical ?? normalized;
}

export function Rules() {
  useDocumentTitle('Rules');
  const navigate = useNavigate();
  const { hasPermission } = useAuth();
  const { toast } = useToast();

  const canCreate = hasPermission('detections:create');
  // Bulk Enable / Disable change rule modes (detections:promote); bulk Delete
  // needs detections:delete. No bulk action → no selection checkboxes.
  const canPromote = hasPermission('detections:promote');
  const canDelete = hasPermission('detections:delete');
  const canBulk = canPromote || canDelete;
  // NAN-5709: the Repositories page and its API gate on rule_repositories:view.
  const canViewRepositories = hasPermission('rule_repositories:view');
  // NAN-4595: drafting rules from a narrative runs in the pivt panel.
  const { capabilities } = useCapabilities();
  const canDraftWithPivt =
    canCreate &&
    capabilities.melod &&
    hasPermission('search:execute') &&
    hasPermission('melod:chat') &&
    hasPermission('melod:detection');
  // `?ids=a,b` narrows the list to specific rules (pivt opens it this way
  // after creating candidates in staging). All interactive filters also sync
  // into URL searchParams so filtered views survive reload and link sharing.
  const [searchParams, setSearchParams] = useSearchParams();
  const idFilter = useMemo(() => {
    const raw = searchParams.get('ids');
    const ids = raw ? raw.split(',').map((v) => v.trim()).filter(Boolean) : [];
    return ids.length ? new Set(ids) : null;
  }, [searchParams]);
  const sev = useMemo(() => parseSevParam(searchParams.get('sev')), [searchParams]);
  const mode = useMemo(() => parseModeParam(searchParams.get('mode')), [searchParams]);
  const status = useMemo(() => parseStatusParam(searchParams.get('status')), [searchParams]);
  const tactic = useMemo(() => parseTacticParam(searchParams.get('tactic')), [searchParams]);
  const query = searchParams.get('q') ?? '';

  const updateFilterParams = useCallback(
    (patch: {
      sev?: SevFilter;
      mode?: ModeFilter;
      status?: StatusFilter;
      tactic?: string;
      q?: string;
    }) => {
      setSearchParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (patch.sev !== undefined) {
            if (patch.sev === 'all') next.delete('sev');
            else next.set('sev', patch.sev);
          }
          if (patch.mode !== undefined) {
            if (patch.mode === 'all') next.delete('mode');
            else next.set('mode', patch.mode);
          }
          if (patch.status !== undefined) {
            if (patch.status === 'all') next.delete('status');
            else next.set('status', patch.status);
          }
          if (patch.tactic !== undefined) {
            if (!patch.tactic || patch.tactic === 'All tactics') next.delete('tactic');
            else next.set('tactic', patch.tactic);
          }
          if (patch.q !== undefined) {
            if (patch.q === '') next.delete('q');
            else next.set('q', patch.q);
          }
          return next;
        },
        { replace: true },
      );
    },
    [setSearchParams],
  );

  const setSev = useCallback((v: SevFilter) => updateFilterParams({ sev: v }), [updateFilterParams]);
  const setMode = useCallback((v: ModeFilter) => updateFilterParams({ mode: v }), [updateFilterParams]);
  const setStatus = useCallback((v: StatusFilter) => updateFilterParams({ status: v }), [updateFilterParams]);
  const setTactic = useCallback((v: string) => updateFilterParams({ tactic: v }), [updateFilterParams]);
  const setQuery = useCallback((v: string) => updateFilterParams({ q: v }), [updateFilterParams]);

  const clearIdFilter = useCallback(() => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      next.delete('ids');
      return next;
    }, { replace: true });
  }, [setSearchParams]);

  const { data: apiRules, loading, error: rulesError, refetch } = useDetections();
  const { data: stats } = useDetectionStats(28);
  const { data: todayCounts, refetch: refetchTodayCounts } = useTodayCounts();
  // NAN-1541: the rules page is a detection surface — scope alert counts/velocity to
  // security detections so observability monitor alerts don't leak into these numbers.
  const { data: alertCounts } = useAlertCounts(['detection']);
  const { data: alertVelocity } = useAlertVelocity(24, ['detection']);
  const { data: fleetHealth } = useFleetHealth();
  const { data: schedulingLag } = useSchedulingLag();

  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [openBands, setOpenBands] = useState<Record<BandId, boolean>>(() => {
    const m: Record<string, boolean> = {};
    BANDS.forEach((b) => { m[b.id] = b.defaultOpen; });
    return m as Record<BandId, boolean>;
  });
  // A pivt-filtered list (`?ids=`) is usually fresh staging rules, a band
  // that starts collapsed: open every band so they are visible. Likewise open
  // Staging / Disabled automatically when filtered specifically to them.
  useEffect(() => {
    if (idFilter) {
      setOpenBands(Object.fromEntries(BANDS.map((b) => [b.id, true])) as Record<BandId, boolean>);
      return;
    }
    if (status === 'staging' || status === 'disabled') {
      setOpenBands((prev) => (prev[status] ? prev : { ...prev, [status]: true }));
    }
  }, [idFilter, status]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkUpdating, setBulkUpdating] = useState(false);
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);
  // Null = bulk delete (uses `selected`). A specific id = single-row delete.
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);

  const rules: DetectionRule[] = useMemo(() => apiRules || [], [apiRules]);

  // Freeze `now` once per render so every bandOf() call within this pass agrees
  // on the firing/active/silent boundaries — avoids a 1ms race where a rule
  // classified as `firing` in the overview strip reads as `active` in the row.
  const now = useMemo(() => new Date(), [rules]);

  // Build view models once — they pair the raw rule with today-count + 28d activity.
  const views = useMemo(() => {
    return rules.map((r) => {
      const t = todayCounts?.[r.id] ?? 0;
      const activity = buildActivity(stats?.[r.id], t);
      return buildRuleView(r, t, activity);
    });
  }, [rules, todayCounts, stats]);

  // Filter pipeline — applied before band grouping.
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return views.filter((v) => {
      if (idFilter && !idFilter.has(v.id)) return false;
      if (sev !== 'all' && v.severity !== sev) return false;
      if (mode !== 'all' && v.mode !== mode) return false;
      if (status !== 'all') {
        if (status === 'live' && !(v.detectionStatus === 'live' || v.detectionStatus === 'alerting')) return false;
        if (status === 'staging' && v.detectionStatus !== 'staging') return false;
        if (status === 'disabled' && v.detectionStatus !== 'paused') return false;
      }
      // Match ANY of the rule's tactics, whether tagged by id (TA0002) or name.
      if (tactic !== 'All tactics' && !ruleHasTactic(v.raw, tactic)) return false;
      if (needle && !v.name.toLowerCase().includes(needle)) return false;
      return true;
    });
  }, [views, idFilter, sev, mode, status, tactic, query]);

  const grouped = useMemo(() => {
    const g: Record<BandId, typeof filtered> = {
      firing: [], active: [], silent: [], staging: [], disabled: [],
    };
    filtered.forEach((v) => { g[bandOf(v.raw, now)].push(v); });
    return g;
  }, [filtered, now]);

  const silentCount = useMemo(() => rules.filter((r) => bandOf(r, now) === 'silent').length, [rules, now]);

  const toggleSelect = useCallback((id: string) => {
    setSelected((s) => {
      const n = new Set(s);
      if (n.has(id)) n.delete(id); else n.add(id);
      return n;
    });
  }, []);

  const toggleSelectAll = useCallback(() => {
    if (selected.size === filtered.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(filtered.map((v) => v.id)));
    }
  }, [filtered, selected.size]);

  const refresh = () => {
    refetch();
    refetchTodayCounts();
  };

  // `/` focuses the rule search; `c` opens a new rule (detections:create).
  // Ignored while typing in a field or with a modifier held.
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

  const bulkSetMode = async (targetMode: string, label: string) => {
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
    const ids = deleteTarget ? [deleteTarget] : Array.from(selected);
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
      if (!deleteTarget) setSelected(new Set());
      refetch();
    } catch {
      toast({ title: 'Error', description: 'Failed to delete rules.', variant: 'destructive' });
    } finally {
      setBulkUpdating(false);
      setDeleteConfirmOpen(false);
      setDeleteTarget(null);
    }
  };

  // Per-row Set mode handler — reuses bulkUpdateRules under the hood for
  // consistent audit + validation behaviour.
  const setRuleMode = async (id: string, targetMode: string) => {
    try {
      await api.bulkUpdateRules({ rule_ids: [id], mode: targetMode });
      toast({ title: 'Rule updated', description: `Mode set to ${targetMode}.` });
      refetch();
    } catch {
      toast({ title: 'Error', description: 'Failed to update rule.', variant: 'destructive' });
    }
  };

  const requestDelete = (id: string) => {
    setDeleteTarget(id);
    setDeleteConfirmOpen(true);
  };

  const firingCount = useMemo(() => rules.filter((r) => bandOf(r, now) === 'firing').length, [rules, now]);
  const liveCount = useMemo(
    () => rules.filter((r) => r.mode === 'live' || r.mode === 'alerting').length,
    [rules],
  );
  const hasActiveFilters =
    Boolean(idFilter) ||
    sev !== 'all' ||
    mode !== 'all' ||
    status !== 'all' ||
    tactic !== 'All tactics' ||
    query.trim() !== '';

  // NAN-5592: what pivt knows and may do here (the rules on screen, the
  // filters, the open or selected rule). Lifecycle actions run as the analyst,
  // one confirmed server transition each.
  const focusedRuleId = expandedId ?? (selected.size === 1 ? Array.from(selected)[0] : null);
  const pivtActions = useMemo(
    () => [
      ...ruleLifecycleActions({
        visible: () => filtered.map((v) => v.raw),
        focused: () => focusedRuleId,
        onChanged: refetch,
      }),
      definePivtAction<{ severity?: SevFilter; status?: StatusFilter; name?: string }>({
        name: 'rules.filter',
        description: 'Filter the rule list by severity, status and/or a name substring.',
        params: {
          severity: { type: 'enum', description: 'Rule severity', values: ['all', 'critical', 'high', 'medium', 'low', 'info'] },
          status: { type: 'enum', description: 'Rule status', values: ['all', 'live', 'staging', 'disabled'] },
          name: { type: 'string', description: 'Name contains (empty clears)', maxLength: 200 },
        },
        permission: 'detections:view',
        mutates: false,
        preview: (p) => ({
          summary: 'Filter the list',
          rows: [
            ['severity', p.severity ?? sev],
            ['status', p.status ?? status],
            ['name', p.name ?? query],
          ],
        }),
        run: async (p) => {
          updateFilterParams({
            ...(p.severity !== undefined ? { sev: p.severity } : {}),
            ...(p.status !== undefined ? { status: p.status } : {}),
            ...(p.name !== undefined ? { q: p.name } : {}),
          });
          return { summary: 'Filtered' };
        },
      }),
    ],
    [filtered, focusedRuleId, refetch, sev, status, query, updateFilterParams],
  );
  const focusedRule = focusedRuleId ? rules.find((r) => r.id === focusedRuleId) : undefined;
  usePivtPage({
    icon: 'Shield',
    getContext: () => ({
      pageKey: 'rules',
      title: 'Detection rules',
      facts: [
        { label: 'showing', value: `${filtered.length} of ${rules.length}` },
        { label: 'filters', value: [sev, status, mode, tactic, query ? `"${query}"` : ''].filter(Boolean).join(', ') },
        { label: 'firing', value: String(firingCount) },
        ...(focusedRule ? [{ label: 'open', value: focusedRule.name }] : []),
      ],
      entity: focusedRule ? { kind: 'rule', id: focusedRule.id, name: focusedRule.name } : undefined,
      selection: selected.size > 0 ? { kind: 'rule', ids: Array.from(selected).slice(0, 20) } : undefined,
      data: {
        counts: { total: rules.length, showing: filtered.length, firing: firingCount, silent: silentCount },
        filters: { severity: sev, status, schedule: mode, tactic, name: query },
        open_rule: focusedRule ? { ...ruleSummary(focusedRule), query: focusedRule.query.slice(0, 500) } : null,
        rules: filtered.slice(0, MAX_CONTEXT_RULES).map((v) => ruleRow(v.raw, v.today)),
      },
    }),
    actions: pivtActions,
    suggestions: ['Which rules are noisiest?', 'Which staging rules look ready to go live?'],
  });

  return (
    <div
      className="relative flex flex-col gap-2.5"
      style={{ containerType: 'inline-size' }}
    >
      {/* Page header — fleet totals only; actionable counts live once in RulesOverview */}
      <PageHeader
        title="Detection Rules"
        description="Manage scheduled and real-time OCSF detection rules across staging, live, and alerting modes."
        meta={
          <MetaRow
            items={[
              <span key="live">
                <span className="font-mono tabular-nums text-foreground">{liveCount}</span> live
              </span>,
              <span key="total">
                <span className="font-mono tabular-nums text-foreground">{rules.length}</span> total
              </span>,
            ]}
          />
        }
        actions={
          <>
            {canViewRepositories && (
              <Link
                to="/rules/repositories"
                className="h-8 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-foreground/5 flex items-center gap-1.5 @max-[900px]:hidden"
              >
                <Database className="w-3.5 h-3.5" strokeWidth={1.5} />
                {/* NAN-957: label matches destination page title "Rule repositories". */}
                Repositories
              </Link>
            )}
            {canCreate && (
              <Link
                to="/rules/retro-hunt/new"
                className="h-8 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-foreground/5 flex items-center gap-1.5 @max-[900px]:hidden"
              >
                <History className="w-3.5 h-3.5" strokeWidth={1.5} />
                Retro-hunt
              </Link>
            )}
            {canDraftWithPivt && (
              <button
                type="button"
                onClick={() => openPivtPanel('@detection ')}
                className="h-8 px-2.5 rounded-md border border-border text-[11.5px] text-foreground hover:bg-foreground/5 flex items-center gap-1.5"
              >
                Draft with pivt
              </button>
            )}
            {canCreate && (
              <Link
                to="/rules/editor/new"
                className="h-8 px-3 rounded-md bg-primary text-[var(--brand-ink)] hover:bg-primary/90 text-[11.5px] font-medium flex items-center gap-1.5"
              >
                <Plus className="w-3.5 h-3.5" strokeWidth={1.5} />
                New rule
              </Link>
            )}
          </>
        }
      />

      {/* 4-cell overview strip — detection fleet dot matrix, 24h velocity bars, silent review, fleet health */}
      <RulesOverview
        rules={rules}
        silentCount={silentCount}
        alerts24h={alertCounts?.total ?? 0}
        fleetHealth={fleetHealth}
        velocity={alertVelocity}
        schedulingLag={schedulingLag}
        onReviewSilent={() => navigate('/rules/tuning?tab=silent')}
      />

      {/* Tactic chips */}
      <TacticChips value={tactic} onChange={setTactic} />

      {/* Toolbar */}
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative flex-1 min-w-[180px] max-w-[300px]">
          <SearchIcon className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-foreground" />
          <input
            ref={searchRef}
            aria-label="Search rules"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search rules…"
            className="h-8 w-full pl-8 pr-3 rounded-md border border-border bg-transparent text-[11.5px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary/60"
          />
          <kbd className="absolute right-2 top-1/2 -translate-y-1/2 font-mono text-[9.5px] text-muted-foreground/60 border border-border px-1 rounded @max-[820px]:hidden">
            /
          </kbd>
        </div>
        <SegmentedSev value={sev} onChange={setSev} />
        <div className="flex items-center gap-2 @max-[900px]:hidden">
          <FilterSelect<ModeFilter>
            label="Mode:"
            value={mode}
            onChange={setMode}
            options={[
              { id: 'all', label: 'All' },
              { id: 'scheduled', label: 'Scheduled' },
              { id: 'real-time', label: 'Real-time' },
            ]}
          />
          <FilterSelect<StatusFilter>
            label="Status:"
            value={status}
            onChange={setStatus}
            options={[
              { id: 'all', label: 'All' },
              { id: 'live', label: 'Live' },
              { id: 'staging', label: 'Staging' },
              { id: 'disabled', label: 'Disabled' },
            ]}
          />
        </div>
        {idFilter && (
          <span className="h-6 pl-2 pr-1 rounded-[4px] border border-border text-[11px] text-foreground inline-flex items-center gap-1.5">
            Only <span className="font-mono tabular-nums">{idFilter.size}</span> {idFilter.size === 1 ? 'rule' : 'rules'} from pivt
            <button
              type="button"
              onClick={clearIdFilter}
              aria-label="Show all rules"
              className="h-4 w-4 inline-flex items-center justify-center rounded text-muted-foreground hover:text-foreground"
            >
              <X className="w-3 h-3" strokeWidth={1.5} />
            </button>
          </span>
        )}
        <div className="flex-1 @max-[900px]:hidden" />
        {hasActiveFilters && (
          <span className="font-mono text-[11px] text-muted-foreground tabular-nums ml-auto">
            {filtered.length} of {rules.length}
          </span>
        )}
        <button
          type="button"
          onClick={refresh}
          disabled={loading}
          className={`h-8 w-8 rounded-md border border-border text-muted-foreground hover:bg-foreground/5 hover:text-foreground flex items-center justify-center shrink-0 disabled:opacity-50 ${hasActiveFilters ? '' : 'ml-auto'}`}
          title="Refresh"
          aria-label="Refresh"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
        </button>
      </div>

      {/* Sectioned table */}
      <div
        className="rounded-md border border-border bg-card overflow-hidden"
        style={{ containerType: 'inline-size' }}
      >
        <table className="w-full border-collapse" style={{ tableLayout: 'fixed' }}>
          <colgroup>
            <col style={{ width: '3px' }} />
            <col style={{ width: '28px' }} />
            <col style={{ width: '22px' }} />
            <col style={{ width: '70px' }} />
            <col />
            <col className="@max-[820px]:hidden" style={{ width: '180px' }} />
            <col className="@max-[1100px]:hidden" style={{ width: '90px' }} />
            <col style={{ width: '92px' }} />
            <col className="@max-[960px]:hidden" style={{ width: '92px' }} />
            <col style={{ width: '82px' }} />
            <col style={{ width: '36px' }} />
          </colgroup>
          <thead className="sticky top-0 z-10 bg-card">
            <tr className="border-b border-border">
              <th className="p-0" />
              <th className="w-[28px] pl-1 pr-0 h-8 align-middle">
                {canBulk && (
                  <Chk
                    checked={filtered.length > 0 && selected.size === filtered.length}
                    indeterminate={selected.size > 0 && selected.size < filtered.length}
                    onChange={toggleSelectAll}
                    ariaLabel="Select all rules"
                  />
                )}
              </th>
              <th className="h-8" />
              <th className="h-8 px-2 text-right text-[11px] font-medium text-muted-foreground">
                24h
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground">
                Rule
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground @max-[820px]:hidden">
                Last 28 days
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground @max-[1100px]:hidden">
                Last match
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground">
                <Term id="rule-severity">Severity</Term>
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground @max-[960px]:hidden">
                <Term id="rule-mode">Mode</Term>
              </th>
              <th className="h-8 px-0 text-left text-[11px] font-medium text-muted-foreground">
                Status
              </th>
              <th className="h-8" />
            </tr>
          </thead>
          <tbody>
            {BANDS.map((band) => {
              const items = grouped[band.id];
              if (items.length === 0) return null;
              const open = openBands[band.id];
              return (
                <BandGroup
                  key={band.id}
                  band={band}
                  items={items}
                  open={open}
                  onToggle={() => setOpenBands((o) => ({ ...o, [band.id]: !o[band.id] }))}
                  expandedId={expandedId}
                  selected={selected}
                  onToggleExpand={(id) => setExpandedId((v) => (v === id ? null : id))}
                  onToggleSelect={toggleSelect}
                  onSetMode={setRuleMode}
                  onDelete={requestDelete}
                  selectable={canBulk}
                />
              );
            })}
            {rulesError && !apiRules && (
              <tr>
                <td colSpan={99} className="py-10">
                  <div role="alert" className="flex flex-col items-center justify-center gap-1.5 text-center">
                    <AlertTriangle className="w-6 h-6 text-destructive" strokeWidth={1.5} />
                    <div className="text-[12px] text-foreground font-medium">Could not load rules</div>
                    <div className="font-mono text-[10.5px] text-muted-foreground break-all max-w-[480px]">
                      {rulesError.message}
                    </div>
                    <button
                      type="button"
                      onClick={refresh}
                      className="mt-1 h-7 px-3 rounded-md border border-border text-[11.5px] text-foreground hover:bg-foreground/5"
                    >
                      Retry
                    </button>
                  </div>
                </td>
              </tr>
            )}
            {filtered.length === 0 && !(rulesError && !apiRules) && !(loading && !apiRules) && (
              <tr>
                <td colSpan={99} className="py-10">
                  <div className="flex flex-col items-center justify-center gap-1.5 text-center">
                    <ShieldAlert className="w-6 h-6 text-muted-foreground/60" strokeWidth={1.5} />
                    <div className="text-[12px] text-foreground font-medium">
                      No rules match your filters
                    </div>
                    <div className="text-[10.5px] text-muted-foreground">
                      Adjust the filters or clear the search.
                    </div>
                  </div>
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Footer shortcuts */}
      <div className="h-6 flex items-center justify-end text-[11px] text-muted-foreground">
        <MetaRow
          className="gap-x-3 text-[10.5px]"
          items={[
            <span key="search">
              <kbd className="font-mono">/</kbd> search
            </span>,
            canCreate ? (
              <span key="create">
                <kbd className="font-mono">C</kbd> create new
              </span>
            ) : null,
          ]}
        />
      </div>

      {/* Bulk action bar */}
      {canBulk && selected.size > 0 && (
        <BulkActionBar
          count={selected.size}
          disabled={bulkUpdating}
          onEnable={canPromote ? () => bulkSetMode('live', 'enabled') : undefined}
          onDisable={canPromote ? () => bulkSetMode('paused', 'disabled') : undefined}
          onDelete={canDelete ? () => setDeleteConfirmOpen(true) : undefined}
          onClear={() => setSelected(new Set())}
        />
      )}

      {(() => {
        const count = deleteTarget ? 1 : selected.size;
        const plural = count === 1 ? '' : 's';
        return (
          <ConfirmDialog
            open={deleteConfirmOpen}
            onOpenChange={(v) => {
              setDeleteConfirmOpen(v);
              if (!v) setDeleteTarget(null);
            }}
            variant="danger"
            title={`Delete ${count} rule${plural}?`}
            description={
              <>
                The selected detection rule{plural} stop running immediately and move to
                Archived. Their matches, alerts and signal logs are kept and stay linked to
                them.
              </>
            }
            confirmLabel={`Delete ${count} rule${plural}`}
            loading={bulkUpdating}
            onConfirm={confirmDelete}
          />
        );
      })()}
    </div>
  );
}

// Extracted so the main table body stays flat and JSX-simple.
function BandGroup({
  band,
  items,
  open,
  onToggle,
  expandedId,
  selected,
  onToggleExpand,
  onToggleSelect,
  onSetMode,
  onDelete,
  selectable,
}: {
  selectable: boolean;
  band: (typeof BANDS)[number];
  items: ReturnType<typeof buildRuleView>[];
  open: boolean;
  onToggle: () => void;
  expandedId: string | null;
  selected: Set<string>;
  onToggleExpand: (id: string) => void;
  onToggleSelect: (id: string) => void;
  onSetMode: (id: string, mode: 'staging' | 'live' | 'alerting' | 'paused') => void;
  onDelete: (id: string) => void;
}) {
  return (
    <>
      <BandHeader band={band} count={items.length} open={open} onToggle={onToggle} />
      {open &&
        items.map((rule) => (
          <RuleRow
            key={rule.id}
            rule={rule}
            expanded={expandedId === rule.id}
            onToggle={() => onToggleExpand(rule.id)}
            selected={selected.has(rule.id)}
            onSelect={() => onToggleSelect(rule.id)}
            onSetMode={onSetMode}
            onDelete={onDelete}
            selectable={selectable}
          />
        ))}
    </>
  );
}

export default Rules;
