// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6152: Kill-Chain Rows view for MITRE ATT&CK coverage.
 *
 * Replaces the horizontal scrolling matrix with a scannable tactic accordion
 * table (one row per kill-chain tactic with stacked coverage bar) and a
 * master-detail workspace showing a 2-column grid of parent techniques beside
 * an inline Technique Inspector Card.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, ChevronRight, ExternalLink } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';
import { orderTactics } from '@/lib/mitre-tactics';
import {
  type MatchedTenantFeed,
  type PlannerFeedInput,
  matchingFeedsForFamily,
} from './coverage-planner-model';
import {
  type ClassCounts,
  type KillChainGroup,
  type TechniqueLayers,
  KILL_CHAIN_GROUPS,
  groupOfClass,
  killChainStatusLabel,
} from './layers';
import { type CoverageActionPerms, draftRuleHref } from './TechniqueDetailSheet';
import { type TacticCoverage, type TechniqueCoverage, readinessOf } from './types';

function formatMatchedFeeds(matched: readonly MatchedTenantFeed[]): string {
  const labels = matched.map((f) =>
    f.origin === 'onboarding' ? `${f.name} (onboarding)` : f.name,
  );
  if (labels.length <= 3) return labels.join(', ');
  return `${labels.slice(0, 3).join(', ')} and ${labels.length - 3} more`;
}

function buildInspectorSummary(
  family: readonly TechniqueCoverage[],
  readyInFamily: number,
  feeds: readonly PlannerFeedInput[],
): string {
  const liveRulesById = new Map<string, string>();
  for (const member of family) {
    for (const rule of member.rules ?? []) {
      const mode = rule.mode.toLowerCase();
      if (mode === 'live' || mode === 'alerting') {
        liveRulesById.set(rule.id, rule.name);
      }
    }
  }
  const liveRuleNames = [...liveRulesById.values()];
  const liveCount = liveRuleNames.length;
  const matchedFeeds = matchingFeedsForFamily(family, feeds);
  const hasActiveTelemetry = family.some((m) =>
    (m.data_sources ?? []).some((d) => readinessOf(d) === 'active'),
  );

  if (liveCount > 0) {
    const ruleLabel = `${liveCount} live ${liveCount === 1 ? 'rule' : 'rules'}`;
    const compactNames =
      liveCount <= 2
        ? liveRuleNames.join(', ')
        : `${liveRuleNames.slice(0, 2).join(', ')} and ${liveCount - 2} more`;
    const feedClause =
      matchedFeeds.length > 0
        ? `Observed by ${formatMatchedFeeds(matchedFeeds)}.`
        : hasActiveTelemetry
          ? 'Observed by active telemetry.'
          : 'No connected feed yet.';
    return `${ruleLabel} (${compactNames}). ${feedClause}`;
  }

  if (matchedFeeds.length > 0) {
    const prefix =
      readyInFamily > 0 && family.length > 1
        ? `${readyInFamily} of ${family.length} ready to cover.`
        : 'Ready to cover.';
    return `${prefix} Observed by ${formatMatchedFeeds(matchedFeeds)}.`;
  }

  if (hasActiveTelemetry || readyInFamily > 0) {
    return readyInFamily > 0 && family.length > 1
      ? `${readyInFamily} of ${family.length} ready to cover from active telemetry.`
      : 'Ready to cover from active telemetry.';
  }

  return 'No rule or connected feed yet.';
}

const GROUP_LABEL: Record<KillChainGroup, string> = {
  done: 'Has a rule',
  ready: 'Ready to cover',
  none: 'No telemetry',
};

const GROUP_COLOR_VAR: Record<KillChainGroup, string> = {
  done: 'var(--mitre-done)',
  ready: 'var(--mitre-ready)',
  none: 'var(--mitre-none)',
};

function familyPieBackground(done: number, ready: number, total: number): string {
  if (total <= 0) return 'var(--mitre-none)';
  const donePct = (done / total) * 100;
  const readyEndPct = donePct + (ready / total) * 100;
  if (done === total) return 'var(--mitre-done)';
  if (ready === total) return 'var(--mitre-ready)';
  if (done === 0 && ready === 0) return 'var(--mitre-none)';
  return `conic-gradient(var(--mitre-done) 0 ${donePct}%, var(--mitre-ready) ${donePct}% ${readyEndPct}%, var(--mitre-none) ${readyEndPct}% 100%)`;
}

export interface KillChainRowsProps {
  tactics: readonly TacticCoverage[];
  techniques: readonly TechniqueCoverage[];
  factsById: ReadonlyMap<string, TechniqueLayers>;
  counts: ClassCounts;
  coveragePct: number;
  coveredCount: number;
  totalCount: number;
  /** Currently active single-group legend filter, if any. */
  activeGroup: KillChainGroup | null;
  onToggleGroup: (group: KillChainGroup) => void;
  /** Narrowing filter (mode, severity, source, q, classes). */
  matches: (t: TechniqueCoverage) => boolean;
  /** True when any narrowing filter or search query is set. */
  filtersActive: boolean;
  /** Active search query string (drives auto-expand to first matching tactic). */
  searchQuery: string;
  /** Optional tactic filter from Filters popover / URL `?tactic=`. */
  tacticFilter: string | null;
  /** Gaps view dimming. */
  isDimmed: (f: TechniqueLayers) => boolean;
  huntLayer: boolean;
  selectedId: string | null;
  regressed: ReadonlySet<string>;
  /** Tenant's actual onboarded and onboarding log feeds. */
  feeds?: readonly PlannerFeedInput[];
  actionPerms: CoverageActionPerms;
  onOpenFullDetails: (tacticId: string, techniqueId: string) => void;
  onStartHunt?: (() => void) | null;
}

interface ParentGroupEntry {
  parent: TechniqueCoverage;
  subs: TechniqueCoverage[];
  family: TechniqueCoverage[];
  doneInFamily: number;
  readyInFamily: number;
  hasMatch: boolean;
  allDimmed: boolean;
  hasWarning: boolean;
}

interface TacticRowModel {
  tactic: TacticCoverage;
  totalUnits: number;
  doneUnits: number;
  readyUnits: number;
  hasAnyMatch: boolean;
  parents: ParentGroupEntry[];
}

function pickPreferredParent(parents: readonly ParentGroupEntry[]): string | null {
  if (parents.length === 0) return null;
  const t1059 = parents.find((p) => p.parent.technique_id === 'T1059');
  if (t1059) return t1059.parent.technique_id;
  const withRichSubs = parents.find((p) => p.subs.length > 2);
  if (withRichSubs) return withRichSubs.parent.technique_id;
  const withAnySubs = parents.find((p) => p.subs.length > 0);
  if (withAnySubs) return withAnySubs.parent.technique_id;
  return parents[0].parent.technique_id;
}

export function KillChainRows({
  tactics,
  techniques,
  factsById,
  counts,
  coveragePct,
  coveredCount,
  totalCount,
  activeGroup,
  onToggleGroup,
  matches,
  filtersActive,
  searchQuery,
  tacticFilter,
  isDimmed,
  huntLayer,
  selectedId,
  regressed,
  feeds = [],
  actionPerms,
  onOpenFullDetails,
  onStartHunt,
}: KillChainRowsProps) {
  const navigate = useNavigate();

  // Build ordered tactics + parent/sub hierarchy once per data/filter change.
  const tacticRows: TacticRowModel[] = useMemo(() => {
    const subsByParent = new Map<string, TechniqueCoverage[]>();
    const parentsByTactic = new Map<string, TechniqueCoverage[]>();
    const unitsByTactic = new Map<string, TechniqueCoverage[]>();

    for (const tech of techniques) {
      for (const tid of tech.tactic_ids) {
        const units = unitsByTactic.get(tid) ?? [];
        units.push(tech);
        unitsByTactic.set(tid, units);
      }
      if (tech.is_subtechnique && tech.parent_id) {
        const list = subsByParent.get(tech.parent_id) ?? [];
        list.push(tech);
        subsByParent.set(tech.parent_id, list);
      } else if (!tech.is_subtechnique) {
        for (const tid of tech.tactic_ids) {
          const list = parentsByTactic.get(tid) ?? [];
          list.push(tech);
          parentsByTactic.set(tid, list);
        }
      }
    }

    subsByParent.forEach((list) =>
      list.sort((a, b) => a.technique_id.localeCompare(b.technique_id)),
    );

    const ordered = orderTactics(tactics).filter(
      (t) => !tacticFilter || t.tactic_id === tacticFilter,
    );

    return ordered.map((tactic) => {
      const allUnits = unitsByTactic.get(tactic.tactic_id) ?? [];
      let doneUnits = 0;
      let readyUnits = 0;
      let hasAnyMatch = false;

      for (const unit of allUnits) {
        const facts = factsById.get(unit.technique_id);
        if (facts) {
          const g = groupOfClass(facts.cls);
          if (g === 'done') doneUnits += 1;
          else if (g === 'ready') readyUnits += 1;
        }
        if (matches(unit)) hasAnyMatch = true;
      }

      const parentList = [...(parentsByTactic.get(tactic.tactic_id) ?? [])].sort((a, b) =>
        a.technique_id.localeCompare(b.technique_id),
      );

      const parents: ParentGroupEntry[] = parentList.map((parent) => {
        const subs = (subsByParent.get(parent.technique_id) ?? []).filter((sub) =>
          sub.tactic_ids.includes(tactic.tactic_id),
        );
        const family = [parent, ...subs];
        let doneInFamily = 0;
        let readyInFamily = 0;
        let hasMatch = false;
        let allDimmed = true;
        let hasWarning = false;

        for (const member of family) {
          const f = factsById.get(member.technique_id);
          if (f) {
            const g = groupOfClass(f.cls);
            if (g === 'done') doneInFamily += 1;
            else if (g === 'ready') readyInFamily += 1;
            if (!isDimmed(f)) allDimmed = false;
            if (f.noTelemetry || regressed.has(member.technique_id)) hasWarning = true;
          }
          if (matches(member)) hasMatch = true;
        }

        return {
          parent,
          subs,
          family,
          doneInFamily,
          readyInFamily,
          hasMatch,
          allDimmed,
          hasWarning,
        };
      });

      const visibleParents = filtersActive ? parents.filter((p) => p.hasMatch) : parents;

      return {
        tactic,
        totalUnits: allUnits.length,
        doneUnits,
        readyUnits,
        hasAnyMatch: filtersActive ? hasAnyMatch : allUnits.length > 0,
        parents: visibleParents,
      };
    });
  }, [tactics, techniques, factsById, matches, filtersActive, tacticFilter, isDimmed, regressed]);

  const trimmedSearch = searchQuery.trim();

  // Default open tactic: explicit tacticFilter -> search hit -> selected technique -> Execution (TA0002) -> first tactic.
  const defaultOpenTacticId = useMemo(() => {
    if (tacticFilter) {
      const match = tacticRows.find((r) => r.tactic.tactic_id === tacticFilter);
      if (match) return match.tactic.tactic_id;
    }
    if (trimmedSearch) {
      const firstHit = tacticRows.find((r) => r.hasAnyMatch);
      if (firstHit) return firstHit.tactic.tactic_id;
    }
    if (selectedId) {
      const hit = tacticRows.find((r) =>
        r.parents.some((p) => p.family.some((m) => m.technique_id === selectedId)),
      );
      if (hit) return hit.tactic.tactic_id;
    }
    const execution = tacticRows.find(
      (r) => r.tactic.tactic_id === 'TA0002' && r.parents.length > 0,
    );
    if (execution) return execution.tactic.tactic_id;
    return tacticRows.find((r) => r.parents.length > 0)?.tactic.tactic_id ?? null;
  }, [tacticFilter, trimmedSearch, selectedId, tacticRows]);

  const [openTacticId, setOpenTacticId] = useState<string | null>(defaultOpenTacticId);
  const [inspectedParentId, setInspectedParentId] = useState<string | null>(null);
  const [inspectedTargetId, setInspectedTargetId] = useState<string | null>(null);
  const initializedOpenRef = useRef<boolean>(defaultOpenTacticId !== null);
  const prevSearchRef = useRef<string>(trimmedSearch);

  // Hydrate open tactic once initial catalog arrives, or when explicit tactic filter changes.
  useEffect(() => {
    if (tacticFilter) {
      initializedOpenRef.current = true;
      setOpenTacticId(tacticFilter);
      return;
    }
    if (!initializedOpenRef.current && defaultOpenTacticId !== null) {
      initializedOpenRef.current = true;
      setOpenTacticId(defaultOpenTacticId);
    }
  }, [tacticFilter, defaultOpenTacticId]);

  // Auto-expand the first matching tactic when search query changes and open tactic has 0 hits.
  useEffect(() => {
    if (trimmedSearch === prevSearchRef.current) return;
    prevSearchRef.current = trimmedSearch;
    if (!trimmedSearch) return;
    const currentRow = tacticRows.find((r) => r.tactic.tactic_id === openTacticId);
    if (!currentRow || !currentRow.hasAnyMatch) {
      const firstHit = tacticRows.find((r) => r.hasAnyMatch);
      if (firstHit) {
        setOpenTacticId(firstHit.tactic.tactic_id);
        const nextParent = pickPreferredParent(firstHit.parents);
        setInspectedParentId(nextParent);
        setInspectedTargetId(nextParent);
      }
    }
  }, [trimmedSearch, tacticRows, openTacticId]);

  const effectiveOpenTacticId = openTacticId;

  const groupCounts: Record<KillChainGroup, number> = useMemo(
    () => ({
      done: counts.both + counts.detected,
      ready: counts.hunted + counts.huntable,
      none: counts.blind + counts.unmapped,
    }),
    [counts],
  );

  const handleToggleTactic = (row: TacticRowModel) => {
    const isCurrentlyOpen = effectiveOpenTacticId === row.tactic.tactic_id;
    if (isCurrentlyOpen) {
      setOpenTacticId(null);
      return;
    }
    setOpenTacticId(row.tactic.tactic_id);
    const nextParent = pickPreferredParent(row.parents);
    setInspectedParentId(nextParent);
    setInspectedTargetId(nextParent);
  };

  return (
    <div
      className="flex-1 min-h-0 overflow-y-auto px-4 sm:px-5 pb-8"
      data-testid="mitre-kill-chain"
    >
      {/* Hero coverage summary + 3 interactive legend filter chips */}
      <section
        aria-label="Coverage summary"
        data-testid="coverage-summary"
        className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 py-4"
      >
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <span
            className="text-[18px] leading-[24px] font-semibold tracking-tight tabular-nums text-foreground"
            data-testid="coverage-pct"
          >
            {coveragePct}%
          </span>
          <span className="text-[13px] text-muted-foreground tabular-nums">
            {coveredCount} of {totalCount} <Term id="technique">techniques</Term> have a live rule
          </span>
          {counts.noTelemetry > 0 && (
            <span
              className="inline-flex items-center gap-1 text-[12px] text-destructive tabular-nums"
              data-testid="coverage-stat-no-telemetry"
            >
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" strokeWidth={1.5} aria-hidden="true" />
              <span className="font-mono text-[11.5px]">{counts.noTelemetry}</span>
              <Term id="rule-no-telemetry">rule, no telemetry</Term>
            </span>
          )}
        </div>

        <div
          className="flex flex-wrap items-center gap-1.5"
          role="group"
          aria-label="Filter by coverage status"
          data-testid="coverage-legend"
        >
          {KILL_CHAIN_GROUPS.map((group) => {
            const isOn = activeGroup === group;
            return (
              <button
                key={group}
                type="button"
                aria-pressed={isOn}
                data-testid={`coverage-legend-${group}`}
                onClick={() => onToggleGroup(group)}
                className={cn(
                  'inline-flex items-center gap-2 h-8 px-3 rounded-md border text-[12.5px] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                  isOn
                    ? 'border-primary/60 bg-secondary text-foreground font-medium'
                    : 'border-transparent text-foreground/85 hover:bg-secondary/60 hover:text-foreground',
                )}
              >
                <span
                  aria-hidden="true"
                  className="w-2.5 h-2.5 rounded-full shrink-0"
                  style={{ background: GROUP_COLOR_VAR[group] }}
                />
                <span>{GROUP_LABEL[group]}</span>
                <span className="font-mono text-[11.5px] text-muted-foreground tabular-nums">
                  {groupCounts[group]}
                </span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Kill-chain tactic accordion table */}
      <div className="flex flex-col" role="region" aria-label="Kill chain tactics">
        <div className="flex items-center gap-4 px-2 pb-2 text-[11.5px] font-medium text-muted-foreground">
          <span className="w-[176px] shrink-0">Tactic</span>
          <span className="flex-1 min-w-0">Coverage</span>
          <span className="w-[72px] shrink-0 text-right">With a rule</span>
          <span className="w-[96px] shrink-0 text-right">Ready to cover</span>
        </div>

        {tacticRows.map((row) => {
          const isOpen = effectiveOpenTacticId === row.tactic.tactic_id;
          const denom = Math.max(row.totalUnits, 1);
          const donePct = (row.doneUnits / denom) * 100;
          const readyPct = (row.readyUnits / denom) * 100;
          const dimmedRow = filtersActive && !row.hasAnyMatch;

          // Resolve active parent + target technique for the inline inspector card.
          const activeParentEntry = isOpen
            ? row.parents.find((p) => p.parent.technique_id === inspectedParentId)
              ?? (selectedId
                ? row.parents.find((p) => p.family.some((m) => m.technique_id === selectedId))
                : undefined)
              ?? row.parents.find((p) => p.parent.technique_id === pickPreferredParent(row.parents))
              ?? row.parents[0]
              ?? null
            : null;

          const activeTargetTech = activeParentEntry
            ? activeParentEntry.family.find((m) => m.technique_id === inspectedTargetId)
              ?? activeParentEntry.parent
            : null;
          const activeTargetFacts = activeTargetTech
            ? factsById.get(activeTargetTech.technique_id) ?? null
            : null;
          const inspectorSummary = activeParentEntry
            ? buildInspectorSummary(
                activeParentEntry.family,
                activeParentEntry.readyInFamily,
                feeds,
              )
            : '';

          return (
            <section
              key={row.tactic.tactic_id}
              aria-label={row.tactic.tactic_name}
              data-testid={`kill-chain-tactic-${row.tactic.tactic_id}`}
              className="border-t border-border"
            >
              <button
                type="button"
                aria-expanded={isOpen}
                data-testid={`kill-chain-toggle-${row.tactic.tactic_id}`}
                onClick={() => handleToggleTactic(row)}
                className={cn(
                  'w-full h-11 px-2 rounded-md flex items-center gap-4 text-left transition-colors hover:bg-secondary/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring',
                  dimmedRow && 'opacity-35',
                )}
              >
                <ChevronRight
                  className={cn(
                    'w-3.5 h-3.5 shrink-0 text-muted-foreground transition-transform duration-150',
                    isOpen && 'rotate-90',
                  )}
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <span className="w-[152px] shrink-0 text-[13px] font-medium text-foreground truncate">
                  {row.tactic.tactic_name}
                </span>
                <span
                  role="img"
                  aria-label={`${row.doneUnits} of ${row.totalUnits} have a rule, ${row.readyUnits} more are ready to cover`}
                  className="flex-1 min-w-0 flex h-[6px] rounded-[3px] overflow-hidden"
                  style={{ background: 'var(--mitre-track)' }}
                >
                  <span
                    style={{
                      width: `${donePct}%`,
                      background: 'var(--mitre-done)',
                      opacity: !activeGroup || activeGroup === 'done' ? 1 : 0.25,
                    }}
                  />
                  <span
                    style={{
                      width: `${readyPct}%`,
                      background: 'var(--mitre-ready)',
                      opacity: !activeGroup || activeGroup === 'ready' ? 1 : 0.25,
                    }}
                  />
                </span>
                <span className="w-[72px] shrink-0 text-right font-mono text-[12px] text-foreground tabular-nums">
                  {row.doneUnits}/{row.totalUnits}
                </span>
                <span className="w-[96px] shrink-0 text-right font-mono text-[12px] text-muted-foreground tabular-nums">
                  {row.readyUnits > 0 ? `+${row.readyUnits}` : '0'}
                </span>
              </button>

              {isOpen && (
                <div
                  className="flex flex-wrap lg:flex-nowrap gap-6 pt-2 pb-6 pl-4 sm:pl-7 pr-1 items-start"
                  data-testid={`kill-chain-panel-${row.tactic.tactic_id}`}
                >
                  {row.parents.length === 0 ? (
                    <div className="flex-1 py-4 text-[12.5px] text-muted-foreground">
                      No techniques match the active filters in {row.tactic.tactic_name}.
                    </div>
                  ) : (
                    <>
                      {/* 2-column parent technique grid */}
                      <div className="flex-1 min-w-0 grid gap-x-3 gap-y-0.5 [grid-template-columns:repeat(auto-fill,minmax(260px,1fr))] content-start">
                        {row.parents.map((entry) => {
                          const pFacts = factsById.get(entry.parent.technique_id);
                          if (!pFacts) return null;
                          const isSelected =
                            activeParentEntry?.parent.technique_id === entry.parent.technique_id;
                          return (
                            <button
                              key={entry.parent.technique_id}
                              type="button"
                              aria-pressed={isSelected}
                              data-testid={`coverage-cell-${entry.parent.technique_id}`}
                              data-class={pFacts.cls}
                              data-d={pFacts.d}
                              data-h={pFacts.h}
                              data-t={pFacts.t}
                              data-warn={pFacts.noTelemetry ? 'rule_no_telemetry' : undefined}
                              data-regressed={
                                regressed.has(entry.parent.technique_id) ? 'true' : undefined
                              }
                              onClick={() => {
                                setInspectedParentId(entry.parent.technique_id);
                                setInspectedTargetId(entry.parent.technique_id);
                              }}
                              className={cn(
                                'h-9 px-2.5 rounded-md flex items-center gap-2.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                                isSelected
                                  ? 'bg-secondary text-foreground'
                                  : 'text-foreground/90 hover:bg-secondary/60 hover:text-foreground',
                                entry.allDimmed && 'opacity-35',
                              )}
                            >
                              <span
                                aria-hidden="true"
                                className="w-3 h-3 rounded-full shrink-0"
                                style={{
                                  background: familyPieBackground(
                                    entry.doneInFamily,
                                    entry.readyInFamily,
                                    entry.family.length,
                                  ),
                                }}
                              />
                              <span className="font-mono text-[11px] text-muted-foreground shrink-0">
                                {entry.parent.technique_id}
                              </span>
                              <span className="text-[13px] truncate flex-1 min-w-0">
                                {entry.parent.technique_name}
                              </span>
                              {entry.hasWarning && (
                                <span
                                  className="font-mono text-[11px] font-semibold text-destructive shrink-0"
                                  title="Rule without telemetry or regressed to blind"
                                >
                                  !
                                </span>
                              )}
                              {entry.subs.length > 0 && (
                                <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                                  {entry.doneInFamily}/{entry.family.length}
                                </span>
                              )}
                            </button>
                          );
                        })}
                      </div>

                      {/* Inline right-hand Technique Inspector Card */}
                      {activeParentEntry && activeTargetTech && (
                        <aside
                          aria-label="Technique detail"
                          data-testid="kill-chain-inspector"
                          data-technique={activeParentEntry.parent.technique_id}
                          className="w-full lg:w-[348px] shrink-0 rounded-lg border border-border bg-card p-4 flex flex-col gap-3"
                        >
                          <div>
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-[12px] text-muted-foreground">
                                {activeParentEntry.parent.technique_id}
                              </span>
                              {activeTargetFacts?.noTelemetry && (
                                <span className="text-[11px] font-medium text-destructive">
                                  No telemetry arriving
                                </span>
                              )}
                            </div>
                            <h2 className="mt-0.5 text-[15px] font-semibold leading-snug text-foreground">
                              {activeParentEntry.parent.technique_name}
                            </h2>
                          </div>

                          <p
                            className="text-[12.5px] leading-relaxed text-muted-foreground"
                            data-testid="inspector-summary"
                          >
                            {inspectorSummary}
                          </p>

                          <div
                            className="flex flex-col gap-0.5 max-h-[336px] overflow-y-auto overscroll-contain pr-0.5"
                            role="list"
                            aria-label="Technique and sub-technique statuses"
                          >
                            {activeParentEntry.family.map((member) => {
                              const mFacts = factsById.get(member.technique_id);
                              if (!mFacts) return null;
                              const isParent =
                                member.technique_id === activeParentEntry.parent.technique_id;
                              const isTarget =
                                member.technique_id === activeTargetTech.technique_id;
                              const shortNo = isParent
                                ? member.technique_id
                                : member.technique_id.slice(
                                    activeParentEntry.parent.technique_id.length,
                                  );
                              const grp = groupOfClass(mFacts.cls);

                              return (
                                <button
                                  key={member.technique_id}
                                  type="button"
                                  role="listitem"
                                  data-testid={
                                    isParent
                                      ? `inspector-item-${member.technique_id}`
                                      : `coverage-cell-${member.technique_id}`
                                  }
                                  data-class={mFacts.cls}
                                  data-d={mFacts.d}
                                  data-h={mFacts.h}
                                  data-t={mFacts.t}
                                  data-warn={
                                    mFacts.noTelemetry ? 'rule_no_telemetry' : undefined
                                  }
                                  data-regressed={
                                    regressed.has(member.technique_id) ? 'true' : undefined
                                  }
                                  onClick={() => setInspectedTargetId(member.technique_id)}
                                  className={cn(
                                    'min-h-[26px] px-1.5 -mx-1.5 rounded-sm flex items-center gap-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                                    isTarget
                                      ? 'bg-secondary text-foreground'
                                      : 'text-foreground/90 hover:bg-secondary/60',
                                  )}
                                >
                                  <span
                                    aria-hidden="true"
                                    className="w-2.5 h-2.5 rounded-full shrink-0"
                                    style={{ background: GROUP_COLOR_VAR[grp] }}
                                  />
                                  <span className="font-mono text-[11px] text-muted-foreground shrink-0">
                                    {shortNo}
                                  </span>
                                  <span className="flex-1 min-w-0 truncate text-[12px]">
                                    {isParent ? 'Technique itself' : member.technique_name}
                                  </span>
                                  {(mFacts.noTelemetry || regressed.has(member.technique_id)) && (
                                    <span className="font-mono text-[10.5px] font-semibold text-destructive shrink-0">
                                      !
                                    </span>
                                  )}
                                  <span className="text-[11px] text-muted-foreground whitespace-nowrap shrink-0">
                                    {killChainStatusLabel(mFacts.cls, huntLayer)}
                                  </span>
                                </button>
                              );
                            })}
                          </div>

                          <div className="flex items-center gap-2 pt-1">
                            {actionPerms.createRule && (
                              <Button
                                type="button"
                                size="sm"
                                data-testid="inspector-draft-rule"
                                onClick={() =>
                                  navigate(
                                    draftRuleHref(
                                      activeTargetTech.technique_id,
                                      activeTargetTech.tactic_ids,
                                    ),
                                  )
                                }
                                className="flex-1 h-[34px] text-[12.5px] font-medium"
                              >
                                Draft a rule
                              </Button>
                            )}
                            {huntLayer && onStartHunt && (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                data-testid="inspector-start-hunt"
                                onClick={onStartHunt}
                                className="flex-1 h-[34px] text-[12.5px]"
                              >
                                Start a hunt
                              </Button>
                            )}
                          </div>

                          <div className="flex items-center justify-between gap-2 pt-2 border-t border-border">
                            <span className="text-[11px] text-muted-foreground truncate">
                              {activeTargetTech.technique_id !==
                              activeParentEntry.parent.technique_id ? (
                                <>
                                  Selected{' '}
                                  <span className="font-mono text-foreground/85">
                                    {activeTargetTech.technique_id}
                                  </span>
                                </>
                              ) : (
                                <>
                                  {activeParentEntry.parent.rules.length}{' '}
                                  {activeParentEntry.parent.rules.length === 1 ? 'rule' : 'rules'}{' '}
                                  mapped
                                </>
                              )}
                            </span>
                            <button
                              type="button"
                              data-testid="inspector-full-details"
                              onClick={() =>
                                onOpenFullDetails(
                                  row.tactic.tactic_id,
                                  activeTargetTech.technique_id,
                                )
                              }
                              className="inline-flex items-center gap-1 text-[11.5px] font-medium text-primary hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm shrink-0"
                            >
                              Full details
                              <ExternalLink className="w-3 h-3" strokeWidth={1.5} aria-hidden="true" />
                            </button>
                          </div>
                        </aside>
                      )}
                    </>
                  )}
                </div>
              )}
            </section>
          );
        })}
      </div>
    </div>
  );
}
