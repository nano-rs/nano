// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6152: Feed-grounded MITRE ATT&CK Telemetry Coverage view.
 *
 * Strictly scoped to the tenant's actual onboarded log sources (and, in SIEM
 * Migration, the actual feeds tracked in their migration/onboarding plan).
 * Never recommends generic un-onboarded feeds. Hovering or focusing any feed
 * highlights the exact techniques that feed contributes on the tactic waffle
 * grid.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { Check, Plus } from 'lucide-react';

import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import {
  type PlannerFeedInput,
  type PlannerFeedRow,
  type PlannerSquareStatus,
  buildCoveragePlannerModel,
} from './coverage-planner-model';
import type { TacticCoverage, TechniqueCoverage } from './types';

function squareBackground(status: PlannerSquareStatus): string {
  switch (status) {
    case 'covered':
      return 'var(--mitre-planner-covered)';
    case 'visible':
      return 'var(--mitre-planner-visible)';
    case 'hovered':
      return 'var(--mitre-planner-new)';
    case 'blind':
    default:
      return 'var(--mitre-planner-blind)';
  }
}

export interface CoveragePlannerProps {
  /** Live `/api/mitre/coverage` techniques when available; falls back to ATT&CK v19.1 catalog. */
  coverageTechniques?: readonly TechniqueCoverage[];
  /** Live `/api/mitre/coverage` tactics when available. */
  coverageTactics?: readonly TacticCoverage[];
  /** Actual onboarded log sources (and in SIEM Migration, feeds tracked in the migration plan). */
  feeds: readonly PlannerFeedInput[];
  /** Technique IDs covered by existing + migrated detection rules. */
  coveredTechniqueIds?: ReadonlySet<string>;
  /** Optional contextual note shown beside the rule-covered count (e.g. "2 from migrated rules"). */
  ruleBreakdownLabel?: string;
  /** Optional handler to jump into onboarding an unconnected migrating feed. */
  onConnectFeed?: (feed: PlannerFeedRow) => void;
  /** Whether the viewer has permission to onboard a new log source. */
  canOnboard?: boolean;
  className?: string;
}

function defaultSelectedSet(feeds: readonly PlannerFeedInput[]): Set<string> {
  return new Set(feeds.filter((f) => f.origin === 'onboarded').map((f) => f.id));
}

function setsEqual(a: ReadonlySet<string>, b: ReadonlySet<string>): boolean {
  if (a.size !== b.size) return false;
  for (const v of a) {
    if (!b.has(v)) return false;
  }
  return true;
}

export function CoveragePlanner({
  coverageTechniques,
  coverageTactics,
  feeds,
  coveredTechniqueIds,
  ruleBreakdownLabel,
  onConnectFeed,
  canOnboard = false,
  className,
}: CoveragePlannerProps) {
  const defaultIds = useMemo(() => defaultSelectedSet(feeds), [feeds]);
  const defaultKey = useMemo(() => [...defaultIds].sort().join(','), [defaultIds]);
  const feedIdsKey = useMemo(() => feeds.map((f) => f.id).sort().join(','), [feeds]);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set(defaultIds));
  const userEditedRef = useRef(false);
  const lastDefaultKeyRef = useRef(defaultKey);

  // Hydrate checked onboarded feeds once async queries land, and prune removed feed IDs.
  useEffect(() => {
    const validIds = new Set(feeds.map((f) => f.id));
    if (!userEditedRef.current) {
      if (defaultKey !== lastDefaultKeyRef.current) {
        lastDefaultKeyRef.current = defaultKey;
        setSelectedIds(new Set(defaultIds));
      }
      return;
    }
    setSelectedIds((prev) => {
      const next = new Set<string>();
      for (const id of prev) {
        if (validIds.has(id)) next.add(id);
      }
      return setsEqual(prev, next) ? prev : next;
    });
  }, [defaultKey, defaultIds, feedIdsKey, feeds]);

  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const model = useMemo(
    () =>
      buildCoveragePlannerModel({
        coverageTechniques,
        coverageTactics,
        feeds,
        selectedFeedIds: selectedIds,
        coveredTechniqueIds,
        hoveredFeedId: hoveredId,
      }),
    [coverageTechniques, coverageTactics, feeds, selectedIds, coveredTechniqueIds, hoveredId],
  );

  const toggleFeed = (row: PlannerFeedRow) => {
    userEditedRef.current = true;
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(row.id)) next.delete(row.id);
      else next.add(row.id);
      return next;
    });
  };

  const allSelected = feeds.length > 0 && feeds.every((f) => selectedIds.has(f.id));
  const isDefaultSelection = setsEqual(selectedIds, defaultIds);

  const handleToggleSelectAll = () => {
    userEditedRef.current = true;
    setHoveredId(null);
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(feeds.map((f) => f.id)));
    }
  };

  const handleResetSelection = () => {
    userEditedRef.current = false;
    lastDefaultKeyRef.current = defaultKey;
    setHoveredId(null);
    setSelectedIds(new Set(defaultIds));
  };

  const summarySubtitle = useMemo(() => {
    if (feeds.length === 0) {
      return 'Onboard log sources to map your telemetry coverage across ATT&CK tactics.';
    }
    if (model.onboardedCount > 0 && model.onboardingCount > 0) {
      return `Showing ${model.selectedOnboardedCount} of ${model.onboardedCount} onboarded and ${model.selectedOnboardingCount} of ${model.onboardingCount} onboarding feeds.`;
    }
    if (model.onboardedCount > 0) {
      return `Based on ${model.selectedOnboardedCount} of ${model.onboardedCount} onboarded log ${model.onboardedCount === 1 ? 'source' : 'sources'}.`;
    }
    return `No log sources onboarded yet. Previewing ${model.selectedOnboardingCount} of ${model.onboardingCount} onboarding ${model.onboardingCount === 1 ? 'feed' : 'feeds'}.`;
  }, [
    feeds.length,
    model.onboardedCount,
    model.onboardingCount,
    model.selectedOnboardedCount,
    model.selectedOnboardingCount,
  ]);

  const hasOnboardingFeeds = model.onboardingCount > 0;

  return (
    <div className={cn('flex flex-col gap-5', className)} data-testid="coverage-planner">
      {/* Top hero: visible count + detection count + simple selection controls */}
      <section
        aria-label="Feed coverage summary"
        className="flex flex-wrap items-end justify-between gap-x-8 gap-y-3"
      >
        <div className="flex-1 min-w-[280px]">
          <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
            <h2
              className="text-[18px] leading-[24px] font-semibold tracking-tight text-foreground tabular-nums"
              data-testid="planner-visible-headline"
            >
              {model.visibleCount} of {model.totalTechniques} techniques visible
            </h2>
            {model.coveredByRulesCount > 0 && (
              <span
                className="inline-flex items-center gap-1.5 text-[13px] font-medium text-foreground tabular-nums"
                data-testid="planner-covered-summary"
              >
                <span
                  aria-hidden="true"
                  className="w-2.5 h-2.5 rounded-[2px] shrink-0"
                  style={{ background: 'var(--mitre-planner-covered)' }}
                />
                <span>{model.coveredByRulesCount} covered by detections</span>
                {ruleBreakdownLabel && (
                  <span className="font-normal text-muted-foreground">({ruleBreakdownLabel})</span>
                )}
              </span>
            )}
          </div>
          <p className="mt-1 text-[13px] text-muted-foreground" data-testid="planner-summary-sub">
            {summarySubtitle}
          </p>
        </div>

        {feeds.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={handleToggleSelectAll}
              data-testid="planner-select-all-btn"
              className="h-[32px] px-3 text-[12px]"
            >
              {allSelected ? 'Deselect all' : 'Select all'}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={isDefaultSelection}
              onClick={handleResetSelection}
              data-testid="planner-reset-btn"
              className="h-[32px] px-3 text-[12px]"
            >
              Reset selection
            </Button>
          </div>
        )}
      </section>

      {/* 2-column workspace: actual feeds list + tactic waffle grid */}
      <div className="flex flex-wrap xl:flex-nowrap gap-6 items-start">
        {/* Left column: tenant's actual onboarded / migrating feeds */}
        <section
          aria-label="Your log sources"
          className="w-full xl:w-[420px] xl:shrink-0 min-w-0"
        >
          {model.feeds.length === 0 ? (
            <div
              data-testid="planner-empty-feeds"
              className="rounded-lg border border-border bg-card p-5 flex flex-col gap-3"
            >
              <div>
                <h3 className="text-[14px] font-semibold text-foreground">
                  No log sources onboarded yet
                </h3>
                <p className="mt-1 text-[12.5px] leading-relaxed text-muted-foreground">
                  Onboard a log source to see which MITRE ATT&amp;CK techniques your telemetry
                  covers.
                </p>
              </div>
              <div>
                <Button asChild size="sm" variant="outline" className="h-8 text-[12px]">
                  <Link
                    to={canOnboard ? '/ingestion/log-sources/new' : '/ingestion/log-sources'}
                    data-testid="planner-empty-onboard-link"
                  >
                    {canOnboard ? 'Onboard a log source' : 'View log sources'}
                  </Link>
                </Button>
              </div>
            </div>
          ) : (
            <>
              <div className="flex items-center justify-between px-2.5 pb-2 text-[11.5px] font-medium text-muted-foreground">
                <span>Your log sources</span>
                <span>Techniques visible</span>
              </div>

              <div className="flex flex-col gap-0.5">
                {model.feeds.map((row) => {
                  const showConnect = Boolean(
                    onConnectFeed && canOnboard && row.origin === 'onboarding',
                  );
                  return (
                    <div
                      key={row.id}
                      data-testid={`planner-feed-${row.id}`}
                      data-source-type={row.sourceType}
                      data-origin={row.origin}
                      data-checked={row.checked ? 'true' : 'false'}
                      className={cn(
                        'group flex items-center gap-1 rounded-md transition-colors',
                        row.checked ? 'bg-secondary' : 'hover:bg-secondary/60',
                      )}
                    >
                      <button
                        type="button"
                        role="checkbox"
                        aria-checked={row.checked}
                        aria-label={`${row.name} (${row.statusLabel}), ${row.totalReach} techniques`}
                        onClick={() => toggleFeed(row)}
                        onMouseEnter={() => setHoveredId(row.id)}
                        onMouseLeave={() => setHoveredId((prev) => (prev === row.id ? null : prev))}
                        onFocus={() => setHoveredId(row.id)}
                        onBlur={() => setHoveredId((prev) => (prev === row.id ? null : prev))}
                        className="flex-1 min-w-0 min-h-[38px] px-2.5 py-1 flex items-center gap-2.5 text-left rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      >
                        <span
                          aria-hidden="true"
                          className={cn(
                            'w-4 h-4 rounded-[4px] shrink-0 flex items-center justify-center border transition-colors',
                            row.checked
                              ? 'border-primary bg-primary text-primary-foreground'
                              : 'border-input-border bg-transparent',
                          )}
                        >
                          {row.checked && <Check className="w-3 h-3" strokeWidth={2.5} />}
                        </span>
                        <span className="w-[164px] shrink-0 min-w-0 flex flex-col">
                          <span className="text-[12.5px] font-medium text-foreground truncate">
                            {row.name}
                          </span>
                          <span className="flex items-center gap-1.5 min-w-0">
                            <span
                              className={cn(
                                'text-[10px] font-medium shrink-0',
                                row.origin === 'onboarding'
                                  ? 'text-warning'
                                  : 'text-success',
                              )}
                            >
                              {row.statusLabel}
                            </span>
                            <span className="font-mono text-[10px] text-muted-foreground truncate">
                              {row.sourceType}
                            </span>
                          </span>
                        </span>
                        <span
                          aria-hidden="true"
                          className="flex-1 min-w-[44px] h-2 flex items-center gap-px"
                        >
                          {row.barExistingPct > 0 && (
                            <span
                              className="h-2 rounded-[1px] transition-[width] duration-200"
                              style={{
                                width: `${row.barExistingPct}%`,
                                background: row.checked
                                  ? 'var(--mitre-planner-visible)'
                                  : 'var(--mitre-planner-existing)',
                              }}
                            />
                          )}
                          {row.barNewPct > 0 && (
                            <span
                              className="h-2 rounded-[1px] transition-[width] duration-200"
                              style={{
                                width: `${row.barNewPct}%`,
                                background: 'var(--mitre-planner-new)',
                              }}
                            />
                          )}
                        </span>
                        <span
                          className={cn(
                            'w-[54px] shrink-0 text-right font-mono text-[11.5px] tabular-nums',
                            row.checked ? 'text-foreground' : 'text-muted-foreground',
                          )}
                        >
                          {row.checked ? row.totalReach : `+${row.marginalAdd}`}
                        </span>
                      </button>

                      {showConnect && (
                        <button
                          type="button"
                          data-testid={`planner-connect-${row.sourceType}`}
                          onClick={() => onConnectFeed?.(row)}
                          aria-label={`Connect ${row.name}`}
                          className="mr-1.5 h-6 px-2 rounded-sm inline-flex items-center gap-1 text-[11px] font-medium text-primary hover:bg-primary/10 transition-opacity opacity-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring shrink-0"
                        >
                          <Plus className="w-3 h-3" strokeWidth={1.5} aria-hidden="true" />
                          Connect
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 px-2.5 pt-3 text-[11.5px] text-muted-foreground">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    aria-hidden="true"
                    className="w-2.5 h-2.5 rounded-[2px]"
                    style={{ background: 'var(--mitre-planner-visible)' }}
                  />
                  <span>selected feed reach</span>
                </span>
                {hasOnboardingFeeds && (
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      aria-hidden="true"
                      className="w-2.5 h-2.5 rounded-[2px]"
                      style={{ background: 'var(--mitre-planner-new)' }}
                    />
                    <span>new from onboarding feed</span>
                  </span>
                )}
              </div>
            </>
          )}
        </section>

        {/* Right column: technique waffle grid by tactic */}
        <section
          aria-label="Visibility by tactic"
          data-testid="planner-waffle-grid"
          className="flex-1 min-w-0 w-full rounded-lg border border-border bg-card p-4 overflow-x-auto"
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 pb-3.5 text-[11.5px] text-muted-foreground">
            <span className="font-medium text-foreground mr-auto">
              Each square is one technique
            </span>
            {model.coveredByRulesCount > 0 && (
              <span className="inline-flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  className="w-[9px] h-[9px] rounded-[2px]"
                  style={{ background: 'var(--mitre-planner-covered)' }}
                />
                <span>covered by rule</span>
              </span>
            )}
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="w-[9px] h-[9px] rounded-[2px]"
                style={{ background: 'var(--mitre-planner-visible)' }}
              />
              <span>visible</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="w-[9px] h-[9px] rounded-[2px]"
                style={{ background: 'var(--mitre-planner-new)' }}
              />
              <span>hovered feed</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="w-[9px] h-[9px] rounded-[2px]"
                style={{ background: 'var(--mitre-planner-blind)' }}
              />
              <span>blind</span>
            </span>
          </div>

          <div className="grid grid-cols-3 sm:grid-cols-4 md:grid-cols-5 lg:grid-cols-8 gap-x-3 gap-y-5 min-w-[480px] items-start">
            {model.tactics.map((col) => (
              <div key={col.id} className="min-w-0" data-testid={`planner-tactic-${col.id}`}>
                <div
                  title={col.name}
                  className="text-[12px] font-medium text-foreground whitespace-nowrap truncate"
                >
                  {col.shortName}
                </div>
                <div className="font-mono text-[11px] text-muted-foreground tabular-nums mb-1.5">
                  {col.visibleCount}/{col.totalCount}
                </div>
                <div className="grid [grid-template-columns:repeat(6,8px)] gap-[2px]">
                  {col.cells.map((cell) => (
                    <span
                      key={cell.id}
                      title={cell.tooltip}
                      data-status={cell.status}
                      data-technique={cell.id}
                      className="block w-2 h-2 rounded-[2px] transition-colors duration-150"
                      style={{ background: squareBackground(cell.status) }}
                    />
                  ))}
                </div>
              </div>
            ))}
          </div>
        </section>
      </div>
    </div>
  );
}
