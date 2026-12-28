// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState, type RefObject } from 'react';
import { Link } from 'react-router-dom';
import { ListChecks } from 'lucide-react';
import type {
  DetectionRule,
  SourceOnboardingItem,
  VendorKind,
} from '@/lib/api';
import { resolveRequiredSourceState } from './types';
import { formatSourceDisplayName, getVendorUiMeta, pluralize } from './vendor-catalog';
import { LiveCoverageStrip, type LiveCoverageSummary } from './LiveCoverageStrip';
import { Button } from '@/components/ui/button';
import { SeverityBadge } from '@/components/ui/status-text';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { cn } from '@/lib/utils';

export interface MigratedRuleTrackerItem {
  conversionId: string;
  sessionId?: string;
  vendor: VendorKind;
  vendorRuleId: string;
  nanoRuleId: string;
  name: string;
  severity: string;
  requiredLogSources: string[];
  mitreTechniques?: string[];
  /** Live rule record from GET /api/rules when available. */
  liveRule: DetectionRule | null;
}

type TrackerRuleState = 'ready' | 'wait' | 'live';

interface ResolvedTrackerRow {
  item: MigratedRuleTrackerItem;
  state: TrackerRuleState;
  missingSources: string[];
  currentMode: DetectionRule['mode'];
}

export interface MigrationTrackerProps {
  items: readonly MigratedRuleTrackerItem[];
  sourceTelemetryIndex: ReadonlyMap<string, SourceOnboardingItem>;
  canPromote: boolean;
  canDelete: boolean;
  canViewSources: boolean;
  mutatingRuleIds: ReadonlySet<string>;
  bulkPromoting: boolean;
  deletingAll: boolean;
  headingRef: RefObject<HTMLHeadingElement | null>;
  motionClass: string;
  onMigrateMore: () => void;
  onOpenSourceOnboarding: () => void;
  onGoLive: (ruleId: string, currentMode: DetectionRule['mode']) => void;
  onBackToStaging: (ruleId: string, currentMode: DetectionRule['mode']) => void;
  onGoLiveAllReady: (targets: Array<{ ruleId: string; currentMode: DetectionRule['mode'] }>) => void;
  onDeleteMigration: (ruleIds: string[]) => void | Promise<void>;
  liveCoverage?: LiveCoverageSummary;
  onOpenCoveragePlanner?: () => void;
}

const STATE_RANK: Record<TrackerRuleState, number> = {
  ready: 0,
  wait: 1,
  live: 2,
};

export function MigrationTracker({
  items,
  sourceTelemetryIndex,
  canPromote,
  canDelete,
  canViewSources,
  mutatingRuleIds,
  bulkPromoting,
  deletingAll,
  headingRef,
  motionClass,
  onMigrateMore,
  onOpenSourceOnboarding,
  onGoLive,
  onBackToStaging,
  onGoLiveAllReady,
  onDeleteMigration,
  liveCoverage,
  onOpenCoveragePlanner,
}: MigrationTrackerProps) {
  const [confirmDelete, setConfirmDelete] = useState(false);

  const resolvedRows: ResolvedTrackerRow[] = useMemo(() => {
    return items
      .map((item) => {
        const currentMode: DetectionRule['mode'] = item.liveRule?.mode ?? 'staging';
        const isLive = currentMode === 'live' || currentMode === 'alerting';
        const missingSources = item.requiredLogSources.filter(
          (srcKey) => resolveRequiredSourceState(srcKey, sourceTelemetryIndex) !== 'flowing',
        );
        const state: TrackerRuleState = isLive
          ? 'live'
          : missingSources.length === 0
            ? 'ready'
            : 'wait';
        return { item, state, missingSources, currentMode };
      })
      .sort((a, b) => STATE_RANK[a.state] - STATE_RANK[b.state]);
  }, [items, sourceTelemetryIndex]);

  const nLive = resolvedRows.filter((r) => r.state === 'live').length;
  const nReady = resolvedRows.filter((r) => r.state === 'ready').length;
  const nWait = resolvedRows.filter((r) => r.state === 'wait').length;
  const total = resolvedRows.length;
  const allLive = total > 0 && nLive === total;

  const distinctSessionCount = useMemo(() => {
    const ids = new Set<string>();
    for (const row of resolvedRows) {
      if (row.item.sessionId) {
        ids.add(row.item.sessionId);
      }
    }
    return ids.size;
  }, [resolvedRows]);
  const spansMultipleSessions = distinctSessionCount > 1;

  const deleteConfirmLabel = useMemo(() => {
    const base =
      total === 1
        ? 'Delete 1 imported rule from nano'
        : `Delete all ${pluralize(total, 'imported rule')} from nano`;
    const qualifiers: string[] = [];
    if (spansMultipleSessions) {
      qualifiers.push(`across ${distinctSessionCount} migrations`);
    }
    if (nLive > 0) {
      qualifiers.push(`including ${nLive} live`);
    }
    return qualifiers.length > 0 ? `${base} (${qualifiers.join(', ')})?` : `${base}?`;
  }, [total, spansMultipleSessions, distinctSessionCount, nLive]);

  const missingSourceCards = useMemo(() => {
    const counts = new Map<string, number>();
    for (const row of resolvedRows) {
      if (row.state !== 'wait') continue;
      for (const srcKey of row.missingSources) {
        const norm = srcKey.toLowerCase();
        counts.set(norm, (counts.get(norm) ?? 0) + 1);
      }
    }
    return [...counts.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([sourceKey, unlockCount]) => ({
        sourceKey,
        displayName: formatSourceDisplayName(sourceKey, sourceTelemetryIndex),
        unlockCount,
      }));
  }, [resolvedRows, sourceTelemetryIndex]);

  const vendorNames = useMemo(() => {
    const seen = new Set<VendorKind>();
    const names: string[] = [];
    for (const row of resolvedRows) {
      if (!seen.has(row.item.vendor)) {
        seen.add(row.item.vendor);
        names.push(getVendorUiMeta(row.item.vendor).shortName);
      }
    }
    return names;
  }, [resolvedRows]);

  const vendorSummary =
    vendorNames.length <= 1
      ? vendorNames[0] ?? 'your prior SIEM'
      : vendorNames.length === 2
        ? `${vendorNames[0]} and ${vendorNames[1]}`
        : `${vendorNames.slice(0, -1).join(', ')}, and ${vendorNames[vendorNames.length - 1]}`;

  const readyTargets = useMemo(
    () =>
      resolvedRows
        .filter((r) => r.state === 'ready')
        .map((r) => ({ ruleId: r.item.nanoRuleId, currentMode: r.currentMode })),
    [resolvedRows],
  );

  const trackTitle = allLive
    ? 'Migration complete'
    : `${nLive} of ${pluralize(total, 'rule')} live`;

  const trackSub = allLive
    ? `Every rule from ${vendorSummary} is now running in nano.`
    : `Moved from ${vendorSummary}. This page keeps track until every rule is live, so you can leave and come back.`;

  return (
    <section
      className={cn(
        'w-full px-6 pt-5 pb-6',
        motionClass,
      )}
      data-testid="migration-tracker"
    >
      {/* Top heading + actions */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1
            ref={headingRef}
            tabIndex={-1}
            className="text-[20px] font-semibold tracking-tight leading-tight text-foreground focus:outline-none"
          >
            {trackTitle}
          </h1>
          <p className="mt-0.5 text-[12px] text-muted-foreground">
            {trackSub}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canViewSources && (
            <Button
              type="button"
              variant="ghost"
              className="h-8 px-3 text-[12px]"
              onClick={onOpenSourceOnboarding}
              data-testid="open-source-onboarding-btn"
            >
              <ListChecks className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
              Source onboarding
            </Button>
          )}
          <Button
            type="button"
            variant="outline"
            className="h-8 px-3 text-[12px] font-medium"
            onClick={onMigrateMore}
            data-testid="migrate-more-rules-btn"
          >
            Migrate more rules
          </Button>
        </div>
      </div>

      {/* 3-segment progress bar */}
      <div className="mt-5 mb-6">
        <div
          role="img"
          aria-label={`${nLive} live, ${nReady} ready, ${nWait} waiting for logs`}
          data-testid="tracker-progress-bar"
          className="flex gap-0.5 h-2 rounded-full overflow-hidden bg-muted"
        >
          {nLive > 0 && (
            <div
              className="bg-success transition-[flex-grow] duration-500"
              style={{ flex: `${nLive} 0 0px` }}
            />
          )}
          {nReady > 0 && (
            <div
              className="bg-primary transition-[flex-grow] duration-500"
              style={{ flex: `${nReady} 0 0px` }}
            />
          )}
          {nWait > 0 && (
            <div
              className="bg-muted-foreground/45 transition-[flex-grow] duration-500"
              style={{ flex: `${nWait} 0 0px` }}
            />
          )}
        </div>

        <div className="flex flex-wrap gap-x-6 gap-y-2 mt-2.5 text-[12px] text-foreground tabular-nums">
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-[3px] bg-success shrink-0" aria-hidden="true" />
            <span>{nLive} live</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-[3px] bg-primary shrink-0" aria-hidden="true" />
            <span>{nReady} ready to go live</span>
          </span>
          <span className="inline-flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-[3px] bg-muted-foreground/45 shrink-0" aria-hidden="true" />
            <span>{nWait} waiting for logs</span>
          </span>
        </div>
      </div>

      {/* Live MITRE coverage summary strip */}
      {liveCoverage && onOpenCoveragePlanner && (
        <LiveCoverageStrip
          summary={liveCoverage}
          onOpenPlanner={onOpenCoveragePlanner}
          className="mb-6 flex flex-wrap items-center gap-x-4 gap-y-2"
        />
      )}

      {/* Missing log sources to connect next */}
      {missingSourceCards.length > 0 && (
        <div className="mb-6" data-testid="tracker-missing-sources">
          <h2 className="text-[12.5px] font-semibold text-foreground border-b border-border pb-1.5">
            Connect these log sources next
          </h2>
          <div className="divide-y divide-border/60">
            {missingSourceCards.map((card) => (
              <div
                key={card.sourceKey}
                data-testid={`missing-source-card-${card.sourceKey}`}
                className="flex items-center gap-4 py-2 hover:bg-card/50"
              >
                <div className="w-[320px] min-w-0">
                  <div className="text-[12.5px] font-medium text-foreground truncate">
                    {card.displayName}
                  </div>
                  <div className="text-[11.5px] text-muted-foreground mt-0.5 tabular-nums">
                    Unlocks {pluralize(card.unlockCount, 'rule')}
                  </div>
                </div>
                <Button
                  asChild
                  className="h-8 px-3 text-[12px] font-medium shrink-0"
                >
                  <Link
                    to={`/ingestion/log-sources/new?source=${encodeURIComponent(card.sourceKey)}`}
                    data-testid={`connect-source-btn-${card.sourceKey}`}
                  >
                    Connect
                  </Link>
                </Button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Migrated rules table */}
      <div>
        <div className="flex flex-wrap items-center gap-3 min-h-8 mb-1.5">
          <h2 className="text-[12.5px] font-semibold text-foreground">Rules</h2>
          {nReady > 0 && (
            <Button
              type="button"
              variant="outline"
              disabled={!canPromote || bulkPromoting}
              title={!canPromote ? 'Requires detections:promote permission' : undefined}
              onClick={() => onGoLiveAllReady(readyTargets)}
              data-testid="go-live-all-ready-btn"
              className="h-8 px-3 text-[12px] font-medium"
            >
              {bulkPromoting && <LoadingIcon variant="parse" className="w-3.5 h-3.5" />}
              {nReady === 1 ? 'Go live with 1 ready rule' : `Go live with all ${nReady} ready`}
            </Button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[660px] text-left border-collapse">
            <thead>
              <tr className="border-b border-border text-[11.5px] text-muted-foreground">
                <th scope="col" className="w-[40%] py-1.5 pr-4 font-medium">
                  Rule
                </th>
                <th scope="col" className="w-[14%] py-1.5 px-4 font-medium">
                  Severity
                </th>
                <th scope="col" className="w-[30%] py-1.5 px-4 font-medium">
                  Status
                </th>
                <th scope="col" className="w-[16%] py-1.5 pl-4 font-medium text-right">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {resolvedRows.map(({ item, state, missingSources, currentMode }) => {
                const isMutating = mutatingRuleIds.has(item.nanoRuleId) || bulkPromoting;
                const statusLabel =
                  state === 'live'
                    ? 'Live'
                    : state === 'ready'
                      ? 'Ready, in staging'
                      : `Waiting for ${missingSources
                          .map((k) => formatSourceDisplayName(k, sourceTelemetryIndex))
                          .join(', ')}`;
                const statusColor =
                  state === 'live'
                    ? 'text-success'
                    : state === 'ready'
                      ? 'text-primary'
                      : 'text-muted-foreground';

                return (
                  <tr
                    key={item.nanoRuleId}
                    data-testid={`tracker-rule-row-${item.vendorRuleId}`}
                    className="hover:bg-card/50 transition-colors"
                  >
                    <th scope="row" className="py-1.5 pr-4 font-medium text-[12.5px] text-foreground">
                      <Link
                        to={`/rules?rule=${encodeURIComponent(item.nanoRuleId)}`}
                        className="hover:text-primary hover:underline"
                      >
                        {item.name}
                      </Link>
                    </th>
                    <td className="py-1.5 px-4">
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td className="py-1.5 px-4">
                      <span className={cn('text-[12px]', statusColor)}>{statusLabel}</span>
                    </td>
                    <td className="py-1 pl-4 text-right">
                      {state === 'ready' && (
                        <button
                          type="button"
                          disabled={!canPromote || isMutating}
                          title={!canPromote ? 'Requires detections:promote permission' : undefined}
                          aria-label={`Go live: ${item.name}`}
                          data-testid={`go-live-btn-${item.vendorRuleId}`}
                          onClick={() => onGoLive(item.nanoRuleId, currentMode)}
                          className="min-h-7 text-[12px] font-medium text-primary hover:underline disabled:opacity-50 disabled:no-underline whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                        >
                          {isMutating ? 'Updating…' : 'Go live'}
                        </button>
                      )}
                      {state === 'live' && (
                        <button
                          type="button"
                          disabled={!canPromote || isMutating}
                          title={!canPromote ? 'Requires detections:promote permission' : undefined}
                          aria-label={`Move back to staging: ${item.name}`}
                          data-testid={`back-to-staging-btn-${item.vendorRuleId}`}
                          onClick={() => onBackToStaging(item.nanoRuleId, currentMode)}
                          className="min-h-7 text-[12px] font-medium text-primary hover:underline disabled:opacity-50 disabled:no-underline whitespace-nowrap focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
                        >
                          {isMutating ? 'Updating…' : 'Back to staging'}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Inline delete migration confirmation */}
      <div className="mt-5 min-h-8 flex flex-wrap items-center gap-3 text-[12px] text-muted-foreground">
        {!confirmDelete ? (
          <button
            type="button"
            disabled={!canDelete || deletingAll || total === 0}
            title={!canDelete ? 'Requires detections:delete permission' : undefined}
            onClick={() => setConfirmDelete(true)}
            data-testid="ask-delete-migration-btn"
            className="min-h-8 text-[12px] text-muted-foreground hover:text-foreground hover:underline disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring rounded-sm"
          >
            {spansMultipleSessions ? 'Delete all migrated rules' : 'Delete this migration'}
          </button>
        ) : (
          <div
            className="flex flex-wrap items-center gap-3"
            data-testid="delete-migration-confirm"
          >
            <span className="text-foreground">{deleteConfirmLabel}</span>
            <Button
              type="button"
              variant="outline"
              disabled={deletingAll}
              onClick={() => {
                void Promise.resolve(
                  onDeleteMigration(resolvedRows.map((r) => r.item.nanoRuleId)),
                ).finally(() => setConfirmDelete(false));
              }}
              data-testid="confirm-delete-migration-btn"
              className="h-8 px-3 text-[12px] border-destructive text-destructive hover:bg-destructive/10 hover:text-destructive"
            >
              {deletingAll && <LoadingIcon variant="parse" className="w-3.5 h-3.5" />}
              Delete
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={deletingAll}
              onClick={() => setConfirmDelete(false)}
              data-testid="cancel-delete-migration-btn"
              className="h-8 px-3 text-[12px]"
            >
              Keep it
            </Button>
          </div>
        )}
      </div>
    </section>
  );
}
