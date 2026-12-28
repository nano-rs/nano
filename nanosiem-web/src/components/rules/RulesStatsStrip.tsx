// SPDX-License-Identifier: AGPL-3.0-or-later

import { Term } from '@/components/ui/term';
import type { ScheduleLagSummary } from '@/lib/api/types';
import { formatLagCompact } from './helpers';

export interface RulesStatsStripProps {
  liveCount: number;
  stagingCount: number;
  pausedCount: number;
  totalCount: number;
  alerts24h: number;
  silentCount: number;
  schedulingLag?: ScheduleLagSummary | null;
}

function buildLiveSubline(stagingCount: number, pausedCount: number, totalCount: number): string {
  if (totalCount === 0) return 'No rules yet';
  if (stagingCount > 0 && pausedCount > 0) {
    return `${stagingCount.toLocaleString()} in staging, ${pausedCount.toLocaleString()} paused`;
  }
  if (stagingCount > 0) {
    return `${stagingCount.toLocaleString()} more in staging`;
  }
  if (pausedCount > 0) {
    return `${pausedCount.toLocaleString()} paused`;
  }
  return 'All running';
}

/**
 * NAN-6163 — 4 open typographic stat blocks at the top of /rules.
 * Borderless and card-free by design: live rules, 24h alerts, silent rules,
 * and scheduler cadence health.
 */
export function RulesStatsStrip({
  liveCount,
  stagingCount,
  pausedCount,
  totalCount,
  alerts24h,
  silentCount,
  schedulingLag,
}: RulesStatsStripProps) {
  const lateCount = schedulingLag?.behind_schedule ?? 0;
  const worstLag = schedulingLag?.worst?.[0];
  const liveSubline = buildLiveSubline(stagingCount, pausedCount, totalCount);

  return (
    <div className="mt-5 flex flex-wrap gap-x-8 gap-y-4">
      {/* 1. Live rules */}
      <div className="flex-1 basis-[180px] min-w-[160px]">
        <div className="flex items-baseline gap-1.5">
          <span className="text-[18px] leading-[24px] font-semibold tabular-nums text-foreground">
            {liveCount.toLocaleString()}
          </span>
          <span className="text-[13px] leading-5 text-foreground">
            {liveCount === 1 ? 'live rule' : 'live rules'}
          </span>
        </div>
        <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
          {liveSubline}
        </div>
      </div>

      {/* 2. Alerts (24h) */}
      <div className="flex-1 basis-[180px] min-w-[160px]">
        <div className="flex items-baseline gap-1.5">
          <span className="text-[18px] leading-[24px] font-semibold tabular-nums text-foreground">
            {alerts24h.toLocaleString()}
          </span>
          <span className="text-[13px] leading-5 text-foreground">
            {alerts24h === 1 ? 'alert' : 'alerts'}
          </span>
        </div>
        <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
          In the last 24 hours
        </div>
      </div>

      {/* 3. Silent rules */}
      <div className="flex-1 basis-[180px] min-w-[160px]">
        <div className="flex items-baseline gap-1.5">
          <span className="text-[18px] leading-[24px] font-semibold tabular-nums text-foreground">
            {silentCount.toLocaleString()}
          </span>
          <span className="text-[13px] leading-5 text-foreground">
            <Term id="silent-rule">{silentCount === 1 ? 'silent rule' : 'silent rules'}</Term>
          </span>
        </div>
        <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
          No matches in 30 days
        </div>
      </div>

      {/* 4. Scheduler health */}
      <div className="flex-1 basis-[180px] min-w-[160px]" data-testid="schedule-lag">
        {lateCount > 0 ? (
          <>
            <div className="flex items-baseline gap-1.5">
              <span className="text-[18px] leading-[24px] font-semibold tabular-nums text-warning">
                {lateCount.toLocaleString()}
              </span>
              <span className="text-[13px] leading-5 text-foreground">running late</span>
            </div>
            <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground break-words">
              {worstLag ? (
                <>
                  <span className="font-mono text-[11.5px]">{worstLag.rule_name}</span>
                  {`, ${formatLagCompact(worstLag.lag_secs)} behind`}
                </>
              ) : (
                `Max ${formatLagCompact(schedulingLag?.max_lag_secs ?? 0)} behind`
              )}
            </div>
          </>
        ) : (
          <>
            <div className="flex items-baseline gap-1.5">
              <span className="text-[18px] leading-[24px] font-semibold text-foreground">
                All on time
              </span>
            </div>
            <div className="mt-0.5 text-[12px] leading-4 text-muted-foreground">
              {schedulingLag && schedulingLag.total === 0
                ? 'No scheduling lag'
                : 'Every scheduled rule on cadence'}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
