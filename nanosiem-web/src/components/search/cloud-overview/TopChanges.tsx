// SPDX-License-Identifier: AGPL-3.0-or-later

import { cn } from '@/lib/utils';
import type { CloudOverviewChange } from '@/lib/api/types';
import { CloudCard, cloudSevTone, formatCloudTime } from './shared';

interface TopChangesProps {
  changes: CloudOverviewChange[];
  /** Click the actor cell to pivot into that principal */
  onPivotActor?: (actor: string) => void;
  /** Click the target cell to scope by resource_name */
  onPivotTarget?: (target: string) => void;
  /** Click the account cell to scope by cloud_account_id */
  onPivotAccount?: (account: string) => void;
}

export function TopChanges({ changes, onPivotActor, onPivotTarget, onPivotAccount }: TopChangesProps) {
  return (
    <CloudCard
      title="Top changes"
      subtitle={`${changes.length} recent · IAM · SG · S3 · KMS`}
      accent="oklch(70% 0.16 55)"
    >
      <div className="divide-y divide-border">
        {changes.map((c, i) => {
          const tone = cloudSevTone(c.severity);
          const { display: atDisplay, full: atFull } = formatCloudTime(c.at);
          return (
            <div
              key={`${c.at}-${i}`}
              className="grid grid-cols-[64px_132px_minmax(0,1fr)_auto] gap-2 px-3 py-1.5 items-center hover:bg-foreground/[0.03] text-[11.5px] font-mono"
            >
              <span
                className="text-muted-foreground/80 tabular-nums shrink-0 whitespace-nowrap"
                title={atFull || undefined}
              >
                {atDisplay}
              </span>
              <span
                className={cn(
                  'text-[9.5px] uppercase tracking-[0.08em] px-1.5 py-0.5 rounded text-center whitespace-nowrap truncate shrink-0',
                  tone.bg,
                  tone.text
                )}
                title={c.kind}
              >
                {c.kind}
              </span>
              <div className="min-w-0 overflow-hidden flex items-baseline gap-2 flex-wrap">
                <button
                  onClick={() => onPivotActor?.(c.actor)}
                  disabled={!onPivotActor}
                  className="text-muted-foreground/80 truncate max-w-full enabled:hover:text-primary enabled:hover:underline"
                  title={onPivotActor ? `Filter by user ${c.actor}` : c.actor}
                >
                  {c.actor}
                </button>
                <span className="text-foreground truncate max-w-full" title={c.action}>
                  {c.action}
                </span>
                <span className="text-muted-foreground/70 shrink-0">→</span>
                <button
                  onClick={() => onPivotTarget?.(c.target)}
                  disabled={!onPivotTarget}
                  className="text-foreground truncate max-w-full enabled:hover:text-primary enabled:hover:underline"
                  title={onPivotTarget ? `Filter by resource ${c.target}` : c.target}
                >
                  {c.target}
                </button>
                {c.detail && (
                  <span
                    className="text-muted-foreground/70 text-[10.5px] truncate max-w-full"
                    title={c.detail}
                  >
                    {c.detail}
                  </span>
                )}
              </div>
              <button
                onClick={() => onPivotAccount?.(c.account)}
                disabled={!onPivotAccount}
                className="text-muted-foreground/70 text-[10px] shrink-0 whitespace-nowrap max-w-[140px] truncate enabled:hover:text-primary enabled:hover:underline"
                title={onPivotAccount ? `Filter by account ${c.account}` : c.account}
              >
                {c.account}
              </button>
            </div>
          );
        })}
        {changes.length === 0 && (
          <div className="px-3 py-6 text-center text-[11px] font-mono text-muted-foreground/60">
            No sensitive changes in this window
          </div>
        )}
      </div>
    </CloudCard>
  );
}
