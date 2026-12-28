// SPDX-License-Identifier: AGPL-3.0-or-later

import React, { useEffect, useMemo } from 'react';
import { X, Clock, CalendarRange, CircleCheck, Rows3, Crosshair, Timer, Terminal } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { formatCompactNumber } from '@/lib/date-utils';
import { useLayoutOptional } from '@/contexts/LayoutContext';
import type { SearchTimingBreakdown } from '@/lib/search-timing';
import { Term } from '@/components/ui/term';

interface SearchStatsBarProps {
  isSearching: boolean;
  hasSearched: boolean;
  totalCount: number;
  executionTimeMs: number | null;
  timing?: SearchTimingBreakdown | null;
  asyncJobProgress: { rows_scanned: number; rows_total: number; percent: number; elapsed_ms: number } | null;
  asyncJobStatus: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled' | null;
  queuePosition: number | null;
  isStreamingResults: boolean;
  onCancel?: () => void;
  tailActive?: boolean;
  tailInterval?: number;
  /** NAN-3884: the run's resolved window, e.g. `7d · Oct 8 10:02 → Oct 15 10:02 EDT`. */
  timeWindow?: string;
  /** e2e hook: increments once per run (data-run-seq on "Query complete"). */
  runSeq?: number;
}

function Stat({ icon, children }: { icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <span className="flex items-center gap-1.5">
      {icon}
      {children}
    </span>
  );
}

/**
 * SearchStatsBar — since NAN-376 this no longer renders a fixed overlay.
 * Instead it builds a status fragment and pushes it into the global
 * `LayoutContext.pageStatus` slot, so the app's StatusBar footer displays
 * query progress inline with the platform dot + page name.
 */
export function SearchStatsBar({
  isSearching,
  hasSearched,
  totalCount,
  executionTimeMs,
  timing,
  asyncJobProgress,
  asyncJobStatus,
  queuePosition,
  isStreamingResults,
  onCancel,
  tailActive,
  tailInterval,
  timeWindow,
  runSeq,
}: SearchStatsBarProps) {
  const layout = useLayoutOptional();

  const formatTime = (ms: number) =>
    ms < 1000 ? `${ms}ms` : `${(ms / 1000).toFixed(2)}s`;

  const content = useMemo<React.ReactNode>(() => {
    if (!isSearching && !hasSearched) return null;

    // Queued state
    if (asyncJobStatus === 'queued') {
      return (
        <>
          <Stat icon={<Clock className="w-3 h-3 text-warning" strokeWidth={1.5} />}>
            <span className="inline-flex items-center gap-2">
              <span>Queued</span>
              {queuePosition && <span className="font-mono tabular-nums">Slot {queuePosition}</span>}
            </span>
          </Stat>
          {onCancel && (
            <button onClick={onCancel} className="ml-auto hover:text-foreground transition-colors" aria-label="Cancel search">
              <X className="w-3 h-3" />
            </button>
          )}
        </>
      );
    }

    // Searching / streaming
    if (isSearching || isStreamingResults) {
      const elapsed = asyncJobProgress ? formatTime(asyncJobProgress.elapsed_ms) : null;
      return (
        <>
          <LoadingIcon variant="tail" className="w-3 h-3 text-primary flex-shrink-0" />
          {asyncJobProgress ? (
            <>
              <div className="w-20 h-1 bg-muted rounded-full overflow-hidden flex-shrink-0">
                <div
                  className="h-full bg-primary transition-all duration-300"
                  style={{ width: `${asyncJobProgress.percent}%` }}
                />
              </div>
              <span className="tabular-nums">{asyncJobProgress.percent}%</span>
              {asyncJobProgress.rows_total > 0 && (
                <Stat icon={<Rows3 className="w-3 h-3" />}>
                  {formatCompactNumber(asyncJobProgress.rows_scanned)} / {formatCompactNumber(asyncJobProgress.rows_total)}
                </Stat>
              )}
              {elapsed && (
                <Stat icon={<Timer className="w-3 h-3" />}>{elapsed}</Stat>
              )}
            </>
          ) : (
            <span>Executing query…</span>
          )}
          {isStreamingResults && totalCount > 0 && (
            <Stat icon={<Crosshair className="w-3 h-3" />}>
              {formatCompactNumber(totalCount)} hits
            </Stat>
          )}
          {onCancel && (
            <button onClick={onCancel} className="ml-auto hover:text-foreground transition-colors" aria-label="Cancel search">
              <X className="w-3 h-3" />
            </button>
          )}
        </>
      );
    }

    // Completed
    if (hasSearched && executionTimeMs !== null) {
      const tailLabel = tailActive && tailInterval
        ? tailInterval < 60000 ? `${tailInterval / 1000}s` : `${tailInterval / 60000}m`
        : null;
      return (
        <>
          <Stat icon={<CircleCheck className="w-3 h-3" style={{ color: 'var(--success)' }} />}>
            <span data-testid="search-complete" data-run-seq={runSeq} style={{ color: 'var(--success)' }}>Query complete</span>
          </Stat>
          {/* Visually hidden: Results header displays the count once; keep testid + data-total for aggregate fallback and screen readers. */}
          <span className="sr-only" data-testid="search-hit-count" data-total={totalCount}>
            {formatCompactNumber(totalCount)} hits
          </span>
          {timing?.serverWallMs != null ? (
            <>
              <Stat icon={<Timer className="w-3 h-3" />}>
                <span data-testid="search-server-wall">Server {formatTime(timing.serverWallMs)}</span>
              </Stat>
              {timing.queryExecutionMs != null && (
                <Stat icon={<Timer className="w-3 h-3" />}>
                  <span data-testid="search-query-execution">Query {formatTime(timing.queryExecutionMs)}</span>
                </Stat>
              )}
              {timing.queueWaitMs != null && (
                <Stat icon={<Clock className="w-3 h-3" />}>
                  <span data-testid="search-queue-wait">Queue {formatTime(timing.queueWaitMs)}</span>
                </Stat>
              )}
            </>
          ) : (
            <Stat icon={<Timer className="w-3 h-3" />}>
              {formatTime(executionTimeMs)}
            </Stat>
          )}
          {timeWindow && (
            <Stat icon={<CalendarRange className="w-3 h-3" />}>
              <span className="font-mono text-[10.5px] tabular-nums" data-testid="search-time-window">{timeWindow}</span>
            </Stat>
          )}
          {tailActive && (
            <Stat icon={<Terminal className="w-3 h-3 text-success" strokeWidth={1.5} />}>
              <Term id="tail" className="font-mono" data-testid="stats-tail">
                <span className="text-success">tail -f</span>
              </Term>
              {tailLabel && <span className="font-mono tabular-nums text-muted-foreground">{tailLabel}</span>}
            </Stat>
          )}
        </>
      );
    }

    return null;
  }, [
    isSearching,
    hasSearched,
    totalCount,
    executionTimeMs,
    timing,
    asyncJobProgress,
    asyncJobStatus,
    queuePosition,
    isStreamingResults,
    onCancel,
    tailActive,
    tailInterval,
    timeWindow,
    runSeq,
  ]);

  useEffect(() => {
    layout?.setPageStatus(content);
    return () => layout?.setPageStatus(null);
  }, [content, layout]);

  return null;
}
