// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared truncation warning banner & opt-in "Run full scan (async)" action
 * control for interactive investigation views (`| asset`, `| baseline`,
 * `| lateral`, `| retro`, `| cloud`). (NAN-6510)
 *
 * Styling mirrors `RetroTruncationBanner` — restrained single-pixel warning
 * border, subtle wash, Geist/Geist Mono typography, stroke-only 1.5 icons, no
 * drop shadows or gradients.
 */

import { AlertTriangle, Play, RotateCcw, Square, ExternalLink } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { Button } from '@/components/ui/button';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';
import type { QueryWarning } from '@/lib/api/types';
import {
  extractViewTruncationWarnings,
  formatDeepScanProgress,
  isDeepScanActiveStatus,
  type DeepScanController,
  type DeepScanViewKind,
} from './deep-scan';

const VIEW_HEADLINE: Record<DeepScanViewKind, { truncated: string; ceiling: string }> = {
  asset: {
    truncated: 'Asset view truncated at interactive cap',
    ceiling: 'Asset full scan reached safety ceiling',
  },
  baseline: {
    truncated: 'Baseline view truncated at interactive cap',
    ceiling: 'Baseline full scan reached safety ceiling',
  },
  lateral: {
    truncated: 'Lateral graph truncated at interactive cap',
    ceiling: 'Lateral full scan reached safety ceiling',
  },
  retro: {
    truncated: 'Retro hunt truncated at interactive cap',
    ceiling: 'Retro full scan reached safety ceiling',
  },
  cloud: {
    truncated: 'Cloud view truncated at interactive cap',
    ceiling: 'Cloud full scan reached safety ceiling',
  },
};

export interface DeepScanActionControlProps {
  deepScan?: DeepScanController;
  /** True when the displayed result already came from an async `deep_scan` run. */
  deepScanned?: boolean;
  /** True when the displayed result is still truncated even after a deep scan. */
  stillTruncated?: boolean;
  /** Set false when the warning is not caused by scan caps (e.g. missing feed file). */
  allowRun?: boolean;
  className?: string;
}

/**
 * Compact inline control embedded inside interactive view truncation banners
 * (including `RetroTruncationBanner`). Handles idle button, live progress +
 * Cancel + Search jobs link, retryable failure/cancellation, and the terminal
 * ceiling-reached badge so analysts never get stuck in an infinite retry loop.
 */
export function DeepScanActionControl({
  deepScan,
  deepScanned = false,
  stillTruncated = true,
  allowRun = true,
  className,
}: DeepScanActionControlProps) {
  const status = deepScan?.status ?? 'idle';
  const isActive = isDeepScanActiveStatus(status);
  const alreadyDeepScanned = Boolean(deepScanned || deepScan?.completedForCurrentScope);

  if (isActive && deepScan) {
    const progressLabel = formatDeepScanProgress(
      deepScan.status,
      deepScan.progress,
      deepScan.queuePosition,
    );
    return (
      <div
        data-testid="deep-scan-progress"
        className={cn('flex flex-wrap items-center gap-2 pt-1', className)}
      >
        <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] text-foreground">
          <LoadingIcon variant="sweep" className="h-3 w-3 shrink-0 text-warn" />
          <span className="tabular-nums">{progressLabel}</span>
        </span>
        {deepScan.jobId && (
          <span className="font-mono text-[10px] text-fg-3" title={deepScan.jobId}>
            {deepScan.jobId}
          </span>
        )}
        <Button
          type="button"
          variant="outline"
          size="xs"
          data-testid="deep-scan-cancel-btn"
          onClick={deepScan.cancel}
          className="h-5 gap-1 px-2 font-mono text-[10.5px] font-medium"
        >
          <Square className="h-2.5 w-2.5" strokeWidth={1.5} />
          Cancel
        </Button>
        {deepScan.openJobs && (
          <Button
            type="button"
            variant="link"
            size="inline"
            data-testid="deep-scan-open-jobs-btn"
            onClick={deepScan.openJobs}
            className="gap-1 font-mono text-[10.5px] text-fg-2 hover:text-foreground"
          >
            Search jobs
            <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
          </Button>
        )}
      </div>
    );
  }

  if (alreadyDeepScanned && stillTruncated) {
    return (
      <div
        data-testid="deep-scan-ceiling-state"
        className={cn('flex flex-wrap items-center gap-2 pt-1', className)}
      >
        <span
          data-testid="deep-scan-ceiling-badge"
          className="inline-flex items-center rounded-[3px] border border-warning/40 bg-warning/15 px-1.5 py-[1px] font-mono text-[10px] font-semibold text-warn"
        >
          Full scan ceiling reached
        </span>
        <span className="text-[10.5px] text-fg-3">
          Narrow the time window or add filters for complete coverage.
        </span>
        {deepScan?.openJobs && (
          <Button
            type="button"
            variant="link"
            size="inline"
            data-testid="deep-scan-open-jobs-btn"
            onClick={deepScan.openJobs}
            className="gap-1 font-mono text-[10.5px] text-fg-2 hover:text-foreground"
          >
            Search jobs
            <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
          </Button>
        )}
      </div>
    );
  }

  if ((status === 'failed' || status === 'cancelled') && deepScan) {
    return (
      <div
        data-testid="deep-scan-error-state"
        className={cn('flex flex-wrap items-center gap-2 pt-1', className)}
      >
        <span className="font-mono text-[10.5px] text-fg-2">
          {status === 'cancelled'
            ? 'Full scan cancelled.'
            : `Full scan failed: ${deepScan.error ?? 'Unknown error'}`}
        </span>
        {allowRun && deepScan.canRun && (
          <Button
            type="button"
            variant="outline"
            size="xs"
            data-testid="run-full-scan-btn"
            onClick={deepScan.start}
            className="h-5 gap-1 border-warning/45 bg-warning/10 px-2 font-mono text-[10.5px] font-medium text-foreground hover:bg-warning/20"
          >
            <RotateCcw className="h-3 w-3 text-warn" strokeWidth={1.5} />
            Retry full scan (async)
          </Button>
        )}
        {deepScan.openJobs && (
          <Button
            type="button"
            variant="link"
            size="inline"
            data-testid="deep-scan-open-jobs-btn"
            onClick={deepScan.openJobs}
            className="gap-1 font-mono text-[10.5px] text-fg-2 hover:text-foreground"
          >
            Search jobs
            <ExternalLink className="h-2.5 w-2.5" strokeWidth={1.5} />
          </Button>
        )}
      </div>
    );
  }

  if (!allowRun || !deepScan || !deepScan.canRun || alreadyDeepScanned) {
    return null;
  }

  return (
    <div className={cn('flex flex-wrap items-center gap-2 pt-1', className)}>
      <Button
        type="button"
        variant="outline"
        size="xs"
        data-testid="run-full-scan-btn"
        onClick={deepScan.start}
        className="h-5 gap-1.5 border-warning/45 bg-warning/10 px-2 font-mono text-[10.5px] font-medium text-foreground hover:bg-warning/20"
      >
        <Play className="h-3 w-3 text-warn" strokeWidth={1.5} />
        Run full scan (async)
      </Button>
      <span className="text-[10.5px] text-fg-3">
        Lifts interactive caps in a background <Term id="search-job">search job</Term>.
      </span>
    </div>
  );
}

export interface InteractiveViewTruncationBannerProps {
  view: DeepScanViewKind;
  warnings?: QueryWarning[] | null;
  /** View-local truncation signal when backend warnings are absent (e.g. progressive SSE lateral). */
  truncatedFallback?: { headline?: string; detail: string } | null;
  deepScan?: DeepScanController;
  /** True when the displayed result already came from an async `deep_scan` run. */
  deepScanned?: boolean;
  testId?: string;
}

export function InteractiveViewTruncationBanner({
  view,
  warnings,
  truncatedFallback,
  deepScan,
  deepScanned = false,
  testId,
}: InteractiveViewTruncationBannerProps) {
  const matchedWarnings = extractViewTruncationWarnings(view, warnings);
  const hasTruncation = matchedWarnings.length > 0 || Boolean(truncatedFallback);
  const status = deepScan?.status ?? 'idle';
  const showForJobState =
    isDeepScanActiveStatus(status) || status === 'failed' || status === 'cancelled';

  if (!hasTruncation && !showForJobState) {
    return null;
  }

  const alreadyDeepScanned = Boolean(deepScanned || deepScan?.completedForCurrentScope);
  const copy = VIEW_HEADLINE[view];
  const headline = alreadyDeepScanned && hasTruncation
    ? copy.ceiling
    : truncatedFallback?.headline ?? copy.truncated;

  return (
    <div
      role="alert"
      data-testid={testId ?? `${view}-truncation-banner`}
      className="border-b border-warning/35 bg-warning/[0.08] px-3 py-2 text-[11.5px] leading-snug shrink-0"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-[1px] h-3.5 w-3.5 shrink-0 text-warn" strokeWidth={1.5} />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] font-semibold text-foreground">
              {headline}
            </span>
            {hasTruncation && (
              <span className="inline-flex items-center rounded-[3px] border border-warning/40 bg-warning/15 px-1.5 py-[1px] font-mono text-[9.5px] font-semibold text-warn">
                partial
              </span>
            )}
          </div>
          {matchedWarnings.length > 0 ? (
            <ul className="space-y-1 pt-0.5" data-testid={`${view}-warning-list`}>
              {matchedWarnings.map((w, idx) => (
                <li
                  key={`${w.code}-${idx}`}
                  className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[11px] text-fg-2"
                >
                  <span className="rounded-[3px] border border-warning/35 bg-warning/10 px-1 py-[0.5px] font-mono text-[10px] font-semibold text-warn">
                    {w.code}
                  </span>
                  <span className="text-foreground/90">{w.message}</span>
                  {w.impact && (
                    <span className="font-mono text-[10.5px] text-fg-3">{w.impact}</span>
                  )}
                  {w.suggestion && (
                    <span className="text-[10.5px] text-fg-3">({w.suggestion})</span>
                  )}
                </li>
              ))}
            </ul>
          ) : truncatedFallback ? (
            <p className="text-[11px] text-fg-2">{truncatedFallback.detail}</p>
          ) : null}

          <DeepScanActionControl
            deepScan={deepScan}
            deepScanned={alreadyDeepScanned}
            stillTruncated={hasTruncation}
            allowRun={hasTruncation}
          />
        </div>
      </div>
    </div>
  );
}
