// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Truncation & degraded-source warning strip for the IOC retro-hunt view.
 *
 * Renders whenever `partial`, `rows_truncated`, `indicators_truncated`, or
 * `warnings` are present on a `RetroResponse` so an indicator feed outage or
 * row scan cap never reads as a clean zero-hit result.
 */

import { AlertTriangle } from 'lucide-react';
import type { RetroResponse } from '@/lib/api/types';
import { getRetroCompleteness } from './completeness';
import { DeepScanActionControl } from '../InteractiveTruncationBanner';
import { isDeepScanActiveStatus, type DeepScanController } from '../deep-scan';

export interface RetroTruncationBannerProps {
  data: RetroResponse | null | undefined;
  deepScan?: DeepScanController;
  deepScanned?: boolean;
}

export function RetroTruncationBanner({
  data,
  deepScan,
  deepScanned = false,
}: RetroTruncationBannerProps) {
  const c = getRetroCompleteness(data);
  const jobStatus = deepScan?.status ?? 'idle';
  const showForJobState =
    isDeepScanActiveStatus(jobStatus) || jobStatus === 'failed' || jobStatus === 'cancelled';

  if (!c.showBanner && !showForJobState) return null;

  // Only scan-cap / indicator-cap truncation can be improved by a deep_scan job.
  // Feed/lookup source outages (`sourceUnavailable` / `sourceEmpty`) should not
  // offer a misleading "Run full scan" button unless scan caps also triggered.
  const canDeepScanFix = Boolean(
    c.rowsTruncated ||
      c.indicatorsTruncated ||
      c.warnings.some(
        (w) => w.code === 'RETRO_SCAN_TRUNCATED' || w.code === 'RETRO_INDICATORS_TRUNCATED',
      ),
  );
  const alreadyDeepScanned = Boolean(
    deepScanned || data?.deep_scan === true || deepScan?.completedForCurrentScope,
  );
  const headline =
    c.showBanner
      ? alreadyDeepScanned && canDeepScanFix
        ? 'Retro full scan reached safety ceiling'
        : c.headline
      : 'Retro hunt full scan';

  return (
    <div
      role="alert"
      data-testid="retro-truncation-banner"
      className="border-b border-warning/35 bg-warning/[0.08] px-3 py-2 text-[11.5px] leading-snug"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-[1px] h-3.5 w-3.5 shrink-0 text-warn" strokeWidth={1.5} />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] font-semibold text-foreground">
              {headline}
            </span>
            {c.isPartial && (
              <span className="inline-flex items-center rounded-[3px] border border-warning/40 bg-warning/15 px-1.5 py-[1px] font-mono text-[9.5px] font-semibold uppercase tracking-[0.1em] text-warn">
                partial
              </span>
            )}
          </div>
          {c.reasons.length > 0 && (
            <p className="text-[11px] text-fg-2">
              {c.reasons.join(' ')}
            </p>
          )}
          {c.warnings.length > 0 && (
            <ul className="space-y-1 pt-0.5" data-testid="retro-warning-list">
              {c.warnings.map((w, idx) => (
                <li
                  key={`${w.code ?? 'warn'}-${idx}`}
                  className="flex flex-wrap items-baseline gap-1.5 text-[11px] text-fg-2"
                >
                  {w.code && (
                    <span className="rounded-[3px] border border-warning/35 bg-warning/10 px-1 py-[0.5px] font-mono text-[10px] font-semibold text-warn">
                      {w.code}
                    </span>
                  )}
                  <span className="text-foreground/90">{w.message}</span>
                  {w.impact && (
                    <span className="font-mono text-[10.5px] text-fg-3">· {w.impact}</span>
                  )}
                  {w.suggestion && (
                    <span className="text-[10.5px] text-fg-3">({w.suggestion})</span>
                  )}
                </li>
              ))}
            </ul>
          )}
          <DeepScanActionControl
            deepScan={deepScan}
            deepScanned={alreadyDeepScanned}
            stillTruncated={canDeepScanFix}
            allowRun={canDeepScanFix}
          />
        </div>
      </div>
    </div>
  );
}
