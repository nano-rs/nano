// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure helpers & shared types for opt-in async full scans (`deep_scan: true`)
 * on interactive investigation views (`| asset`, `| baseline`, `| lateral`,
 * `| retro`, `| cloud`). (NAN-6510)
 */

import type {
  DisplayType,
  QueryWarning,
  SearchDataset,
  SearchJobProgress,
  TimeRange,
} from '@/lib/api/types';

export type DeepScanViewKind = 'asset' | 'baseline' | 'lateral' | 'retro' | 'cloud';

export type DeepScanStatus =
  | 'idle'
  | 'submitting'
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled';

export interface DeepScanController {
  status: DeepScanStatus;
  jobId: string | null;
  progress: SearchJobProgress | null;
  queuePosition: number | null;
  error: string | null;
  /** True when a deep_scan run completed for the active query + time window. */
  completedForCurrentScope: boolean;
  /** True when enough context (query + time range) exists to start a deep scan. */
  canRun: boolean;
  start: () => void;
  cancel: () => void;
  openJobs?: () => void;
}

export const INTERACTIVE_DEEP_SCAN_DISPLAY_TYPES: ReadonlySet<DisplayType> = new Set<DisplayType>([
  'asset',
  'baseline',
  'lateral',
  'retro',
  'cloud',
]);

export const INTERACTIVE_TRUNCATION_WARNING_CODES_BY_VIEW: Record<
  DeepScanViewKind,
  ReadonlySet<string>
> = {
  asset: new Set(['ASSET_VIEW_SCAN_TRUNCATED', 'ASSET_WINDOW_CLAMPED', 'WINDOW_CLAMPED']),
  baseline: new Set(['BASELINE_SCAN_TRUNCATED', 'BASELINE_WINDOW_CLAMPED', 'WINDOW_CLAMPED']),
  lateral: new Set(['LATERAL_SCAN_TRUNCATED', 'WINDOW_CLAMPED']),
  retro: new Set(['RETRO_SCAN_TRUNCATED', 'RETRO_INDICATORS_TRUNCATED', 'WINDOW_CLAMPED']),
  cloud: new Set(['CLOUD_VIEW_SCAN_TRUNCATED', 'CLOUD_WINDOW_CLAMPED', 'WINDOW_CLAMPED']),
};

export const ALL_INTERACTIVE_TRUNCATION_WARNING_CODES: ReadonlySet<string> = new Set<string>([
  'ASSET_VIEW_SCAN_TRUNCATED',
  'ASSET_WINDOW_CLAMPED',
  'BASELINE_SCAN_TRUNCATED',
  'BASELINE_WINDOW_CLAMPED',
  'LATERAL_SCAN_TRUNCATED',
  'RETRO_SCAN_TRUNCATED',
  'RETRO_INDICATORS_TRUNCATED',
  'CLOUD_VIEW_SCAN_TRUNCATED',
  'CLOUD_WINDOW_CLAMPED',
  'WINDOW_CLAMPED',
]);

export function isInteractiveDeepScanDisplayType(
  displayType: DisplayType | string | undefined,
): displayType is DeepScanViewKind {
  return typeof displayType === 'string' && INTERACTIVE_DEEP_SCAN_DISPLAY_TYPES.has(displayType as DisplayType);
}

/**
 * Filter response warnings to the truncation/window-clamp warnings belonging
 * to a specific interactive view.
 */
export function extractViewTruncationWarnings(
  view: DeepScanViewKind,
  warnings?: QueryWarning[] | null,
): QueryWarning[] {
  if (!warnings || warnings.length === 0) return [];
  const allowed = INTERACTIVE_TRUNCATION_WARNING_CODES_BY_VIEW[view];
  return warnings.filter((w) => w && typeof w.code === 'string' && allowed.has(w.code));
}

/**
 * Stable scope key for the active search. Changing the query, time window,
 * dataset, or monotonic run revision produces a distinct key so in-flight
 * deep-scan jobs detach cleanly and stale completions (or sticky
 * `completedForCurrentScope` flags after a same-scope interactive re-run)
 * never overwrite or suppress the new view.
 */
export function buildDeepScanScopeKey(
  query: string | undefined,
  timeRange: TimeRange | undefined,
  dataset?: SearchDataset,
  runRevision: number = 0,
): string {
  return JSON.stringify([
    (query ?? '').trim(),
    timeRange?.start ?? '',
    timeRange?.end ?? '',
    dataset ?? 'logs',
    runRevision,
  ]);
}

/**
 * Format compact monospace inline progress text for an active deep-scan job.
 */
export function formatDeepScanProgress(
  status: DeepScanStatus,
  progress: SearchJobProgress | null,
  queuePosition: number | null,
): string {
  if (status === 'submitting') return 'Submitting full scan…';
  if (status === 'queued') {
    return queuePosition && queuePosition > 0
      ? `Queued (#${queuePosition})…`
      : 'Queued for full scan…';
  }
  if (status === 'running') {
    const parts: string[] = ['Running full scan'];
    if (progress) {
      if (typeof progress.percent === 'number' && progress.percent > 0) {
        parts.push(`${Math.min(100, Math.round(progress.percent))}%`);
      } else if (typeof progress.rows_scanned === 'number' && progress.rows_scanned > 0) {
        parts.push(`${progress.rows_scanned.toLocaleString()} rows`);
      }
      if (typeof progress.elapsed_ms === 'number' && progress.elapsed_ms >= 500) {
        parts.push(`${(progress.elapsed_ms / 1000).toFixed(1)}s`);
      }
    }
    return `${parts.join(' · ')}…`;
  }
  return '';
}

export function isDeepScanActiveStatus(status: DeepScanStatus | undefined): boolean {
  return status === 'submitting' || status === 'queued' || status === 'running';
}
