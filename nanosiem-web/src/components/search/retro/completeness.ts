// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Pure completeness & warning normalization helpers for the IOC retro-hunt view.
 *
 * Surfaces `partial`, `rows_truncated`, `indicators_truncated`, and backend
 * `warnings` (structured `QueryWarning` objects or plain strings) so a feed
 * outage or row cap never presents as a clean zero-hit result.
 */

import type { RetroResponse, RetroWarning } from '@/lib/api/types';

export interface NormalizedRetroWarning {
  code?: string;
  severity: 'info' | 'warning' | 'error';
  message: string;
  impact?: string;
  suggestion?: string;
}

export interface RetroCompleteness {
  showBanner: boolean;
  isPartial: boolean;
  sourceUnavailable: boolean;
  sourceEmpty: boolean;
  indicatorsTruncated: boolean;
  rowsTruncated: boolean;
  warnings: NormalizedRetroWarning[];
  headline: string;
  reasons: string[];
}

const SOURCE_UNAVAILABLE_CODE = 'RETRO_INDICATOR_SOURCE_UNAVAILABLE';
const SOURCE_EMPTY_CODE = 'RETRO_INDICATOR_SOURCE_EMPTY';
const INDICATORS_TRUNCATED_CODE = 'RETRO_INDICATORS_TRUNCATED';
const SCAN_TRUNCATED_CODE = 'RETRO_SCAN_TRUNCATED';

const REASON_SOURCE_UNAVAILABLE =
  'Indicator feed/source unavailable — indicator set may be missing or incomplete; zero hits must not be treated as clean.';
const REASON_SOURCE_EMPTY =
  'No indicators were resolved for the requested feed or lookup — zero hits must not be treated as clean.';
const REASON_INDICATORS_TRUNCATED =
  'Indicator cap reached — only a subset of indicators was hunted.';
const REASON_ROWS_TRUNCATED =
  '100k row scan budget reached — hit counts are lower bounds and unmatched indicators cannot be confirmed clean.';
const REASON_PARTIAL_FALLBACK =
  'Partial scan — coverage is incomplete; zero hits must not be treated as clean.';

/** Normalize either a structured `QueryWarning` or a plain string warning. */
export function normalizeRetroWarning(warning: RetroWarning): NormalizedRetroWarning {
  if (typeof warning === 'string') {
    const trimmed = warning.trim();
    const match = trimmed.match(/^([A-Z][A-Z0-9_]{2,})\s*:\s*(.*)$/);
    if (match) {
      return {
        code: match[1],
        severity: 'warning',
        message: match[2].trim() || trimmed,
      };
    }
    return { severity: 'warning', message: trimmed };
  }
  return {
    code: warning.code?.trim() || undefined,
    severity: warning.severity ?? 'warning',
    message: warning.message?.trim() ?? '',
    impact: warning.impact?.trim() || undefined,
    suggestion: warning.suggestion?.trim() || undefined,
  };
}

/** Derive completeness flags, human-readable reasons, and normalized warnings from a `RetroResponse`. */
export function getRetroCompleteness(data: RetroResponse | null | undefined): RetroCompleteness {
  if (!data) {
    return {
      showBanner: false,
      isPartial: false,
      sourceUnavailable: false,
      sourceEmpty: false,
      indicatorsTruncated: false,
      rowsTruncated: false,
      warnings: [],
      headline: '',
      reasons: [],
    };
  }

  const warnings = (data.warnings ?? [])
    .map(normalizeRetroWarning)
    .filter((w) => w.message.length > 0 || Boolean(w.code));

  const sourceUnavailable = warnings.some(
    (w) =>
      w.code === SOURCE_UNAVAILABLE_CODE ||
      w.message.toUpperCase().includes(SOURCE_UNAVAILABLE_CODE),
  );
  const sourceEmpty = warnings.some(
    (w) =>
      w.code === SOURCE_EMPTY_CODE ||
      w.message.toUpperCase().includes(SOURCE_EMPTY_CODE),
  );
  const indicatorsTruncated =
    Boolean(data.indicators_truncated) ||
    warnings.some((w) => w.code === INDICATORS_TRUNCATED_CODE);
  const rowsTruncated =
    Boolean(data.rows_truncated) ||
    warnings.some((w) => w.code === SCAN_TRUNCATED_CODE);
  const isPartial = Boolean(
    data.partial || rowsTruncated || indicatorsTruncated || sourceUnavailable || sourceEmpty,
  );
  const showBanner = Boolean(
    data.partial || data.rows_truncated || data.indicators_truncated || warnings.length > 0,
  );

  const reasons: string[] = [];
  if (sourceUnavailable) reasons.push(REASON_SOURCE_UNAVAILABLE);
  if (sourceEmpty) reasons.push(REASON_SOURCE_EMPTY);
  if (indicatorsTruncated) reasons.push(REASON_INDICATORS_TRUNCATED);
  if (rowsTruncated) reasons.push(REASON_ROWS_TRUNCATED);
  if (reasons.length === 0 && isPartial) reasons.push(REASON_PARTIAL_FALLBACK);

  let headline = 'Incomplete scan warning';
  if (sourceUnavailable) {
    headline = 'Incomplete scan — indicator source unavailable';
  } else if (sourceEmpty) {
    headline = 'Incomplete scan — no indicators resolved';
  } else if (rowsTruncated && indicatorsTruncated) {
    headline = 'Partial scan — indicator cap and 100k row scan budget reached';
  } else if (rowsTruncated) {
    headline = 'Partial scan — 100k row scan budget reached';
  } else if (indicatorsTruncated) {
    headline = 'Partial scan — indicator cap reached';
  } else if (isPartial) {
    headline = 'Partial scan — incomplete results';
  }

  return {
    showBanner,
    isPartial,
    sourceUnavailable,
    sourceEmpty,
    indicatorsTruncated,
    rowsTruncated,
    warnings,
    headline,
    reasons,
  };
}
