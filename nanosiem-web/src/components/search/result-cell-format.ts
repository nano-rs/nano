// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6140: shared cell formatting for the aggregation tables (StatsView,
 * PaginatedTable).
 *
 * - Scalar arrays (`values(x)`, `dc` lists) render comma-joined, never as a
 *   raw JSON `["a","b"]`.
 * - Epoch-ms time columns (`first_seen`, `latest`, `_time`, ...) are not
 *   numbers to bar-chart: they render as `YYYY-MM-DD HH:MM:SS UTC`.
 * - Internal helper columns (`_time_bucket_ms`) are hidden.
 */

import { parseTimestampAsUTC } from '@/lib/parse-timestamp-utc';

/** Column names whose values are points in time (epoch ms or RFC3339). */
const TIME_COLUMN_NAMES = new Set([
  'first_seen',
  'last_seen',
  'earliest',
  'latest',
  '_time',
  'time',
  'event_time_ms',
]);

/** Engine-internal columns that must never be shown as a table column. */
const HIDDEN_COLUMN_NAMES = new Set(['_time_bucket_ms']);

export function isTimeColumn(name: string): boolean {
  return TIME_COLUMN_NAMES.has(name.trim().toLowerCase());
}

export function isHiddenResultColumn(name: string): boolean {
  return HIDDEN_COLUMN_NAMES.has(name);
}

function pad(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

/** `YYYY-MM-DD HH:MM:SS UTC` for a Date, or null when invalid. */
export function formatUtcDateTime(d: Date): string | null {
  if (Number.isNaN(d.getTime())) return null;
  return (
    `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`
  );
}

/**
 * Turn a time-column value into a Date. Numbers (or numeric strings) are epoch
 * milliseconds; a value small enough to be epoch SECONDS (< 1e11, i.e. before
 * 1973 in ms) is scaled up. Other strings are parsed as RFC3339 / naive UTC.
 */
/** 2000-01-01T00:00:00Z: numeric epochs before this are not treated as times. */
const MIN_PLAUSIBLE_EPOCH_MS = 946_684_800_000;

export function parseTimeValue(value: unknown): Date | null {
  if (value === null || value === undefined || value === '') return null;
  let d: Date;
  const asNum =
    typeof value === 'number'
      ? value
      : typeof value === 'string' && /^-?\d+(\.\d+)?$/.test(value.trim())
        ? Number(value)
        : null;
  if (asNum !== null) {
    if (!Number.isFinite(asNum)) return null;
    d = new Date(Math.abs(asNum) < 1e11 ? asNum * 1000 : asNum);
    // A small number in a time-named column (`stats latest(dst_endpoint.port)
    // as latest` -> 443) is not a time: only treat numbers that land in
    // 2000-01-01 or later as epochs, so the raw value shows otherwise.
    if (d.getTime() < MIN_PLAUSIBLE_EPOCH_MS) return null;
  } else if (typeof value === 'string') {
    d = parseTimestampAsUTC(value.trim());
  } else if (value instanceof Date) {
    d = value;
  } else {
    return null;
  }
  return Number.isNaN(d.getTime()) ? null : d;
}

/** Formatted time cell, or null when the value is not a parsable time. */
export function formatTimeValue(value: unknown): string | null {
  const d = parseTimeValue(value);
  return d ? formatUtcDateTime(d) : null;
}

function isScalar(v: unknown): v is string | number | boolean | null {
  return v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
}

/**
 * Display string for a table cell. Scalar arrays are comma-joined; objects and
 * mixed arrays stay JSON; time columns render as UTC date-times.
 */
export function formatResultCell(value: unknown, columnName?: string): string {
  if (value === null || value === undefined) return '';
  if (columnName && isTimeColumn(columnName)) {
    const t = formatTimeValue(value);
    if (t) return t;
  }
  if (Array.isArray(value)) {
    if (value.every(isScalar)) {
      return value.filter((v) => v !== null && v !== '').map(String).join(', ');
    }
    return JSON.stringify(value);
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
