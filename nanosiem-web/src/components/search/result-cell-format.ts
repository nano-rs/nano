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
  'timestamp',
  'event_time_ms',
  'created_at',
  'updated_at',
]);

/** Duration/latency metrics that end in `_time` and must stay numeric. */
const DURATION_TIME_RE =
  /(?:^|[._])(response|elapsed|execution|query|cpu|wait|dwell|processing|round_trip|rtt|connect|dns|tls|idle|run|hold|session|total|avg|min|max|median|p\d+)_time$/;

/** Raw log/message/query fields whose string payloads must never be JSON-unboxed. */
const RAW_TEXT_COLUMNS = new Set([
  '_raw',
  'raw_data',
  'raw',
  'message',
  'msg',
  'log',
  'body',
  'payload',
  'query',
]);

/** Engine-internal columns that must never be shown as a table column. */
const HIDDEN_COLUMN_NAMES = new Set(['_time_bucket_ms']);

export function isTimeColumn(name: string): boolean {
  const n = name.trim().toLowerCase();
  if (TIME_COLUMN_NAMES.has(n)) return true;
  if (n.endsWith('_first_seen') || n.endsWith('_last_seen')) return true;
  if (n.endsWith('_at')) return true;
  if (n.endsWith('_time') && !DURATION_TIME_RE.test(n)) return true;
  return false;
}

function isRawTextColumn(name?: string): boolean {
  if (!name) return false;
  return RAW_TEXT_COLUMNS.has(name.trim().toLowerCase());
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
/** 2000-01-01T00:00:00Z .. 2100-01-01T00:00:00Z: numeric epochs outside this range are not treated as times. */
const MIN_PLAUSIBLE_EPOCH_MS = 946_684_800_000;
const MAX_PLAUSIBLE_EPOCH_MS = 4_102_444_800_000;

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
    // as latest` -> 443) or huge numeric ID is not a time: only treat numbers
    // that land in [2000-01-01, 2100-01-01] as epochs.
    if (d.getTime() < MIN_PLAUSIBLE_EPOCH_MS || d.getTime() > MAX_PLAUSIBLE_EPOCH_MS) return null;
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

function isScalar(v: unknown): v is string | number | boolean | null | undefined {
  return v === null || v === undefined || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean';
}

function formatScalarArray(arr: unknown[]): string | null {
  if (!arr.every(isScalar)) return null;
  return arr
    .filter((v) => v !== null && v !== undefined && v !== '')
    .map(String)
    .join(', ');
}

/**
 * Display string for a table cell. Scalar arrays (including JSON-encoded scalar
 * array strings emitted by NanoStore Gear-1/Gear-2) are comma-joined; objects
 * and mixed arrays stay JSON; time columns render as UTC date-times.
 */
export function formatResultCell(value: unknown, columnName?: string): string {
  if (value === null || value === undefined) return '';
  if (columnName && isTimeColumn(columnName)) {
    const t = formatTimeValue(value);
    if (t) return t;
  }
  if (Array.isArray(value)) {
    const joined = formatScalarArray(value);
    return joined !== null ? joined : JSON.stringify(value);
  }
  if (typeof value === 'string' && !isRawTextColumn(columnName)) {
    const trimmed = value.trim();
    if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
      try {
        const parsed: unknown = JSON.parse(trimmed);
        if (Array.isArray(parsed)) {
          const joined = formatScalarArray(parsed);
          if (joined !== null) return joined;
        }
      } catch {
        // Invalid JSON (e.g. "[foo]") — preserve the raw string.
      }
    }
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}
