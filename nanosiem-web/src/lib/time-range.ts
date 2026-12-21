// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Time ranges: the canonical preset list and how a range resolves to concrete
 * {start, end} timestamps.
 *
 * Lifted out of hooks/use-api.ts (which pulls in the API client and React) so
 * the desktop app can share the resolution logic without dragging a `fetch`-based
 * client into a webview that isn't allowed to make network calls. Both apps must
 * agree on what "Last 24 hours" or "Previous week" means.
 */

import type { SavedSearchTimeRange, TimeRange } from '@/lib/api/types';
import { parseTimestampAsUTC } from '@/lib/parse-timestamp-utc';

/**
 * Preset labels are load-bearing: saved searches persist them as strings, and
 * toApiTimeRange switches on them. Add, don't rename.
 */
export const TIME_RANGE_PRESETS = [
  {
    label: 'Relative',
    presets: [
      { label: 'Last 5 minutes', short: '5m', value: 'Last 5 minutes' },
      { label: 'Last 15 minutes', short: '15m', value: 'Last 15 minutes' },
      { label: 'Last 30 minutes', short: '30m', value: 'Last 30 minutes' },
      { label: 'Last hour', short: '1h', value: 'Last hour' },
      { label: 'Last 4 hours', short: '4h', value: 'Last 4 hours' },
      { label: 'Last 12 hours', short: '12h', value: 'Last 12 hours' },
      { label: 'Last 24 hours', short: '24h', value: 'Last 24 hours' },
      { label: 'Last 7 days', short: '7d', value: 'Last 7 days' },
      { label: 'Last 30 days', short: '30d', value: 'Last 30 days' },
      { label: 'Last 90 days', short: '90d', value: 'Last 90 days' },
    ],
  },
  {
    label: 'Absolute',
    presets: [
      { label: 'Today', short: 'Today', value: 'Today' },
      { label: 'Yesterday', short: 'Yesterday', value: 'Yesterday' },
      { label: 'This week', short: 'This week', value: 'This week' },
      { label: 'Previous week', short: 'Prev week', value: 'Previous week' },
      { label: 'All time', short: 'All time', value: 'All time' },
    ],
  },
] as const;

export interface TimeRangeValue {
  type: 'preset' | 'custom';
  preset?: string;
  start?: Date;
  end?: Date;
  refreshedAt?: number; // Timestamp to force refresh when re-selecting same preset
}

// Utility to convert frontend types to API types
export function toApiTimeRange(range: string | TimeRangeValue): TimeRange {
  // Handle new TimeRangeValue format
  if (typeof range === 'object') {
    if (range.type === 'custom' && range.start && range.end) {
      return {
        start: range.start.toISOString(),
        end: range.end.toISOString(),
      };
    }
    // Fall through to preset handling
    range = range.preset || 'Last 24 hours';
  }

  const now = new Date();
  let start: Date;

  switch (range) {
    case 'Last 5 minutes':
      start = new Date(now.getTime() - 5 * 60 * 1000);
      break;
    case 'Last 15 minutes':
      start = new Date(now.getTime() - 15 * 60 * 1000);
      break;
    case 'Last 30 minutes':
      start = new Date(now.getTime() - 30 * 60 * 1000);
      break;
    case 'Last hour':
      start = new Date(now.getTime() - 60 * 60 * 1000);
      break;
    case 'Last 4 hours':
      start = new Date(now.getTime() - 4 * 60 * 60 * 1000);
      break;
    case 'Last 12 hours':
      start = new Date(now.getTime() - 12 * 60 * 60 * 1000);
      break;
    case 'Last 24 hours':
      start = new Date(now.getTime() - 24 * 60 * 60 * 1000);
      break;
    case 'Today': {
      const today = new Date(now);
      today.setHours(0, 0, 0, 0);
      start = today;
      break;
    }
    case 'Yesterday': {
      const yesterday = new Date(now);
      yesterday.setDate(yesterday.getDate() - 1);
      yesterday.setHours(0, 0, 0, 0);
      const yesterdayEnd = new Date(yesterday);
      yesterdayEnd.setHours(23, 59, 59, 999);
      return {
        start: yesterday.toISOString(),
        end: yesterdayEnd.toISOString(),
      };
    }
    case 'Last 7 days':
      start = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
      break;
    case 'Last 30 days':
      start = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
      break;
    case 'Last 90 days':
      start = new Date(now.getTime() - 90 * 24 * 60 * 60 * 1000);
      break;
    case 'This week': {
      const thisWeekStart = new Date(now);
      const dayOfWeek = thisWeekStart.getDay();
      const diff = dayOfWeek === 0 ? 6 : dayOfWeek - 1; // Monday as start of week
      thisWeekStart.setDate(thisWeekStart.getDate() - diff);
      thisWeekStart.setHours(0, 0, 0, 0);
      start = thisWeekStart;
      break;
    }
    case 'Previous week': {
      const prevWeekEnd = new Date(now);
      const dayOfWeek = prevWeekEnd.getDay();
      const diff = dayOfWeek === 0 ? 6 : dayOfWeek - 1;
      prevWeekEnd.setDate(prevWeekEnd.getDate() - diff - 1);
      prevWeekEnd.setHours(23, 59, 59, 999);
      const prevWeekStart = new Date(prevWeekEnd);
      prevWeekStart.setDate(prevWeekStart.getDate() - 6);
      prevWeekStart.setHours(0, 0, 0, 0);
      return {
        start: prevWeekStart.toISOString(),
        end: prevWeekEnd.toISOString(),
      };
    }
    case 'All time':
      // Use a very old date for "all time"
      start = new Date('2020-01-01T00:00:00.000Z');
      break;
    default:
      start = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  }

  return {
    start: start.toISOString(),
    end: now.toISOString(),
  };
}

// ── NAN-3884: relative label, resolved window, URL form ───────────────────

/** The compact label for a preset (`7d` for "Last 7 days"), or the preset itself. */
export function presetShortLabel(preset: string): string {
  for (const category of TIME_RANGE_PRESETS) {
    const hit = category.presets.find((p) => p.value === preset);
    if (hit) return hit.short;
  }
  return preset;
}

/** The viewer's IANA timezone (falls back to UTC where Intl cannot say). */
export function localTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  } catch {
    return 'UTC';
  }
}

function formatInZone(date: Date, timeZone: string, withYear: boolean): string {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    month: 'short',
    day: 'numeric',
    year: withYear ? 'numeric' : undefined,
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).formatToParts(date);
  const get = (type: Intl.DateTimeFormatPartTypes) => parts.find((p) => p.type === type)?.value ?? '';
  const day = `${get('month')} ${get('day')}${withYear ? `, ${get('year')}` : ''}`;
  return `${day} ${get('hour')}:${get('minute')}`;
}

function zoneAbbreviation(date: Date, timeZone: string): string {
  try {
    const parts = new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'short' }).formatToParts(date);
    return parts.find((p) => p.type === 'timeZoneName')?.value ?? timeZone;
  } catch {
    return timeZone;
  }
}

/**
 * A resolved window in the viewer's timezone: `Oct 8 10:02 → Oct 15 10:02 EDT`.
 * Years appear only when the window crosses one, or is not this year.
 */
export function formatTimeWindow(range: TimeRange, timeZone: string = localTimeZone(), now: Date = new Date()): string {
  const start = new Date(range.start);
  const end = new Date(range.end);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return '';
  const yearOf = (d: Date) => new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric' }).format(d);
  const withYear = yearOf(start) !== yearOf(end) || yearOf(end) !== yearOf(now);
  return `${formatInZone(start, timeZone, withYear)} → ${formatInZone(end, timeZone, withYear)} ${zoneAbbreviation(end, timeZone)}`;
}

/**
 * The picker value next to the window it resolved to: `7d · Oct 8 10:02 →
 * Oct 15 10:02 EDT` for a preset, the bare window for a fixed range.
 */
export function formatTimeWindowLabel(value: TimeRangeValue, range: TimeRange, timeZone?: string, now?: Date): string {
  const resolved = formatTimeWindow(range, timeZone, now);
  if (value.type === 'preset' && value.preset) {
    const label = presetShortLabel(value.preset);
    return resolved ? `${label} · ${resolved}` : label;
  }
  return resolved;
}

/**
 * Write a range into URL params. A preset stays relative (`time=Last 7 days`)
 * so a reload, back-nav or shared link re-resolves it against "now"; a fixed
 * range carries its exact bounds (`start`/`end`).
 */
export function writeTimeRangeParams(params: URLSearchParams, value: TimeRangeValue): void {
  if (value.type === 'preset' && value.preset) {
    params.set('time', value.preset);
    params.delete('start');
    params.delete('end');
    return;
  }
  const resolved = toApiTimeRange(value);
  params.delete('time');
  params.set('start', resolved.start);
  params.set('end', resolved.end);
}

/** Read a range from URL params; fixed bounds win over a preset. `null` when absent. */
export function readTimeRangeParams(params: URLSearchParams): TimeRangeValue | null {
  const start = params.get('start');
  const end = params.get('end');
  if (start && end) return { type: 'custom', start: new Date(start), end: new Date(end) };
  const preset = params.get('time');
  if (preset) return { type: 'preset', preset };
  return null;
}

/**
 * Hover text for a page's own "last N" window selector (Alerts, Prevalence,
 * Risk, Case search): the window `durationMs` back from now, in the viewer's
 * timezone. `null` (all time) has no window to show.
 */
export function trailingWindowTitle(durationMs: number | null, now: Date = new Date(), timeZone?: string): string | undefined {
  if (durationMs == null || !Number.isFinite(durationMs)) return undefined;
  return formatTimeWindow(
    { start: new Date(now.getTime() - durationMs).toISOString(), end: now.toISOString() },
    timeZone,
    now,
  );
}

/** Whether `preset` is one of the picker's preset labels. */
export function isTimeRangePreset(preset: string | undefined | null): preset is string {
  return !!preset && TIME_RANGE_PRESETS.some((c) => c.presets.some((p) => p.value === preset));
}

/**
 * The `time_range` a saved search stores (NAN-5311): the resolved window, plus
 * the preset when one is selected so the search reopens relative to now.
 */
export function savedSearchTimeRange(range: TimeRangeValue): SavedSearchTimeRange {
  const window = toApiTimeRange(range);
  return range.type === 'preset' && isTimeRangePreset(range.preset)
    ? { ...window, preset: range.preset }
    : window;
}

/**
 * The picker value a saved search reopens with (NAN-5311). A search saved on a
 * preset ("Last 24 hours") reopens on that preset, resolved against now; one
 * saved on a fixed window (or an older row that stored only `start`/`end`)
 * reopens on that window. `null` when the row carries nothing usable: the
 * caller keeps the current picker value.
 */
export function savedSearchTimeRangeValue(
  range: SavedSearchTimeRange | null | undefined,
  now: number = Date.now(),
): TimeRangeValue | null {
  if (isTimeRangePreset(range?.preset)) {
    return { type: 'preset', preset: range.preset, refreshedAt: now };
  }
  if (!range?.start || !range?.end) return null;
  const start = new Date(range.start);
  const end = new Date(range.end);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime()) || start >= end) return null;
  return { type: 'custom', start, end };
}

const ISO_OR_SQL_DATETIME_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/;
// 2001-09-09T01:46:40Z in seconds vs milliseconds — distinguishes Unix epoch
// seconds (10 digits) from epoch milliseconds (13 digits) and rejects small
// numeric counters/durations in computed `time` fields (e.g. `time: 5`).
const MIN_PLAUSIBLE_EPOCH_SECS = 1_000_000_000;
const MIN_PLAUSIBLE_EPOCH_MS = 1_000_000_000_000;

function parseRowTimestampCandidate(raw: unknown): Date | undefined {
  if (raw === null || raw === undefined || raw === '') return undefined;
  let parsed: Date;
  if (raw instanceof Date) {
    parsed = raw;
  } else if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < MIN_PLAUSIBLE_EPOCH_SECS) return undefined;
    parsed = new Date(raw < MIN_PLAUSIBLE_EPOCH_MS ? raw * 1000 : raw);
  } else if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!ISO_OR_SQL_DATETIME_RE.test(trimmed)) return undefined;
    parsed = parseTimestampAsUTC(trimmed);
  } else {
    return undefined;
  }
  const ms = parsed.getTime();
  // Reject unparseable values and Unix epoch 0 (ClickHouse default sentinel),
  // never fabricating "now" for timeless projection rows like `| fields user.name`.
  return Number.isFinite(ms) && ms > 0 ? parsed : undefined;
}

/**
 * Extract an explicit, parseable event timestamp from a raw search result row
 * (`timestamp` or OCSF `time`). Returns `undefined` when the row carries no
 * timestamp (e.g. `| fields user.name`) so click-to-filter never widens a
 * historical custom window to wall-clock "now".
 */
export function extractRowEventTimestamp(
  fields: Record<string, unknown> | null | undefined,
): Date | undefined {
  if (!fields) return undefined;
  return parseRowTimestampCandidate(fields.timestamp) ?? parseRowTimestampCandidate(fields.time);
}

/**
 * Resolve the time range to use when an analyst clicks a field value on a
 * search result to filter/exclude (RC3 P1-4).
 *
 * Relative presets ("Last 15 minutes") drift forward with wall-clock time; if
 * an analyst inspects an older event and clicks "Add to filter", re-resolving
 * the preset can slide the inspected event out of the window (0 results).
 *
 * - Pins relative presets to `activeRunRange` (the exact window the inspected
 *   rows came from) when available.
 * - If `eventTimestamp` is supplied and falls outside `[start, end]`, expands
 *   `start` (or `end` + 1s) so the clicked event is guaranteed to stay inside
 *   the filtered window.
 */
export function resolveClickToFilterTimeRange(
  currentRange: TimeRangeValue,
  activeRunRange: TimeRange | null | undefined,
  eventTimestamp?: Date | null,
  nowMs: number = Date.now(),
): TimeRangeValue {
  const validEventMs =
    eventTimestamp && !Number.isNaN(eventTimestamp.getTime())
      ? eventTimestamp.getTime()
      : null;

  let startMs: number;
  let endMs: number;
  let shouldPin = false;

  if (currentRange.type === 'custom' && currentRange.start && currentRange.end) {
    startMs = currentRange.start.getTime();
    endMs = currentRange.end.getTime();
  } else if (activeRunRange) {
    startMs = new Date(activeRunRange.start).getTime();
    endMs = new Date(activeRunRange.end).getTime();
    shouldPin = Number.isFinite(startMs) && Number.isFinite(endMs) && endMs > startMs;
  } else {
    const resolved = toApiTimeRange(currentRange);
    startMs = new Date(resolved.start).getTime();
    endMs = new Date(resolved.end).getTime();
  }

  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs <= startMs) {
    return currentRange;
  }

  let expanded = false;
  if (validEventMs !== null) {
    if (validEventMs < startMs) {
      startMs = validEventMs;
      expanded = true;
    }
    if (validEventMs >= endMs) {
      endMs = validEventMs + 1000;
      expanded = true;
    }
  }

  if (!shouldPin && !expanded) {
    return currentRange;
  }

  return {
    type: 'custom',
    start: new Date(startMs),
    end: new Date(endMs),
    refreshedAt: nowMs,
  };
}

const MIN_ZOOM_DURATION_MS = 1000;
const MAX_ZOOM_LOOKBACK_MS = 365 * 24 * 60 * 60 * 1000;

/**
 * Compute the zoomed-in (0.5x) or zoomed-out (2x) custom range from the active
 * resolved bounds instead of falling back to a hardcoded 24h window (RC3 P1-4).
 */
export function computeZoomedTimeRange(
  direction: 'in' | 'out',
  activeRange: TimeRange,
  nowMs: number = Date.now(),
): TimeRangeValue | null {
  const currentStart = new Date(activeRange.start).getTime();
  const currentEnd = new Date(activeRange.end).getTime();
  if (!Number.isFinite(currentStart) || !Number.isFinite(currentEnd) || currentEnd <= currentStart) {
    return null;
  }
  const duration = currentEnd - currentStart;
  const center = currentStart + duration / 2;

  if (direction === 'in') {
    const newDuration = Math.max(duration / 2, MIN_ZOOM_DURATION_MS);
    return {
      type: 'custom',
      start: new Date(center - newDuration / 2),
      end: new Date(center + newDuration / 2),
    };
  }

  const newDuration = duration * 2;
  const minStart = nowMs - MAX_ZOOM_LOOKBACK_MS;
  return {
    type: 'custom',
    start: new Date(Math.max(center - newDuration / 2, minStart)),
    end: new Date(Math.min(center + newDuration / 2, nowMs)),
  };
}
