// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  computeZoomedTimeRange,
  extractRowEventTimestamp,
  formatTimeWindow,
  formatTimeWindowLabel,
  presetShortLabel,
  readTimeRangeParams,
  resolveClickToFilterTimeRange,
  toApiTimeRange,
  trailingWindowTitle,
  writeTimeRangeParams,
  TIME_RANGE_PRESETS,
  type TimeRangeValue,
} from './time-range';
import { urlTimeRange } from '@/pages/search-run-scope';

// NAN-3884: a relative pick keeps its relative label everywhere; the window it
// resolved to is secondary text in the viewer's timezone.

const NY = 'America/New_York';
const NOW = new Date('2026-10-15T14:02:00Z'); // 10:02 EDT

afterEach(() => vi.useRealTimers());

describe('presetShortLabel', () => {
  it('gives every windowed preset its compact label', () => {
    expect(presetShortLabel('Last 15 minutes')).toBe('15m');
    expect(presetShortLabel('Last hour')).toBe('1h');
    expect(presetShortLabel('Last 4 hours')).toBe('4h');
    expect(presetShortLabel('Last 24 hours')).toBe('24h');
    expect(presetShortLabel('Last 7 days')).toBe('7d');
    expect(presetShortLabel('Last 30 days')).toBe('30d');
    for (const category of TIME_RANGE_PRESETS) {
      for (const p of category.presets) expect(presetShortLabel(p.value)).toBe(p.short);
    }
  });

  it('passes an unknown preset through unchanged', () => {
    expect(presetShortLabel('Last 2 hours')).toBe('Last 2 hours');
  });
});

describe('formatTimeWindow', () => {
  it('renders start → end in the given timezone with its abbreviation', () => {
    expect(formatTimeWindow(
      { start: '2026-10-08T14:02:00Z', end: '2026-10-15T14:02:00Z' }, NY, NOW,
    )).toBe('Oct 8 10:02 → Oct 15 10:02 EDT');
  });

  it('uses 24h clock and shows years when the window crosses one', () => {
    expect(formatTimeWindow(
      { start: '2025-12-31T23:30:00Z', end: '2026-01-01T01:00:00Z' }, 'UTC', NOW,
    )).toBe('Dec 31, 2025 23:30 → Jan 1, 2026 01:00 UTC');
  });

  it('returns empty for unparseable bounds', () => {
    expect(formatTimeWindow({ start: 'nope', end: 'nope' }, NY, NOW)).toBe('');
  });
});

describe('formatTimeWindowLabel', () => {
  it('prefixes a preset with its relative label', () => {
    vi.useFakeTimers({ now: NOW });
    const value: TimeRangeValue = { type: 'preset', preset: 'Last 7 days' };
    expect(formatTimeWindowLabel(value, toApiTimeRange(value), NY, NOW))
      .toBe('7d · Oct 8 10:02 → Oct 15 10:02 EDT');
  });

  it('shows only the window for a fixed range', () => {
    const value: TimeRangeValue = { type: 'custom', start: new Date('2026-10-01T04:00:00Z'), end: new Date('2026-10-01T10:00:00Z') };
    expect(formatTimeWindowLabel(value, toApiTimeRange(value), NY, NOW)).toBe('Oct 1 00:00 → Oct 1 06:00 EDT');
  });
});

describe('trailingWindowTitle', () => {
  it('resolves a trailing duration back from now', () => {
    expect(trailingWindowTitle(24 * 3_600_000, NOW, NY)).toBe('Oct 14 10:02 → Oct 15 10:02 EDT');
  });
  it('has no window for all time', () => {
    expect(trailingWindowTitle(null, NOW, NY)).toBeUndefined();
  });
});

describe('URL round-trip', () => {
  it('keeps a relative pick relative', () => {
    const params = new URLSearchParams('q=foo&start=2026-01-01T00:00:00.000Z&end=2026-01-02T00:00:00.000Z');
    writeTimeRangeParams(params, { type: 'preset', preset: 'Last 7 days', refreshedAt: 123 });
    expect(params.get('time')).toBe('Last 7 days');
    expect(params.has('start')).toBe(false);
    expect(params.has('end')).toBe(false);
    expect(params.get('q')).toBe('foo');
    // Through a string, as a reload or a copied link would.
    const back = readTimeRangeParams(new URLSearchParams(params.toString()));
    expect(back).toEqual({ type: 'preset', preset: 'Last 7 days' });
  });

  it('re-resolves a relative pick on each read', () => {
    const params = new URLSearchParams();
    writeTimeRangeParams(params, { type: 'preset', preset: 'Last hour' });
    vi.useFakeTimers({ now: NOW });
    const first = toApiTimeRange(readTimeRangeParams(params)!);
    vi.setSystemTime(new Date(NOW.getTime() + 600_000));
    const second = toApiTimeRange(readTimeRangeParams(params)!);
    expect(Date.parse(second.end) - Date.parse(first.end)).toBe(600_000);
  });

  it('keeps a fixed range absolute', () => {
    const start = new Date('2026-10-01T04:00:00.000Z');
    const end = new Date('2026-10-01T10:00:00.000Z');
    const params = new URLSearchParams('time=Last+hour');
    writeTimeRangeParams(params, { type: 'custom', start, end });
    expect(params.has('time')).toBe(false);
    expect(params.get('start')).toBe(start.toISOString());
    expect(params.get('end')).toBe(end.toISOString());
    expect(readTimeRangeParams(new URLSearchParams(params.toString()))).toEqual({ type: 'custom', start, end });
  });

  it('reads nothing when the URL names no range', () => {
    expect(readTimeRangeParams(new URLSearchParams('q=foo'))).toBeNull();
  });

  it('a search run writes the relative pick, or the fixed bounds it resolved', () => {
    const range = { start: '2026-10-08T14:02:00.000Z', end: '2026-10-15T14:02:00.000Z' };
    expect(urlTimeRange({ type: 'preset', preset: 'Last 7 days', refreshedAt: 9 }, range))
      .toEqual({ type: 'preset', preset: 'Last 7 days' });
    expect(urlTimeRange({ type: 'custom', start: new Date(range.start), end: new Date(range.end) }, range))
      .toEqual({ type: 'custom', start: new Date(range.start), end: new Date(range.end) });
  });
});

describe('RC3 P1-4: click-to-filter window pinning and timeline zoom', () => {
  it('pins a relative preset to the active runScope bounds so inspected events cannot slide out', () => {
    const activeRun = {
      start: '2026-10-15T10:00:00.000Z',
      end: '2026-10-15T10:15:00.000Z',
    };
    const clickedEventTs = new Date('2026-10-15T10:01:00.000Z');
    const pinned = resolveClickToFilterTimeRange(
      { type: 'preset', preset: 'Last 15 minutes' },
      activeRun,
      clickedEventTs,
      123456,
    );
    expect(pinned.type).toBe('custom');
    expect(pinned.start?.toISOString()).toBe('2026-10-15T10:00:00.000Z');
    expect(pinned.end?.toISOString()).toBe('2026-10-15T10:15:00.000Z');
  });

  it('expands start or end when the clicked event timestamp falls outside the active window', () => {
    const activeRun = {
      start: '2026-10-15T10:05:00.000Z',
      end: '2026-10-15T10:15:00.000Z',
    };
    const earlier = resolveClickToFilterTimeRange(
      { type: 'custom', start: new Date(activeRun.start), end: new Date(activeRun.end) },
      activeRun,
      new Date('2026-10-15T10:02:00.000Z'),
      123456,
    );
    expect(earlier.start?.toISOString()).toBe('2026-10-15T10:02:00.000Z');
    expect(earlier.end?.toISOString()).toBe('2026-10-15T10:15:00.000Z');

    const atEnd = resolveClickToFilterTimeRange(
      { type: 'custom', start: new Date(activeRun.start), end: new Date(activeRun.end) },
      activeRun,
      new Date('2026-10-15T10:15:00.000Z'),
      123456,
    );
    expect(atEnd.end?.toISOString()).toBe('2026-10-15T10:15:01.000Z');
  });

  it('computes zoom-in and zoom-out from the active range instead of a hardcoded 24h window', () => {
    const nowMs = Date.parse('2026-10-15T12:00:00.000Z');
    // Active 15-minute preset window -> zoom in halves to 7.5m (not 12h!).
    const active15m = {
      start: '2026-10-15T11:45:00.000Z',
      end: '2026-10-15T12:00:00.000Z',
    };
    const zoomedIn = computeZoomedTimeRange('in', active15m, nowMs);
    expect(zoomedIn?.type).toBe('custom');
    expect(zoomedIn!.end!.getTime() - zoomedIn!.start!.getTime()).toBe(7.5 * 60 * 1000);

    // Active 7-day window -> zoom out doubles toward 14d (clamped at now).
    const active7d = {
      start: '2026-10-08T12:00:00.000Z',
      end: '2026-10-15T12:00:00.000Z',
    };
    const zoomedOut = computeZoomedTimeRange('out', active7d, nowMs);
    expect(zoomedOut?.type).toBe('custom');
    expect(zoomedOut!.start!.toISOString()).toBe('2026-10-05T00:00:00.000Z');
    expect(zoomedOut!.end!.toISOString()).toBe('2026-10-15T12:00:00.000Z');
  });

  it('extractRowEventTimestamp returns undefined for timeless `| fields` rows and never widens historical windows to now', () => {
    // Projection row like `| fields user.name` carries no timestamp/time column.
    expect(extractRowEventTimestamp({ 'user.name': 'alice' })).toBeUndefined();
    expect(extractRowEventTimestamp({ timestamp: '' })).toBeUndefined();
    expect(extractRowEventTimestamp({ timestamp: 'not-a-date' })).toBeUndefined();
    expect(extractRowEventTimestamp({ time: 0 })).toBeUndefined();
    expect(extractRowEventTimestamp({ time: 5 })).toBeUndefined();
    expect(extractRowEventTimestamp({ time: '5' })).toBeUndefined();
    expect(extractRowEventTimestamp({ timestamp: '1970-01-01T00:00:00.000Z' })).toBeUndefined();

    // Valid ISO / naive UTC / epoch seconds / epoch ms timestamps parse accurately.
    expect(extractRowEventTimestamp({ timestamp: '2026-11-01 09:30:00.000' })?.toISOString())
      .toBe('2026-11-01T09:30:00.000Z');
    expect(extractRowEventTimestamp({ timestamp: 1_790_000_000 })?.toISOString())
      .toBe('2026-09-21T14:13:20.000Z');
    expect(extractRowEventTimestamp({ time: Date.parse('2026-11-01T09:45:00.000Z') })?.toISOString())
      .toBe('2026-11-01T09:45:00.000Z');

    // Clicking a value on a timeless row in a Nov 1 custom window keeps that exact 1h window.
    const historical: TimeRangeValue = {
      type: 'custom',
      start: new Date('2026-11-01T09:00:00.000Z'),
      end: new Date('2026-11-01T10:00:00.000Z'),
    };
    const resolved = resolveClickToFilterTimeRange(
      historical,
      { start: historical.start!.toISOString(), end: historical.end!.toISOString() },
      extractRowEventTimestamp({ 'user.name': 'alice' }),
      Date.parse('2026-12-20T15:18:00.000Z'),
    );
    expect(resolved).toBe(historical);
    expect(resolved.start?.toISOString()).toBe('2026-11-01T09:00:00.000Z');
    expect(resolved.end?.toISOString()).toBe('2026-11-01T10:00:00.000Z');
  });
});
