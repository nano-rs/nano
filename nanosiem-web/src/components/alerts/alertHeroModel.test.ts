// SPDX-License-Identifier: AGPL-3.0-or-later

// Alert hero: event windows cover numeric OCSF epochs and aggregate
// first/last-seen spans, every time carries its date + UTC, and top entities
// pivot to an OCSF Search query.

import { describe, expect, it } from 'vitest';
import { entitySearchQuery, epochToDate, eventWindow, fmtUtc, lateEventNote, topEntities } from './alertHeroModel';

describe('epochToDate', () => {
  const iso = '2026-12-01T10:00:00.000Z';
  const ms = Date.parse(iso);
  it('reads seconds, milliseconds, microseconds and nanoseconds', () => {
    expect(epochToDate(ms / 1000)?.toISOString()).toBe(iso);
    expect(epochToDate(ms)?.toISOString()).toBe(iso);
    expect(epochToDate(ms * 1000)?.toISOString()).toBe(iso);
    expect(epochToDate(ms * 1e6)?.toISOString()).toBe(iso);
  });
  it('rejects zero and non-finite values', () => {
    expect(epochToDate(0)).toBeUndefined();
    expect(epochToDate(Number.NaN)).toBeUndefined();
  });
});

describe('eventWindow', () => {
  it('spans numeric OCSF `time` values', () => {
    const w = eventWindow([{ time: Date.parse('2026-12-01T10:00:00Z') }, { time: Date.parse('2026-12-01T10:05:00Z') }]);
    expect(w && fmtUtc(w.first)).toBe('2026-12-01 10:00:00 UTC');
    expect(w && fmtUtc(w.last)).toBe('2026-12-01 10:05:00 UTC');
    expect(w?.durationMs).toBe(300_000);
  });
  it('uses both ends of an aggregate row', () => {
    const w = eventWindow([
      { count: 12, _first_seen: '2026-12-01T09:00:00.000Z', _last_seen: '2026-12-01T11:00:00.000Z' },
    ]);
    expect(w?.durationMs).toBe(2 * 3600_000);
  });
  it('is null when no event has a time', () => {
    expect(eventWindow([{ message: 'x' }])).toBeNull();
  });
});

describe('lateEventNote', () => {
  it('names the oldest event and when it reached nano', () => {
    const late = [
      { _nano_late_event_ms: 1_790_000_600_000, _nano_late_arrived_ms: 1_790_090_000_000 },
      { _nano_late_event_ms: 1_790_000_000_000, _nano_late_arrived_ms: 1_790_086_400_000 },
    ];
    expect(lateEventNote(late)).toBe(
      'Late event: its time stamp is 2026-09-21 14:13:20 UTC. It reached nano at 2026-09-22 14:13:20 UTC, and nano checked it later.',
    );
    expect(lateEventNote([{ _nano_late_event_ms: 1, _nano_late_arrived_after_ms: 1_790_000_000_000 }])).toContain(
      'after 2026-09-21 14:13:20 UTC',
    );
  });
  it('is null for every other alert', () => {
    expect(lateEventNote([{ _nano_late_arrival_backcheck: true, time: 1_790_000_000_000 }])).toBeNull();
    expect(lateEventNote([])).toBeNull();
  });
});

describe('topEntities + entitySearchQuery', () => {
  it('ranks subjects and builds an OCSF pivot', () => {
    const ents = topEntities([
      { class_uid: 3002, 'user.name': 'jdoe' },
      { class_uid: 3002, 'user.name': 'jdoe' },
      { 'src_endpoint.ip': '10.1.6.176' },
    ]);
    expect(ents[0]).toMatchObject({ label: 'jdoe', type: 'user', count: 2 });
    const q = entitySearchQuery(ents[0], 'ocsf');
    expect(q).toContain('"jdoe"');
    expect(q).toMatch(/user\.name|actor\.user\.name/);
    expect(q).not.toMatch(/(^|[\s(])user=/);
  });
  it('uses a schema resolver when given one', () => {
    const ents = topEntities([{ 'custom.login': 'alice' }], (f) => (f === 'custom.login' ? 'user' : undefined));
    expect(ents[0]).toMatchObject({ label: 'alice', type: 'user' });
  });
  it('quotes an unknown-type entity as free text', () => {
    expect(entitySearchQuery({ id: 'x', label: 'x"y', type: 'other' })).toBe('"xy"');
  });
});
