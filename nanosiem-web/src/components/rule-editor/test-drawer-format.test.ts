// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  buildPreviewKeys,
  extractTestEventTime,
  formatTestValue,
  formatUtc,
  getFieldValue,
} from './test-drawer-format';

describe('buildPreviewKeys', () => {
  it('puts OCSF columns first on an OCSF deployment and includes identity, routing, risk and aggregate keys', () => {
    const keys = buildPreviewKeys(true);
    expect(keys.indexOf('actor.user.name')).toBeLessThan(keys.indexOf('user'));
    for (const k of [
      'metadata.log_source',
      'actor.user.email_addr',
      'actor.user.uid',
      'user.email_addr',
      'user.uid',
      'entity',
      'score_24h',
      'count',
    ]) {
      expect(keys).toContain(k);
    }
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('keeps UDM names first on a legacy profile', () => {
    const keys = buildPreviewKeys(false);
    expect(keys.indexOf('user')).toBeLessThan(keys.indexOf('actor.user.name'));
  });
});

describe('formatTestValue', () => {
  it('joins scalar arrays without JSON brackets', () => {
    expect(formatTestValue(['a', 'b', 3])).toBe('a, b, 3');
  });
  it('keeps objects (and arrays of objects) as JSON', () => {
    expect(formatTestValue([{ a: 1 }])).toBe('[{"a":1}]');
  });
  it('formats epoch milliseconds on time-like keys as UTC', () => {
    expect(formatTestValue(1764892800000, 'time')).toBe('2025-12-05 00:00:00 UTC');
    expect(formatTestValue(1764892800000, 'last_seen')).toBe('2025-12-05 00:00:00 UTC');
  });
  it('leaves other numbers alone', () => {
    expect(formatTestValue(1764892800000, 'traffic.bytes_in')).toBe('1764892800000');
    expect(formatTestValue(42, 'count')).toBe('42');
  });
  it('renders null as a dash', () => {
    expect(formatTestValue(null)).toBe('—');
  });
});

describe('getFieldValue', () => {
  it('reads flat dotted keys and nested paths', () => {
    expect(getFieldValue({ 'src_endpoint.ip': '10.0.0.1' }, 'src_endpoint.ip')).toBe('10.0.0.1');
    expect(getFieldValue({ actor: { user: { name: 'jdoe' } } }, 'actor.user.name')).toBe('jdoe');
  });
  it('treats empty arrays as empty', () => {
    expect(getFieldValue({ 'user.name': [] }, 'user.name')).toBe('');
  });
});

describe('extractTestEventTime', () => {
  it('prefers the engine match time, then OCSF time, then aggregate last_seen', () => {
    expect(
      extractTestEventTime({ _match_event_time: '2026-12-05 10:00:00', time: 1764892800000 })?.toISOString(),
    ).toBe('2026-12-05T10:00:00.000Z');
    expect(extractTestEventTime({ time: 1764892800000 })?.toISOString()).toBe('2025-12-05T00:00:00.000Z');
    expect(extractTestEventTime({ last_seen: '2026-12-01T08:00:00Z', count: 4 })?.toISOString()).toBe(
      '2026-12-01T08:00:00.000Z',
    );
  });
  it('returns undefined when no time is present', () => {
    expect(extractTestEventTime({ count: 3 })).toBeUndefined();
  });
});

describe('formatUtc', () => {
  it('prints an explicit date and zone', () => {
    expect(formatUtc(new Date('2026-12-05T16:45:03.120Z'))).toBe('2026-12-05 16:45:03 UTC');
  });
});
