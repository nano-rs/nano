// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  formatResultCell,
  formatTimeValue,
  isHiddenResultColumn,
  isTimeColumn,
} from './result-cell-format';

describe('result-cell-format (NAN-6140)', () => {
  it('comma-joins scalar arrays instead of printing JSON', () => {
    expect(formatResultCell(['a', 'b'])).toBe('a, b');
    expect(formatResultCell([1, 2, null, ''])).toBe('1, 2');
    expect(formatResultCell([{ a: 1 }])).toBe('[{"a":1}]');
    expect(formatResultCell({ a: 1 })).toBe('{"a":1}');
    expect(formatResultCell(null)).toBe('');
  });

  it('detects time columns by name, case-insensitively', () => {
    for (const c of ['first_seen', 'last_seen', 'earliest', 'latest', '_time', 'time', 'event_time_ms', 'First_Seen']) {
      expect(isTimeColumn(c), c).toBe(true);
    }
    expect(isTimeColumn('count')).toBe(false);
    expect(isTimeColumn('timestamp_skew')).toBe(false);
  });

  it('formats epoch ms, epoch seconds and RFC3339 as UTC date-times', () => {
    const ms = Date.UTC(2026, 11, 5, 9, 4, 7);
    expect(formatTimeValue(ms)).toBe('2026-12-05 09:04:07 UTC');
    expect(formatTimeValue(String(ms))).toBe('2026-12-05 09:04:07 UTC');
    expect(formatTimeValue(ms / 1000)).toBe('2026-12-05 09:04:07 UTC');
    expect(formatTimeValue('2026-12-05T09:04:07.123Z')).toBe('2026-12-05 09:04:07 UTC');
    expect(formatTimeValue('2026-12-05T10:04:07+01:00')).toBe('2026-12-05 09:04:07 UTC');
    // Naive ClickHouse timestamps are UTC, never local.
    expect(formatTimeValue('2026-12-05 09:04:07.000000')).toBe('2026-12-05 09:04:07 UTC');
    expect(formatTimeValue('not a time')).toBeNull();
    // NAN-6140: small numbers in time-named columns are not epochs.
    expect(formatTimeValue(443)).toBeNull();
    expect(formatTimeValue('443')).toBeNull();
    expect(formatTimeValue(0)).toBeNull();
    expect(formatTimeValue('')).toBeNull();
  });

  it('formats a time column cell and leaves other columns alone', () => {
    const ms = Date.UTC(2026, 0, 2, 3, 4, 5);
    expect(formatResultCell(ms, 'first_seen')).toBe('2026-01-02 03:04:05 UTC');
    expect(formatResultCell(ms, 'count')).toBe(String(ms));
    // An unparsable value in a time column falls back to the raw text.
    expect(formatResultCell('n/a', 'latest')).toBe('n/a');
  });

  it('hides the internal bucket column', () => {
    expect(isHiddenResultColumn('_time_bucket_ms')).toBe(true);
    expect(isHiddenResultColumn('_time')).toBe(false);
  });
});
