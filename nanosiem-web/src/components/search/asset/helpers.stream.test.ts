// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { formatUtcDateTimeFull, groupConsecutiveRepeats, streamEventUser } from './helpers';

describe('asset stream helpers (NAN-6140)', () => {
  it('formats event times with an explicit date and UTC', () => {
    expect(formatUtcDateTimeFull('2026-12-05 09:04:07.000000')).toBe('2026-12-05 09:04:07 UTC');
    expect(formatUtcDateTimeFull('2026-12-05T09:04:07Z')).toBe('2026-12-05 09:04:07 UTC');
    // The dossier's recent rows carry only the time of day.
    expect(formatUtcDateTimeFull('09:04:07')).toBe('09:04:07 UTC');
    expect(formatUtcDateTimeFull('')).toBe('');
  });

  it('reads OCSF user columns before the legacy flat key', () => {
    expect(streamEventUser({ 'actor.user.name': 'alice', user: 'legacy' })).toBe('alice');
    expect(streamEventUser({ 'user.name': 'bob' })).toBe('bob');
    expect(streamEventUser({ 'actor.user.email_addr': 'c@corp.test' })).toBe('c@corp.test');
    expect(streamEventUser({ 'user.uid': 'S-1-5-21' })).toBe('S-1-5-21');
    expect(streamEventUser({ user: 'legacy' })).toBe('legacy');
    expect(streamEventUser({ 'user.name': '-', 'actor.user.name': '' })).toBeUndefined();
  });

  it('collapses only CONSECUTIVE identical events', () => {
    const out = groupConsecutiveRepeats(['a', 'a', 'b', 'a', 'a', 'a'], (s) => s);
    expect(out).toEqual([
      { item: 'a', count: 2 },
      { item: 'b', count: 1 },
      { item: 'a', count: 3 },
    ]);
    expect(groupConsecutiveRepeats([], (s: string) => s)).toEqual([]);
  });
});
