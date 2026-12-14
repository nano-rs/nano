// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import { eventDetailEntries } from './event-row-line';

describe('eventDetailEntries — engine plumbing', () => {
  it('drops underscore-prefixed engine keys from the field list', () => {
    const keys = eventDetailEntries(
      {
        'actor.user.name': 'jdoe',
        _match_entity: 'jdoe',
        _match_event_time: '2026-12-05 10:00:00',
        _nano_tenant: 't1',
        _first_seen: '2026-12-01',
        _last_seen: '2026-12-05',
      },
      true,
    ).map(([k]) => k);
    expect(keys).toEqual(['actor.user.name']);
  });
});
