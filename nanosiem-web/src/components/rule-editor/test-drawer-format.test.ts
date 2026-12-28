// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  buildPreviewKeys,
  expandTestDetailEntries,
  extractTestEventTime,
  formatTestValue,
  formatUtc,
  formatUtcRange,
  getFieldValue,
  groupTestEvents,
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
  it('renders null as a dash and filters empty scalar array items', () => {
    expect(formatTestValue(null)).toBe('—');
    expect(formatTestValue([null, undefined, '', '  ', 'ok'])).toBe('ok');
    expect(formatTestValue([null, ''])).toBe('—');
    expect(formatTestValue(new Date('2025-12-05T00:00:00Z'))).toBe('2025-12-05 00:00:00 UTC');
  });
});

describe('getFieldValue', () => {
  it('reads flat dotted keys and nested paths', () => {
    expect(getFieldValue({ 'src_endpoint.ip': '10.0.0.1' }, 'src_endpoint.ip')).toBe('10.0.0.1');
    expect(getFieldValue({ actor: { user: { name: 'jdoe' } } }, 'actor.user.name')).toBe('jdoe');
  });
  it('treats empty arrays, objects, blank strings, and empty JSON containers as empty while keeping literal raw message', () => {
    expect(getFieldValue({ 'user.name': [] }, 'user.name')).toBe('');
    expect(getFieldValue({ 'user.name': {} }, 'user.name')).toBe('');
    expect(getFieldValue({ 'user.name': '{}' }, 'user.name')).toBe('');
    expect(getFieldValue({ 'user.name': '[]' }, 'user.name')).toBe('');
    expect(getFieldValue({ 'user.name': '   ' }, 'user.name')).toBe('');
    expect(getFieldValue({ message: '{}' }, 'message')).toBe('{}');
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

describe('expandTestDetailEntries', () => {
  it('expands unmapped and OCSF ext containers, groups object arrays, drops empty containers and bookkeeping keys', () => {
    const { flat, nested } = expandTestDetailEntries(
      [
        ['actor.user.name', 'alice'],
        ['empty_obj', {}],
        ['empty_str', '{}'],
        ['empty_arr', []],
        ['message', '{}'],
        [
          'unmapped',
          JSON.stringify({
            authorization_info: [
              { granted: true, permission: 'compute.firewalls.delete' },
              { granted: true, permission: 'compute.networks.updatePolicy' },
            ],
            origin_source_types: ['gcp_audit'],
            empty_leaf: '{}',
          }),
        ],
        ['ext', { custom_ext: 'v1' }],
        ['enrichments', [{ provider: 'threatfox' }]],
      ],
      true,
    );

    expect(flat).toEqual([
      ['actor.user.name', 'alice'],
      ['message', '{}'],
      ['unmapped.authorization_info.granted', [true, true]],
      [
        'unmapped.authorization_info.permission',
        ['compute.firewalls.delete', 'compute.networks.updatePolicy'],
      ],
      ['ext.custom_ext', 'v1'],
    ]);
    expect(nested).toEqual([['enrichments', [{ provider: 'threatfox' }]]]);
  });

  it('drops empty unmapped: "{}" cleanly from both flat and nested', () => {
    const { flat, nested } = expandTestDetailEntries(
      [
        ['actor.user.name', 'alice'],
        ['unmapped', '{}'],
      ],
      true,
    );
    expect(flat).toEqual([['actor.user.name', 'alice']]);
    expect(nested).toEqual([]);
  });

  it('unwraps OCSF event blobs, canonically dedupes ext.foo vs unmapped.foo, and keeps Date flat', () => {
    const dt = new Date('2026-12-16T00:00:00Z');
    const { flat, nested } = expandTestDetailEntries(
      [
        ['actor.user.name', 'promoted_alice'],
        ['created', dt],
        ['ext', { shared: 'from_ext', only_ext: 'ext_val' }],
        ['unmapped', { shared: 'from_unmapped' }],
        [
          'event',
          JSON.stringify({
            actor: { user: { name: 'nested_alice', uid: 'u-1' } },
            unmapped: { from_event: 'v' },
          }),
        ],
      ],
      true,
    );
    expect(flat).toEqual([
      ['actor.user.name', 'promoted_alice'],
      ['actor.user.uid', 'u-1'],
      ['created', dt],
      ['unmapped.from_event', 'v'],
      ['ext.only_ext', 'ext_val'],
      ['unmapped.shared', 'from_unmapped'],
    ]);
    expect(nested).toEqual([]);

    // Under UDM (isOcsf=false), `event` and `ext` stay intact.
    const udm = expandTestDetailEntries(
      [
        ['event', { code: 1 }],
        ['ext', { raw: 'x' }],
      ],
      false,
    );
    expect(udm.flat).toEqual([]);
    expect(udm.ocsfFlat).toEqual([]);
    expect(udm.unmappedFlat).toEqual([]);
    expect(udm.nested).toEqual([
      ['event', { code: 1 }],
      ['ext', { raw: 'x' }],
    ]);
  });

  it('cleanly separates OCSF fields from unmapped.* vendor fields while preserving flat order', () => {
    const { flat, ocsfFlat, unmappedFlat, nested } = expandTestDetailEntries(
      [
        ['actor.user.name', 'dan@nano.rs'],
        ['class_uid', 6003],
        ['api.operation', 'dns_record_delete'],
        [
          'unmapped',
          {
            newValue: { proxied: true, ttl: 1 },
            oldValue: { proxied: false, ttl: 300 },
          },
        ],
      ],
      true,
    );

    expect(ocsfFlat).toEqual([
      ['actor.user.name', 'dan@nano.rs'],
      ['api.operation', 'dns_record_delete'],
      ['class_uid', 6003],
    ]);
    expect(unmappedFlat).toEqual([
      ['unmapped.newValue.proxied', true],
      ['unmapped.newValue.ttl', 1],
      ['unmapped.oldValue.proxied', false],
      ['unmapped.oldValue.ttl', 300],
    ]);
    expect(flat).toEqual([...ocsfFlat, ...unmappedFlat]);
    expect(nested).toEqual([]);
  });
});

describe('groupTestEvents', () => {
  it('groups events by primary entity and sorts by count desc then latest time desc', () => {
    const events: Record<string, unknown>[] = [
      {
        time: 1764892800000,
        'actor.user.name': 'bob@corp.io',
        activity_name: 'zone_delete',
      },
      {
        time: 1764892860000,
        'actor.user.name': 'alice@corp.io',
        activity_name: 'token_revoke',
      },
      {
        time: 1764892920000,
        'actor.user.name': 'alice@corp.io',
        activity_name: 'dns_record_delete',
      },
      {
        time: 1764892980000,
        'actor.user.name': 'carol@corp.io',
        activity_name: 'policy_delete',
      },
    ];

    const groups = groupTestEvents(events);
    expect(groups.map((g) => [g.entity.label, g.count])).toEqual([
      ['alice@corp.io', 2],
      ['carol@corp.io', 1],
      ['bob@corp.io', 1],
    ]);
    expect(groups[0].items.map((item) => item.index)).toEqual([1, 2]);
    expect(groups[0].actionSummary).toBe('token_revoke, dns_record_delete');
    expect(formatUtcRange(groups[0].earliestTime, groups[0].latestTime)).toBe(
      '2025-12-05 00:01:00 – 00:02:00 UTC',
    );
  });

  it('derives clean group headers for aggregate rows without standard entity columns', () => {
    const groups = groupTestEvents([
      { 'api.operation': 'zone_delete', count: 14 },
      { 'api.operation': 'token_revoke', count: 3 },
    ]);
    expect(groups.map((g) => [g.groupField, g.entity.label])).toEqual([
      ['api.operation', 'token_revoke'],
      ['api.operation', 'zone_delete'],
    ]);
  });

  it('supports aliased aggregate measures like stats count as failures by <field>', () => {
    const groups = groupTestEvents([
      { 'api.operation': 'zone_delete', failures: 14 },
      { 'api.operation': 'token_revoke', failures: '3' },
    ]);
    expect(groups.map((g) => [g.groupField, g.entity.label])).toEqual([
      ['api.operation', 'token_revoke'],
      ['api.operation', 'zone_delete'],
    ]);
  });
});
