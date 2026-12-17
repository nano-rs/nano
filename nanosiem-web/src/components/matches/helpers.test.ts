// SPDX-License-Identifier: AGPL-3.0-or-later
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import {
  aggregatePreviewPairs, buildMatchView, epochToDate, eventEntityLabel, eventWindowLabel, extractAction, extractAllIps,
  extractEntity, extractEventTime, hourlyTodayCounts, isAggregateRow, topUpPreviewPairs,
} from './helpers';

test('aggregate resolves the backend canonical subject', () => {
  // Shape of the 2026-10-17 12:51:44Z ops match; identifiers anonymized.
  const view = buildMatchView({
    id: 'match-ops-denial', detected_at: '2026-10-17T12:51:44.986555Z',
    severity: 'high', status: 'open', event_count: 1,
    events: [{
      _match_kind: 'aggregate', account: 'usr_example', count: 1,
      _match_entity: 'usr_example', _match_entity_type: 'user',
      _match_event_label: 'POST /api/admin/regions',
      _match_event_time: '2026-10-17 12:47:57.686000',
      first_seen: '2026-10-17 12:47:57.686000',
      last_seen: '2026-10-17 12:47:57.686000', risk_score: 60,
    }],
  });
  assert.equal(view.isAggregate, true);
  assert.deepEqual(view.entity, {
    id: 'usr_example', label: 'usr_example', type: 'user', raw: 'usr_example',
  });
});

test('explicit subject and canonical identity retain precedence over account', () => {
  for (const fields of [
    { entity: 'preferred', entity_type: 'user' },
    { _match_entity: 'preferred', _match_entity_type: 'user' },
    // OCSF `actor.user.uid` precedence is deferred to the OCSF 1.9 lane (B):
    // the base's extractEntity is UDM-only.
  ]) {
    assert.equal(extractEntity([{ _match_kind: 'aggregate', account: 'other', ...fields }]).label, 'preferred');
  }
});

test('ordinary account fields and missing aggregate subjects are not guessed', () => {
  for (const row of [{ account: 'billing-account' }, { _match_kind: 'aggregate', account: 'usr_example' }, { _match_kind: 'aggregate', account: ' ' }, { _match_kind: 'aggregate', account: 42 }]) {
    assert.equal(extractEntity([row]).label, 'unknown');
  }
  assert.equal(extractEntity([]).label, 'unknown');
});

// Shape of the kestrel aggregate (stored before the envelope learned epochs):
// `min(time) as first_seen, max(time) as last_seen by actor.user.email_addr`
// over OCSF epoch-ms `time`, grouped by an EMPTY email.
const kestrelRow = (): Record<string, unknown> => ({
  first_seen: 1796499015613,
  last_seen: 1796499871607,
  _match_event_label: 'Docker-GetManifest, Docker-HeadBlob, Docker-HeadManifest',
  _match_kind: 'aggregate',
  _nano_detected_at: '2026-12-05T20:41:53.093009348+00:00',
  _nano_entity_key: 'actor.user.email_addr=',
  _nano_window_end_ms: 1796499899999,
  _nano_window_start_ms: 1796499000000,
  countries: ['US'],
  denied_ops: 170,
  operations: ['Docker-GetManifest', 'Docker-HeadBlob', 'Docker-HeadManifest'],
  source_ips: ['2604:4500:9:3d:1c00:f6ff:fe00:433', '32.216.10.126'],
});

test('stored aggregate with numeric epoch-ms last_seen gets an event time', () => {
  assert.equal(extractEventTime(kestrelRow())?.toISOString(), '2026-12-05T19:44:31.607Z');
  const view = buildMatchView({
    id: 'm', detected_at: '2026-12-05T20:41:53.093Z', severity: 'high', status: 'open',
    event_count: 1, events: [kestrelRow()],
  });
  assert.equal(view.isAggregate, true);
  assert.equal(view.lastSeen.toISOString(), '2026-12-05T19:44:31.607Z');
});

test('numeric epochs: seconds accepted, counts and zero rejected', () => {
  assert.equal(epochToDate(1796499871)?.toISOString(), '2026-12-05T19:44:31.000Z');
  for (const bad of [0, 170, -1, 1.5, 5_000_000_000_000, Number.NaN, '1796499871607', null]) {
    assert.equal(epochToDate(bad), undefined, String(bad));
  }
  assert.equal(extractEventTime({ first_seen: 170, last_seen: 0, denied_ops: 170 }), undefined);
  assert.equal(isAggregateRow({ first_seen: 170, last_seen: 0 }), false);
  assert.equal(isAggregateRow({ first_seen: 1796499015613, last_seen: 1796499871607 }), true);
});

test('canonical envelope time wins; aggregate falls back to the window end, raw never does', () => {
  assert.equal(
    extractEventTime({ ...kestrelRow(), _match_event_time: '2026-12-05T20:30:00.000Z' })?.toISOString(),
    '2026-12-05T20:30:00.000Z',
  );
  const noTimes = kestrelRow();
  delete noTimes.first_seen;
  delete noTimes.last_seen;
  assert.equal(extractEventTime(noTimes)?.toISOString(), '2026-12-05T19:44:59.999Z');
  assert.equal(extractEventTime({ _match_kind: 'raw', _nano_window_end_ms: 1796499899999 }), undefined);
  assert.equal(extractEventTime({ _match_kind: 'aggregate', _nano_detected_at: '2026-12-05T20:41:53Z' }), undefined);
});

test('OCSF raw events with numeric or string epoch-ms `time` populate timeline, window, and latency', () => {
  const e1 = { 'actor.user.name': 'aperez', 'process.name': 'svchost.exe', time: 1796684982016 };
  const e2 = { 'actor.user.name': 'aperez', 'process.name': 'svchost.exe', time: 1796685042016 };
  assert.equal(extractEventTime(e1)?.toISOString(), '2026-12-07T23:09:42.016Z');
  assert.equal(extractEventTime({ time: '1796684982016' })?.toISOString(), '2026-12-07T23:09:42.016Z');
  assert.equal(extractEventTime({ event_time_ms: 1796684982016 })?.toISOString(), '2026-12-07T23:09:42.016Z');
  assert.equal(extractEventTime({ time_dt: '2026-12-07T23:09:42.016Z' })?.toISOString(), '2026-12-07T23:09:42.016Z');
  assert.equal(extractEventTime({ time: 0 }), undefined);
  assert.equal(extractEventTime({ time: '42' }), undefined);
  const view = buildMatchView({
    id: 'ocsf_m', detected_at: '2026-12-07T23:11:06.000Z', severity: 'high', status: 'open',
    event_count: 2, events: [e1, e2],
  });
  assert.equal(view.firstSeen.toISOString(), '2026-12-07T23:09:42.016Z');
  assert.equal(view.lastSeen.toISOString(), '2026-12-07T23:10:42.016Z');
});

test('OCSF email resolves the entity; an empty email stays unknown', () => {
  assert.deepEqual(extractEntity([{ _match_kind: 'aggregate', 'actor.user.email_addr': 'dev@example.org' }]), {
    id: 'dev@example.org', label: 'dev@example.org', type: 'user', raw: 'dev@example.org',
  });
  assert.equal(extractEntity([{ actor: { user: { name: 'dev', email_addr: 'dev@example.org' } } }]).label, 'dev');
  assert.equal(extractEntity([{ ...kestrelRow(), 'actor.user.email_addr': '' }]).label, 'unknown');
});

test('aggregatePreviewPairs: scalars first, compact arrays, no system or time keys', () => {
  assert.deepEqual(aggregatePreviewPairs(kestrelRow(), 5), [
    ['denied_ops', '170'],
    ['countries', 'US'],
    ['operations', 'Docker-GetManifest, Docker-HeadBlob (+1)'],
    ['source_ips', '2604:4500:9:3d:1c00:f6ff:fe00:433, 32.216.10.126'],
  ]);
  assert.deepEqual(aggregatePreviewPairs(kestrelRow(), 2), [['denied_ops', '170'], ['countries', 'US']]);
  assert.deepEqual(
    aggregatePreviewPairs({ meta: { a: 1 }, empty: '', nil: null, none: [], obj: {}, n: 0, ok: false }, 5),
    [['n', '0'], ['ok', 'false'], ['meta', '{"a":1}']],
  );
  assert.deepEqual(aggregatePreviewPairs({ timestamp: 'x', eventTime: 'y', ingest_time: 'z', _x: 1 }, 5), []);
});

// Shape of the nano_edge_web_exploit_and_path_traversal_probe aggregate: the
// group key `src_endpoint.ip` is the only standard preview column.
const probeRow = (): Record<string, unknown> => ({
  'src_endpoint.ip': '193.47.62.31',
  probe_hits: 4,
  unique_paths: 1,
  sample_paths: ['/.git/config'],
  countries: ['NL'],
  first_seen: 1796496112000,
  last_seen: 1796496200000,
  _match_kind: 'aggregate',
  _nano_window_start_ms: 1796496000000,
});

test('aggregatePreviewPairs: excluded keys and non-positive max yield nothing extra', () => {
  assert.deepEqual(
    aggregatePreviewPairs(probeRow(), 5, new Set(['src_endpoint.ip', 'probe_hits'])),
    [['unique_paths', '1'], ['sample_paths', '/.git/config'], ['countries', 'NL']],
  );
  assert.deepEqual(aggregatePreviewPairs(probeRow(), 0), []);
  assert.deepEqual(aggregatePreviewPairs(probeRow(), -2), []);
});

test('topUpPreviewPairs: aggregate rows fill the empty slots without duplicating keys', () => {
  const pairs: Array<[string, string]> = [['src_endpoint.ip', '193.47.62.31']];
  assert.deepEqual(topUpPreviewPairs(probeRow(), pairs, 5), [
    ['src_endpoint.ip', '193.47.62.31'],
    ['probe_hits', '4'],
    ['unique_paths', '1'],
    ['sample_paths', '/.git/config'],
    ['countries', 'NL'],
  ]);
  assert.equal(topUpPreviewPairs(probeRow(), pairs, 2).length, 2);
  // A full preview is returned unchanged.
  const full: Array<[string, string]> = [['a', '1'], ['b', '2']];
  assert.equal(topUpPreviewPairs(probeRow(), full, 2), full);
});

test('topUpPreviewPairs: raw events keep a partial preview; an empty one still falls back', () => {
  const raw = { _match_kind: 'raw', 'src_endpoint.ip': '10.0.0.1', bytes: 12, note: 'x' };
  const pairs: Array<[string, string]> = [['src_endpoint.ip', '10.0.0.1']];
  assert.deepEqual(topUpPreviewPairs(raw, pairs, 5), pairs);
  assert.deepEqual(topUpPreviewPairs(raw, [], 5), [['src_endpoint.ip', '10.0.0.1'], ['bytes', '12'], ['note', 'x']]);
});

const match = (events: Record<string, unknown>[], extra: Record<string, unknown> = {}) => buildMatchView({
  id: 'm', detected_at: '2026-12-05T20:41:53.093Z', severity: 'high', status: 'open',
  event_count: events.length, events, ...extra,
});

test('a one-row aggregate spans first_seen..last_seen, not zero', () => {
  const view = match([kestrelRow()]);
  assert.equal(view.firstSeen.toISOString(), '2026-12-05T19:30:15.613Z');
  assert.equal(view.lastSeen.toISOString(), '2026-12-05T19:44:31.607Z');
  assert.equal(view.durationMs, 1796499871607 - 1796499015613);
  assert.ok(view.durationMs > 14 * 60_000);
  // ISO strings work the same way.
  const iso = match([{ _match_kind: 'aggregate', first_seen: '2026-12-05T10:00:00Z', last_seen: '2026-12-05T10:14:00Z' }]);
  assert.equal(iso.durationMs, 14 * 60_000);
});

test('an aggregate without first/last seen spans its detection window', () => {
  const view = match([{ _match_kind: 'aggregate', denied: 3, _nano_window_start_ms: 1796499000000, _nano_window_end_ms: 1796499899999 }]);
  assert.equal(view.durationMs, 899_999);
});

test('view metadata: counts, truncation, disposition, alert, backcheck, geo/ASN, highlight', () => {
  const view = match([{ ...kestrelRow(), asns: ['AS7922'], _nano_late_arrival_backcheck: true }], {
    event_count: 170, events_truncated: true, disposition: 'false_positive', alert_id: 'alr_1',
  });
  assert.equal(view.eventCount, 170);
  assert.equal(view.eventsTruncated, true);
  assert.equal(view.disposition, 'false_positive');
  assert.equal(view.alertId, 'alr_1');
  assert.equal(view.isBackcheck, true);
  assert.deepEqual(view.countries, ['US']);
  assert.deepEqual(view.asns, ['AS7922']);
  assert.equal(view.aggregateHighlight, 'Docker-GetManifest, Docker-HeadBlob, Docker-HeadManifest');
  assert.equal(view.uniqueIps, 2);

  const plain = match([{ 'src_endpoint.ip': '10.0.0.1', 'src_endpoint.location.country': 'DE', 'src_endpoint.autonomous_system.name': 'Hetzner' }]);
  assert.equal(plain.disposition, 'unclassified');
  assert.equal(plain.isBackcheck, false);
  assert.equal(plain.alertId, undefined);
  assert.deepEqual(plain.countries, ['DE']);
  assert.deepEqual(plain.asns, ['Hetzner']);
  assert.equal(plain.aggregateHighlight, undefined);

  // No label: the top measures, without the group key value.
  const probe = match([{ 'src_endpoint.ip': '193.47.62.31', probe_hits: 4, sample_paths: ['/.git/config'], _match_kind: 'aggregate' }]);
  assert.equal(probe.aggregateHighlight, 'probe_hits 4 · sample_paths /.git/config');
});

test('extractAllIps: src, dst, CloudTrail, IP-shaped envelope subject, aggregate IP lists', () => {
  assert.deepEqual(extractAllIps([
    { 'src_endpoint.ip': '10.0.0.1', 'dst_endpoint.ip': '10.0.0.2' },
    { sourceIPAddress: '52.1.1.1' },
    { _match_entity: '2001:db8::1' },
    { _match_entity: 'alice' },
    { source_ips: ['1.1.1.1', 'not-an-ip', '1.1.1.1'], src_ips: '8.8.8.8', ips: ['9.9.9.9'] },
  ]).sort(), ['1.1.1.1', '10.0.0.1', '10.0.0.2', '2001:db8::1', '52.1.1.1', '8.8.8.8', '9.9.9.9']);
  assert.deepEqual(extractAllIps([]), []);
});

test('extractAction reads OCSF raw-event fields', () => {
  assert.equal(extractAction({ 'api.operation': 'DeleteBucket', class_name: 'API Activity' }), 'DeleteBucket');
  assert.equal(extractAction({ 'process.name': 'powershell.exe', activity_name: 'Launch' }), 'powershell.exe');
  assert.equal(extractAction({ 'query.hostname': 'evil.example', class_name: 'DNS Activity' }), 'evil.example');
  assert.equal(extractAction({ http_request: { url: { path: '/.env' } } }), '/.env');
  assert.equal(extractAction({ activity_name: 'Logon' }), 'Logon');
  assert.equal(extractAction({ class_name: 'Network Activity' }), 'Network Activity');
  assert.equal(extractAction({ 'metadata.log_source': 'cloudtrail' }), 'cloudtrail');
  assert.equal(extractAction({ _match_kind: 'aggregate' }), 'stats aggregate');
  assert.equal(extractAction({ foo: 1 }), undefined);
});

test('eventEntityLabel forwards the schema resolver', () => {
  const resolve = (k: string) => (k === 'custom.owner' ? 'user' : undefined);
  assert.equal(eventEntityLabel({ 'custom.owner': 'svc-backup' }, resolve), 'svc-backup');
  assert.equal(eventEntityLabel({ 'custom.owner': 'svc-backup' }), undefined);
});

test('eventWindowLabel and hourlyTodayCounts', () => {
  assert.equal(
    eventWindowLabel(new Date('2026-12-05T19:30:15Z'), new Date('2026-12-05T19:44:31Z')),
    '2026-12-05 19:30:15 → 19:44:31 UTC',
  );
  assert.equal(eventWindowLabel(new Date('2026-12-05T19:30:15Z'), new Date('2026-12-05T19:30:15Z')), '2026-12-05 19:30:15 UTC');
  const backend = Array.from({ length: 24 }, (_, i) => i);
  assert.deepEqual(hourlyTodayCounts([], backend), backend);
  const now = new Date('2026-12-05T21:00:00Z');
  const views = [match([]), match([]), buildMatchView({ id: 'y', detected_at: '2026-12-04T23:00:00Z', severity: 'low', status: 'open', event_count: 0, events: [] })];
  const fallback = hourlyTodayCounts(views, undefined, now);
  assert.equal(fallback[20], 2);
  assert.equal(fallback.reduce((a, b) => a + b, 0), 2);
});

test('aggregatePreviewPairs skips empty JSON strings, raw spill containers, and bookkeeping keys while keeping scalar vendor columns', () => {
  assert.deepEqual(
    aggregatePreviewPairs(
      {
        unmapped: '{}',
        ext: { nested: 'blob' },
        event: '{"class_uid":6003}',
        empty_obj_str: ' { } ',
        empty_arr_str: '[]',
        'unmapped.origin_source_types': ['gcp_audit'],
        'unmapped.gcp_resource_type': 'project',
        count: 5,
      },
      5,
    ),
    [
      ['unmapped.gcp_resource_type', 'project'],
      ['count', '5'],
    ],
  );
  // Raw unmapped object and JSON-encoded unmapped string are also skipped.
  assert.deepEqual(
    aggregatePreviewPairs(
      {
        unmapped: { permission: 'compute.firewalls.delete' },
        count: 2,
      },
      5,
    ),
    [['count', '2']],
  );
  assert.deepEqual(
    aggregatePreviewPairs(
      {
        unmapped: '{"permission":"compute.firewalls.delete"}',
        count: 3,
      },
      5,
    ),
    [['count', '3']],
  );
  // Raw object-array containers (native or JSON string) are skipped; Date values
  // and cleaned array items are preserved.
  const dt = new Date('2026-12-16T00:00:00Z');
  assert.deepEqual(
    aggregatePreviewPairs(
      {
        unmapped: [{ permission: 'a' }, { permission: 'b' }],
        event: '[{"k":"v"}]',
        noisy_arr: ['', '  ', '{}', '[]', {}, null, 'real_item'],
        all_empty_arr: ['', '  ', '{}', {}],
        created: dt,
      },
      5,
    ),
    [
      ['created', '2026-12-16T00:00:00.000Z'],
      ['noisy_arr', 'real_item'],
    ],
  );
});

test('buildMatchView aggregateHighlight strips non-colliding unmapped. prefixes on OCSF and preserves UDM ext.', () => {
  const vendorAgg = match([
    {
      _match_kind: 'aggregate',
      'unmapped.gcp_resource_type': 'project',
      'unmapped.user': 'shadow-admin',
      unmapped: '{}',
      count: 7,
    },
  ]);
  assert.equal(
    vendorAgg.aggregateHighlight,
    'gcp_resource_type project · unmapped.user shadow-admin · count 7',
  );

  // Under UDM (isOcsf=false), `ext.*` keeps its `ext.` prefix.
  const udmAgg = buildMatchView(
    {
      id: 'm_udm',
      detected_at: '2026-12-05T20:41:53.093Z',
      severity: 'high',
      status: 'open',
      event_count: 1,
      events: [{ _match_kind: 'aggregate', 'ext.custom_key': 'val', count: 4 }],
    },
    undefined,
    false,
  );
  assert.equal(udmAgg.aggregateHighlight, 'ext.custom_key val · count 4');
});
