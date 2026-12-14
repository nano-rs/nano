// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="node" />

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  artifactCandidates,
  canonicalPublicIp,
  extendedArtifactCandidates,
  extractParentChildPair,
  extractRegisteredDomain,
  extractWebSrcIp,
  isPublicIpv4OrV6,
  isWebEventRow,
  normalizeProcessBasename,
  OCSF_DOMAIN_FIELDS,
  OCSF_HASH_FIELDS,
  readField,
  UDM_DOMAIN_FIELDS,
  UDM_HASH_FIELDS,
} from './artifactFields.ts';
import { DOMAIN_PATHS, HASH_PATHS, OCSF_DOMAIN_PATHS, OCSF_HASH_PATHS } from './inWindowObservation.ts';

const SHA = 'd4a566ae1ebc4f198f6bfee9def3ba543ffd727678886f7ed0f69d8728864b7f';

// Shape of a real conduit_proxy (OCSF HTTP Activity) row from /api/search:
// flat dotted keys, NO UDM columns. Before NAN-5270 this yielded zero artifacts.
const CONDUIT_ROW: Record<string, unknown> = {
  class_uid: 4002,
  'dst_endpoint.hostname': 'displaycatalog.mp.microsoft.com',
  'dst_endpoint.ip': '72.153.18.145',
  'src_endpoint.ip': '10.1.4.252',
  'http_request.url.hostname': 'displaycatalog.mp.microsoft.com',
  'http_request.url.url_string': 'https://displaycatalog.mp.microsoft.com/.well-known/security.txt',
  url_domain_unified: 'displaycatalog.mp.microsoft.com',
  url_unified: 'https://displaycatalog.mp.microsoft.com/.well-known/security.txt',
  message: '',
};

test('OCSF proxy row yields its hostname and URL candidates', () => {
  const c = artifactCandidates(CONDUIT_ROW);
  assert.ok(c.domains.includes('displaycatalog.mp.microsoft.com'));
  assert.ok(c.urls.includes('https://displaycatalog.mp.microsoft.com/.well-known/security.txt'));
  assert.deepEqual(c.hashes, []);
});

test('OCSF hashes: scalar sha256 and hashes.value arrays, flat or nested', () => {
  const flat = artifactCandidates({ 'process.file.hashes.sha256': SHA, 'file.hashes.value': ['a'.repeat(32), ''] });
  assert.ok(flat.hashes.includes(SHA));
  assert.ok(flat.hashes.includes('a'.repeat(32)));
  const nested = artifactCandidates({ file: { hashes: { sha256: SHA } }, query: { hostname: 'evil.example.com' } });
  assert.ok(nested.hashes.includes(SHA));
  assert.ok(nested.domains.includes('evil.example.com'));
});

test('UDM rows keep working (legacy events)', () => {
  const c = artifactCandidates({
    file_hash: SHA,
    metadata: { process_hash: 'b'.repeat(64) },
    dest_host: 'example.org',
    query: 'dns.example.net',
    url: 'https://cdn.example.com/x',
  });
  assert.ok(c.hashes.includes(SHA));
  assert.ok(c.hashes.includes('b'.repeat(64)));
  assert.ok(c.domains.includes('example.org'));
  assert.ok(c.domains.includes('dns.example.net'));
  assert.ok(c.urls.includes('https://cdn.example.com/x'));
});

test('readField prefers the flat dotted key, then walks nested objects', () => {
  assert.equal(readField({ 'a.b': 1, a: { b: 2 } }, 'a.b'), 1);
  assert.equal(readField({ a: { b: 2 } }, 'a.b'), 2);
  assert.equal(readField({ a: 'x' }, 'a.b'), undefined);
});

test('readField maps through arrays (native OCSF file.hashes[].value)', () => {
  const row = { file: { hashes: [{ algorithm_id: 1, value: 'c'.repeat(32) }, { algorithm_id: 3, value: SHA }] } };
  assert.deepEqual(readField(row, 'file.hashes.value'), ['c'.repeat(32), SHA]);
  assert.ok(artifactCandidates(row).hashes.includes(SHA));
  assert.equal(readField({ a: [{ x: 1 }] }, 'a.b'), undefined);
});

// Drift guard: every path the prevalence lookups key on must be extracted, or
// that artifact never reaches the Rarity view. Baseline keys come from the
// OCSF/UDM prevalence MVs (clickhouse/ocsf/init.sql `*_prevalence_source_ocsf_mv`,
// clickhouse/129); in-window paths from inWindowObservation.ts.
test('extracted fields cover every baseline and in-window lookup path', () => {
  const OCSF_BASELINE_HASH = ['file.hashes.sha256', 'process.file.hashes.sha256'];
  const OCSF_BASELINE_DOMAIN = ['dst_endpoint.hostname', 'query.hostname', 'url.hostname'];
  const hashFields = new Set<string>([...UDM_HASH_FIELDS, ...OCSF_HASH_FIELDS]);
  const domainFields = new Set<string>([...UDM_DOMAIN_FIELDS, ...OCSF_DOMAIN_FIELDS]);
  for (const p of [...OCSF_BASELINE_HASH, ...OCSF_HASH_PATHS, ...HASH_PATHS]) {
    assert.ok(hashFields.has(p), `hash path ${p} not extracted`);
  }
  for (const p of [...OCSF_BASELINE_DOMAIN, ...OCSF_DOMAIN_PATHS, ...DOMAIN_PATHS]) {
    assert.ok(domainFields.has(p), `domain path ${p} not extracted`);
  }
});

test('the same hostname under several OCSF fields is one candidate value', () => {
  // Dedup is per event downstream (seenInEvent); candidates may repeat but must
  // normalize to a single artifact.
  const c = artifactCandidates(CONDUIT_ROW);
  assert.equal(new Set(c.domains.map((d) => String(d).toLowerCase())).size, 1);
});

test('extended OCSF prevalence helpers normalize processes, parent->child, web vs src IPs, and public IPs', () => {
  assert.equal(normalizeProcessBasename('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE'), 'powershell.exe');
  assert.equal(normalizeProcessBasename('/usr/bin/curl'), 'curl');
  assert.equal(normalizeProcessBasename('12345'), null);

  assert.equal(
    extractParentChildPair({
      'process.parent_process.name': 'C:\\Program Files\\Microsoft Office\\WINWORD.EXE',
      'process.name': 'powershell.exe',
    }),
    'winword.exe->powershell.exe',
  );
  assert.equal(
    extractParentChildPair({
      'actor.process.file.path': '/usr/sbin/sshd',
      'process.file.path': '/bin/bash',
    }),
    'sshd->bash',
  );

  assert.equal(isPublicIpv4OrV6('8.8.8.8'), true);
  assert.equal(isPublicIpv4OrV6('10.1.2.3'), false);
  assert.equal(isPublicIpv4OrV6('100.64.0.1'), false);
  assert.equal(isPublicIpv4OrV6('172.16.5.1'), false);
  assert.equal(isPublicIpv4OrV6('192.168.1.1'), false);
  assert.equal(canonicalPublicIp('::ffff:8.8.8.8'), '8.8.8.8');
  assert.equal(canonicalPublicIp('::ffff:10.0.0.1'), null);
  assert.equal(isPublicIpv4OrV6('2606:4700:4700::1111'), true);
  assert.equal(isPublicIpv4OrV6('fe80::1'), false);
  assert.equal(isPublicIpv4OrV6('2001:db8::1'), false);

  assert.equal(isWebEventRow(CONDUIT_ROW), true);
  assert.equal(isWebEventRow({ class_uid: 3002, 'src_endpoint.ip': '198.51.100.1' }), false);

  const webExt = extendedArtifactCandidates({
    class_uid: 4002,
    'http_request.x_forwarded_for': '10.0.0.1, 203.0.113.5',
    'src_endpoint.ip': '10.0.0.2',
    'dst_endpoint.ip': '72.153.18.145',
  });
  assert.deepEqual(webExt.webSrcIps, ['203.0.113.5']);
  assert.deepEqual(webExt.srcIps, []);
  assert.deepEqual(webExt.dstIps, ['72.153.18.145']);

  const nonWebExt = extendedArtifactCandidates({
    class_uid: 3002,
    'src_endpoint.ip': '198.51.100.9',
  });
  assert.deepEqual(nonWebExt.srcIps, ['198.51.100.9']);
  assert.deepEqual(nonWebExt.webSrcIps, []);

  assert.equal(extractRegisteredDomain('sub.api.example.co.uk'), 'example.co.uk');
  assert.equal(extractRegisteredDomain('displaycatalog.mp.microsoft.com'), 'microsoft.com');
});

test('extractWebSrcIp unwraps JSON-array-stringified XFF headers and quoted/bracketed hops', () => {
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': '["192.0.2.88", "10.0.0.5"]' }),
    '192.0.2.88',
  );
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': '["10.0.0.1", "198.51.100.7"]' }),
    '198.51.100.7',
  );
  assert.equal(
    extractWebSrcIp({
      'http_request.x_forwarded_for': '["10.0.0.1", "192.168.1.2"]',
      'src_endpoint.ip': '203.0.113.9',
    }),
    '203.0.113.9',
  );
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': '[10.0.0.1, "203.0.113.42"]' }),
    '203.0.113.42',
  );
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': "'198.51.100.5', '10.0.0.1'" }),
    '198.51.100.5',
  );
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': '["10.0.0.1, 203.0.113.55"]' }),
    '203.0.113.55',
  );
  assert.equal(
    extractWebSrcIp({ 'http_request.x_forwarded_for': '["2606:4700:4700::1111"]' }),
    '2606:4700:4700::1111',
  );
});

test('isWebEventRow rejects empty http_request objects and matches populated web rows', () => {
  assert.equal(isWebEventRow({ class_uid: 3002, http_request: {} }), false);
  assert.equal(isWebEventRow({ class_uid: 4001, http_request: {} }), false);
  assert.equal(
    isWebEventRow({ class_uid: 4001, http_request: { http_method: 'GET' } }),
    true,
  );
  assert.equal(
    isWebEventRow({ class_uid: 4001, 'http_request.x_forwarded_for': '198.51.100.2' }),
    true,
  );
  assert.equal(isWebEventRow({ class_uid: 4002 }), true);
});
