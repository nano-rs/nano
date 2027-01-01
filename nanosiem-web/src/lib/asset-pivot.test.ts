// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-5312: asset-view pivots on OCSF. "Open sequence" searched
// source_type="signal" (no rows), the "Open asset view" / Investigate pivots
// rewrote OCSF fields to UDM `src_host`, a `device.uid` value was opened as a
// hostname, and the identity clause dropped the FQDN the asset was opened on.
import { describe, expect, it } from 'vitest';
import { assetPivotField, isOcsfUserIdentityField, primaryIdentityKind, profileEntityFilter } from './asset-pivot';
import { assetConceptDrill } from './schema-fields';
import { withAssetIdentity } from '@/components/search/asset/helpers';

describe('assetConceptDrill alerts (Open sequence / ALERT lane)', () => {
  it('OCSF selects the Findings category, never source_type=signal', () => {
    const drill = assetConceptDrill('ocsf', 'alerts');
    expect(drill).toEqual({ _tableCommand: '| where category_uid=2' });
    expect(JSON.stringify(drill)).not.toContain('signal');
  });

  it('UDM selects findings rows (and legacy signal rows)', () => {
    const drill = assetConceptDrill('udm', 'alerts');
    expect(drill._tableCommand).toContain('source_type="findings"');
    expect(drill).not.toHaveProperty('source_type');
  });
});

describe('assetPivotField', () => {
  it('keeps the clicked OCSF path under OCSF', () => {
    expect(assetPivotField('device.hostname', 'host', 'ocsf')).toBe('device.hostname');
    expect(assetPivotField('src_endpoint.ip', 'ip', 'ocsf')).toBe('src_endpoint.ip');
    expect(assetPivotField('actor.user.name', 'user', 'ocsf')).toBe('actor.user.name');
  });

  it('offers no asset view for device.uid (not a hostname)', () => {
    expect(assetPivotField('device.uid', 'host', 'ocsf')).toBeNull();
  });

  it('keeps the legacy UDM canonical mapping', () => {
    expect(assetPivotField('hostname', 'host', 'udm')).toBe('src_host');
    expect(assetPivotField('dest_ip', 'ip', 'udm')).toBe('src_ip');
    expect(assetPivotField('user', 'user', 'udm')).toBe('user');
  });
});

describe('profileEntityFilter (Investigate)', () => {
  it('translates a canonical src_host to OCSF host columns', () => {
    const out = profileEntityFilter({ src_host: 'ir-wks-01.corp.local' }, 'ocsf');
    expect(out).not.toHaveProperty('src_host');
    expect(out._rawClause).toBe(
      '(device.hostname="ir-wks-01.corp.local" OR src_endpoint.hostname="ir-wks-01.corp.local")',
    );
  });

  it('passes OCSF paths and UDM filters through unchanged', () => {
    expect(profileEntityFilter({ 'device.hostname': 'h' }, 'ocsf')).toEqual({ 'device.hostname': 'h' });
    expect(profileEntityFilter({ src_host: 'h' }, 'udm')).toEqual({ src_host: 'h' });
  });
});

describe('withAssetIdentity', () => {
  it('includes the primary FQDN even when identities only carry the short name, and never ORs users on host drilldowns', () => {
    const out = withAssetIdentity(
      {},
      [
        { hostname: 'ir-wks-01', ip: '10.10.1.20', user: 'SYSTEM' },
        { hostname: 'ir-wks-01', ip: '10.10.1.21', reassignment_suspected: true },
        { hostname: 'ir-wks-01', ip: '10.10.1.22', identity_source: 'network_observed' },
        { hostname: 'ir-wks-01', ip: '0.0.0.0', user: 'unknown' },
        { ip: '10.10.1.23' },
        { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'mallory' },
      ],
      { field: 'src_host', value: 'ir-wks-01.corp.local' },
      'ocsf',
    );
    const clause = String(out._identityClause);
    expect(clause).toContain('device.hostname="ir-wks-01.corp.local"');
    expect(clause).toContain('device.hostname="ir-wks-01"');
    expect(clause).toContain('device.ip="10.10.1.20"');
    expect(clause).not.toContain('src_host=');
    expect(clause).not.toContain('SYSTEM');
    expect(clause).not.toContain('mallory');
    expect(clause).not.toContain('ws06');
    expect(clause).not.toContain('10.10.1.21');
    expect(clause).not.toContain('10.10.1.22');
    expect(clause).not.toContain('10.10.1.23');
    expect(clause).not.toContain('10.10.2.15');
    expect(clause).not.toContain('0.0.0.0');
  });

  it('scopes user drilldowns to matching principal aliases only (no SYSTEM, hosts, or IPs)', () => {
    const out = withAssetIdentity(
      {},
      [
        { hostname: 'web01.corp.local', ip: '10.10.1.20', user: 'SYSTEM' },
        { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'CORP\\adm.r.cruz' },
        { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'alice' },
      ],
      { field: 'user.name', value: 'adm.r.cruz' },
      'ocsf',
    );
    const clause = String(out._identityClause);
    expect(clause).toContain('user.name="adm.r.cruz"');
    expect(clause).toContain('CORP\\\\adm.r.cruz');
    expect(clause).not.toContain('SYSTEM');
    expect(clause).not.toContain('alice');
    expect(clause).not.toContain('web01');
    expect(clause).not.toContain('10.10.1.20');
  });

  it('scopes IP drilldowns to matching routable IP + verified host only, and refuses 0.0.0.0 expansion', () => {
    const identities = [
      { ip: '10.10.1.20', hostname: 'web01.corp.local', user: 'SYSTEM' },
      { ip: '10.10.1.20', hostname: 'net-host', identity_source: 'network_observed' },
      { ip: '10.10.1.20', hostname: 'stale-host', reassignment_suspected: true },
      { hostname: 'ip-less-host' },
      { ip: '10.10.2.15', hostname: 'ws06.corp.local' },
    ];
    const ok = String(
      withAssetIdentity({}, identities, { field: 'device.ip', value: '10.10.1.20' }, 'ocsf')._identityClause,
    );
    expect(ok).toContain('device.ip="10.10.1.20"');
    expect(ok).toContain('device.hostname="web01.corp.local"');
    expect(ok).not.toContain('SYSTEM');
    expect(ok).not.toContain('net-host');
    expect(ok).not.toContain('stale-host');
    expect(ok).not.toContain('ip-less-host');
    expect(ok).not.toContain('ws06');

    const nonRoutable = String(
      withAssetIdentity({}, identities, { field: 'src_endpoint.ip', value: '0.0.0.0' }, 'ocsf')._identityClause,
    );
    expect(nonRoutable).toContain('0.0.0.0');
    expect(nonRoutable).not.toContain('web01');
  });

  it('classifies primary identifier fields', () => {
    expect(primaryIdentityKind('device.hostname')).toBe('hostname');
    expect(primaryIdentityKind('src_ip')).toBe('ip');
    expect(primaryIdentityKind('user.name')).toBe('user');
    expect(primaryIdentityKind('device.uid')).toBeNull();
  });
});

describe('OCSF identity fields beyond the seed columns (NAN-6140)', () => {
  it('buckets device.ip, user ids and emails', () => {
    expect(primaryIdentityKind('device.ip')).toBe('ip');
    for (const f of ['user.uid', 'actor.user.uid', 'user.email_addr', 'actor.user.email_addr']) {
      expect(primaryIdentityKind(f), f).toBe('user');
      expect(isOcsfUserIdentityField(f), f).toBe(true);
    }
    expect(isOcsfUserIdentityField('device.hostname')).toBe(false);
  });

  it('never offers an `| asset` seed the backend cannot resolve', () => {
    for (const f of ['device.ip', 'user.uid', 'actor.user.email_addr']) {
      expect(assetPivotField(f, undefined, 'ocsf'), f).toBeNull();
    }
  });
});
