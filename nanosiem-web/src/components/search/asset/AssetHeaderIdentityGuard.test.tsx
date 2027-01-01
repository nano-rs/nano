// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import type { AssetDossierIdentity, IdentityCandidateDto } from '@/lib/api/types';

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { risk: false } }),
}));
vi.mock('@/enterprise/components/risk/RiskSheetLauncher', () => ({
  RiskSheetLauncher: ({ children }: { children: (open?: () => void) => React.ReactNode }) => (
    <>{children(undefined)}</>
  ),
}));
vi.mock('@/enterprise/components/risk/watchlists/AddToWatchlistMenu', () => ({
  AddToWatchlistMenu: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

import {
  collectContextIdentityValues,
  mergeAssetHeaderIdentity,
  type AssetIdentityRecord,
} from './index';
import { AssetIdentityHeader } from './AssetIdentityHeader';

const baseIdentity: AssetDossierIdentity = {
  hostname: 'laptop-alice',
  ip: '10.50.1.77',
  mac: null,
  user: 'alice',
  vendor_product: 'CrowdStrike Falcon',
  first_seen_in_range: '2026-12-14T11:00:00Z',
  last_seen_in_range: '2026-12-14T12:00:00Z',
  log_sources: [],
  domain: null,
};

const competingCandidates: IdentityCandidateDto[] = [
  {
    hostname: 'laptop-alice',
    user: 'alice',
    source: 'crowdstrike_fdr_aidmaster',
    identity_source: 'fdr_aidmaster',
    priority: 85,
    valid_from_ms: 1_770_000_000_000,
    valid_to_ms: 1_770_000_000_000,
    gap_secs: 420,
  },
  {
    hostname: 'laptop-bob',
    user: 'bob',
    source: 'crowdstrike_fdr_aidmaster',
    identity_source: 'fdr_aidmaster',
    priority: 85,
    valid_from_ms: 1_770_000_900_000,
    valid_to_ms: 1_770_000_900_000,
    gap_secs: 300,
  },
];

describe('Asset header multi-identity confidence guard (R2-27)', () => {
  afterEach(() => {
    cleanup();
  });

  it('surfaces reassignment_suspected and worst confidence when the 2nd tuple is flagged', () => {
    const identities: AssetIdentityRecord[] = [
      {
        ip: '10.50.1.10',
        hostname: 'clean-host',
        identity_source: 'dhcp',
        identity_confidence: 'high',
        reassignment_suspected: false,
        identity_gap_secs: 0,
      },
      {
        ip: '10.50.1.77',
        hostname: 'laptop-alice',
        identity_source: 'fdr_aidmaster',
        identity_confidence: 'ambiguous',
        reassignment_suspected: true,
        identity_gap_secs: 420,
        identity_candidates: competingCandidates,
      },
    ];

    const merged = mergeAssetHeaderIdentity(baseIdentity, identities, '10.50.1.77');
    expect(merged.reassignment_suspected).toBe(true);
    expect(merged.identity_confidence).toBe('ambiguous');
    expect(merged.identity_source).toBe('fdr_aidmaster');
    expect(merged.identity_gap_secs).toBe(420);
    expect(merged.identity_candidates).toEqual(competingCandidates);

    render(
      <AssetIdentityHeader
        kind="host"
        entityValue="10.50.1.77"
        entityField="src_endpoint.ip"
        identity={merged}
        risk={null}
      />,
    );
    expect(screen.getByTestId('identity-reassignment-badge').textContent).toContain(
      'IP reassignment suspected (±20m)',
    );
    expect(screen.getByTestId('identity-confidence-pill').textContent).toBe('ambiguous');
    expect(screen.getByTestId('identity-source-provenance').textContent).toContain('fdr_aidmaster');
    expect(screen.getByTestId('identity-gap-badge').textContent).toContain('420s');
  });

  it('flags reassignment_suspected from the 2nd tuple even when the 1st tuple matches the header with high confidence', () => {
    const identities: AssetIdentityRecord[] = [
      {
        ip: '10.50.1.77',
        hostname: 'laptop-alice',
        identity_source: 'dhcp',
        identity_confidence: 'high',
        reassignment_suspected: false,
      },
      {
        ip: '10.50.1.99',
        hostname: 'laptop-alice',
        identity_source: 'edr_observed',
        identity_confidence: 'low',
        reassignment_suspected: true,
        identity_gap_secs: 600,
        identity_candidates: competingCandidates,
      },
    ];

    const merged = mergeAssetHeaderIdentity(baseIdentity, identities, '10.50.1.77');
    expect(merged.reassignment_suspected).toBe(true);
    expect(merged.identity_confidence).toBe('low');
    expect(merged.identity_source).toBe('edr_observed');
    expect(merged.identity_gap_secs).toBe(600);
    expect(merged.identity_candidates).toEqual(competingCandidates);
  });

  it('computes worst confidence (low < medium < high) and prefers the header-matching tuple for details', () => {
    const identities: AssetIdentityRecord[] = [
      {
        ip: '10.50.1.10',
        hostname: 'unrelated-host',
        identity_source: 'network_observed',
        identity_confidence: 'low',
        reassignment_suspected: false,
        identity_gap_secs: 900,
      },
      {
        ip: '10.50.1.77',
        hostname: 'laptop-alice',
        identity_source: 'edr_observed',
        identity_confidence: 'medium',
        reassignment_suspected: false,
        identity_gap_secs: 120,
      },
      {
        ip: '10.50.1.12',
        hostname: 'another-host',
        identity_source: 'dhcp',
        identity_confidence: 'high',
        reassignment_suspected: false,
        identity_gap_secs: 0,
      },
    ];

    const merged = mergeAssetHeaderIdentity(
      { ...baseIdentity, identity_confidence: 'high' },
      identities,
      '10.50.1.77',
    );
    expect(merged.reassignment_suspected).toBe(false);
    expect(merged.identity_confidence).toBe('low');
    expect(merged.identity_source).toBe('edr_observed');
    expect(merged.identity_gap_secs).toBe(120);
  });
});

describe('collectContextIdentityValues (NAN-6507)', () => {
  const mixedIdentities: AssetIdentityRecord[] = [
    { hostname: 'web01.corp.local', ip: '10.10.1.20', user: 'SYSTEM' },
    { hostname: 'web01.corp.local', ip: '0.0.0.0', user: 'unknown' },
    { hostname: 'web01.corp.local', ip: '::', user: '-' },
    { hostname: 'web01.corp.local', ip: '127.0.0.1', user: 'n/a' },
    { hostname: 'web01.corp.local', ip: '::1', user: 'null' },
    {
      hostname: 'web01.corp.local',
      ip: '10.10.1.21',
      reassignment_suspected: true,
    },
    {
      hostname: 'web01.corp.local',
      ip: '10.10.1.22',
      identity_source: 'network_observed',
    },
    { ip: '10.10.1.23' },
    { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'adm.r.cruz' },
    { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'CORP\\adm.r.cruz' },
    { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'adm.r.cruz@corp.local' },
    { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'NT AUTHORITY\\SYSTEM' },
    { hostname: 'ws06.corp.local', ip: '10.10.2.15', user: 'alice' },
  ];

  it('scopes host lookups to matching hostnames and clean explicitly-attributed IPs, never users', () => {
    const vals = collectContextIdentityValues('host', 'web01', mixedIdentities);
    expect(vals).toEqual(['web01.corp.local', '10.10.1.20']);
  });

  it('scopes user lookups to same-principal aliases only, never SYSTEM, unrelated users, hosts, or IPs', () => {
    const vals = collectContextIdentityValues('user', 'adm.r.cruz', mixedIdentities);
    expect(vals).toEqual(['adm.r.cruz', 'CORP\\adm.r.cruz', 'adm.r.cruz@corp.local']);
    expect(vals).not.toContain('SYSTEM');
    expect(vals).not.toContain('NT AUTHORITY\\SYSTEM');
    expect(vals).not.toContain('alice');
    expect(vals).not.toContain('web01.corp.local');
    expect(vals).not.toContain('10.10.1.20');
    expect(vals).not.toContain('unknown');
    expect(vals).not.toContain('-');
  });

  it('scopes ip lookups to matching routable IP and verified matching hostnames, never users or 0.0.0.0 expansion', () => {
    const ipIdentities: AssetIdentityRecord[] = [
      { ip: '10.10.1.20', hostname: 'web01.corp.local', user: 'SYSTEM' },
      { ip: '10.10.1.20', hostname: 'stale-host', reassignment_suspected: true },
      { ip: '10.10.1.20', hostname: 'net-host', identity_source: 'network_observed' },
      { hostname: 'ip-less-host' },
      { ip: '10.10.2.15', hostname: 'ws06.corp.local' },
      { ip: '0.0.0.0', hostname: 'bogus-host' },
    ];
    expect(collectContextIdentityValues('ip', '10.10.1.20', ipIdentities)).toEqual([
      '10.10.1.20',
      'web01.corp.local',
    ]);
    expect(collectContextIdentityValues('ip', '0.0.0.0', ipIdentities)).toEqual([]);
  });
});
