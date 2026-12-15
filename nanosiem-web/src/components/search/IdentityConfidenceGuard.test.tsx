// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { IdentityCandidateDto, IdentityResolveResponse } from '@/lib/api/types';

const mocks = vi.hoisted(() => ({
  resolveIpIdentity: vi.fn(),
}));

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    api: {
      resolveIpIdentity: mocks.resolveIpIdentity,
    },
  };
});

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { risk: false } }),
}));
vi.mock('@/enterprise/components/risk/RiskSheetLauncher', () => ({
  RiskSheetLauncher: ({ children }: { children: (open?: () => void) => React.ReactNode }) => <>{children(undefined)}</>,
}));
vi.mock('@/enterprise/components/risk/watchlists/AddToWatchlistMenu', () => ({
  AddToWatchlistMenu: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

import { IpIdentityPopover } from './IpIdentityPopover';
import { PaginatedTable } from './PaginatedTable';
import { AssetIdentityHeader } from './asset/AssetIdentityHeader';

const sampleCandidates: IdentityCandidateDto[] = [
  {
    hostname: 'laptop-alice',
    user: 'alice',
    source: 'crowdstrike_fdr_aidmaster',
    identity_source: 'fdr_aidmaster',
    priority: 85,
    valid_from_ms: 1_770_000_000_000,
    valid_to_ms: 1_770_000_000_000,
    gap_secs: 600,
  },
  {
    hostname: 'laptop-bob',
    user: 'bob',
    source: 'crowdstrike_fdr_aidmaster',
    identity_source: 'fdr_aidmaster',
    priority: 85,
    valid_from_ms: 1_770_001_080_000,
    valid_to_ms: 1_770_001_080_000,
    gap_secs: 480,
  },
];

describe('Non-DHCP IP Reassignment Confidence Guard UI', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders amber reassignment warning, provenance, gap seconds, and expandable candidates in IpIdentityPopover', async () => {
    const response: IdentityResolveResponse = {
      ip: '10.50.1.77',
      hostname: 'laptop-alice',
      user: 'alice',
      confidence: 'ambiguous',
      observed_at: '2026-12-14T12:00:00Z',
      source: 'crowdstrike_fdr_aidmaster',
      identity_source: 'fdr_aidmaster',
      identity_confidence: 'ambiguous',
      reassignment_suspected: true,
      identity_gap_secs: 600,
      identity_candidates: sampleCandidates,
    };
    mocks.resolveIpIdentity.mockResolvedValue(response);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <IpIdentityPopover ip="10.50.1.77" timestamp="2026-12-14T12:10:00Z" />
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Resolve identity for 10.50.1.77' }));

    await waitFor(() => {
      expect(mocks.resolveIpIdentity).toHaveBeenCalledWith('10.50.1.77', '2026-12-14T12:10:00Z');
    });

    expect((await screen.findByTestId('identity-reassignment-badge')).textContent).toContain(
      'IP reassignment suspected (±20m)',
    );
    expect(screen.getByTestId('identity-confidence-pill').textContent).toBe('ambiguous');
    expect(screen.getByTestId('identity-source-provenance').textContent).toContain('fdr_aidmaster');
    expect(screen.getByTestId('identity-gap-badge').textContent).toContain('600s');

    // Expand competing candidates
    const toggle = screen.getByTestId('identity-candidates-toggle');
    expect(toggle.textContent).toContain('Competing candidates (2)');
    expect(screen.queryByTestId('identity-candidates-list')).toBeNull();

    fireEvent.click(toggle);
    const list = screen.getByTestId('identity-candidates-list');
    expect(list.textContent).toContain('laptop-alice');
    expect(list.textContent).toContain('laptop-bob');
    expect(list.textContent).toContain('±480s');
  });

  it('does not show reassignment warning for authoritative DHCP high-confidence matches', async () => {
    mocks.resolveIpIdentity.mockResolvedValue({
      ip: '10.1.0.5',
      hostname: 'workstation-1',
      user: 'carol',
      confidence: 'high',
      identity_source: 'dhcp',
      identity_confidence: 'high',
      reassignment_suspected: false,
      identity_gap_secs: 0,
      identity_candidates: [],
    });

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <IpIdentityPopover ip="10.1.0.5" />
      </QueryClientProvider>,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Resolve identity for 10.1.0.5' }));

    expect((await screen.findByTestId('identity-confidence-pill')).textContent).toBe('high');
    expect(screen.getByTestId('identity-source-provenance').textContent).toContain('DHCP');
    expect(screen.queryByTestId('identity-reassignment-badge')).toBeNull();
    expect(screen.queryByTestId('identity-gap-badge')).toBeNull();
    expect(screen.queryByTestId('identity-candidates-section')).toBeNull();
  });

  it('renders confidence guard and competing candidates inside PaginatedTable for | resolve_identity results', () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <PaginatedTable
          results={[
            {
              id: 'row-1',
              timestamp: new Date('2026-12-14T12:10:00Z'),
              source: 'crowdstrike_fdr',
              fields: {
                'src_endpoint.ip': '10.50.1.77',
                identity_source: 'edr_observed',
                identity_confidence: 'ambiguous',
                reassignment_suspected: true,
                identity_gap_secs: 600,
                identity_candidates: sampleCandidates,
              },
            },
          ]}
          totalCount={1}
          currentPage={0}
          pageSize={25}
          onPageChange={vi.fn()}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByTestId('identity-reassignment-badge').textContent).toContain(
      'IP reassignment suspected (±20m)',
    );
    expect(screen.getByTestId('identity-source-provenance').textContent).toContain('edr_observed');
    const toggles = screen.getAllByTestId('identity-candidates-toggle');
    expect(toggles.length).toBeGreaterThanOrEqual(1);
    fireEvent.click(toggles[0]);
    expect(screen.getByTestId('identity-candidates-list').textContent).toContain('laptop-bob');
  });

  it('renders reassignment guard on AssetIdentityHeader when asset identity carries ambiguity metadata', () => {
    render(
      <AssetIdentityHeader
        kind="host"
        entityValue="10.50.1.77"
        entityField="src_endpoint.ip"
        risk={null}
        identity={{
          hostname: 'laptop-alice',
          ip: '10.50.1.77',
          mac: null,
          user: 'alice',
          vendor_product: 'CrowdStrike Falcon',
          first_seen_in_range: '2026-12-14T11:00:00Z',
          last_seen_in_range: '2026-12-14T12:00:00Z',
          log_sources: [],
          domain: null,
          identity_source: 'auth_observed',
          identity_confidence: 'ambiguous',
          reassignment_suspected: true,
          identity_gap_secs: 420,
          identity_candidates: sampleCandidates,
        }}
      />,
    );

    expect(screen.getByTestId('identity-reassignment-badge').textContent).toContain(
      'IP reassignment suspected (±20m)',
    );
    expect(screen.getByTestId('identity-source-provenance').textContent).toContain('auth_observed');
    expect(screen.getByTestId('identity-gap-badge').textContent).toContain('420s');
    fireEvent.click(screen.getByTestId('identity-candidates-toggle'));
    expect(screen.getByTestId('identity-candidates-list').textContent).toContain('laptop-alice');
  });
});
