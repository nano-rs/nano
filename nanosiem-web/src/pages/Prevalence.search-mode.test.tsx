// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';

const mocks = vi.hoisted(() => ({
  useArtifactExplorer: vi.fn(),
  useArtifactDetail: vi.fn(),
  useArtifactLookup: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({ isOcsf: true, ready: true, guard: (fn: () => void) => fn, filter: () => '' }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/use-api', () => ({
  useArtifactExplorer: (...args: unknown[]) => mocks.useArtifactExplorer(...args),
  useArtifactDetail: (...args: unknown[]) => mocks.useArtifactDetail(...args),
  useArtifactLookup: (...args: unknown[]) => mocks.useArtifactLookup(...args),
}));
vi.mock('@/components/prevalence', () => ({ PrevalenceExplorerHeatmap: () => null }));
vi.mock('@/components/detection/RuleActivityHeatmap', () => ({ RuleActivityHeatmap: () => null }));
vi.mock('@/components/ui/term', () => ({ Term: ({ children }: { children: unknown }) => children }));

import { Prevalence } from './Prevalence';

// jsdom lacks scrollIntoView / pointer capture used by Radix Select portals.
HTMLElement.prototype.scrollIntoView ??= () => {};
HTMLElement.prototype.hasPointerCapture ??= () => false;
HTMLElement.prototype.releasePointerCapture ??= () => {};

const PROCESS_ITEM = {
  artifact: 'powershell.exe',
  artifact_type: 'process_name',
  host_count: 12,
  total_occurrences: 40,
  first_seen: '2026-12-01T00:00:00Z',
  last_seen: '2026-12-13T00:00:00Z',
  is_rare: false,
  prevalence_score: 75,
  daily_counts: [],
  daily_start: '',
};

beforeEach(() => {
  mocks.useArtifactExplorer.mockReset().mockReturnValue({
    data: {
      artifacts: [PROCESS_ITEM],
      total: 1,
      rare_count: 0,
      new_count: 0,
      high_risk_asset_count: 0,
      has_more: false,
    },
    loading: false,
    error: null,
    refetch: vi.fn(),
  });
  mocks.useArtifactDetail.mockReset().mockReturnValue({ data: null, loading: false, error: null });
  mocks.useArtifactLookup.mockReset().mockReturnValue({
    data: { data: [] },
    loading: false,
    error: null,
  });
});

afterEach(cleanup);

describe('Prevalence page smart search & browse/lookup toggle', () => {
  it('keeps Explorer table in browse mode for powershell.exe and allows switching to direct lookup', async () => {
    render(
      <MemoryRouter>
        <Prevalence />
      </MemoryRouter>,
    );

    const input = screen.getByPlaceholderText(/Search hashes, domains, IPs, processes/i);
    fireEvent.change(input, { target: { value: 'powershell.exe' } });

    await waitFor(() => {
      const lastCall = mocks.useArtifactExplorer.mock.calls.at(-1)?.[0] as { search?: string } | undefined;
      expect(lastCall?.search).toBe('powershell.exe');
    });

    // Explorer table remains visible (not hidden by a false "Not seen" domain lookup)
    expect(screen.getByText('powershell.exe')).toBeTruthy();
    // One-click "Run direct lookup" button is offered
    const lookupBtn = screen.getByRole('button', { name: /Run direct lookup/i });
    fireEvent.click(lookupBtn);

    await waitFor(() => {
      const lastLookupArgs = mocks.useArtifactLookup.mock.calls.at(-1);
      expect(lastLookupArgs?.[0]).toEqual(['powershell.exe']);
    });
    // One-click switch back to Explorer table is present in lookup mode
    expect(screen.getByRole('button', { name: /Filter Explorer table instead/i })).toBeTruthy();
  });

  it('offers one-click "Filter Explorer table instead" from lookup mode for IP/domain queries', async () => {
    render(
      <MemoryRouter>
        <Prevalence />
      </MemoryRouter>,
    );

    const input = screen.getByPlaceholderText(/Search hashes, domains, IPs, processes/i);
    fireEvent.change(input, { target: { value: '198.51.100.7' } });

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Filter Explorer table instead/i })).toBeTruthy();
    });

    fireEvent.click(screen.getByRole('button', { name: /Filter Explorer table instead/i }));

    await waitFor(() => {
      const lastCall = mocks.useArtifactExplorer.mock.calls.at(-1)?.[0] as { search?: string } | undefined;
      expect(lastCall?.search).toBe('198.51.100.7');
      expect(screen.getByRole('button', { name: /Run direct lookup/i })).toBeTruthy();
    });
  });

  it('stays in browse mode when an explicit artifactTypeFilter is selected and user searches an IP', async () => {
    render(
      <MemoryRouter>
        <Prevalence />
      </MemoryRouter>,
    );

    // Open Artifact type dropdown and select "Source IPs"
    const typeTrigger = screen.getByRole('combobox', { name: /Artifact type/i });
    fireEvent.click(typeTrigger);
    const srcIpOption = await screen.findByRole('option', { name: 'Source IPs' });
    fireEvent.click(srcIpOption);

    const input = screen.getByPlaceholderText(/Search hashes, domains, IPs, processes/i);
    fireEvent.change(input, { target: { value: '198.51.100.7' } });

    await waitFor(() => {
      const lastCall = mocks.useArtifactExplorer.mock.calls.at(-1)?.[0] as
        | { type?: string; search?: string }
        | undefined;
      expect(lastCall?.type).toBe('src_ip');
      expect(lastCall?.search).toBe('198.51.100.7');
    });
    // Still in browse mode, offering one-click "Run direct lookup"
    expect(screen.getByRole('button', { name: /Run direct lookup/i })).toBeTruthy();
  });
});

function LocationEcho() {
  const loc = useLocation();
  return <div data-testid="loc-search">{loc.search}</div>;
}

describe('Prevalence URL searchParams sync', () => {
  it('hydrates filters from URL searchParams and syncs filter changes back to URL', async () => {
    render(
      <MemoryRouter initialEntries={['/prevalence?window=7d&type=domain&risk=rare&q=evil.example&page=2']}>
        <Prevalence />
        <LocationEcho />
      </MemoryRouter>,
    );

    await waitFor(() => {
      const lastCall = mocks.useArtifactExplorer.mock.calls.at(-1)?.[0] as
        | { window?: string; type?: string; risk_level?: string; search?: string; offset?: number }
        | undefined;
      expect(lastCall?.window).toBe('7d');
      expect(lastCall?.type).toBe('domain');
      expect(lastCall?.risk_level).toBe('rare');
      expect(lastCall?.search).toBe('evil.example');
      expect(lastCall?.offset).toBe(50);
    });

    // Updating the search query resets page to 1 and updates URL params.
    const input = screen.getByPlaceholderText(/Search hashes, domains, IPs, processes/i);
    fireEvent.change(input, { target: { value: 'powershell.exe' } });

    await waitFor(() => {
      const search = new URLSearchParams(screen.getByTestId('loc-search').textContent ?? '');
      expect(search.get('window')).toBe('7d');
      expect(search.get('type')).toBe('domain');
      expect(search.get('risk')).toBe('rare');
      expect(search.get('q')).toBe('powershell.exe');
      expect(search.get('page')).toBeNull();
    });
  });

  it('does not read or mutate URL searchParams when embedded', async () => {
    render(
      <MemoryRouter initialEntries={['/baselines?tab=prevalence']}>
        <Prevalence embedded />
        <LocationEcho />
      </MemoryRouter>,
    );

    const input = screen.getByPlaceholderText(/Search hashes, domains, IPs, processes/i);
    fireEvent.change(input, { target: { value: 'powershell.exe' } });

    await waitFor(() => {
      const lastCall = mocks.useArtifactExplorer.mock.calls.at(-1)?.[0] as { search?: string } | undefined;
      expect(lastCall?.search).toBe('powershell.exe');
    });
    expect(screen.getByTestId('loc-search').textContent).toBe('?tab=prevalence');
  });
});
