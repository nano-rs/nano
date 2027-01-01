// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { MarketplaceCatalogEntry } from '@/lib/api/marketplace';

const mocks = vi.hoisted(() => ({
  airGap: false,
  permissions: new Set<string>([
    'enrichments:view',
    'enrichments:configure',
    'enrichments:code',
    'log_sources:view',
  ]),
  toast: vi.fn(),
  getCatalogEntry: vi.fn(),
  configureEnrichment: vi.fn(),
  uninstallEnrichment: vi.fn(),
  syncEnrichment: vi.fn(),
  updateEnrichment: vi.fn(),
  exportEnrichment: vi.fn(),
  getPlatformFeeds: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
  useAuthOptional: () => ({
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
}));

vi.mock('@/hooks/use-air-gap', () => ({
  useAirGap: () => mocks.airGap,
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilitiesOptional: () => ({ capabilities: { customEnrichment: true } }),
}));

vi.mock('./ConnectionsTab', () => ({
  ConnectionsTab: () => <div data-testid="connections-tab">Connections Tab</div>,
}));

vi.mock('./PreviewModal', () => ({
  PreviewModal: () => null,
}));

vi.mock('@/lib/api/marketplace', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    marketplaceApi: {
      getCatalogEntry: mocks.getCatalogEntry,
      configureEnrichment: mocks.configureEnrichment,
      uninstallEnrichment: mocks.uninstallEnrichment,
      syncEnrichment: mocks.syncEnrichment,
      updateEnrichment: mocks.updateEnrichment,
      exportEnrichment: mocks.exportEnrichment,
    },
  };
});

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    api: {
      getPlatformFeeds: mocks.getPlatformFeeds,
      integrations: {
        listInstances: vi.fn().mockResolvedValue({ instances: [] }),
        deleteCustomCollector: vi.fn(),
      },
    },
  };
});

import { MarketplaceDrawer } from './MarketplaceDrawer';

function makeEntry(overrides: Partial<MarketplaceCatalogEntry> = {}): MarketplaceCatalogEntry {
  return {
    id: 'cat_1',
    slug: 'virustotal',
    name: 'VirusTotal',
    description: 'Reputation lookups',
    category: 'agent',
    tags: ['ip', 'domain'],
    author: 'nano-enrichments',
    source_type: 'repository',
    manifest_version: 2,
    execution_backend: 'deno',
    installed: true,
    installed_version: 1,
    requires_credential: 'required',
    credential_fields: [
      { name: 'base_url', label: 'Base URL', field_type: 'text', required: false },
      { name: 'api_key', label: 'API Key', field_type: 'secret', required: true },
    ],
    has_credentials: true,
    allowed_domains: ['www.virustotal.com'],
    config: { artifact_types: ['ip', 'domain'] },
    enabled: true,
    record_count: 0,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  };
}

function renderDrawer(props: Partial<React.ComponentProps<typeof MarketplaceDrawer>> = {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <MarketplaceDrawer
          slug="virustotal"
          open
          onOpenChange={vi.fn()}
          onUpdated={vi.fn()}
          {...props}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('MarketplaceDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.airGap = false;
    mocks.permissions = new Set([
      'enrichments:view',
      'enrichments:configure',
      'enrichments:code',
      'log_sources:view',
    ]);
    const entry = makeEntry();
    mocks.getCatalogEntry.mockResolvedValue(entry);
    mocks.configureEnrichment.mockResolvedValue(entry);
    mocks.uninstallEnrichment.mockResolvedValue({ ...entry, installed: false, enabled: false });
    mocks.syncEnrichment.mockResolvedValue({});
    mocks.updateEnrichment.mockResolvedValue({ ...entry, installed_version: 2 });
    mocks.getPlatformFeeds.mockResolvedValue({ feeds: [] });
  });

  afterEach(() => {
    cleanup();
  });

  it('requires confirmation before uninstalling and surfaces real error messages', async () => {
    mocks.uninstallEnrichment.mockRejectedValueOnce(new Error('Cannot uninstall active dependency'));
    renderDrawer();
    const uninstallBtn = await screen.findByRole('button', { name: /Uninstall/i });

    fireEvent.click(uninstallBtn);
    expect(mocks.uninstallEnrichment).not.toHaveBeenCalled();

    const confirmHeading = await screen.findByText(/Uninstall this integration\?/i);
    expect(confirmHeading).toBeTruthy();

    const confirmButtons = screen.getAllByRole('button', { name: /Uninstall/i });
    fireEvent.click(confirmButtons[confirmButtons.length - 1]);

    await waitFor(() => expect(mocks.uninstallEnrichment).toHaveBeenCalledWith('virustotal'));
    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: 'Error',
          description: 'Cannot uninstall active dependency',
          variant: 'destructive',
        }),
      ),
    );
  });

  it('keeps readable non-secret credential fields on screen after save while clearing write-only secrets', async () => {
    renderDrawer();
    await screen.findByRole('button', { name: /Uninstall/i });

    const baseUrlInput = document.getElementById('cred-base_url') as HTMLInputElement;
    const apiKeyInput = document.getElementById('cred-api_key') as HTMLInputElement;
    expect(baseUrlInput).toBeTruthy();
    expect(apiKeyInput).toBeTruthy();

    fireEvent.change(baseUrlInput, { target: { value: 'https://vt.corp.example' } });
    fireEvent.change(apiKeyInput, { target: { value: 'secret-token-xyz' } });

    fireEvent.click(await screen.findByRole('button', { name: /Save credentials/i }));

    await waitFor(() =>
      expect(mocks.configureEnrichment).toHaveBeenCalledWith('virustotal', {
        credentials: {
          base_url: 'https://vt.corp.example',
          api_key: 'secret-token-xyz',
        },
      }),
    );

    // Non-secret Base URL must remain visible after save; write-only API key must clear
    await waitFor(() => {
      expect((document.getElementById('cred-base_url') as HTMLInputElement).value).toBe(
        'https://vt.corp.example',
      );
      expect((document.getElementById('cred-api_key') as HTMLInputElement).value).toBe('');
    });
  });

  it('omits fabricated MIT license and bogus enrich(ev, ...) nPL snippet in About tab', async () => {
    renderDrawer({ initialTab: 'about' });
    expect(await screen.findByText('wasm sandbox')).toBeTruthy();

    expect(screen.queryByText('MIT')).toBeNull();
    expect(screen.queryByText(/enrich\(ev,/)).toBeNull();
  });

  it('hides the Connections tab when user lacks log_sources:view permission', async () => {
    mocks.permissions = new Set(['enrichments:view', 'enrichments:configure', 'enrichments:code']);
    mocks.getCatalogEntry.mockResolvedValue(
      makeEntry({
        slug: 'okta-collector',
        name: 'Okta Collector',
        category: 'collector',
        execution_backend: 'collector',
      }),
    );

    renderDrawer({ slug: 'okta-collector', initialTab: 'connections' });
    await screen.findByText('Okta Collector');

    expect(screen.queryByRole('button', { name: /Connections/i })).toBeNull();
    expect(screen.queryByTestId('connections-tab')).toBeNull();
  });

  it('opens Platform feeds Import file directly in air-gap mode instead of linking to /settings/airgap-import (UI-009)', async () => {
    mocks.airGap = true;
    mocks.getCatalogEntry.mockResolvedValue(
      makeEntry({
        slug: 'custom-feed',
        name: 'Custom Feed',
        category: 'data',
        execution_backend: 'deno',
        requires_network: true,
        requires_credential: 'none',
        credential_fields: [],
        config: { key_field: 'ip' },
      }),
    );

    const onOpenChange = vi.fn();
    const platformImportClick = vi.fn();
    const stubBtn = document.createElement('button');
    stubBtn.setAttribute('data-testid', 'platform-feeds-import');
    stubBtn.addEventListener('click', platformImportClick);
    document.body.appendChild(stubBtn);

    try {
      renderDrawer({ slug: 'custom-feed', onOpenChange });
      const importBtn = await screen.findByRole('button', { name: /Import file/i });
      expect(importBtn.closest('a')).toBeNull();
      fireEvent.click(importBtn);
      expect(platformImportClick).toHaveBeenCalledTimes(1);
      expect(onOpenChange).toHaveBeenCalledWith(false);
    } finally {
      stubBtn.remove();
    }
  });
});
