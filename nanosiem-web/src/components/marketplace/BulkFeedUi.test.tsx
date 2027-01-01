// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import type { MarketplaceCatalogEntry } from '@/lib/api/marketplace';
import type { CloudCredential } from '@/lib/api/types';
import { catalogItem } from '@/lib/api/marketplace-inventory';

const mocks = vi.hoisted(() => ({
  permissions: new Set<string>([
    'enrichments:view',
    'enrichments:configure',
    'enrichments:code',
    'credentials:view',
    'credentials:use',
  ]),
  toast: vi.fn(),
  credentials: [] as CloudCredential[],
  getCatalogEntry: vi.fn(),
  configureEnrichment: vi.fn(),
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

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/use-air-gap', () => ({ useAirGap: () => false }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilitiesOptional: () => ({ capabilities: { customEnrichment: true } }),
}));
vi.mock('./ConnectionsTab', () => ({ ConnectionsTab: () => null }));
vi.mock('./PreviewModal', () => ({ PreviewModal: () => null }));

vi.mock('@/lib/api/marketplace', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    marketplaceApi: {
      getCatalogEntry: mocks.getCatalogEntry,
      configureEnrichment: mocks.configureEnrichment,
      uninstallEnrichment: vi.fn(),
      syncEnrichment: vi.fn(),
      updateEnrichment: vi.fn(),
      exportEnrichment: vi.fn(),
    },
  };
});

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    api: {
      listCredentials: vi.fn(async () => ({
        credentials: mocks.credentials,
        total: mocks.credentials.length,
      })),
      getPlatformFeeds: mocks.getPlatformFeeds,
      integrations: {
        listInstances: vi.fn().mockResolvedValue({ instances: [] }),
        deleteCustomCollector: vi.fn(),
      },
    },
  };
});

import { InventoryCard } from './InventoryCard';
import { IntegrationCard } from './IntegrationCard';
import { InstallDialog } from './InstallDialog';
import { MarketplaceDrawer } from './MarketplaceDrawer';

// jsdom lacks scrollIntoView, which Radix Select calls on open.
Element.prototype.scrollIntoView ??= () => {};

/** Opens the shared (Radix) connection picker. */
async function openConnections(trigger: HTMLElement) {
  fireEvent.keyDown(trigger, { key: 'Enter' });
  await waitFor(() => expect(trigger.getAttribute('aria-expanded')).toBe('true'));
}

async function pickConnection(trigger: HTMLElement, option: RegExp) {
  await openConnections(trigger);
  const item = await screen.findByRole('option', { name: option });
  fireEvent.keyDown(item, { key: 'Enter' });
  await waitFor(() => expect(trigger.textContent).toMatch(option));
}

function makeBulkFeedEntry(overrides: Partial<MarketplaceCatalogEntry> = {}): MarketplaceCatalogEntry {
  return {
    id: 'cat_spur_1',
    slug: 'spur_ip_context',
    name: 'Spur IP Context & Geo Feed',
    description: 'Full Spur IP geolocation, ASN, infrastructure, and anonymization context.',
    category: 'data',
    tags: ['ip', 'ip_context', 'ip_geo'],
    author: 'nano',
    source_type: 'repository',
    manifest_version: 1,
    execution_backend: 'bulk_feed',
    installed: false,
    requires_credential: 'required',
    credential_fields: [
      { name: 'SPUR_TOKEN', label: 'Spur Token', field_type: 'secret', required: true },
    ],
    has_credentials: false,
    allowed_domains: ['feeds.spur.us'],
    config: {
      bulk_feed_yaml: 'version: 1\nslug: spur_ip_context\nslot: ip_context\nreplaces_slot: ip_geo\n',
      bulk_feed_spec: {
        slug: 'spur_ip_context',
        kind: 'ip_cidr',
        slot: 'ip_context',
        replaces_slot: 'ip_geo',
        schedule: '0 */6 * * *',
      },
    },
    enabled: false,
    record_count: 0,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

describe('Marketplace BulkFeed UI & Spur packs', () => {
  beforeEach(() => {
    if (typeof globalThis.ResizeObserver === 'undefined') {
      globalThis.ResizeObserver = class ResizeObserver {
        observe() {}
        unobserve() {}
        disconnect() {}
      };
    }
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      configurable: true,
      value: vi.fn().mockImplementation((query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });
    mocks.credentials = [
      {
        id: 'cred_spur_vault',
        name: 'Spur Production API Token',
        provider: 'saas_api' as CloudCredential['provider'],
        environment: 'prod',
        active_version: 1,
        created_at: '2026-12-01T00:00:00Z',
        updated_at: '2026-12-01T00:00:00Z',
      },
    ];
    mocks.getPlatformFeeds.mockResolvedValue({ available: false, installed: false, feeds: [] });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders Declarative Bulk Feed badge on InventoryCard and IntegrationCard', () => {
    const entry = makeBulkFeedEntry();
    const item = catalogItem(
      entry,
      [],
      {
        customEnrichment: true,
        agentEnrichment: true,
        melod: false,
        soar: false,
        risk: false,
        threatIntel: false,
      } as never,
      'open',
    );

    const { unmount } = render(
      <MemoryRouter>
        <InventoryCard item={item} onOpen={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('bulk-feed-badge').textContent).toBe('Declarative Bulk Feed');
    expect(item.requirement).toBeNull();
    unmount();

    render(
      <MemoryRouter>
        <IntegrationCard entry={entry} onOpen={vi.fn()} onInstall={vi.fn()} />
      </MemoryRouter>,
    );
    expect(screen.getByTestId('bulk-feed-badge').textContent).toBe('Declarative Bulk Feed');
  });

  it('defaults replaces_slot ip_geo toggle OFF on Spur IP Context install and shows IPinfo Lite warning when opted in (P2-27)', async () => {
    const onInstall = vi.fn().mockResolvedValue(undefined);
    const entry = makeBulkFeedEntry();

    render(
      <MemoryRouter>
        <InstallDialog entry={entry} open onOpenChange={vi.fn()} onInstall={onInstall} />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('install-backend-badge').textContent).toContain('Declarative Bulk Feed');
    expect(screen.getByText('Replace default IP geolocation (IPinfo Lite)')).toBeTruthy();

    const installBtn = screen.getByRole('button', { name: 'Install' }) as HTMLButtonElement;
    // Disabled initially while required credentials & connection_id are both unset
    expect(installBtn.disabled).toBe(true);

    // Selecting a saved vault credential satisfies required auth for bulk_feed
    const connSelect = await screen.findByTestId('bulk-feed-install-connection-select');
    await pickConnection(connSelect, /Spur Production API Token/);
    expect(installBtn.disabled).toBe(false);

    // P2-27: Toggle MUST default OFF even when spec declares replaces_slot: ip_geo
    const toggle = screen.getByTestId('bulk-feed-replaces-slot-toggle');
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(screen.queryByTestId('bulk-feed-install-ip-geo-warning')).toBeNull();

    // Opting in displays an explicit warning naming IPinfo Lite
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    const warning = screen.getByTestId('bulk-feed-install-ip-geo-warning');
    expect(warning.textContent).toContain('IPinfo Lite');

    fireEvent.click(installBtn);

    await waitFor(() => expect(onInstall).toHaveBeenCalledOnce());
    expect(onInstall).toHaveBeenCalledWith('spur_ip_context', {
      connection_id: 'cred_spur_vault',
      replaces_slot: 'ip_geo',
    });
  });

  it('installs Spur IP Context without replacing ip_geo when toggle is left OFF (P2-27)', async () => {
    const onInstall = vi.fn().mockResolvedValue(undefined);
    const entry = makeBulkFeedEntry();

    render(
      <MemoryRouter>
        <InstallDialog entry={entry} open onOpenChange={vi.fn()} onInstall={onInstall} />
      </MemoryRouter>,
    );

    const connSelect = await screen.findByTestId('bulk-feed-install-connection-select');
    await pickConnection(connSelect, /Spur Production API Token/);

    const toggle = screen.getByTestId('bulk-feed-replaces-slot-toggle');
    expect(toggle.getAttribute('aria-checked')).toBe('false');

    fireEvent.click(screen.getByRole('button', { name: 'Install' }));

    await waitFor(() => expect(onInstall).toHaveBeenCalledOnce());
    expect(onInstall).toHaveBeenCalledWith('spur_ip_context', {
      connection_id: 'cred_spur_vault',
      replaces_slot: '',
    });
  });

  it('hides replaces_slot toggle for additive Spur feeds like anonymous-residential', async () => {
    const entry = makeBulkFeedEntry({
      slug: 'spur_anonymous_residential',
      name: 'Spur Anonymous & Residential Proxy Feed',
      config: {
        bulk_feed_spec: {
          slug: 'spur_anonymous_residential',
          kind: 'ip_cidr',
          slot: 'ip_context',
          replaces_slot: null,
        },
      },
    });

    render(
      <MemoryRouter>
        <InstallDialog entry={entry} open onOpenChange={vi.fn()} onInstall={vi.fn()} />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('install-backend-badge').textContent).toContain('Declarative Bulk Feed');
    expect(screen.queryByTestId('bulk-feed-replaces-slot-toggle')).toBeNull();
  });

  it('hydrates stored bulk_feed_install state, sends clear_connection_id when clearing, and omits replaces_slot unless toggled (P2-25 + P2-27)', async () => {
    const installedEntry = makeBulkFeedEntry({
      installed: true,
      enabled: true,
      has_credentials: true,
      record_count: 0,
      bulk_feed_install: {
        slug: 'spur_ip_context',
        connection_id: 'cred_spur_vault',
        slot: 'ip_context',
        replaces_slot: null,
        enabled: true,
        last_sync_at: '2026-12-12T10:15:00Z',
        last_sync_status: 'success',
        last_sync_error: null,
        last_record_count: 42500,
      },
    });
    const clearedEntry = makeBulkFeedEntry({
      installed: true,
      enabled: true,
      has_credentials: true,
      bulk_feed_install: {
        ...installedEntry.bulk_feed_install!,
        connection_id: null,
      },
    });
    const replacedEntry = makeBulkFeedEntry({
      installed: true,
      enabled: true,
      has_credentials: true,
      bulk_feed_install: {
        ...clearedEntry.bulk_feed_install!,
        replaces_slot: 'ip_geo',
      },
    });
    const restoredEntry = makeBulkFeedEntry({
      installed: true,
      enabled: true,
      has_credentials: true,
      bulk_feed_install: {
        ...replacedEntry.bulk_feed_install!,
        replaces_slot: null,
      },
    });
    mocks.getCatalogEntry.mockResolvedValue(installedEntry);
    mocks.configureEnrichment
      .mockResolvedValueOnce(clearedEntry)
      .mockResolvedValueOnce(replacedEntry)
      .mockResolvedValueOnce(restoredEntry);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <MarketplaceDrawer
            slug="spur_ip_context"
            open
            onOpenChange={vi.fn()}
            onUpdated={vi.fn()}
            initialTab="config"
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect((await screen.findByTestId('drawer-bulk-feed-badge')).textContent).toContain(
      'Declarative Bulk Feed',
    );

    // P2-25: Hydrates stored bulk_feed_install record count, sync timestamp, connection_id, and replaces_slot
    expect(screen.getByTestId('drawer-record-count').textContent).toBe('42,500');
    expect(screen.getByTestId('drawer-last-sync')).toBeTruthy();

    const connSelect = await screen.findByTestId('bulk-feed-config-connection-select');
    await waitFor(() => expect(connSelect.textContent).toContain('Spur Production API Token'));

    const toggle = screen.getByTestId('bulk-feed-config-replaces-slot-toggle');
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(screen.queryByRole('button', { name: /Save bulk feed settings/i })).toBeNull();
    expect(screen.queryByTestId('bulk-feed-config-ip-geo-warning')).toBeNull();

    // R2-33: Toggling replaces_slot ON and back OFF cleanly clears the dirty flag (hiding Save button)
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByRole('button', { name: /Save bulk feed settings/i })).toBeTruthy();
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    expect(screen.queryByRole('button', { name: /Save bulk feed settings/i })).toBeNull();

    // Switching connection back to "None" saves directly (no ip_geo ConfirmDialog) with clear_connection_id: true
    await pickConnection(connSelect, /None/);
    fireEvent.click(screen.getByRole('button', { name: /Save bulk feed settings/i }));

    await waitFor(() => expect(mocks.configureEnrichment).toHaveBeenCalledTimes(1));
    expect(mocks.configureEnrichment).toHaveBeenNthCalledWith(1, 'spur_ip_context', {
      clear_connection_id: true,
    });
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: /Save bulk feed settings/i })).toBeNull(),
    );

    // R2-33: Toggling replaces_slot ON requires ConfirmDialog naming IPinfo Lite before calling API
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    expect(screen.getByTestId('bulk-feed-config-ip-geo-warning').textContent).toContain('IPinfo Lite');

    fireEvent.click(screen.getByRole('button', { name: /Save bulk feed settings/i }));
    expect(await screen.findByText('Replace default IP geolocation?')).toBeTruthy();
    expect(screen.getByText(/replace the built-in/i).textContent).toContain('IPinfo Lite');
    expect(mocks.configureEnrichment).toHaveBeenCalledTimes(1);

    // Cancelling the ConfirmDialog aborts the save
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(mocks.configureEnrichment).toHaveBeenCalledTimes(1);

    // Re-opening and confirming sends replaces_slot: 'ip_geo'
    fireEvent.click(screen.getByRole('button', { name: /Save bulk feed settings/i }));
    fireEvent.click(await screen.findByRole('button', { name: 'Replace IPinfo Lite' }));

    await waitFor(() => expect(mocks.configureEnrichment).toHaveBeenCalledTimes(2));
    expect(mocks.configureEnrichment).toHaveBeenNthCalledWith(2, 'spur_ip_context', {
      replaces_slot: 'ip_geo',
    });

    // R2-33: Toggling replaces_slot back OFF requires ConfirmDialog naming IPinfo Lite restoration
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-checked')).toBe('false');
    fireEvent.click(screen.getByRole('button', { name: /Save bulk feed settings/i }));
    expect(await screen.findByText('Restore default IP geolocation?')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Restore IPinfo Lite' }));

    await waitFor(() => expect(mocks.configureEnrichment).toHaveBeenCalledTimes(3));
    expect(mocks.configureEnrichment).toHaveBeenNthCalledWith(3, 'spur_ip_context', {
      replaces_slot: '',
    });
  });
});
