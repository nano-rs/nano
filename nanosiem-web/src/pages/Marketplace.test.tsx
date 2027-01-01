// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-4946: the inventory Marketplace on dedicated APIs. One grid holds catalog
 * items, connector pull collectors (Identity group, pull badge, Pull filter),
 * the Cloud pull entry and custom providers; the open edition shows no
 * enterprise-only action.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CapabilitiesContext, type Capabilities } from '@/hooks/use-capabilities';

const bundle: { value: unknown } = { value: null };
const caps = { value: { customEnrichment: true, agentEnrichment: true } as Capabilities, edition: 'enterprise' as 'enterprise' | 'open' };
const listCustomEnrichments = vi.fn(async () => [
  { id: 'c9', namespace_id: 'n', name: 'Asset CMDB', description: 'CMDB owners', enrichment_type: 'data', enabled: true, status: 'active', last_run_at: null, last_run_status: 'success', created_at: '' },
]);

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u1' }, hasPermission: () => true, hasAllPermissions: () => true }),
  useOptionalAuth: () => ({ user: { id: 'u1' }, hasPermission: () => true }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: () => {} }) }));
const threatIntelMock = vi.hoisted(() => ({
  enabled: false,
  providers: [] as Array<{ provider: string; name: string; installed: boolean }>,
}));

vi.mock('@/enterprise/components/threat-intel/ThreatIntelProviders', () => ({
  ThreatIntelProvidersSection: ({ searchQuery = '', installedOnly = false }: { searchQuery?: string; installedOnly?: boolean }) => {
    if (!threatIntelMock.enabled) return null;
    const q = searchQuery.trim().toLowerCase();
    const list = threatIntelMock.providers.filter(
      p => (!installedOnly || p.installed) && (!q || p.name.toLowerCase().includes(q) || p.provider.includes(q)),
    );
    if (list.length === 0) return null;
    return (
      <section data-testid="ti-providers-section">
        {list.map(p => (
          <div key={p.provider} data-ti-provider={p.provider}>{p.name}</div>
        ))}
      </section>
    );
  },
}));
vi.mock('@/enterprise/components/threat-intel/use-threat-intel', () => ({
  useThreatIntelEnabled: () => threatIntelMock.enabled,
  useThreatIntelProviders: () => ({
    data: threatIntelMock.enabled ? { providers: threatIntelMock.providers } : undefined,
  }),
}));

const entries = [
  { id: '1', slug: 'abuseipdb', name: 'AbuseIPDB', description: 'IP reputation', category: 'agent', tags: [], source_type: 'repository', repository_id: 'r1', manifest_version: 1, execution_backend: 'deno', installed: false, requires_credential: 'required', credential_fields: [{ name: 'api_key', label: 'API key', field_type: 'password', required: true }], has_credentials: false, allowed_domains: [], config: {}, enabled: false, record_count: 0, created_at: '', updated_at: '' },
  { id: '2', slug: 'tor-exit-nodes', name: 'Tor exit nodes', category: 'data', tags: [], source_type: 'repository', repository_id: 'r1', manifest_version: 1, execution_backend: 'native', installed: true, requires_credential: 'none', credential_fields: [], has_credentials: false, allowed_domains: [], config: {}, enabled: true, last_sync_at: '2026-11-03T00:00:00Z', record_count: 1200, created_at: '', updated_at: '' },
  { id: '3', slug: 'acme-intel', name: 'Acme intel', category: 'data', tags: [], source_type: 'repository', repository_id: 'r2', manifest_version: 1, execution_backend: 'native', installed: false, requires_credential: 'none', credential_fields: [], has_credentials: false, allowed_domains: [], config: {}, enabled: false, record_count: 0, created_at: '', updated_at: '' },
];

vi.mock('@/lib/api/marketplace', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    marketplaceApi: {
      listCatalog: async () => ({ entries, total: entries.length, stats: {} }),
      listRepos: async () => [
        { id: 'r1', name: 'nano Enrichments', slug: 'nano-enrichments', url: 'https://github.com/nano-rs/nano-enrichments', branch: 'main', enrichments_path: 'enrichments/', auto_sync_enabled: true, sync_interval_hours: 12, enrichment_count: 2, enabled: true, created_at: '', updated_at: '' },
        { id: 'r2', name: 'Acme', slug: 'acme', url: 'https://github.com/acme/marketplace', branch: 'main', enrichments_path: 'enrichments/', auto_sync_enabled: true, sync_interval_hours: 12, enrichment_count: 1, enabled: true, created_at: '', updated_at: '' },
      ],
      getCoverage: async () => ({ artifacts: [], computed_at: '' }),
      installEnrichment: vi.fn(),
    },
  };
});

vi.mock('@/lib/api', () => ({
  api: {
    listCustomEnrichments: () => listCustomEnrichments(),
    getDeploymentFlags: async () => ({ air_gap: false, managed: false }),
    getPlatformFeeds: async () => { if (!bundle.value) throw new Error('404'); return bundle.value; },
    listSourceConfigs: async () => [
      { id: 's1', name: 'CloudTrail', config_type: 'aws_s3', enabled: true, deployed: true },
      { id: 's2', name: 'HEC', config_type: 'splunk_hec', enabled: true, deployed: true },
    ],
    connectorFeeds: {
      listSpecs: async () => [
        { name: 'okta_system_log', display_name: 'Okta System Log', credential_provider: 'okta', source_type: 'okta', schedule: '*/2 * * * *', config_fields: ['OKTA_DOMAIN'], optional_config_fields: [], credential_fields: ['API_TOKEN'] },
        { name: 'slack', display_name: 'Slack', credential_provider: 'slack', source_type: 'slack_access_log', schedule: '0 * * * *', config_fields: ['TEAM_ID'], optional_config_fields: [], credential_fields: ['USER_TOKEN'] },
      ],
      list: async () => [
        { id: 'cfeed_1', name: 'Okta prod', connector: 'okta_system_log', source_type: 'okta', enabled: true, running: false, schedule: null, effective_schedule: '*/2 * * * *', config: {}, credential_id: 'cred_1', max_run_secs: null, next_run_at: '2026-11-03T00:02:00Z', consecutive_failures: 0, last_run_at: null, last_status: 'success', last_error: null, last_success_at: '2026-11-03T00:00:00Z', created_at: '', spec_update_available: true },
      ],
    },
  },
}));

import { Marketplace } from './Marketplace';

window.matchMedia ??= ((query: string) => ({ matches: false, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false })) as unknown as typeof window.matchMedia;
globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;

function mount(path = '/marketplace') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <CapabilitiesContext.Provider value={{ edition: caps.edition, version: 'test', capabilities: caps.value }}>
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={[path]}><Marketplace /></MemoryRouter>
      </QueryClientProvider>
    </CapabilitiesContext.Provider>,
  );
}
const card = (id: string) => document.querySelector(`[data-mp-slug="${id}"]`) as HTMLElement | null;

beforeEach(() => {
  caps.value = { customEnrichment: true, agentEnrichment: true } as Capabilities;
  caps.edition = 'enterprise';
  threatIntelMock.enabled = false;
  threatIntelMock.providers = [];
  listCustomEnrichments.mockClear();
  bundle.value = null;
});
afterEach(cleanup);

describe('Marketplace inventory', () => {
  it('groups catalog, collectors, cloud pull and custom providers in one grid', async () => {
    mount();
    await screen.findByText('AbuseIPDB');
    // UI-031: page title is consistently "Marketplace" (not "Integrations").
    expect(screen.getByRole('heading', { name: 'Marketplace' })).toBeTruthy();
    expect(screen.getByText('Popular integrations')).toBeTruthy();
    expect(within(card('collector:okta_system_log')!).getByText('Installed, on')).toBeTruthy();
    expect(within(card('collector:okta_system_log')!).getByText('Update available')).toBeTruthy();
    expect(within(card('collector:slack')!).queryByText('Update available')).toBeNull();
    expect(screen.getByText('Identity')).toBeTruthy();
    expect(within(card('cloud-pull')!).getByText('Manage 1 source')).toBeTruthy();
    // UI-024: CloudPullCard footer uses nano/spool instead of nanostore.
    expect(card('cloud-pull')!.textContent).toContain('nano/spool');
    expect(card('cloud-pull')!.textContent).not.toMatch(/\bnanostore\b/i);
    expect(within(card('custom:c9')!).getByText('Disable')).toBeTruthy();
    expect(within(card('acme-intel')!).getByText(/custom/)).toBeTruthy();
    expect(within(card('abuseipdb')!).getByText('Install')).toBeTruthy();
  });

  it('filters by chip and search', async () => {
    mount('/marketplace?category=pull');
    await waitFor(() => expect(card('collector:slack')).toBeTruthy());
    expect(card('abuseipdb')).toBeNull();
    expect(card('cloud-pull')).toBeTruthy();
    cleanup();
    mount();
    await screen.findByText('AbuseIPDB');
    fireEvent.change(document.getElementById('marketplace-search')!, { target: { value: 'tor' } });
    await waitFor(() => expect(card('abuseipdb')).toBeNull());
    expect(card('tor-exit-nodes')).toBeTruthy();
  });

  it('opens a bundle-owned deep link without direct catalog actions', async () => {
    mount('/marketplace?slug=tor-exit-nodes');
    const details = await screen.findByTestId('inventory-details');
    expect(within(details).getByText('tor-exit-nodes')).toBeTruthy();
    expect(screen.getByTestId('inventory-bundle').textContent).toContain('tor_exit_nodes');
    expect(screen.queryByRole('button', { name: 'Disable' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Uninstall' })).toBeNull();
  });

  it('open edition: enterprise backends carry an entitlement panel and no install action', async () => {
    caps.value = { customEnrichment: false, agentEnrichment: false } as Capabilities;
    caps.edition = 'open';
    mount('/marketplace?item=abuseipdb');
    const panel = await screen.findByRole('region', { name: 'Entitlement' });
    expect(within(panel).getByText('Requires the Enterprise edition')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Install' })).toBeNull();
    expect(listCustomEnrichments).not.toHaveBeenCalled();
    expect(card('custom:c9')).toBeNull();
  });

  it('marks cards nano\'s feed bundle provides, and shows the platform feeds panel', async () => {
    bundle.value = {
      available: true, installed: true, bundle_sha256: 'ab'.repeat(32), source: 'online', installed_at: '2026-11-03T00:00:00Z', stale_after_days: 7, notice: null,
      feeds: [{ feed_id: 'tor_exit_nodes', name: 'Tor exit nodes', revision: 4, produced_at: '2026-11-03T00:00:00Z', hard_expiry: '2026-11-10T00:00:00Z', age_seconds: 60, state: 'fresh', license_id: null, terms_revision: null, records: 1200, active: true, loaded: 1200 }],
    };
    mount();
    await waitFor(() => expect(within(card('tor-exit-nodes')!).getByText('Feed bundle')).toBeTruthy());
    expect(card('tor-exit-nodes')!.textContent).toContain('nano feed bundle');
    expect(screen.getByTestId('platform-feeds-card')).toBeTruthy();
    expect(within(card('acme-intel')!).queryByText('Feed bundle')).toBeNull();
  });

  it('deduplicates catalog agent cards owned by threat-intel providers and aligns header/chip totals (UI-001, UI-021)', async () => {
    caps.value = { customEnrichment: true, agentEnrichment: true, threatIntel: true } as Capabilities;
    threatIntelMock.enabled = true;
    threatIntelMock.providers = [
      { provider: 'abuseipdb', name: 'AbuseIPDB', installed: false },
      { provider: 'virustotal', name: 'VirusTotal', installed: false },
    ];
    mount();
    await waitFor(() => expect(screen.getByTestId('ti-providers-section')).toBeTruthy());
    // Duplicate catalog agent card for abuseipdb is hidden; ThreatIntelProvidersSection owns it.
    expect(card('abuseipdb')).toBeNull();
    expect(document.querySelector('[data-ti-provider="abuseipdb"]')).toBeTruthy();
    expect(document.querySelector('[data-ti-provider="virustotal"]')).toBeTruthy();
    // Non-overlapping catalog cards stay.
    expect(card('tor-exit-nodes')).toBeTruthy();
    expect(card('acme-intel')).toBeTruthy();
    // The All chip shows the de-duplicated total:
    // 2 remaining catalog items + 1 custom + 2 connectors + 1 cloud pull + 2 TI providers = 8.
    expect(screen.getByRole('button', { name: /All\s*8/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Agent\s*2/ })).toBeTruthy();
    // Pull feeds hero tile clearly labels enabled feeds.
    expect(screen.getByText('Pull feeds on')).toBeTruthy();
    // Searching for a deduplicated threat-intel provider still renders its section (not EmptyState).
    fireEvent.change(document.getElementById('marketplace-search')!, { target: { value: 'virustotal' } });
    await waitFor(() => expect(document.querySelector('[data-ti-provider="virustotal"]')).toBeTruthy());
    expect(screen.queryByText(/No integrations matched/i)).toBeNull();
  });

  it('keeps older sandboxed catalog installs and bundle data feeds when threat-intel is enabled (UI-001)', async () => {
    caps.value = { customEnrichment: true, agentEnrichment: true, threatIntel: true } as Capabilities;
    threatIntelMock.enabled = true;
    threatIntelMock.providers = [
      { provider: 'abuseipdb', name: 'AbuseIPDB', installed: false },
      { provider: 'tor-exit-nodes', name: 'Tor', installed: false },
    ];
    // Mark abuseipdb as an older installed deno/sandbox catalog entry.
    const original = entries[0].installed;
    entries[0].installed = true;
    try {
      mount();
      await waitFor(() => expect(screen.getByTestId('ti-providers-section')).toBeTruthy());
      // Older sandboxed install is preserved so the user can manage/uninstall it.
      expect(card('abuseipdb')).toBeTruthy();
      // Non-agent / bundle data feed is never hidden by a provider slug match.
      expect(card('tor-exit-nodes')).toBeTruthy();
    } finally {
      entries[0].installed = original;
    }
  });
});
