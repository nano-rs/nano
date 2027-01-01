// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import type { SystemUpdatesStatusResponse } from '@/enterprise/api/system-updates';

const mock = vi.hoisted(() => ({
  status: null as SystemUpdatesStatusResponse | null,
  httpStatus: 200,
  networkError: false,
  edition: 'enterprise' as 'enterprise' | 'open',
  permissions: ['settings:system'] as string[],
  user: {
    id: 'u-1',
    email: 'admin@example.com',
    name: 'Admin',
    roles: ['admin'],
    permissions: ['settings:system'],
    isApiKey: false,
    tenant_limited: false,
  } as {
    id: string;
    email: string;
    name: string;
    roles: string[];
    permissions: string[];
    isApiKey?: boolean;
    tenant_limited?: boolean;
  } | null,
  isDemoUser: false,
  managed: false as boolean | undefined,
  airGap: false as boolean | undefined,
  enclaveSlug: null as string | null,
  entitlementOperator: 'self-run' as 'self-run' | 'hosted',
  calls: 0,
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ edition: mock.edition, version: '2.7.7', capabilities: {} }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: mock.user,
    hasPermission: (p: string) => mock.permissions.includes(p),
    isDemoUser: mock.isDemoUser,
  }),
}));

vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({
    managed: mock.managed,
    airGap: mock.airGap,
    aiGateway: false,
    storageEngine: 'nanostore',
  }),
}));

vi.mock('@/hooks/use-tier', () => ({
  useTierOptional: () => ({
    entitlement: {
      edition: mock.edition === 'enterprise' ? 'enterprise' : 'open',
      operator: mock.entitlementOperator,
      capacity_gb_per_day: null,
    },
  }),
}));

vi.mock('@/lib/enclave-isolation', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/lib/enclave-isolation')>();
  return {
    ...original,
    getEnclaveSlug: () => mock.enclaveSlug,
    getEnclaveSessionContext: () =>
      mock.enclaveSlug ? { enclaveSlug: mock.enclaveSlug, breakGlass: false } : null,
  };
});

vi.mock('@/lib/authenticated-fetch', () => ({
  authenticatedFetch: async () => {
    mock.calls += 1;
    if (mock.networkError) {
      throw new TypeError('Failed to fetch');
    }
    if (mock.httpStatus !== 200) {
      return new Response(JSON.stringify({ message: 'Unavailable' }), {
        status: mock.httpStatus,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return new Response(JSON.stringify(mock.status), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  },
}));

import { UpdateAvailableBanner } from '../UpdateAvailableBanner';
import { SYSTEM_UPDATES_STATUS_QUERY_KEY } from '@/lib/update-banner';
import {
  UPDATE_BANNER_DISMISSED_KEY,
  isSafeExternalReleaseUrl,
  shouldShowUpdateBanner,
} from '@/lib/update-banner-rules';

function buildStatus(
  over: Partial<SystemUpdatesStatusResponse> = {},
): SystemUpdatesStatusResponse {
  return {
    self_upgrade_supported: true,
    current_version: '2.7.7',
    edition: 'enterprise',
    storage_engine: 'nanostore',
    topology: 'single_compose',
    airgap_mode: false,
    update_available: true,
    latest_release: {
      version: '2.7.8',
      summary: 'Stability improvements.',
      release_notes_url: 'https://nano.rs/docs/releases/v2-7-8',
      upgrade_url: 'https://nano.rs/docs/administration/upgrading',
      security_release: false,
    },
    required_stops: [],
    next_allowed_version: '2.7.8',
    in_app_preflight: [],
    updater: {
      configured: true,
      connected: true,
      healthy: true,
      version: '2.7.7',
      backup_recipient_configured: true,
      private_backup_key_on_host: false,
    },
    cli_command: 'scripts/nano upgrade --version 2.7.8',
    enable_updater_command:
      'sudo ./deploy/compose/updater/nano-updater-host install --install-dir "$(pwd)"',
    gitops_available: false,
    step_up_method: 'totp',
    active_run: null,
    ...over,
  };
}

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="current-path">{loc.pathname}</div>;
}

function renderBanner(initialPath = '/') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialPath]}>
        <UpdateAvailableBanner />
        <Routes>
          <Route path="*" element={<LocationProbe />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function setHostedIngestMeta(enabled: boolean) {
  document.querySelectorAll('meta[name="nano-hosted-ingest"]').forEach((el) => el.remove());
  if (enabled) {
    const meta = document.createElement('meta');
    meta.setAttribute('name', 'nano-hosted-ingest');
    meta.setAttribute('content', 'https-only');
    document.head.appendChild(meta);
  }
}

beforeEach(() => {
  mock.status = null;
  mock.httpStatus = 200;
  mock.networkError = false;
  mock.edition = 'enterprise';
  mock.permissions = ['settings:system'];
  mock.user = {
    id: 'u-1',
    email: 'admin@example.com',
    name: 'Admin',
    roles: ['admin'],
    permissions: ['settings:system'],
    isApiKey: false,
    tenant_limited: false,
  };
  mock.isDemoUser = false;
  mock.managed = false;
  mock.airGap = false;
  mock.enclaveSlug = null;
  mock.entitlementOperator = 'self-run';
  mock.calls = 0;
  setHostedIngestMeta(false);
  window.localStorage.clear();
});

afterEach(() => {
  setHostedIngestMeta(false);
  cleanup();
});

describe('isSafeExternalReleaseUrl', () => {
  test('allows only HTTPS nano.rs / *.nano.rs URLs without embedded credentials', () => {
    expect(isSafeExternalReleaseUrl('https://nano.rs/docs/releases/v2-7-8')).toBe(true);
    expect(isSafeExternalReleaseUrl('https://docs.nano.rs/releases/v2-7-8')).toBe(true);
    expect(isSafeExternalReleaseUrl('https://NANO.RS/docs/releases/v2-7-8')).toBe(true);

    // Reject dangerous schemes, insecure HTTP, userinfo credentials, and foreign hosts.
    expect(isSafeExternalReleaseUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeExternalReleaseUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isSafeExternalReleaseUrl('http://nano.rs/docs/releases/v2-7-8')).toBe(false);
    expect(isSafeExternalReleaseUrl('https://user:pass@nano.rs/docs/releases/v2-7-8')).toBe(false);
    expect(isSafeExternalReleaseUrl('https://user@nano.rs/docs/releases/v2-7-8')).toBe(false);
    expect(isSafeExternalReleaseUrl('https://evil.example.com/nano.rs')).toBe(false);
    expect(isSafeExternalReleaseUrl('https://evilnano.rs/docs')).toBe(false);
    expect(isSafeExternalReleaseUrl('https://nano.rs.evil.com/docs')).toBe(false);
    expect(isSafeExternalReleaseUrl('')).toBe(false);
    expect(isSafeExternalReleaseUrl(null)).toBe(false);
  });
});

describe('shouldShowUpdateBanner', () => {
  test('shows online non-airgap newer releases even when self_upgrade_supported is false (CLI-only / K8s)', () => {
    expect(shouldShowUpdateBanner(buildStatus(), null)).toBe(true);
    expect(shouldShowUpdateBanner(buildStatus({ self_upgrade_supported: false }), null)).toBe(true);
    expect(shouldShowUpdateBanner(buildStatus(), '2.7.8')).toBe(false);
    expect(shouldShowUpdateBanner(buildStatus(), 'v2.7.8')).toBe(false);
    expect(shouldShowUpdateBanner(buildStatus(), '2.7.7')).toBe(true);
    expect(shouldShowUpdateBanner(buildStatus({ update_available: false }), null)).toBe(false);
    expect(shouldShowUpdateBanner(buildStatus({ airgap_mode: true }), null)).toBe(false);
    expect(shouldShowUpdateBanner(buildStatus({ latest_release: null }), null)).toBe(false);
    expect(shouldShowUpdateBanner(null, null)).toBe(false);
  });
});

describe('UpdateAvailableBanner', () => {
  test('renders for self-hosted Enterprise admins, routes primary CTA to /settings/updates, and keeps external release notes', async () => {
    mock.status = buildStatus();
    renderBanner('/');

    expect(await screen.findByText('v2.7.8')).toBeTruthy();
    const notesLink = screen.getByRole('link', { name: 'Release notes' });
    expect(notesLink.getAttribute('href')).toBe('https://nano.rs/docs/releases/v2-7-8');
    expect(notesLink.getAttribute('target')).toBe('_blank');

    const cta = screen.getByRole('link', { name: 'Review & upgrade' });
    expect(cta.getAttribute('href')).toBe('/settings/updates');
    fireEvent.click(cta);
    expect(screen.getByTestId('current-path').textContent).toBe('/settings/updates');
  });

  test('still renders on Compose CLI-only and Kubernetes deployments where self_upgrade_supported is false', async () => {
    mock.status = buildStatus({
      self_upgrade_supported: false,
      topology: 'kubernetes',
      updater: { configured: false, connected: false, healthy: false },
    });
    renderBanner('/');

    expect(await screen.findByTestId('update-available-banner')).toBeTruthy();
    expect(screen.getByText('v2.7.8')).toBeTruthy();
  });

  test('omits unsafe foreign release_notes_url links while still rendering in-app upgrade CTA', async () => {
    mock.status = buildStatus({
      latest_release: {
        version: '2.7.8',
        release_notes_url: 'https://evil.example.com/phish',
        upgrade_url: 'https://nano.rs/docs/administration/upgrading',
        security_release: false,
      },
    });
    renderBanner('/');

    expect(await screen.findByTestId('update-available-banner')).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'Release notes' })).toBeNull();
    expect(screen.getByRole('link', { name: 'Review & upgrade' })).toBeTruthy();
  });

  test('renders amber warning styling and security copy when security_release is true', async () => {
    mock.status = buildStatus({
      latest_release: {
        version: '2.7.9',
        release_notes_url: 'https://nano.rs/docs/releases/v2-7-9',
        upgrade_url: 'https://nano.rs/docs/administration/upgrading',
        security_release: true,
      },
    });
    renderBanner();

    const banner = await screen.findByTestId('update-available-banner');
    expect(banner.className).toContain('border-warning/30');
    expect(banner.className).toContain('bg-warning/10');
    expect(screen.getByText('Includes security fixes, upgrade recommended.')).toBeTruthy();
  });

  test('remembers dismissal per version and reappears when a newer release arrives', async () => {
    mock.status = buildStatus();
    const first = renderBanner();
    fireEvent.click(await screen.findByLabelText('Dismiss update v2.7.8'));
    expect(screen.queryByText('v2.7.8')).toBeNull();
    expect(window.localStorage.getItem(UPDATE_BANNER_DISMISSED_KEY)).toBe('2.7.8');
    first.unmount();

    renderBanner();
    await waitFor(() => expect(mock.calls).toBeGreaterThan(1));
    expect(screen.queryByText('v2.7.8')).toBeNull();
    cleanup();

    mock.status = buildStatus({
      latest_release: {
        version: '2.7.9',
        release_notes_url: 'https://nano.rs/docs/releases/v2-7-9',
        upgrade_url: 'https://nano.rs/docs/administration/upgrading',
        security_release: false,
      },
    });
    renderBanner();
    expect(await screen.findByText('v2.7.9')).toBeTruthy();
  });

  test('strictly suppresses polling and rendering for ineligible environments and callers', async () => {
    mock.status = buildStatus();

    const scenarios: Array<{ name: string; setup: () => void }> = [
      { name: 'open edition', setup: () => { mock.edition = 'open'; } },
      { name: 'missing settings:system', setup: () => { mock.permissions = []; } },
      { name: 'non-admin role', setup: () => { mock.user = { ...mock.user!, roles: ['analyst'] }; } },
      { name: 'MSSP role', setup: () => { mock.user = { ...mock.user!, roles: ['admin', 'mssp_operator'] }; } },
      { name: 'API key session', setup: () => { mock.user = { ...mock.user!, isApiKey: true }; } },
      { name: 'tenant-limited user', setup: () => { mock.user = { ...mock.user!, tenant_limited: true }; } },
      { name: 'hosted entitlement operator', setup: () => { mock.entitlementOperator = 'hosted'; } },
      { name: 'managed deployment', setup: () => { mock.managed = true; } },
      { name: 'managed flag unresolved (fail-closed)', setup: () => { mock.managed = undefined; } },
      { name: 'demo user', setup: () => { mock.isDemoUser = true; } },
      { name: 'MSSP enclave', setup: () => { mock.enclaveSlug = 'acme-corp'; } },
      { name: 'Cloudflare hosted ingest meta', setup: () => { setHostedIngestMeta(true); } },
      { name: 'air-gapped deployment flag', setup: () => { mock.airGap = true; } },
    ];

    for (const s of scenarios) {
      mock.edition = 'enterprise';
      mock.permissions = ['settings:system'];
      mock.user = {
        id: 'u-1',
        email: 'admin@example.com',
        name: 'Admin',
        roles: ['admin'],
        permissions: ['settings:system'],
        isApiKey: false,
        tenant_limited: false,
      };
      mock.isDemoUser = false;
      mock.managed = false;
      mock.airGap = false;
      mock.enclaveSlug = null;
      mock.entitlementOperator = 'self-run';
      mock.calls = 0;
      setHostedIngestMeta(false);
      s.setup();

      renderBanner();
      await new Promise((r) => setTimeout(r, 15));
      expect(mock.calls, s.name).toBe(0);
      expect(screen.queryByTestId('update-available-banner'), s.name).toBeNull();
      cleanup();
    }
  });

  test('gracefully stays hidden on 403, 404, 502, or network errors without poisoning the shared React Query cache with null', async () => {
    for (const code of [403, 404, 502]) {
      mock.calls = 0;
      mock.httpStatus = code;
      const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
      render(
        <QueryClientProvider client={client}>
          <MemoryRouter initialEntries={['/']}>
            <UpdateAvailableBanner />
          </MemoryRouter>
        </QueryClientProvider>,
      );
      await waitFor(() => expect(mock.calls).toBe(1));
      expect(screen.queryByTestId('update-available-banner')).toBeNull();
      const state = client.getQueryState(SYSTEM_UPDATES_STATUS_QUERY_KEY);
      expect(state?.status).toBe('error');
      expect(state?.data).toBeUndefined();
      cleanup();
    }

    mock.calls = 0;
    mock.httpStatus = 200;
    mock.networkError = true;
    const netClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={netClient}>
        <MemoryRouter initialEntries={['/']}>
          <UpdateAvailableBanner />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await waitFor(() => expect(mock.calls).toBe(1));
    expect(screen.queryByTestId('update-available-banner')).toBeNull();
    expect(netClient.getQueryState(SYSTEM_UPDATES_STATUS_QUERY_KEY)?.status).toBe('error');
  });
});
