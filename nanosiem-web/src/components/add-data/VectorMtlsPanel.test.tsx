// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const perms = vi.hoisted(() => ({ admin: true }));
const calls = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
  renew: vi.fn(),
  revoke: vi.fn(),
  sync: vi.fn(),
}));

beforeEach(() => {
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.releasePointerCapture ??= () => {};
  Element.prototype.scrollIntoView ??= () => {};
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u' },
    hasPermission: (p: string) => (p === 'settings:system' ? perms.admin : true),
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));
vi.mock('@/lib/api', () => ({
  api: {
    vectorMtls: calls,
  },
}));

import { VectorMtlsPanel } from './VectorMtlsPanel';

function renderPanel() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <VectorMtlsPanel />
    </QueryClientProvider>,
  );
}

const SAMPLE_LIST = {
  certs: [
    {
      id: '00000000-0000-4000-8000-000000000001',
      name: 'edge-us-1',
      description: 'US edge collector',
      source_slug: 'pan_traffic',
      leaf_cert_pem: '-----BEGIN CERTIFICATE-----\nLEAF1\n-----END CERTIFICATE-----\n',
      serial_hex: '0102030405060708090A0B0C0D0E0F10',
      fingerprint_sha256: 'a'.repeat(64),
      mode: 'generated',
      status: 'active',
      not_before: '2026-12-01T00:00:00Z',
      expires_at: '2027-12-01T00:00:00Z',
      days_remaining: 364,
      expired: false,
      expiring_soon: false,
      renewed_count: 0,
      last_renewed_at: null,
      revoked_at: null,
      created_by_user_id: 'u',
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
    {
      id: '00000000-0000-4000-8000-000000000002',
      name: 'old-sender',
      description: '',
      source_slug: null,
      leaf_cert_pem: '-----BEGIN CERTIFICATE-----\nLEAF2\n-----END CERTIFICATE-----\n',
      serial_hex: 'FFEEDDCCBBAA99887766554433221100',
      fingerprint_sha256: 'b'.repeat(64),
      mode: 'csr',
      status: 'revoked',
      not_before: '2026-01-01T00:00:00Z',
      expires_at: '2026-12-10T00:00:00Z',
      days_remaining: 8,
      expired: false,
      expiring_soon: false,
      renewed_count: 1,
      last_renewed_at: '2026-06-01T00:00:00Z',
      revoked_at: '2026-11-01T00:00:00Z',
      created_by_user_id: 'u',
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-11-01T00:00:00Z',
    },
  ],
  active_count: 1,
  expiring_soon_count: 0,
  revoked_count: 1,
  listener: {
    enabled: true,
    listen_addr: '0.0.0.0:6000',
    server_ca_pem: '-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n',
    server_not_after: '2029-01-01T00:00:00Z',
    client_ca_count: 2,
    ui_client_ca_count: 1,
    ingest_nodes_total: 1,
    ingest_nodes_enabled: 1,
    ingest_nodes_reachable: 1,
    nodes: [],
  },
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  perms.admin = true;
});

it('renders listener active status, cert rows, and supports Generate, Renew, and Revoke', async () => {
  calls.list.mockResolvedValue(SAMPLE_LIST);
  calls.create.mockResolvedValue({
    cert: { ...SAMPLE_LIST.certs[0], id: '00000000-0000-4000-8000-000000000003', name: 'dmz-eu-1' },
    server_ca_pem: '-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n',
    client_cert_pem: '-----BEGIN CERTIFICATE-----\nNEWLEAF\n-----END CERTIFICATE-----\n',
    client_key_pem: '-----BEGIN PRIVATE KEY-----\nNEWKEY\n-----END PRIVATE KEY-----\n',
    sender_ca_cert_pem: '-----BEGIN CERTIFICATE-----\nNEWCA\n-----END CERTIFICATE-----\n',
    vector_toml: '[sinks.nano_vector]\naddress = "siem.local:6000"\n',
    sync: { active_certs: 2, total_nodes: 1, synced_nodes: 1, disabled_nodes: 0, failed_nodes: 0, errors: [] },
  });
  calls.renew.mockResolvedValue({
    cert: { ...SAMPLE_LIST.certs[0], renewed_count: 1, serial_hex: '99887766554433221100AABBCCDDEEFF' },
    server_ca_pem: '-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n',
    client_cert_pem: '-----BEGIN CERTIFICATE-----\nRENEWEDLEAF\n-----END CERTIFICATE-----\n',
    client_key_pem: '-----BEGIN PRIVATE KEY-----\nRENEWEDKEY\n-----END PRIVATE KEY-----\n',
    sender_ca_cert_pem: '-----BEGIN CERTIFICATE-----\nSAME_CA\n-----END CERTIFICATE-----\n',
    vector_toml: '[sinks.nano_vector]\naddress = "siem.local:6000"\n',
    sync: { active_certs: 1, total_nodes: 1, synced_nodes: 1, disabled_nodes: 0, failed_nodes: 0, errors: [] },
  });
  calls.revoke.mockResolvedValue({
    cert: { ...SAMPLE_LIST.certs[0], status: 'revoked' },
    sync: { active_certs: 0, total_nodes: 1, synced_nodes: 1, disabled_nodes: 0, failed_nodes: 0, errors: [] },
  });

  renderPanel();

  await screen.findByTestId('vector-mtls-row-edge-us-1');
  const badge = screen.getByTestId('vector-mtls-listener-badge');
  expect(badge.textContent).toContain('Active on 0.0.0.0:6000');
  expect(screen.getByTestId('vector-mtls-row-edge-us-1').textContent).toContain('Active');
  expect(screen.getByTestId('vector-mtls-row-old-sender').textContent).toContain('Revoked');

  // Generate flow
  fireEvent.click(screen.getByTestId('vector-mtls-new-btn'));
  fireEvent.change(await screen.findByTestId('vector-mtls-name-field'), { target: { value: 'dmz-eu-1' } });
  fireEvent.click(screen.getByTestId('vector-mtls-submit-btn'));
  await waitFor(() => expect(calls.create).toHaveBeenCalledWith(expect.objectContaining({ name: 'dmz-eu-1', validity_days: 365 })));
  const bundle = await screen.findByTestId('vector-mtls-issued-bundle');
  expect(bundle.textContent).toContain('Private key is shown once and never stored by nano');
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));

  // Renew flow
  fireEvent.click(screen.getByTestId('vector-mtls-renew-edge-us-1'));
  fireEvent.click(await screen.findByTestId('vector-mtls-confirm-renew-btn'));
  await waitFor(() => expect(calls.renew).toHaveBeenCalledWith(SAMPLE_LIST.certs[0].id, expect.objectContaining({ validity_days: 365 })));
  await screen.findByTestId('vector-mtls-issued-bundle');
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));

  // Revoke flow
  fireEvent.click(screen.getByTestId('vector-mtls-revoke-edge-us-1'));
  fireEvent.click(await screen.findByRole('button', { name: 'Revoke certificate' }));
  await waitFor(() => expect(calls.revoke).toHaveBeenCalledWith(SAMPLE_LIST.certs[0].id));
});

it('shows Disabled listener badge when NANO_VECTOR_NATIVE_ADDRESS is not enabled', async () => {
  calls.list.mockResolvedValue({
    ...SAMPLE_LIST,
    certs: [],
    active_count: 0,
    revoked_count: 0,
    listener: {
      ...SAMPLE_LIST.listener,
      enabled: false,
      listen_addr: null,
      client_ca_count: 0,
      ui_client_ca_count: 0,
    },
  });

  renderPanel();
  await waitFor(() =>
    expect(screen.getByTestId('vector-mtls-listener-badge').textContent).toContain(
      'Disabled — set NANO_VECTOR_NATIVE_ADDRESS',
    ),
  );
});
