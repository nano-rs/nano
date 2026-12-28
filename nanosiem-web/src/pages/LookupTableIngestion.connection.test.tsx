// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { LookupTable, ScheduledJob } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  permissions: new Set<string>([
    'lookup:view',
    'lookup:create',
    'lookup:edit',
    'lookup:delete',
    'credentials:view',
    'credentials:use',
    'detections:view',
  ]),
  toast: vi.fn(),
  ingestion: null as ScheduledJob | null,
  upsertIngestion: vi.fn(),
  createFromSchema: vi.fn(),
  deleteTable: vi.fn(),
  triggerIngestion: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u-1', email: 'alice@example.com', name: 'Alice' },
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
  useAuthOptional: () => ({
    user: { id: 'u-1', email: 'alice@example.com', name: 'Alice' },
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/contexts/pivt-page', () => ({ usePivtPage: () => {} }));

const sampleTable: LookupTable = {
  id: 'tbl_1',
  name: 'threat_ips',
  description: 'Remote IOC table',
  table_name: 'lookup_threat_ips',
  columns: [{ name: 'ip', data_type: 'text', nullable: false }],
  primary_key: 'ip',
  row_count: 5,
  size_bytes: 256,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-10T00:00:00Z',
};

vi.mock('@/hooks/use-api', () => ({
  useLookupTable: () => ({ data: sampleTable, loading: false, refetch: vi.fn() }),
  useLookupRows: () => ({
    data: { rows: [], total: 0, page: 1, page_size: 50, total_pages: 1 },
    loading: false,
    refetch: vi.fn(),
  }),
  useLookupTables: () => ({ data: [sampleTable], loading: false, refetch: vi.fn() }),
  useLookupUsage: () => ({ data: [] }),
  useLookupQuery: () => ({ mutate: vi.fn(), loading: false }),
  useAddLookupRows: () => ({ mutate: vi.fn() }),
  useUpdateLookupRow: () => ({ mutate: vi.fn() }),
  useDeleteLookupRow: () => ({ mutate: vi.fn() }),
  useDeleteLookupTable: () => ({ mutate: mocks.deleteTable }),
  useCreateLookupTable: () => ({ mutate: vi.fn() }),
  useCreateLookupTableFromSchema: () => ({ mutate: mocks.createFromSchema }),
  usePreviewUpload: () => ({ mutate: vi.fn() }),
  useLookupIngestion: () => ({ data: mocks.ingestion, loading: false, refetch: vi.fn() }),
  useUpsertLookupIngestion: () => ({ mutate: mocks.upsertIngestion, loading: false }),
  useDeleteLookupIngestion: () => ({ mutate: vi.fn() }),
  useTriggerLookupIngestion: () => ({ mutate: mocks.triggerIngestion, loading: false }),
  useToggleLookupIngestion: () => ({ mutate: vi.fn() }),
  useValidateCron: () => ({ mutate: vi.fn().mockResolvedValue({ valid: true, description: 'Daily', next_runs: [] }) }),
}));

import { LookupTableView } from './LookupTableView';
import { LookupTableCreate } from './LookupTableCreate';

function makeJob(overrides: Partial<ScheduledJob> = {}): ScheduledJob {
  return {
    id: 'job_1',
    name: 'threat_ips ingestion',
    cron_expression: '0 * * * *',
    url: 'https://feeds.example.com/ips.csv',
    auth_headers: undefined,
    connection_id: null,
    destination: { type: 'lookup', table_name: 'threat_ips', primary_key: 'ip', mode: 'replace' },
    parser_config: { format: 'csv', has_header: true },
    retry_policy: { max_retries: 3, retry_delay_secs: 60 },
    enabled: true,
    lookup_table_name: 'threat_ips',
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-10T00:00:00Z',
    ...overrides,
  };
}

describe('Lookup Table Scheduled Ingestion (Open URL & Preserved Auth)', () => {
  beforeEach(() => {
    mocks.ingestion = null;
    mocks.upsertIngestion.mockResolvedValue(makeJob());
    mocks.createFromSchema.mockResolvedValue({ name: 'feed_tbl' });
    mocks.triggerIngestion.mockResolvedValue({ status: 'success', records_ingested: 12 });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('hides VaultConnectionSelect and Manage credentials in LookupTableView and saves public URL ingestion cleanly', async () => {
    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/threat_ips']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Automated ingestion/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Configure ingestion' }));

    expect(screen.queryByTestId('lookup-ingestion-connection-select')).toBeNull();
    expect(screen.queryByText(/Manage credentials/i)).toBeNull();
    expect(screen.queryByText(/Add inline auth header/i)).toBeNull();
    expect(screen.queryByText('Vault connection')).toBeNull();

    fireEvent.change(screen.getByPlaceholderText('https://example.com/data.csv'), {
      target: { value: 'https://feeds.example.com/ips.csv' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const call = mocks.upsertIngestion.mock.calls[0][0];
    expect(call.request.url).toBe('https://feeds.example.com/ips.csv');
    expect(call.request.connection_id).toBeUndefined();
    expect(call.request.clear_connection_id).toBeUndefined();
    expect(call.request.auth_headers).toBeUndefined();
  });

  it('hides VaultConnectionSelect and Manage credentials in LookupTableCreate URL mode and saves open URL cleanly', async () => {
    render(
      <MemoryRouter>
        <LookupTableCreate />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByText('Import from URL'));

    expect(screen.queryByTestId('lookup-create-connection-select')).toBeNull();
    expect(screen.queryByText(/Manage credentials/i)).toBeNull();
    expect(screen.queryByText(/Add inline auth header/i)).toBeNull();

    fireEvent.change(screen.getByPlaceholderText('untitled_lookup_table'), {
      target: { value: 'feed_tbl' },
    });
    fireEvent.change(screen.getByPlaceholderText('https://intel.example.com/feeds/ips.csv'), {
      target: { value: 'https://feeds.example.com/data.csv' },
    });

    fireEvent.click(screen.getByRole('button', { name: 'Save table' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const call = mocks.upsertIngestion.mock.calls[0][0];
    expect(call.request.url).toBe('https://feeds.example.com/data.csv');
    expect(call.request.connection_id).toBeUndefined();
    expect(call.request.auth_headers).toBeUndefined();
  });

  it('omits connection_id and clear_connection_id on same-origin save so the backend preserves existing API-bound vault bindings atomically', async () => {
    mocks.ingestion = makeJob({
      connection_id: 'cred_saas_1',
      auth_headers: undefined,
    });

    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/threat_ips']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(await screen.findByText('Vault connection')).toBeTruthy();
    const notice = screen.getByTestId('vault-connection-notice');
    expect(notice.textContent).toContain('https://feeds.example.com');
    expect(screen.queryByTestId('lookup-ingestion-connection-select')).toBeNull();
    expect(screen.queryByText(/Manage credentials/i)).toBeNull();

    // Same-origin path update saves cleanly without echoing stale connection_id.
    fireEvent.change(screen.getByPlaceholderText('https://example.com/data.csv'), {
      target: { value: 'https://feeds.example.com/ips-v2.csv' },
    });
    expect(screen.queryByTestId('vault-origin-mismatch-error')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const savedCall = mocks.upsertIngestion.mock.calls[0][0];
    expect(savedCall.request.url).toBe('https://feeds.example.com/ips-v2.csv');
    expect(savedCall.request.connection_id).toBeUndefined();
    expect(savedCall.request.clear_connection_id).toBeUndefined();
  });

  it('blocks cross-origin URL changes on a vault-authenticated feed until the vault connection is explicitly detached', async () => {
    mocks.ingestion = makeJob({
      connection_id: 'cred_saas_1',
      url: 'https://feeds.example.com/ips.csv',
      auth_headers: undefined,
    });

    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/threat_ips']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    const urlInput = await screen.findByPlaceholderText('https://example.com/data.csv');

    // Redirecting to a different host while vault connection is bound must block Save.
    fireEvent.change(urlInput, {
      target: { value: 'https://public-third-party.example.org/ips.csv' },
    });
    const errorEl = screen.getByTestId('vault-origin-mismatch-error');
    expect(errorEl.textContent).toContain(
      'Changing the host on a vault-authenticated feed requires detaching the vault connection first.',
    );
    const saveBtn = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);
    fireEvent.click(saveBtn);
    expect(mocks.upsertIngestion).not.toHaveBeenCalled();

    // Detaching the vault connection clears the block and allows Save with clear_connection_id: true.
    fireEvent.click(screen.getByTestId('detach-vault-connection-btn'));
    expect(screen.queryByTestId('vault-origin-mismatch-error')).toBeNull();
    expect(saveBtn.disabled).toBe(false);

    // Toggling back ("Keep connection") re-engages the cross-origin guard.
    fireEvent.click(screen.getByTestId('detach-vault-connection-btn'));
    expect(screen.getByTestId('vault-origin-mismatch-error')).toBeTruthy();
    expect(saveBtn.disabled).toBe(true);

    // Detach again and save.
    fireEvent.click(screen.getByTestId('detach-vault-connection-btn'));
    fireEvent.click(saveBtn);

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const detachCall = mocks.upsertIngestion.mock.calls[0][0];
    expect(detachCall.request.url).toBe('https://public-third-party.example.org/ips.csv');
    expect(detachCall.request.connection_id).toBeUndefined();
    expect(detachCall.request.clear_connection_id).toBe(true);
  });

  it('locks pre-existing inline auth header key inputs as read-only while value is ***REDACTED*** (P3-3)', async () => {
    mocks.ingestion = makeJob({
      connection_id: null,
      auth_headers: { Authorization: '***REDACTED***' },
    });

    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/threat_ips']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.queryByTestId('lookup-ingestion-connection-select')).toBeNull();
    expect(screen.queryByTestId('legacy-inline-headers-hint')).toBeNull();

    const keyInput = (await screen.findByLabelText('Auth header name 1')) as HTMLInputElement;
    const valueInput = screen.getByLabelText('Auth header value 1') as HTMLInputElement;

    expect(keyInput.value).toBe('Authorization');
    expect(valueInput.value).toBe('***REDACTED***');
    expect(keyInput.readOnly).toBe(true);

    // Attempting to rename while value is redacted must be ignored so the secret is not silently dropped
    fireEvent.change(keyInput, { target: { value: 'X-Renamed' } });
    expect(keyInput.value).toBe('Authorization');

    // Entering a new unredacted value unlocks header renaming
    fireEvent.change(valueInput, { target: { value: 'Bearer fresh-token' } });
    expect(keyInput.readOnly).toBe(false);
    fireEvent.change(keyInput, { target: { value: 'X-API-Key' } });
    expect(keyInput.value).toBe('X-API-Key');
  });
});
