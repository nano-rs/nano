// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import type { CloudCredential, LookupTable, ScheduledJob } from '@/lib/api';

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
  credentials: [] as CloudCredential[],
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

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  return {
    ...actual,
    api: {
      listCredentials: vi.fn(async () => ({
        credentials: mocks.credentials,
        total: mocks.credentials.length,
      })),
    },
  };
});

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

const sampleCredentials: CloudCredential[] = [
  {
    id: 'cred_saas_1',
    name: 'Spur Feeds Token',
    provider: 'saas_api' as CloudCredential['provider'],
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cred_okta_1',
    name: 'Okta Directory API',
    provider: 'okta' as CloudCredential['provider'],
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cred_s3_ignored',
    name: 'AWS S3 CloudTrail Bucket',
    provider: 'aws_s3',
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cred_smtp_ignored',
    name: 'Corporate SMTP Relay',
    provider: 'smtp' as CloudCredential['provider'],
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cred_azblob_ignored',
    name: 'Legacy Azure Blob Archive',
    provider: 'azure_blob' as CloudCredential['provider'],
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
  {
    id: 'cred_hec_ignored',
    name: 'Legacy Splunk HEC Token',
    provider: 'splunk_hec' as CloudCredential['provider'],
    environment: 'prod',
    active_version: 1,
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
  },
];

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

describe('Lookup Table Scheduled Ingestion Connection Picker', () => {
  beforeEach(() => {
    mocks.credentials = sampleCredentials;
    mocks.ingestion = null;
    mocks.upsertIngestion.mockResolvedValue(makeJob());
    mocks.createFromSchema.mockResolvedValue({ name: 'feed_tbl' });
    mocks.triggerIngestion.mockResolvedValue({ status: 'success', records_ingested: 12 });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('filters credentials to HTTP/SaaS-compatible entries and binds connection_id without inline auth_headers', async () => {
    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/threat_ips']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Automated ingestion/i }));
    fireEvent.click(screen.getByRole('button', { name: 'Configure ingestion' }));

    const select = (await screen.findByTestId('lookup-ingestion-connection-select')) as HTMLSelectElement;
    await waitFor(() => {
      expect(select.innerHTML).toContain('Spur Feeds Token');
    });

    // HTTP/SaaS allow-listed credentials appear; non-HTTP providers (aws_s3, smtp, azure_blob, splunk_hec) are filtered out (R2-13)
    expect(select.innerHTML).toContain('Okta Directory API');
    expect(select.innerHTML).not.toContain('AWS S3 CloudTrail Bucket');
    expect(select.innerHTML).not.toContain('Corporate SMTP Relay');
    expect(select.innerHTML).not.toContain('Legacy Azure Blob Archive');
    expect(select.innerHTML).not.toContain('Legacy Splunk HEC Token');

    fireEvent.change(screen.getByPlaceholderText('https://example.com/data.csv'), {
      target: { value: 'https://feeds.example.com/ips.csv' },
    });
    fireEvent.change(select, { target: { value: 'cred_saas_1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const call = mocks.upsertIngestion.mock.calls[0][0];
    expect(call.request.connection_id).toBe('cred_saas_1');
    expect(call.request.auth_headers).toBeUndefined();
  });

  it('preserves legacy inline auth_headers backward compatibility and allows migrating to a saved connection', async () => {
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

    // Legacy inline headers hint and existing redacted header render cleanly
    const hint = await screen.findByTestId('legacy-inline-headers-hint');
    expect(hint.textContent).toContain('Using legacy inline auth headers');
    expect(screen.getByDisplayValue('Authorization')).toBeTruthy();

    // Selecting a saved connection + clicking "Clear legacy inline headers" migrates cleanly
    const select = screen.getByTestId('lookup-ingestion-connection-select') as HTMLSelectElement;
    await waitFor(() => expect(select.innerHTML).toContain('Spur Feeds Token'));

    fireEvent.change(select, { target: { value: 'cred_saas_1' } });
    expect(screen.queryByTestId('legacy-inline-headers-hint')).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Clear legacy inline headers' }));
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    const call = mocks.upsertIngestion.mock.calls[0][0];
    expect(call.request.connection_id).toBe('cred_saas_1');
    expect(call.request.auth_headers).toEqual({});
  });

  it('locks inline auth header key inputs as read-only while value is ***REDACTED*** (P3-3)', async () => {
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

  it('submits connection_id from LookupTableCreate URL mode', async () => {
    render(
      <MemoryRouter>
        <LookupTableCreate />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByText('Import from URL'));
    fireEvent.change(screen.getByPlaceholderText('untitled_lookup_table'), {
      target: { value: 'feed_tbl' },
    });
    fireEvent.change(screen.getByPlaceholderText('https://intel.example.com/feeds/ips.csv'), {
      target: { value: 'https://feeds.example.com/data.csv' },
    });

    const select = (await screen.findByTestId('lookup-create-connection-select')) as HTMLSelectElement;
    await waitFor(() => expect(select.innerHTML).toContain('Spur Feeds Token'));
    fireEvent.change(select, { target: { value: 'cred_saas_1' } });

    fireEvent.click(screen.getByRole('button', { name: 'save table' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledOnce());
    expect(mocks.upsertIngestion.mock.calls[0][0].request.connection_id).toBe('cred_saas_1');
    expect(mocks.upsertIngestion.mock.calls[0][0].request.auth_headers).toBeUndefined();
  });

  it('sends clear_connection_id: true (and omits connection_id) when detaching a bound vault connection, and omits clear_connection_id when unchanged (R2-26)', async () => {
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

    const select = (await screen.findByTestId('lookup-ingestion-connection-select')) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe('cred_saas_1'));

    // 1. Saving with the bound connection unchanged omits `clear_connection_id`
    fireEvent.change(screen.getByPlaceholderText('https://example.com/data.csv'), {
      target: { value: 'https://feeds.example.com/ips-v2.csv' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledTimes(1));
    const unchangedCall = mocks.upsertIngestion.mock.calls[0][0];
    expect(unchangedCall.request.connection_id).toBe('cred_saas_1');
    expect(unchangedCall.request.clear_connection_id).toBeUndefined();

    // 2. Switching dropdown back to None/Manual sends `clear_connection_id: true` and omits `connection_id`
    fireEvent.change(select, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledTimes(2));
    const detachCall = mocks.upsertIngestion.mock.calls[1][0];
    expect(detachCall.request.clear_connection_id).toBe(true);
    expect(detachCall.request.connection_id).toBeUndefined();

    // 3. Subsequent save while still unbound omits both `connection_id` and `clear_connection_id`
    fireEvent.change(screen.getByPlaceholderText('https://example.com/data.csv'), {
      target: { value: 'https://feeds.example.com/ips-v3.csv' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(mocks.upsertIngestion).toHaveBeenCalledTimes(3));
    const postDetachCall = mocks.upsertIngestion.mock.calls[2][0];
    expect(postDetachCall.request.clear_connection_id).toBeUndefined();
    expect(postDetachCall.request.connection_id).toBeUndefined();
  });
});
