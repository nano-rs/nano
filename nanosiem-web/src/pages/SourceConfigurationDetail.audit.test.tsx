// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const state = vi.hoisted(() => ({
  permissions: new Set<string>([
    'source_configs:view',
    'source_configs:edit',
    'source_configs:deploy',
    'log_sources:view',
    'search:execute',
    'credentials:use',
  ]),
}));

const mocks = vi.hoisted(() => ({
  getSourceConfigWithRules: vi.fn(),
  listLogSources: vi.fn(),
  listSourceConfigTypes: vi.fn(),
  listCredentials: vi.fn(),
  updateSourceConfig: vi.fn(),
  testPullSource: vi.fn(),
  navigate: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('react-router-dom', async (orig) => {
  const actual = await orig<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => mocks.navigate };
});
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (p: string) => state.permissions.has(p),
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/use-document-title', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/contexts/BreadcrumbContext', () => ({
  useBreadcrumbTitle: () => {},
  useBreadcrumbContext: () => ({ setPageTitle: () => {}, pageTitle: null }),
}));
vi.mock('@/lib/api', () => ({
  api: {
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    getSourceConfigWithRules: mocks.getSourceConfigWithRules,
    listLogSources: mocks.listLogSources,
    listSourceConfigTypes: mocks.listSourceConfigTypes,
    listCredentials: mocks.listCredentials,
    updateSourceConfig: mocks.updateSourceConfig,
    testPullSource: mocks.testPullSource,
  },
}));

import SourceConfigurationDetail from './SourceConfigurationDetail';

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

const DEFAULT_ONLY_CONFIG = {
  id: 'sc_s3_default',
  name: 'CloudTrail Direct Bucket',
  description: 'Single-source pull via default_source_type',
  config_type: 'aws_s3',
  connection_config: { bucket: 'sec-logs', region: 'us-east-1', sqs_queue_url: 'https://sqs.us-east-1.amazonaws.com/1/q' },
  default_source_type: 'aws_cloudtrail',
  credential_id: 'cred_aws_1',
  enabled: true,
  deployed: true,
  routing_rules: [],
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
};

function renderDetail() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/ingestion/source-configurations/sc_s3_default']}>
        <Routes>
          <Route path="/ingestion/source-configurations/:id" element={<SourceConfigurationDetail />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  state.permissions = new Set([
    'source_configs:view',
    'source_configs:edit',
    'source_configs:deploy',
    'log_sources:view',
    'search:execute',
    'credentials:use',
  ]);
  mocks.getSourceConfigWithRules.mockReset().mockResolvedValue(DEFAULT_ONLY_CONFIG);
  mocks.listLogSources.mockReset().mockResolvedValue([
    {
      id: 'lsrc_ct',
      name: 'AWS CloudTrail',
      source_type: 'aws_s3',
      match_values: ['aws_cloudtrail'],
      dispatch_source_config_id: 'sc_s3_default',
      enabled: true,
      deployed: true,
    },
  ]);
  mocks.listSourceConfigTypes.mockReset().mockResolvedValue([
    { config_type: 'aws_s3', label: 'AWS S3', category: 'pull', supports_routing_rules: true },
  ]);
  mocks.listCredentials.mockReset().mockResolvedValue({ credentials: [] });
  mocks.navigate.mockReset();
  mocks.toast.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('SourceConfigurationDetail audit fixes', () => {
  it('uses default_source_type for View logs even when routing_rules is empty', async () => {
    renderDetail();
    const viewLogsBtn = (await screen.findByRole('button', { name: /View logs/i })) as HTMLButtonElement;
    await waitFor(() => expect(viewLogsBtn.disabled).toBe(false));
    fireEvent.click(viewLogsBtn);
    await waitFor(() => expect(mocks.navigate).toHaveBeenCalled());
    const navTarget = String(mocks.navigate.mock.calls[0][0]);
    expect(decodeURIComponent(navTarget)).toContain('metadata.log_source="aws_cloudtrail"');
  });

  it('guards listLogSources on log_sources:view and hides View logs without search:execute', async () => {
    state.permissions = new Set(['source_configs:view']);
    renderDetail();
    await screen.findByText('CloudTrail Direct Bucket');
    expect(mocks.listLogSources).not.toHaveBeenCalled();
    expect(screen.queryByRole('button', { name: /View logs/i })).toBeNull();
  });

  it('keeps connection edits on Esc but drops them on Cancel, and hides Save without edit rights (NAN-6169)', async () => {
    renderDetail();
    const open = async () => {
      fireEvent.click(await screen.findByRole('button', { name: 'Connection' }));
      return screen.findByRole('dialog', { name: 'Connection' });
    };
    const nameIn = (sheet: HTMLElement) =>
      within(sheet).getAllByRole('textbox')[0] as HTMLInputElement;

    let sheet = await open();
    expect(nameIn(sheet).value).toBe('CloudTrail Direct Bucket');
    fireEvent.change(nameIn(sheet), { target: { value: 'Renamed' } });
    fireEvent.keyDown(sheet, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Connection' })).toBeNull());

    sheet = await open();
    expect(nameIn(sheet).value).toBe('Renamed');
    fireEvent.click(within(sheet).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Connection' })).toBeNull());

    sheet = await open();
    expect(nameIn(sheet).value).toBe('CloudTrail Direct Bucket');
    expect(within(sheet).getByRole('button', { name: 'Save' })).toBeTruthy();

    cleanup();
    state.permissions = new Set(['source_configs:view']);
    renderDetail();
    sheet = await open();
    expect(within(sheet).queryByRole('button', { name: 'Save' })).toBeNull();
  });

  it('confirms before undeploying (NAN-6169)', async () => {
    renderDetail();
    fireEvent.click(await screen.findByRole('button', { name: 'Undeploy' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(within(dialog).getByText('Undeploy source config')).toBeTruthy();
    expect(within(dialog).getByRole('button', { name: 'Undeploy' })).toBeTruthy();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  });
});
