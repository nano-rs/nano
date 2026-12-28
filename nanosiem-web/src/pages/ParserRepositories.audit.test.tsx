// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const state = vi.hoisted(() => ({
  permissions: new Set<string>(['parser_repositories:view']),
  airGap: false,
}));
const mocks = vi.hoisted(() => ({
  listRepositories: vi.fn(),
  listParsers: vi.fn(),
  batchImport: vi.fn(),
  getUpstreamDiff: vi.fn(),
  applyUpstreamUpdate: vi.fn(),
  dismissUpstreamUpdate: vi.fn(),
  deployLogSource: vi.fn(),
  publishLogSource: vi.fn(),
  listSourceConfigs: vi.fn(),
  forgeStatus: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (p: string) => state.permissions.has(p),
  }),
}));
vi.mock('@/hooks/use-air-gap', () => ({ useAirGap: () => state.airGap }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/use-api', () => ({
  useDeployLogSource: () => ({ mutate: mocks.deployLogSource, loading: false }),
  usePublishLogSource: () => ({ mutate: mocks.publishLogSource, loading: false }),
}));
vi.mock('@/lib/api', () => ({
  api: {
    parserRepositories: {
      listRepositories: mocks.listRepositories,
      listParsers: mocks.listParsers,
      batchImport: mocks.batchImport,
      getUpstreamDiff: mocks.getUpstreamDiff,
      applyUpstreamUpdate: mocks.applyUpstreamUpdate,
      dismissUpstreamUpdate: mocks.dismissUpstreamUpdate,
    },
    parsersForge: {
      status: mocks.forgeStatus,
      listProfiles: async () => ({ revision: '1', total: 0, profiles: [] }),
    },
    listSourceConfigs: mocks.listSourceConfigs,
  },
}));

import { ParserRepositories } from './ParserRepositories';
import { BatchImportParsersModal } from '@/components/parser-repositories/BatchImportParsersModal';
import { ParserUpstreamDiffModal } from '@/components/repositories/ParserUpstreamDiffModal';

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

beforeEach(() => {
  state.permissions = new Set(['parser_repositories:view']);
  state.airGap = false;
  mocks.listRepositories.mockReset().mockResolvedValue({ repositories: [] });
  mocks.listParsers.mockReset().mockResolvedValue([]);
  mocks.listSourceConfigs.mockReset().mockResolvedValue([]);
  mocks.forgeStatus.mockReset().mockResolvedValue({
    active_backend: 'deterministic_offline',
    via_melod: false,
    ocsf_version: '1.10.0',
    registry_generation: 1,
    total_parsers_loaded: 0,
    quarantined_fingerprints: 0,
    quarantined_events: 0,
    auto_forged_parsers: [],
    drift_telemetry: [],
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('ParserRepositories & modals audit fixes', () => {
  it('defaults to catalog (not forge) when user lacks parsers:view and surfaces query errors', async () => {
    mocks.listRepositories.mockRejectedValueOnce(new Error('repo store offline'));
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ParserRepositories />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Must not call forge status (which would 403 without parsers:view)
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy());
    expect(screen.getByRole('alert').textContent).toContain('repo store offline');
    expect(mocks.forgeStatus).not.toHaveBeenCalled();
  });

  it('renders per-item failure details in BatchImportParsersModal', async () => {
    mocks.batchImport.mockResolvedValue({
      imported: [],
      skipped: [],
      failed: [{ path: 'okta/system.yaml', error: 'Invalid VRL syntax on line 12' }],
    });
    render(
      <BatchImportParsersModal
        open
        repositoryId="repo-1"
        parsers={[
          {
            id: 'p1',
            repository_id: 'repo-1',
            name: 'okta_system',
            display_name: 'Okta System Log',
            file_path: 'okta/system.yaml',
            parser_vrl: '.class_uid = 3002',
            is_imported: false,
          } as never,
        ]}
        onOpenChange={vi.fn()}
        onSuccess={vi.fn()}
        getImportAccess={() => ({ allowed: true, missing: [], reason: null })}
      />,
    );

    const importBtn = screen.getByRole('button', { name: /Import/i });
    fireEvent.click(importBtn);

    await waitFor(() => expect(screen.getByText('okta/system.yaml')).toBeTruthy());
    expect(screen.getByText(/Invalid VRL syntax on line 12/)).toBeTruthy();
  });

  it('enables Apply Update in ParserUpstreamDiffModal when metadata changed even if VRL is identical', async () => {
    mocks.getUpstreamDiff.mockResolvedValue({
      log_source_id: 'lsrc_1',
      log_source_name: 'Okta',
      current_vrl: '.class_uid = 3002',
      upstream_vrl: '.class_uid = 3002',
      has_changes: true,
      repository_name: 'nano-rs/parsers',
      parser_path: 'okta.yaml',
    });
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ParserUpstreamDiffModal
            open
            logSourceId="lsrc_1"
            onOpenChange={vi.fn()}
            diffAccess={{ allowed: true, missing: [], reason: null }}
            dismissAccess={{ allowed: true, missing: [], reason: null }}
            applyAccess={{ allowed: true, missing: [], reason: null }}
            deployAccess={{ allowed: true, missing: [], reason: null }}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(/Metadata \/ routing changed/i)).toBeTruthy();
    const applyBtn = screen.getByRole('button', { name: /Apply Update/i }) as HTMLButtonElement;
    expect(applyBtn.disabled).toBe(false);
  });

  it('publishes upstream updates via usePublishLogSource and handles HTTP 200 success=false safely', async () => {
    mocks.getUpstreamDiff.mockResolvedValue({
      log_source_id: 'lsrc_1',
      log_source_name: 'Okta',
      current_vrl: '.class_uid = 3002',
      upstream_vrl: '.class_uid = 3002\n.severity_id = 2',
      has_changes: true,
      repository_name: 'nano-rs/parsers',
      parser_path: 'okta.yaml',
    });
    mocks.applyUpstreamUpdate.mockResolvedValue({
      needs_deploy: true,
      message: 'Draft updated',
    });
    mocks.publishLogSource.mockResolvedValueOnce({
      success: false,
      message: 'VRL validation failed on line 2',
    });

    const onOpenChange = vi.fn();
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ParserUpstreamDiffModal
            open
            logSourceId="lsrc_1"
            onOpenChange={onOpenChange}
            diffAccess={{ allowed: true, missing: [], reason: null }}
            dismissAccess={{ allowed: true, missing: [], reason: null }}
            applyAccess={{ allowed: true, missing: [], reason: null }}
            deployAccess={{ allowed: true, missing: [], reason: null }}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    expect(await screen.findByText(/VRL changed/i)).toBeTruthy();
    const applyBtn = screen.getByRole('button', { name: /Apply Update/i });
    fireEvent.click(applyBtn);

    const publishBtn = await screen.findByRole('button', { name: /Publish Now/i });
    fireEvent.click(publishBtn);

    await waitFor(() => expect(mocks.publishLogSource).toHaveBeenCalledWith({ id: 'lsrc_1' }));
    expect(mocks.deployLogSource).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalledWith(false);
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Publish failed',
        description: 'VRL validation failed on line 2',
        variant: 'destructive',
      }),
    );

    // Retry succeeds -> publishes, closes modal, and shows Published & deployed toast
    mocks.publishLogSource.mockResolvedValueOnce({
      success: true,
      message: 'Published',
    });
    fireEvent.click(publishBtn);
    await waitFor(() => expect(onOpenChange).toHaveBeenCalledWith(false));
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'Published & deployed' }),
    );
  });

  it('redirects legacy ?view=forge deep-links to /ingestion/log-sources?etch_parser=&revision= and omits the old toggle (NAN-6185)', async () => {
    function LocationEcho() {
      const loc = useLocation();
      return <div data-testid="redirected-loc">{`${loc.pathname}${loc.search}`}</div>;
    }

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/ingestion/log-sources/repositories?view=forge&parser=okta_ocsf&revision=3']}>
          <Routes>
            <Route path="/ingestion/log-sources/repositories" element={<ParserRepositories />} />
            <Route path="/ingestion/log-sources" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const echoed = await screen.findByTestId('redirected-loc');
    expect(echoed.textContent).toBe('/ingestion/log-sources?etch_parser=okta_ocsf&revision=3');
    expect(screen.queryByTestId('parsers-view-toggle')).toBeNull();
  });

  it('redirects legacy ?view=forge without a parser param to the fleet Etch workbench (?workbench=1) (Fable P1-5)', async () => {
    function LocationEcho() {
      const loc = useLocation();
      return <div data-testid="redirected-loc">{`${loc.pathname}${loc.search}`}</div>;
    }

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={['/ingestion/log-sources/repositories?view=forge']}>
          <Routes>
            <Route path="/ingestion/log-sources/repositories" element={<ParserRepositories />} />
            <Route path="/ingestion/log-sources" element={<LocationEcho />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const echoed = await screen.findByTestId('redirected-loc');
    expect(echoed.textContent).toBe('/ingestion/log-sources?workbench=1');
  });
});
