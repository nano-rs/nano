// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6201: LogSourceDetail OCSF publish gate + Etch `logSourceId` / `onPromoted` wiring.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { LogSource } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  refetch: vi.fn(),
  refetchDraftStatus: vi.fn(),
  refetchVersions: vi.fn(),
  refetchHealth: vi.fn(),
  refetchDeployments: vi.fn(),
  publishLogSource: vi.fn(),
  deployLogSource: vi.fn(),
  search: vi.fn(),
  forgePromoteProps: vi.fn(),
  toast: vi.fn(),
}));

const sampleSource: LogSource = {
  id: 'lsrc_gcp_1',
  name: 'GCP Logging',
  namespace: 'default',
  timezone: 'UTC',
  source_type: 'gcp_logging',
  match_values: ['gcp_logging'],
  parser_vrl: '.class_uid = 6003',
  validated: true,
  deployed: true,
  deployed_at: '2026-12-26T10:00:00Z',
  first_deployed_at: '2026-12-20T10:00:00Z',
  enabled: true,
  lifecycle_status: 'active',
  stale_alert_enabled: false,
  stale_threshold_minutes: 60,
  source_parser_linked: false,
  created_at: '2026-12-20T10:00:00Z',
  updated_at: '2026-12-26T12:00:00Z',
};

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/hooks/use-vrl-draft-guard', () => ({
  useVrlDraftGuard: () => ({ restorable: null, clear: vi.fn(), dismissRestorable: vi.fn() }),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (x: unknown) => x,
  usePivtPage: () => {},
}));
vi.mock('@/hooks/use-api', () => ({
  useLogSource: () => ({ data: sampleSource, loading: false, refetch: mocks.refetch }),
  useLogSourceDeployments: () => ({ data: [], refetch: mocks.refetchDeployments }),
  useLogSourceHealth: () => ({ data: null, refetch: mocks.refetchHealth }),
  useLogSourceDraftStatus: () => ({
    data: {
      log_source: sampleSource,
      has_draft_changes: true,
      active_version_number: 1,
      active_parser_vrl: '. = .',
      ocsf_attestation: { status: 'none' },
    },
    refetch: mocks.refetchDraftStatus,
  }),
  useLogSourceVersions: () => ({ data: [], refetch: mocks.refetchVersions }),
  useUpdateLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useToggleLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useValidateLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useValidateLogSourceVrl: () => ({ mutate: vi.fn(), loading: false }),
  useDeployLogSource: () => ({ mutate: mocks.deployLogSource, loading: false }),
  useUndeployLogSource: () => ({ mutate: vi.fn(), loading: false }),
  usePublishLogSource: () => ({ mutate: mocks.publishLogSource, loading: false }),
  useDiscardLogSourceDraft: () => ({ mutate: vi.fn(), loading: false }),
  useMelodStatus: () => ({ data: null }),
}));
vi.mock('@/components/parser/OcsfForgePanel', () => ({
  OcsfForgePanel: (props: { logSourceId?: string; onPromoted?: () => void }) => {
    mocks.forgePromoteProps(props);
    return (
      <div data-testid="mock-forge-panel">
        <span data-testid="mock-forge-lsid">{props.logSourceId ?? ''}</span>
        <button type="button" onClick={() => props.onPromoted?.()}>
          Trigger promoted
        </button>
      </div>
    );
  },
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {
    status = 500;
  },
  api: {
    search: mocks.search,
    listSourceConfigs: vi.fn().mockResolvedValue([]),
    listRoutingRules: vi.fn().mockResolvedValue([]),
    getDeliveryStatus: vi.fn(),
    getLogSourceDependents: vi.fn().mockResolvedValue({
      source_types: ['gcp_logging'],
      detections: [],
      saved_searches: [],
      detection_count: 0,
      saved_search_count: 0,
    }),
    getLogSourceHealthAlerts: vi.fn().mockResolvedValue({
      log_source_id: 'lsrc_gcp_1',
      silent_enabled: false,
      silent_minutes: 30,
      volume_anomaly_enabled: false,
      parse_failure_enabled: false,
      parse_failure_pct: 5,
      notification_channel_id: null,
      notification_channel_name: null,
      last_silent_alert_at: null,
      last_volume_alert_at: null,
      last_parse_alert_at: null,
      updated_at: null,
    }),
    logSourceConnect: {
      getStatus: vi.fn().mockResolvedValue({
        source_id: 'lsrc_gcp_1',
        route_key: 'gcp_logging',
        state: 'receiving',
        enabled: true,
        deployed: true,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 120,
        active_tokens: 1,
        tokens: [],
      }),
    },
    logSourceBackparse: {
      getStatus: vi.fn().mockResolvedValue(null),
      start: vi.fn(),
      cancel: vi.fn(),
    },
    webhooks: { listWebhooks: vi.fn().mockResolvedValue([]) },
  },
}));

import { LogSourceDetail } from './LogSourceDetail';

function renderDetail(url = '/ingestion/log-sources/lsrc_gcp_1') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <Routes>
          <Route path="/ingestion/log-sources/:id" element={<LogSourceDetail />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;
  vi.clearAllMocks();
  mocks.publishLogSource.mockResolvedValue({ success: true, message: 'Published' });
  mocks.search.mockResolvedValue({
    results: [
      {
        raw_data: '{"logName":"projects/demo/logs/vpc","severity":"INFO"}',
        message: 'fallback summary',
      },
    ],
    total_count: 1,
    execution_time_ms: 5,
    fields: [],
  });
});

afterEach(cleanup);

describe('LogSourceDetail NAN-6201 publish gate & Etch wiring', () => {
  it('disables Publish submit until a sample is provided and loads a recent raw_data sample on demand', async () => {
    renderDetail('/ingestion/log-sources/lsrc_gcp_1');

    // Open Publish confirmation dialog from the DraftBanner.
    const bannerPublishBtn = await screen.findByRole('button', { name: 'Publish' });
    fireEvent.click(bannerPublishBtn);

    const dialog = await screen.findByRole('alertdialog');
    const confirmBtn = within(dialog).getByRole('button', { name: 'Publish' }) as HTMLButtonElement;
    expect(confirmBtn.disabled).toBe(true);

    // Click "Load recent sample" -> queries raw_data & message and enables Publish!
    fireEvent.click(within(dialog).getByTestId('ocsf-gate-load-recent-btn'));

    await waitFor(() =>
      expect(mocks.search).toHaveBeenCalledWith(
        expect.objectContaining({
          query: 'metadata.log_source="gcp_logging" | fields raw_data, message',
        }),
      ),
    );
    await waitFor(() => expect(confirmBtn.disabled).toBe(false));

    fireEvent.click(confirmBtn);
    await waitFor(() =>
      expect(mocks.publishLogSource).toHaveBeenCalledWith({
        id: 'lsrc_gcp_1',
        ocsf: {
          ocsfSampleLogs: ['{"logName":"projects/demo/logs/vpc","severity":"INFO"}'],
          acknowledgeUnattested: false,
        },
      }),
    );
  });

  it('skips empty row 0 ({}) and picks row 1 raw_data while ignoring stale responses after dialog close (P1-5 & P2-6)', async () => {
    renderDetail('/ingestion/log-sources/lsrc_gcp_1');

    fireEvent.click(await screen.findByRole('button', { name: 'Publish' }));
    const dialog = await screen.findByRole('alertdialog');

    mocks.search.mockResolvedValueOnce({
      results: [
        {},
        { raw_data: null, message: '   ' },
        { raw_data: '{"logName":"projects/demo/logs/row2"}\r{"part":2}' },
      ],
      total_count: 3,
      execution_time_ms: 4,
      fields: [],
    });

    fireEvent.click(within(dialog).getByTestId('ocsf-gate-load-recent-btn'));

    const sampleInput = within(dialog).getByPlaceholderText('Raw event') as HTMLTextAreaElement;
    await waitFor(() =>
      expect(sampleInput.value).toBe('{"logName":"projects/demo/logs/row2"} {"part":2}'),
    );

    // P2-6: Close dialog while a second recent-sample fetch is still in flight ->
    // reopening the dialog must NOT be populated by the stale response.
    let resolveStale!: (value: unknown) => void;
    mocks.search.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveStale = resolve;
        }),
    );

    fireEvent.click(within(dialog).getByTestId('ocsf-gate-load-recent-btn'));
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());

    resolveStale({
      results: [{ raw_data: '{"stale":"must_be_ignored"}' }],
      total_count: 1,
      execution_time_ms: 5,
      fields: [],
    });
    await Promise.resolve();

    // Reopen Publish dialog -> sample must remain empty and confirm button disabled!
    fireEvent.click(screen.getByRole('button', { name: 'Publish' }));
    const reopened = await screen.findByRole('alertdialog');
    const reopenedInput = within(reopened).getByPlaceholderText('Raw event') as HTMLTextAreaElement;
    expect(reopenedInput.value).toBe('');
    expect(
      (within(reopened).getByRole('button', { name: 'Publish' }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it('passes logSourceId to OcsfForgePanel and refetches source, draft, versions, and health on promotion', async () => {
    renderDetail('/ingestion/log-sources/lsrc_gcp_1?tab=forge');

    expect((await screen.findByTestId('mock-forge-lsid')).textContent).toBe('lsrc_gcp_1');
    fireEvent.click(screen.getByRole('button', { name: 'Trigger promoted' }));

    expect(mocks.refetch).toHaveBeenCalledTimes(1);
    expect(mocks.refetchDraftStatus).toHaveBeenCalledTimes(1);
    expect(mocks.refetchVersions).toHaveBeenCalledTimes(1);
    expect(mocks.refetchHealth).toHaveBeenCalledTimes(1);
  });
});
