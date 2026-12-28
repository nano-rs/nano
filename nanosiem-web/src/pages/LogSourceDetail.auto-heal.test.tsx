// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6208: LogSourceDetail per-source Etch auto-heal (`Auto` / `Manual`) toggle.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { LogSource } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  source: null as LogSource | null,
  canEdit: true,
  refetch: vi.fn(),
  refetchDraftStatus: vi.fn(),
  updateLogSource: vi.fn(),
  toast: vi.fn(),
}));

function makeSource(overrides: Partial<LogSource> = {}): LogSource {
  return {
    id: 'lsrc_auto_heal_1',
    name: 'GitHub Webhook',
    namespace: 'default',
    timezone: 'UTC',
    source_type: 'github_webhook',
    match_values: ['github_webhook'],
    parser_vrl: '.class_uid = 6003',
    validated: true,
    deployed: true,
    deployed_at: '2026-12-26T10:00:00Z',
    first_deployed_at: '2026-12-20T10:00:00Z',
    enabled: true,
    auto_heal_enabled: true,
    lifecycle_status: 'active',
    stale_alert_enabled: false,
    stale_threshold_minutes: 60,
    source_parser_linked: false,
    created_at: '2026-12-20T10:00:00Z',
    updated_at: '2026-12-26T12:00:00Z',
    ...overrides,
  };
}

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/hooks/use-vrl-draft-guard', () => ({
  useVrlDraftGuard: () => ({ restorable: null, clear: vi.fn(), dismissRestorable: vi.fn() }),
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (perm: string) => (perm === 'log_sources:edit' ? mocks.canEdit : true),
  }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (x: unknown) => x,
  usePivtPage: () => {},
}));
vi.mock('@/hooks/use-api', () => ({
  useLogSource: () => ({ data: mocks.source, loading: false, refetch: mocks.refetch }),
  useLogSourceDeployments: () => ({ data: [], refetch: vi.fn() }),
  useLogSourceHealth: () => ({ data: null, refetch: vi.fn() }),
  useLogSourceDraftStatus: () => ({
    data: {
      log_source: mocks.source,
      has_draft_changes: false,
      active_version_number: 1,
      active_parser_vrl: '.class_uid = 6003',
      ocsf_attestation: { status: 'valid' },
    },
    refetch: mocks.refetchDraftStatus,
  }),
  useLogSourceVersions: () => ({ data: [], refetch: vi.fn() }),
  useUpdateLogSource: () => ({ mutate: mocks.updateLogSource, loading: false }),
  useToggleLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useValidateLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useValidateLogSourceVrl: () => ({ mutate: vi.fn(), loading: false }),
  useDeployLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useUndeployLogSource: () => ({ mutate: vi.fn(), loading: false }),
  usePublishLogSource: () => ({ mutate: vi.fn(), loading: false }),
  useDiscardLogSourceDraft: () => ({ mutate: vi.fn(), loading: false }),
  useMelodStatus: () => ({ data: null }),
}));
vi.mock('@/components/parser/OcsfForgePanel', () => ({
  OcsfForgePanel: () => <div data-testid="mock-forge-panel" />,
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {
    status: number;
    constructor(message = 'API Error', status = 500) {
      super(message);
      this.status = status;
    }
  },
  api: {
    search: vi.fn().mockResolvedValue({ results: [], total_count: 0 }),
    listSourceConfigs: vi.fn().mockResolvedValue([]),
    listRoutingRules: vi.fn().mockResolvedValue([]),
    getDeliveryStatus: vi.fn(),
    getLogSourceDependents: vi.fn().mockResolvedValue({
      source_types: ['github_webhook'],
      detections: [],
      saved_searches: [],
      detection_count: 0,
      saved_search_count: 0,
    }),
    getLogSourceHealthAlerts: vi.fn().mockResolvedValue({
      log_source_id: 'lsrc_auto_heal_1',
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
        source_id: 'lsrc_auto_heal_1',
        route_key: 'github_webhook',
        state: 'receiving',
        enabled: true,
        deployed: true,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 42,
        active_tokens: 1,
        tokens: [],
      }),
    },
    logSourceBackparse: {
      getStatus: vi.fn().mockResolvedValue(null),
    },
    getLogSourceHealthSeries: vi.fn().mockResolvedValue({
      log_source_id: 'lsrc_auto_heal_1',
      hours: 24,
      points: [],
      buckets: [],
      expected_low: 0,
      expected_high: 0,
      state: 'normal',
      smart_state: 'healthy',
    }),
  },
}));

import LogSourceDetail from './LogSourceDetail';

function renderDetail(initialPath = '/log-sources/lsrc_auto_heal_1') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/log-sources/:id" element={<LogSourceDetail />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('LogSourceDetail per-source Etch auto-heal mode (NAN-6208)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.canEdit = true;
    mocks.source = makeSource({ auto_heal_enabled: true });
    mocks.updateLogSource.mockResolvedValue(makeSource({ auto_heal_enabled: false }));
  });

  afterEach(() => {
    cleanup();
  });

  it('switches from Auto to Manual on Overview and shows Manual mode toast', async () => {
    renderDetail();

    const autoBtn = await screen.findByTestId('auto-heal-mode-auto');
    const manualBtn = screen.getByTestId('auto-heal-mode-manual');

    expect(autoBtn.getAttribute('aria-checked')).toBe('true');
    expect(manualBtn.getAttribute('aria-checked')).toBe('false');

    // Clicking the already-selected mode is a no-op.
    fireEvent.click(autoBtn);
    expect(mocks.updateLogSource).not.toHaveBeenCalled();

    fireEvent.click(manualBtn);
    await waitFor(() => {
      expect(mocks.updateLogSource).toHaveBeenCalledWith({
        id: 'lsrc_auto_heal_1',
        data: {
          auto_heal_enabled: false,
          expected_updated_at: '2026-12-26T12:00:00Z',
        },
      });
    });
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        description: "Manual mode — etch won't auto-update this parser",
      }),
    );
    expect(mocks.refetch).toHaveBeenCalled();
  });

  it('switches from Manual to Auto on Configuration tab and shows Auto-heal toast', async () => {
    mocks.source = makeSource({ auto_heal_enabled: false });
    mocks.updateLogSource.mockResolvedValue(makeSource({ auto_heal_enabled: true }));

    renderDetail('/log-sources/lsrc_auto_heal_1?tab=config');

    const autoBtn = await screen.findByTestId('auto-heal-mode-auto');
    const manualBtn = screen.getByTestId('auto-heal-mode-manual');
    expect(autoBtn.getAttribute('aria-checked')).toBe('false');
    expect(manualBtn.getAttribute('aria-checked')).toBe('true');

    fireEvent.click(autoBtn);
    await waitFor(() => {
      expect(mocks.updateLogSource).toHaveBeenCalledWith({
        id: 'lsrc_auto_heal_1',
        data: {
          auto_heal_enabled: true,
          expected_updated_at: '2026-12-26T12:00:00Z',
        },
      });
    });
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        description: 'Auto-heal enabled — etch keeps this parser up to date',
      }),
    );
  });

  it('disables toggle controls when user lacks log_sources:edit permission', async () => {
    mocks.canEdit = false;
    renderDetail();

    const autoBtn = await screen.findByTestId('auto-heal-mode-auto');
    const manualBtn = screen.getByTestId('auto-heal-mode-manual');
    expect((autoBtn as HTMLButtonElement).disabled).toBe(true);
    expect((manualBtn as HTMLButtonElement).disabled).toBe(true);
  });

  it('refreshes source state and shows retry toast on HTTP 409 optimistic concurrency conflict', async () => {
    const { ApiClientError } = await import('@/lib/api');
    mocks.updateLogSource.mockRejectedValue(
      new (ApiClientError as unknown as new (msg: string, status: number) => Error)(
        'Version conflict',
        409,
      ),
    );

    renderDetail();

    const manualBtn = await screen.findByTestId('auto-heal-mode-manual');
    fireEvent.click(manualBtn);

    await waitFor(() => {
      expect(mocks.refetch).toHaveBeenCalled();
      expect(mocks.refetchDraftStatus).toHaveBeenCalled();
    });
    expect(mocks.toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Source updated elsewhere',
        variant: 'destructive',
      }),
    );
  });
});
