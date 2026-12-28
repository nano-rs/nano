// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6188 Screen 1 (Log Sources Home):
 * - "Needs you" priority card for volume_dropped, silent_unexpected, not_parsed, unbound tokens
 * - Inline 24h SVG sparklines on both active and quiet/zero rows
 * - Reconciled filter pills (Receiving + Quiet + Never sent + Paused === All)
 * - Header actions: All credentials + Connect a source
 * - Corrected 60m rolling ingest rate in footer
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import type { LogSourceConnectStatus } from '@/lib/api/log-source-connect';

const mocks = vi.hoisted(() => ({
  sources: [] as Array<Record<string, unknown>>,
  connectStatuses: [] as LogSourceConnectStatus[],
  unboundTokens: [] as Array<Record<string, unknown>>,
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: () => true,
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }), toast: vi.fn() }));
vi.mock('@/hooks/use-api', () => ({
  useLogSources: () => ({ data: mocks.sources, loading: false, refetch: vi.fn() }),
  useIngestionHistory: () => ({ data: [] }),
  useDeleteLogSource: () => ({ mutate: vi.fn() }),
  useToggleLogSource: () => ({ mutate: vi.fn() }),
  useDeployLogSource: () => ({ mutate: vi.fn() }),
  useUndeployLogSource: () => ({ mutate: vi.fn() }),
}));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/components/log-sources/IngestionActivityChart', () => ({
  IngestionActivityChart: () => null,
}));
vi.mock('@/components/add-data/LogSourcesPageShell', () => ({
  LogSourcesPageShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    logSourceConnect: {
      listStatus: async () => mocks.connectStatuses,
      listUnassigned: async () => ({
        window_hours: 24,
        install_token_mode: 'per_source',
        sources: [],
        unbound_tokens: mocks.unboundTokens,
      }),
      convert: vi.fn(),
    },
    listSourceConfigs: async () => [],
    connectorFeeds: { list: async () => [] },
    sourceScopes: { listRestricted: async () => ({ restricted: [] }) },
    addFeedSessions: { list: async () => ({ can_manage_all: false, sessions: [] }), discard: vi.fn() },
    parsersForge: {
      status: async () => ({
        active_backend: 'deterministic_offline',
        via_melod: false,
        ocsf_version: '1.10.0',
        registry_generation: 1,
        total_parsers_loaded: 0,
        quarantined_fingerprints: 0,
        quarantined_events: 0,
        quarantined_entries: [],
        auto_forged_parsers: [],
        persisted_parsers: [],
        drift_telemetry: [],
      }),
    },
  },
}));

import { LogSources } from './LogSources';

const NOW = new Date().toISOString();

function makeSource(id: string, name: string, sourceType: string, enabled = true) {
  return {
    id,
    name,
    source_type: sourceType,
    match_values: [sourceType],
    enabled,
    deployed: true,
    lifecycle_status: 'active',
    validated: true,
    namespace: 'default',
    created_at: NOW,
    updated_at: NOW,
    deployed_at: NOW,
  };
}

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/ingestion/log-sources']}>
        <LogSources />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocks.sources = [
    makeSource('lsrc_ok', 'Okta System Log', 'okta_system_log', true),
    makeSource('lsrc_drop', 'AWS CloudTrail', 'aws_cloudtrail', true),
    makeSource('lsrc_silent', 'Palo Alto Firewall', 'palo_alto', true),
    makeSource('lsrc_quiet', 'Break-glass Admin', 'break_glass', true),
    makeSource('lsrc_never', 'New Staging App', 'staging_app', true),
    makeSource('lsrc_paused', 'Legacy Syslog', 'legacy_syslog', false),
  ];
  mocks.connectStatuses = [
    {
      source_id: 'lsrc_ok',
      route_key: 'okta_system_log',
      state: 'receiving',
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      push_capable: false,
      events_24h: 14_200,
      last_seen: NOW,
      active_tokens: 0,
      hourly_24h: [
        { hour_utc: '2026-12-25T20:00:00Z', events: 500, normal_low: 400, normal_high: 700 },
        { hour_utc: '2026-12-25T21:00:00Z', events: 620, normal_low: 420, normal_high: 750 },
      ],
      current_rate_per_min: 10.4,
      health_state: 'receiving',
      parsed_pct: 99.8,
    },
    {
      source_id: 'lsrc_drop',
      route_key: 'aws_cloudtrail',
      state: 'receiving',
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      push_capable: false,
      events_24h: 400,
      last_seen: NOW,
      active_tokens: 0,
      hourly_24h: [
        { hour_utc: '2026-12-25T20:00:00Z', events: 350, normal_low: 900, normal_high: 1500 },
        { hour_utc: '2026-12-25T21:00:00Z', events: 50, normal_low: 900, normal_high: 1500 },
      ],
      current_rate_per_min: 1.6,
      health_state: 'volume_dropped',
      health_reason: 'Volume dropped 85% below 7-day normal',
      parsed_pct: 100,
    },
    {
      source_id: 'lsrc_silent',
      route_key: 'palo_alto',
      state: 'no_recent_data',
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      push_capable: true,
      events_24h: 0,
      last_seen: '2026-12-24T00:00:00Z',
      active_tokens: 1,
      hourly_24h: [],
      current_rate_per_min: 0,
      health_state: 'silent_unexpected',
      health_reason: 'No events for 24h (usually ~200/hr)',
      parsed_pct: null,
    },
    {
      source_id: 'lsrc_quiet',
      route_key: 'break_glass',
      state: 'no_recent_data',
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      push_capable: true,
      events_24h: 0,
      last_seen: '2026-12-23T00:00:00Z',
      active_tokens: 1,
      hourly_24h: [],
      current_rate_per_min: 0,
      health_state: 'quiet_normal',
      parsed_pct: null,
    },
    {
      source_id: 'lsrc_never',
      route_key: 'staging_app',
      state: 'awaiting_data',
      enabled: true,
      deployed: true,
      lifecycle_status: 'active',
      push_capable: true,
      events_24h: 0,
      last_seen: null,
      active_tokens: 0,
      hourly_24h: [],
      current_rate_per_min: 0,
      health_state: 'never_sent',
      parsed_pct: null,
    },
    {
      source_id: 'lsrc_paused',
      route_key: 'legacy_syslog',
      state: 'disabled',
      enabled: false,
      deployed: false,
      lifecycle_status: 'active',
      push_capable: true,
      events_24h: 0,
      last_seen: null,
      active_tokens: 0,
      hourly_24h: [],
      current_rate_per_min: 0,
      health_state: 'never_sent',
      parsed_pct: null,
    },
  ];
  mocks.unboundTokens = [
    { credential_id: 'tok_1', name: 'old-fw-token', token_prefix: 'nit_abc', state: 'unbound', revocable: true, created_at: NOW },
  ];
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('LogSources Screen 1 onboarding redesign (NAN-6188)', () => {
  it('renders Needs you card, 24h sparklines, reconciled filter pill counts, header CTAs, and 60m rolling rate', async () => {
    renderPage();

    // Needs you priority card surfaces silent_unexpected, volume_dropped, and unbound token (NOT quiet_normal).
    const needsYou = await screen.findByTestId('log-sources-needs-you');
    expect(within(needsYou).getByText('Palo Alto Firewall')).toBeTruthy();
    expect(within(needsYou).getByText('AWS CloudTrail')).toBeTruthy();
    expect(within(needsYou).getByText(/1 unbound ingest token/i)).toBeTruthy();
    expect(within(needsYou).queryByText('Break-glass Admin')).toBeNull();

    // Header CTAs: All credentials & Connect a source
    expect(screen.getByTestId('log-sources-all-credentials').getAttribute('href')).toBe(
      '/ingestion/log-sources/credentials',
    );
    expect(screen.getByTestId('log-sources-connect-source').textContent).toContain('Connect a source');

    // Reconciled filter pills: Receiving (2) + Quiet (2) + Never sent (1) + Paused (1) === All (6)
    const allCount = Number(screen.getByTestId('log-sources-filter-all').textContent?.match(/\d+/)?.[0]);
    const recCount = Number(screen.getByTestId('log-sources-filter-receiving').textContent?.match(/\d+/)?.[0]);
    const quietCount = Number(screen.getByTestId('log-sources-filter-quiet').textContent?.match(/\d+/)?.[0]);
    const neverCount = Number(screen.getByTestId('log-sources-filter-never_sent').textContent?.match(/\d+/)?.[0]);
    const pausedCount = Number(screen.getByTestId('log-sources-filter-paused').textContent?.match(/\d+/)?.[0]);
    expect(allCount).toBe(6);
    expect(recCount).toBe(2);
    expect(quietCount).toBe(2);
    expect(neverCount).toBe(1);
    expect(pausedCount).toBe(1);
    expect(recCount + quietCount + neverCount + pausedCount).toBe(allCount);

    // Every row renders a 24h SVG sparkline AND preserves data-testid="connect-line" for E2E parity
    expect(screen.getAllByTestId('source-sparkline')).toHaveLength(6);
    expect(screen.getAllByTestId('connect-line').length).toBeGreaterThanOrEqual(5);

    // Summary footer shows summed 60m rolling rate (10.4 + 1.6 = 12 /min) without duplicate receiving count
    await waitFor(() =>
      expect(screen.getByTestId('log-sources-rolling-rate').textContent).toContain('12 /min'),
    );
    expect(screen.getByTestId('log-sources-summary-footer').textContent).not.toContain('receiving');

    // Clicking "Quiet" filters strictly to the 2 quiet sources
    fireEvent.click(screen.getByTestId('log-sources-filter-quiet'));
    const rows = screen.getAllByTestId('log-source-row');
    expect(rows).toHaveLength(2);
    expect(screen.getByText('Palo Alto Firewall')).toBeTruthy();
    expect(screen.getByText('Break-glass Admin')).toBeTruthy();
    expect(screen.queryByText('Okta System Log')).toBeNull();
  });

  it('preserves distinct Unvalidated and Ready (not deployed) lifecycle labels instead of collapsing to Never sent', async () => {
    mocks.sources = [
      { ...makeSource('lsrc_unval', 'Unvalidated Parser', 'unval_src', true), validated: false, deployed: false },
      { ...makeSource('lsrc_ready', 'Ready Parser', 'ready_src', true), validated: true, deployed: false },
    ];
    mocks.connectStatuses = [
      {
        source_id: 'lsrc_unval',
        route_key: 'unval_src',
        state: 'awaiting_data',
        enabled: true,
        deployed: false,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 0,
        last_seen: null,
        active_tokens: 0,
        health_state: 'never_sent',
      },
      {
        source_id: 'lsrc_ready',
        route_key: 'ready_src',
        state: 'awaiting_data',
        enabled: true,
        deployed: false,
        lifecycle_status: 'active',
        push_capable: true,
        events_24h: 0,
        last_seen: null,
        active_tokens: 0,
        health_state: 'never_sent',
      },
    ];
    mocks.unboundTokens = [];

    renderPage();
    expect(await screen.findByText('Unvalidated')).toBeTruthy();
    expect(screen.getByText('Ready (not deployed)')).toBeTruthy();
    await waitFor(() => expect(screen.getAllByTestId('connect-line')).toHaveLength(2));
  });
});
