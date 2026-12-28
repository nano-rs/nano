// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6188 Screen 5 (Source Detail components):
 * - SourceDeliveryStrip: 4-card delivery path strip wired to GET /api/log-sources/{id}/dependents
 * - LogSourceHealthView: "Learning normal volume..." badge anchored on firstDeployedAt (< 7d)
 * - SourceHealthAlertsPanel: "Tell me when" GET / PUT /api/log-sources/{id}/health-alerts + channel filtering
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { LogSource, LogSourceHealthSeries } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  getDependents: vi.fn(),
  getHealthAlerts: vi.fn(),
  updateHealthAlerts: vi.fn(),
  listWebhooks: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({ field: () => 'metadata.log_source' }),
}));
vi.mock('@/lib/api', () => ({
  api: {
    getLogSourceDependents: mocks.getDependents,
    getLogSourceHealthAlerts: mocks.getHealthAlerts,
    updateLogSourceHealthAlerts: mocks.updateHealthAlerts,
    webhooks: {
      listWebhooks: mocks.listWebhooks,
    },
  },
}));

import { SourceDeliveryStrip } from '@/components/log-sources/SourceDeliveryStrip';
import { SourceHealthAlertsPanel } from '@/components/log-sources/SourceHealthAlertsPanel';
import { LogSourceHealthView } from '@/components/log-sources/LogSourceHealthChart';

const SAMPLE_SOURCE: LogSource = {
  id: 'lsrc_okta',
  name: 'Okta System Log',
  namespace: 'default',
  timezone: 'UTC',
  source_type: 'okta_system_log',
  parser_vrl: '.',
  validated: true,
  deployed: true,
  deployed_at: '2026-12-23T00:00:00Z',
  first_deployed_at: '2026-12-23T00:00:00Z',
  enabled: true,
  stale_alert_enabled: false,
  stale_threshold_minutes: 60,
  source_parser_linked: true,
  created_at: '2026-12-23T00:00:00Z',
  updated_at: '2026-12-23T00:00:00Z',
};

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  } as unknown as typeof ResizeObserver;

  mocks.getDependents.mockReset().mockResolvedValue({
    source_types: ['okta_system_log'],
    detections: [
      { id: 'rule_mfa', name: 'Okta MFA Fatigue', kind: 'detection_rule', severity: 'high', status: 'live' },
    ],
    saved_searches: [
      { id: 'ss_admin', name: 'Okta Admin Changes', kind: 'saved_search' },
    ],
    detection_count: 1,
    saved_search_count: 1,
  });
  mocks.getHealthAlerts.mockReset().mockResolvedValue({
    log_source_id: 'lsrc_okta',
    silent_enabled: true,
    silent_minutes: 30,
    volume_anomaly_enabled: false,
    parse_failure_enabled: true,
    parse_failure_pct: 2.0,
    notification_channel_id: null,
    notification_channel_name: null,
    last_silent_alert_at: null,
    last_volume_alert_at: null,
    last_parse_alert_at: null,
    updated_at: null,
  });
  mocks.updateHealthAlerts.mockReset().mockImplementation(async (_id, payload) => ({
    log_source_id: 'lsrc_okta',
    ...payload,
    notification_channel_name: payload.notification_channel_id ? 'SOC Slack' : null,
    last_silent_alert_at: null,
    last_volume_alert_at: null,
    last_parse_alert_at: null,
    updated_at: new Date().toISOString(),
  }));
  mocks.listWebhooks.mockReset().mockResolvedValue([
    { id: 'wh_slack', name: 'SOC Slack', channel_type: 'slack', enabled: true },
    { id: 'wh_email', name: 'Email Relay', channel_type: 'email', enabled: true },
    { id: 'wh_disabled', name: 'Disabled Hook', channel_type: 'webhook', enabled: false },
  ]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('LogSourceDetail Screen 5 components (NAN-6188)', () => {
  it('renders 4-card delivery path strip and expands clickable dependents breakdown', async () => {
    const onOpenParser = vi.fn();
    wrap(
      <SourceDeliveryStrip
        source={SAMPLE_SOURCE}
        connect={{
          source_id: 'lsrc_okta',
          route_key: 'okta_system_log',
          state: 'receiving',
          enabled: true,
          deployed: true,
          lifecycle_status: 'active',
          push_capable: true,
          events_24h: 2400,
          active_tokens: 1,
          current_rate_per_min: 18.5,
          health_state: 'receiving',
          parsed_pct: 99.6,
          tokens: [],
        }}
        activeVersion={3}
        onOpenParserTab={onOpenParser}
      />,
    );

    expect(screen.getByTestId('delivery-card-arrives').textContent).toContain('18.5 ev/min');
    expect(screen.getByTestId('delivery-card-credential').textContent).toContain('1 active ingest token');
    expect(screen.getByTestId('delivery-card-parser').textContent).toContain('Active parser (v3)');
    expect(screen.getByTestId('delivery-card-parser').textContent).toContain('99.6% parsed');

    await waitFor(() =>
      expect(screen.getByTestId('delivery-card-used-by').textContent).toContain('1 detection rule'),
    );

    fireEvent.click(screen.getByTestId('delivery-card-used-by'));
    const breakdown = screen.getByTestId('source-dependents-breakdown');
    expect(breakdown.textContent).toContain('Okta MFA Fatigue');
    expect(breakdown.textContent).toContain('Okta Admin Changes');
  });

  it('shows Learning normal volume state anchored on firstDeployedAt matching backend 3-day window', () => {
    const series: LogSourceHealthSeries = {
      log_source_id: 'lsrc_okta',
      log_source_name: 'Okta System Log',
      source_slugs: ['okta_system_log'],
      window_hours: 24,
      state: 'learning',
      baseline_days: 2,
      baseline_days_required: 3,
      last_event_at: '2026-12-25T20:00:00Z',
      points: [
        { hour: '2026-12-25T19:00:00Z', events: 100, expected: null, low: null, high: null, assessment: 'no_baseline' },
        { hour: '2026-12-25T20:00:00Z', events: 140, expected: null, low: null, high: null, assessment: 'no_baseline' },
      ],
      segments_available: true,
      segments: [],
    };

    wrap(
      <LogSourceHealthView
        source={series}
        firstDeployedAt="2026-12-23T00:00:00Z"
        normalRangeReady={false}
        baselineDaysObserved={2}
      />,
    );

    const learning = screen.getByTestId('health-learning-normal-volume');
    expect(learning.textContent).toContain('Learning normal volume');
    expect(learning.textContent).toContain('2 of 3 days');
    expect(learning.textContent).toContain('First deployed');
  });

  it('distinguishes dependents fetch error from zero dependents', async () => {
    mocks.getDependents.mockRejectedValueOnce(new Error('503 unavailable'));
    wrap(
      <SourceDeliveryStrip
        source={SAMPLE_SOURCE}
        connect={null}
        onOpenParserTab={vi.fn()}
      />,
    );

    await waitFor(() =>
      expect(screen.getByTestId('delivery-card-used-by').textContent).toContain(
        'Dependents unavailable',
      ),
    );
  });

  it('loads and saves Tell me when health alerts via GET and PUT', async () => {
    wrap(<SourceHealthAlertsPanel logSourceId="lsrc_okta" canEdit />);

    const minutesInput = (await screen.findByTestId('health-alert-silent-minutes')) as HTMLInputElement;
    expect(minutesInput.value).toBe('30');
    expect((screen.getByTestId('health-alerts-save-btn') as HTMLButtonElement).disabled).toBe(true);

    // Modify silence window and enable volume anomaly alert
    fireEvent.change(minutesInput, { target: { value: '45' } });
    fireEvent.click(screen.getByTestId('health-alert-volume-toggle'));

    const saveBtn = screen.getByTestId('health-alerts-save-btn') as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(false);
    fireEvent.click(saveBtn);

    await waitFor(() => expect(mocks.updateHealthAlerts).toHaveBeenCalledTimes(1));
    expect(mocks.updateHealthAlerts).toHaveBeenCalledWith('lsrc_okta', {
      silent_enabled: true,
      silent_minutes: 45,
      volume_anomaly_enabled: true,
      parse_failure_enabled: true,
      parse_failure_pct: 2,
      notification_channel_id: null,
    });
  });
});
