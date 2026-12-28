// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * UI audit batch-1 checks for SIEM Health:
 * - UI-008: single primary "Run health check" button; no duplicate "re-analyze" / "re-check" in Narrative.
 * - UI-012: 50-79 maps to "needs attention", <25 to "down" (never "warming · IDLE" or "silent"),
 *   overall headline is never calmer than the worst stage, and "idle" stays only on zero-traffic stages.
 * - UI-029: user-facing storage copy uses "nano/spool" instead of "nanostore".
 * - UI-033: Health cards use rounded-md instead of rounded-xl.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { SIEM_HEALTH_LATEST_KEY } from '@/hooks/use-api';
import type { SiemHealthReport } from '@/lib/api/siem-health';

const reportRef = vi.hoisted(() => ({ current: null as SiemHealthReport | null, error: null as unknown }));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: () => true,
    hasAnyPermission: () => true,
    user: { id: 'u1', name: 'Admin' },
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'enterprise',
    version: 'test',
    capabilities: { melod: true, siemHealth: true },
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({ isOcsf: true, field: (k: string) => k }),
}));
vi.mock('@/components/system-health/SystemHealthEventsPanel', () => ({ SystemHealthEventsPanel: () => null }));
vi.mock('@/components/log-sources/LogSourceHealthChart', () => ({ LogSourceHealthList: () => null }));
vi.mock('@/lib/api', () => ({
  api: {
    getSiemHealthLatest: async () => {
      if (reportRef.error) throw reportRef.error;
      return reportRef.current;
    },
    triggerSiemHealthCheck: vi.fn(),
    siemHealth: {
      listSuppressions: async () => ({ suppressions: [] }),
      createSuppression: vi.fn(),
      deactivateSuppression: vi.fn(),
    },
  },
}));

import {
  headlineForHealth,
  overallStatusFromReport,
  SiemHealth,
  statusFromScore,
  synthesizeStageRecommendations,
} from './SiemHealth';

function sampleReport(overrides: Partial<SiemHealthReport> = {}): SiemHealthReport {
  return {
    id: 'rep_1',
    created_at: '2026-12-22T18:00:00Z',
    duration_ms: 420,
    overall_score: 78,
    ingestion_score: 95,
    parsing_score: 92,
    enrichment_score: 0,
    detection_score: 90,
    alerting_score: 70,
    summary: 'Enrichment pipeline is down.',
    recommendations: [],
    metrics: {
      ingestion: {
        total_events_24h: 12000,
        total_events_prior_24h: 11500,
        source_volumes: [{ source_type: 'aws_cloudtrail', count_24h: 12000, count_prior_24h: 11500 }],
        silent_sources: [],
        removed_sources: [],
      },
      audit_durability: { overdue: 2, oldest_pending_age_secs: 600, deferred_24h: 1, recorded_24h: 50 },
      parsing: { field_coverage: [], high_ext_sources: [] },
      enrichment: { geoip_fill_pct: 0, asn_fill_pct: 0, ioc_hit_pct: 0, identity_fill_pct: 0, per_source_coverage: [] },
      detection: { total_enabled_rules: 12, stale_rules: [], noisy_rules: [], alerts_24h_by_severity: [] },
      alerting: { total_alerts_24h: 0, total_alerts_prior_24h: 0, by_status: {}, mean_mtta_minutes: null },
    },
    ...overrides,
  } as unknown as SiemHealthReport;
}

function renderHealth() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <SiemHealth />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...view, qc };
}

beforeEach(() => {
  reportRef.current = sampleReport();
  reportRef.error = null;
});
afterEach(cleanup);

// The left rail refreshes the same query in the background (NAN-6183).
describe('SIEM Health when loading the report fails', () => {
  it('keeps the loaded report on screen when a later refresh fails, and recovers', async () => {
    const { qc } = renderHealth();
    await screen.findByTestId('siem-health-overall-score');

    reportRef.error = { status: 503, message: 'unavailable' };
    await act(() => qc.refetchQueries({ queryKey: SIEM_HEALTH_LATEST_KEY }));
    expect((await screen.findByRole('alert')).textContent).toContain('Could not load the latest health report');
    expect(screen.getByTestId('siem-health-overall-score')).toBeTruthy();
    expect(screen.queryByText('Health report unavailable')).toBeNull();

    reportRef.error = null;
    await act(() => qc.refetchQueries({ queryKey: SIEM_HEALTH_LATEST_KEY }));
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    expect(screen.getByTestId('siem-health-overall-score')).toBeTruthy();
  });

  it('shows the full error page when no report has loaded', async () => {
    reportRef.error = { status: 503, message: 'unavailable' };
    renderHealth();
    expect(await screen.findByText('Health report unavailable')).toBeTruthy();
    expect(screen.queryByTestId('siem-health-overall-score')).toBeNull();
  });
});

describe('SIEM Health status mapping (UI-012)', () => {
  it('maps 50-79 to attention by default, idle only for zero-traffic stages, and <25 to down', () => {
    expect(statusFromScore(90)).toBe('ok');
    expect(statusFromScore(78)).toBe('attention');
    expect(statusFromScore(50)).toBe('attention');
    expect(statusFromScore(65, { zeroTraffic: true })).toBe('idle');
    expect(statusFromScore(40, { zeroTraffic: true })).toBe('degraded');
    expect(statusFromScore(10, { zeroTraffic: true })).toBe('down');
    expect(statusFromScore(24)).toBe('down');
  });

  it('never reports an overall status calmer than the worst non-idle stage and never reports overall idle', () => {
    expect(overallStatusFromReport(78, ['ok', 'ok', 'down', 'ok', 'idle'])).toBe('down');
    expect(overallStatusFromReport(85, ['ok', 'degraded', 'ok', 'ok', 'ok'])).toBe('degraded');
    expect(overallStatusFromReport(88, ['ok', 'ok', 'ok', 'ok', 'idle'])).toBe('ok');
    expect(overallStatusFromReport(72, ['ok', 'ok', 'ok', 'ok', 'idle'])).toBe('attention');
    expect(overallStatusFromReport(15, ['down', 'down', 'down', 'down', 'down'])).toBe('down');
  });

  it('names the affected non-core stage (Enrichment is down) and synthesizes an actionable row linking to its section (UI-011, UI-025)', async () => {
    const { container } = renderHealth();
    await screen.findByTestId('siem-health-overall-score');
    const heading = screen.getByRole('heading', { level: 1 });
    // Enrichment is 0 while Ingestion (95) and Parsing (92) are healthy -> name Enrichment!
    expect(heading.textContent).toContain('Enrichment is down');
    expect(heading.textContent).not.toContain('Pipeline is down');
    expect(heading.textContent).not.toMatch(/warming|silent|IDLE/i);

    // Zero-traffic Alerting stage with score 70 stays Idle on its stage card.
    expect(screen.getByText('Idle')).toBeTruthy();
    // No zero-padded ordinals or pulsing dots.
    expect(container.textContent).not.toMatch(/stage 01/i);
    expect(container.querySelectorAll('.animate-ping').length).toBe(0);

    // UI-008: only the primary "Run health check" button exists, no "re-analyze" or "re-check".
    expect(screen.getByRole('button', { name: /Run health check/ })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /re-analyze|re-check/i })).toBeNull();

    // UI-033: Health cards use rounded-md, never rounded-xl.
    expect(container.querySelectorAll('.rounded-xl').length).toBe(0);

    // UI-029: audit backlog displays nano/spool, not nanostore (visible on default Ingestion stage).
    expect(screen.getByText('Security audit events awaiting nano/spool')).toBeTruthy();
    expect(container.textContent).not.toMatch(/nanostore/i);

    // UI-011: with recommendations empty and Enrichment down, synthesize an actionable row linking to Enrichment.
    expect(screen.queryByText('No recommendations at this time.')).toBeNull();
    const inspectBtn = screen.getByTestId('inspect-stage-enrichment');
    expect(inspectBtn.textContent).toContain('Inspect Enrichment');
    Element.prototype.scrollIntoView = vi.fn();
    fireEvent.click(inspectBtn);
    expect(screen.getByText(/Enrichment coverage/i) || screen.getByText(/GeoIP/i)).toBeTruthy();
  });

  it('reserves "Pipeline is down" for Ingestion or Parsing failures and uses "sources with many unmapped fields" (UI-011, UI-025)', async () => {
    expect(
      headlineForHealth('down', [
        { id: 'ingestion', label: 'Ingestion', status: 'ok' },
        { id: 'parsing', label: 'Parsing', status: 'ok' },
        { id: 'enrichment', label: 'Enrichment', status: 'ok' },
        { id: 'detection', label: 'Detection', status: 'ok' },
        { id: 'alerting', label: 'Alerting', status: 'down' },
      ]),
    ).toEqual({ prefix: 'Alerting is', label: 'down' });

    expect(
      headlineForHealth('down', [
        { id: 'ingestion', label: 'Ingestion', status: 'down' },
        { id: 'parsing', label: 'Parsing', status: 'ok' },
        { id: 'enrichment', label: 'Enrichment', status: 'ok' },
        { id: 'detection', label: 'Detection', status: 'ok' },
        { id: 'alerting', label: 'Alerting', status: 'ok' },
      ]),
    ).toEqual({ prefix: 'Pipeline is', label: 'down' });

    expect(synthesizeStageRecommendations([], [])).toEqual([]);

    reportRef.current = sampleReport({
      overall_score: 40,
      ingestion_score: 95,
      parsing_score: 15,
      enrichment_score: 90,
      metrics: {
        ...sampleReport().metrics,
        parsing: {
          field_coverage: [{ source_type: 'custom_app', user_filled_pct: 10, src_ip_filled_pct: 10, event_type_filled_pct: 10, message_filled_pct: 100 }],
          high_ext_sources: [{ source_type: 'custom_app', ext_usage_pct: 80 }],
        },
      } as never,
    });
    renderHealth();
    await screen.findByTestId('siem-health-overall-score');
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toContain('Pipeline is down');
    expect(screen.getByText('1 sources with many unmapped fields')).toBeTruthy();
    expect(screen.queryByText(/rely on ext/i)).toBeNull();
  });

  it('renders Pipeline needs attention for overall score 50-79 when no stage is degraded or down', async () => {
    reportRef.current = sampleReport({
      overall_score: 72,
      enrichment_score: 70,
    });
    renderHealth();
    await screen.findByTestId('siem-health-overall-score');
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toContain('Pipeline needs attention');
    expect(heading.textContent).not.toMatch(/warming/i);
  });

  it('uses plain-English dictionary refresh labels instead of internal staging MV jargon', async () => {
    const base = sampleReport();
    reportRef.current = sampleReport({
      overall_score: 92,
      enrichment_score: 95,
      metrics: {
        ...base.metrics,
        ingestion: {
          ...base.metrics!.ingestion,
          insert_integrity: {
            probes_available: true,
            failed_logs_dictionaries: [],
            logs_inserts_1h: 24,
            new_parts_1h: 6,
            async_insert_failures_1h: 0,
            memory_limit_errors: 0,
            cache_dictionary_update_fails: 0,
            stale_dict_refreshes: [{ view: 'geoip_dict_refresh', status: 'stale' }],
            ingest_watchdog: [],
          },
        },
      } as never,
    });
    const { container } = renderHealth();
    await screen.findByTestId('siem-health-overall-score');
    expect(screen.getByText('Stale enrichment dictionary refreshes')).toBeTruthy();
    expect(container.textContent).not.toMatch(/staging MVs/i);
  });
});
