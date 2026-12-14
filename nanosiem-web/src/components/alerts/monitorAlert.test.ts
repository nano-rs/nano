import { describe, expect, it } from 'vitest';
import { monitorLabelText, monitorScope, parseMonitorAlert } from './monitorAlert';
import { breachFigures } from '@/components/observability/AlertsMonitors';

describe('metric alert labels', () => {
  it('preserves node, mountpoint, cluster and pool labels', () => {
    const alert = parseMonitorAlert({ kind: 'metric_monitor', source_id: 'monitor:node-a', matched_events: [{ group_by: 'instance', series_key: 'node-a', labels: { mountpoint: '/', 'nano.cluster': 'iad1', pool: 'workers', ignored: 7 }, evaluated_at: '2026-10-16T21:00:00Z', value: 6.4 }] });
    expect(alert?.labels).toEqual({ instance: 'node-a', mountpoint: '/', 'nano.cluster': 'iad1', pool: 'workers' });
    expect(monitorLabelText(alert!)).toContain('instance=node-a');
    expect(monitorLabelText(alert!)).toContain('mountpoint=/');
    expect(alert?.evaluatedAt).toBe('2026-10-16T21:00:00Z');
  });
  it('renders legacy payload group keys and tolerates missing labels', () => {
    const alert = parseMonitorAlert({ kind: 'metric_monitor', matched_events: [{ group_by: 'instance', series_key: 'node-b' }] });
    expect(monitorLabelText(alert!)).toBe('instance=node-b');
    expect(monitorLabelText(parseMonitorAlert({ kind: 'metric_monitor', matched_events: [] })!)).toBe('');
  });
});

describe('RC16 SLO and synthetic recovery alert schemas', () => {
  it('parses backend eval::slo_payload fields and renders real scope & figures', () => {
    const parsed = parseMonitorAlert({
      kind: 'slo',
      source_id: 'slo_01abc',
      matched_events: [{
        slo_id: 'slo_01abc',
        name: 'Checkout Availability',
        service: 'checkout-api',
        sli_kind: 'availability',
        target: 0.999,
        current: 0.985,
        burn_rate: 15.0,
        budget_remaining_pct: -1400,
        window_days: 30,
        total_spans: 10000,
        status: 'breaching',
        evaluated_at: '2026-10-16T21:00:00Z',
      }],
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.title).toBe('Checkout Availability');
    expect(parsed?.service).toBe('checkout-api');
    expect(parsed?.sliKind).toBe('availability');
    expect(parsed?.current).toBeCloseTo(0.985);
    expect(parsed?.target).toBeCloseTo(0.999);
    expect(parsed?.burnRate).toBe(15.0);
    expect(parsed?.windowDays).toBe(30);
    expect(monitorScope(parsed!)).toBe('checkout-api · availability · 30d');
    expect(breachFigures(parsed!)).toEqual({
      primary: '98.50%',
      secondary: 'target 99.90% · 15.0×',
    });
  });

  it('renders synthetic recovery alerts as "recovered" instead of "down"', () => {
    const parsed = parseMonitorAlert({
      kind: 'synthetic',
      source_id: 'synth_01xyz:recovered',
      matched_events: [{
        check_id: 'synth_01xyz',
        check_name: 'Homepage uptime',
        target_url: 'https://example.com/health',
        expected_status: 200,
        status: 'recovered',
        evaluated_at: '2026-10-16T21:05:00Z',
      }],
    });
    expect(parsed?.status).toBe('recovered');
    expect(breachFigures(parsed!)).toEqual({
      primary: 'recovered',
      secondary: 'exp 200',
    });

    const down = parseMonitorAlert({
      kind: 'synthetic',
      source_id: 'synth_01xyz',
      matched_events: [{
        check_id: 'synth_01xyz',
        check_name: 'Homepage uptime',
        target_url: 'https://example.com/health',
        expected_status: 200,
        observed_status: 0,
      }],
    });
    expect(breachFigures(down!)).toEqual({ primary: 'down', secondary: 'exp 200' });
  });
});
