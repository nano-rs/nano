// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { RetroListRow, RetroResponse, TimeRange } from '@/lib/api/types';
import { TooltipProvider } from '@/components/ui/tooltip';

const mock = vi.hoisted(() => ({
  getRetro: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    getRetro: mock.getRetro,
  },
}));

vi.mock('@/hooks/useSchemaFieldMap', () => ({
  useSchemaFieldMap: () => ({
    ready: true,
    isOcsf: true,
    columnsOf: () => ['device.hostname'],
    guard: (fn: () => void) => fn,
  }),
}));

import { RetroView } from './RetroView';
import { clearRetroPageCache } from './useRetro';

const TIME_RANGE: TimeRange = {
  start: '2026-12-01T00:00:00Z',
  end: '2026-12-14T00:00:00Z',
};

function makeMarker(submode: 'summary' | 'list' | 'pivot', axis: 'indicator' | 'asset' | 'user' = 'indicator') {
  return [
    {
      id: 'retro-marker',
      timestamp: new Date('2026-12-14T00:00:00Z'),
      source: 'retro',
      fields: {
        _display_type: 'retro',
        _retro_submode: submode,
        _retro_axis: axis,
        _retro_feed: 'threat_feed',
        _retro_feed_arg: 'malware_ips',
        ...(submode === 'summary' ? { _retro_indicator: '198.51.100.77' } : {}),
      },
    },
  ];
}

function sampleListRow(over: Partial<RetroListRow> = {}): RetroListRow {
  return {
    value: '203.0.113.42',
    type: 'ip',
    hits: 14,
    hosts: 2,
    total_hosts: 500,
    first_seen: '2026-12-10T00:00:00Z',
    last_seen: '2026-12-14T00:00:00Z',
    field: 'dst_endpoint.ip',
    verdict: 'rare',
    ...over,
  };
}

function renderRetro(props: {
  submode: 'summary' | 'list' | 'pivot';
  axis?: 'indicator' | 'asset' | 'user';
  query?: string;
}) {
  const defaultQuery =
    props.submode === 'summary'
      ? 'ioc="198.51.100.77" | retro'
      : props.submode === 'pivot'
        ? `ioc in feed("malware_ips") | retro by ${props.axis === 'user' ? 'user' : 'asset'}`
        : 'ioc in feed("malware_ips") | retro';

  return render(
    <TooltipProvider>
      <RetroView
        results={makeMarker(props.submode, props.axis ?? (props.submode === 'pivot' ? 'asset' : 'indicator'))}
        query={props.query ?? defaultQuery}
        timeRange={TIME_RANGE}
      />
    </TooltipProvider>,
  );
}

beforeEach(() => {
  mock.getRetro.mockReset();
  clearRetroPageCache();
});

afterEach(() => {
  cleanup();
  clearRetroPageCache();
});

describe('RetroView truncation, partial scan, and warning banner', () => {
  it('renders warning banner on feed outage with string warning and never displays clean "0 no hits"', async () => {
    const outageResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 250,
      total_indicators: 0,
      rows: [],
      no_hits: [],
      partial: true,
      warnings: [
        'RETRO_INDICATOR_SOURCE_UNAVAILABLE: PostgreSQL indicator feed store unreachable',
      ],
    };
    mock.getRetro.mockResolvedValue(outageResponse);

    const { container } = renderRetro({ submode: 'list' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain('indicator source unavailable');
    expect(banner.textContent).toContain('RETRO_INDICATOR_SOURCE_UNAVAILABLE');
    expect(banner.textContent).toContain('PostgreSQL indicator feed store unreachable');

    // Must NOT render misleading clean "0 no hits" or "0 hit · 0 total".
    const partialStat = screen.getByTestId('retro-no-hits-partial');
    expect(partialStat.textContent?.toLowerCase()).toContain('partial');
    expect(partialStat.textContent?.toLowerCase()).toContain('unmatched omitted (partial scan)');
    expect(screen.queryByTestId('retro-no-hits-stat')).toBeNull();
    expect(container.textContent).not.toMatch(/\b0\s+no hits\b/i);
    expect(container.textContent).not.toContain('0 hit · 0 total');
    expect(container.textContent).toContain('0 hit · partial');
  });

  it('renders structured backend QueryWarning objects cleanly without [object Object]', async () => {
    const outageResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 250,
      total_indicators: 0,
      rows: [],
      partial: true,
      warnings: [
        {
          severity: 'warning',
          code: 'RETRO_INDICATOR_SOURCE_UNAVAILABLE',
          message: 'One or more indicator sources failed while loading retro indicators (feed timeout); results are incomplete',
          impact: 'Indicator list may be missing or incomplete; zero hits must not be treated as clean',
          suggestion: 'Verify enrichment feed files and PostgreSQL connectivity, then re-run the retro hunt',
        },
      ],
    };
    mock.getRetro.mockResolvedValue(outageResponse);

    renderRetro({ submode: 'list' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain('RETRO_INDICATOR_SOURCE_UNAVAILABLE');
    expect(banner.textContent).toContain('feed timeout');
    expect(banner.textContent).toContain('Verify enrichment feed files');
    expect(banner.textContent).not.toContain('[object Object]');
    expect(screen.getByTestId('retro-no-hits-partial').textContent?.toLowerCase()).toContain(
      'unmatched omitted (partial scan)',
    );
  });

  it('renders warning banner on RETRO_INDICATOR_SOURCE_EMPTY and never displays clean "0 no hits"', async () => {
    const emptySourceResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 250,
      total_indicators: 0,
      rows: [],
      no_hits: [],
      warnings: [
        {
          severity: 'warning',
          code: 'RETRO_INDICATOR_SOURCE_EMPTY',
          message: 'No indicators were resolved for feed("typo"); no historical events were searched',
          impact: 'Zero indicators were hunted; zero hits must not be treated as clean',
          suggestion: 'Verify the feed or lookup table name and ensure it has active, non-expired indicators',
        },
      ],
    };
    mock.getRetro.mockResolvedValue(emptySourceResponse);

    const { container } = renderRetro({ submode: 'list' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain('no indicators resolved');
    expect(banner.textContent).toContain('RETRO_INDICATOR_SOURCE_EMPTY');
    expect(banner.textContent).toContain('feed("typo")');
    expect(screen.getByTestId('retro-no-hits-partial').textContent?.toLowerCase()).toContain(
      'unmatched omitted (partial scan)',
    );
    expect(screen.queryByTestId('retro-no-hits-stat')).toBeNull();
    expect(container.textContent).not.toMatch(/\b0\s+no hits\b/i);
    expect(container.textContent).not.toContain('0 hit · 0 total');
    expect(container.textContent).toContain('0 hit · partial');
  });

  it('renders row-cap truncation banner and partial indicators when rows_truncated is true', async () => {
    const truncatedResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 500,
      total_indicators: 1,
      rows: [sampleListRow()],
      rows_truncated: true,
      partial: true,
      warnings: [
        {
          severity: 'warning',
          code: 'RETRO_SCAN_TRUNCATED',
          message:
            'Retro IOC hunt hit the 100000-row scan budget; hit counts are lower bounds and unmatched indicators cannot be confirmed as zero-hit',
        },
      ],
    };
    mock.getRetro.mockResolvedValue(truncatedResponse);

    const { container } = renderRetro({ submode: 'list' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain('100k row scan budget reached');
    expect(banner.textContent).toContain('RETRO_SCAN_TRUNCATED');

    // Shows partial indicator & lower bound hit count instead of clean "0 no hits".
    expect(container.textContent).toContain('1+ hit · partial');
    expect(container.textContent).toContain('1+');
    const partialStat = screen.getByTestId('retro-no-hits-partial');
    expect(partialStat.textContent?.toLowerCase()).toContain('unmatched omitted (partial scan)');
    expect(container.textContent).not.toMatch(/\b0\s+no hits\b/i);
  });

  it('displays true no_hits_total when no_hits array is display-capped', async () => {
    const cappedNoHits = Array.from({ length: 500 }, (_, i) => `198.51.100.${i}`);
    const cappedResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 500,
      total_indicators: 1,
      rows: [sampleListRow()],
      no_hits: cappedNoHits,
      no_hits_total: 9981,
    };
    mock.getRetro.mockResolvedValue(cappedResponse);

    const { container } = renderRetro({ submode: 'list' });

    const stat = await screen.findByTestId('retro-no-hits-stat');
    expect(screen.queryByTestId('retro-truncation-banner')).toBeNull();
    expect(stat.textContent).toContain('9,981');
    expect(stat.textContent).toContain('500 shown');

    // Header uses true total rather than undercounting by 500.
    expect(container.textContent).toContain('1 hit · 9,981 no hits');

    // Collapsed toggle shows both shown count and true total.
    const toggle = screen.getByTestId('retro-no-hits-toggle');
    expect(toggle.textContent).toContain('500 shown of 9,981 no hits');

    // Expanding shows the display-cap disclosure below the pills.
    fireEvent.click(toggle);
    const note = screen.getByTestId('retro-no-hits-cap-note');
    expect(note.textContent).toContain('Showing 500 of 9,981 unmatched indicators (display capped).');
  });

  it('renders indicator-cap truncation banner and labels scanned-subset no hits clearly', async () => {
    const indicatorCapResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 500,
      total_indicators: 1,
      rows: [sampleListRow()],
      no_hits: ['192.0.2.1', '192.0.2.2'],
      no_hits_total: 2,
      indicators_truncated: true,
      partial: true,
      warnings: [
        {
          severity: 'warning',
          code: 'RETRO_INDICATORS_TRUNCATED',
          message: 'Only the first 5000 of 12000 indicators were hunted',
        },
      ],
    };
    mock.getRetro.mockResolvedValue(indicatorCapResponse);

    renderRetro({ submode: 'list' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.getAttribute('role')).toBe('alert');
    expect(banner.textContent).toContain('indicator cap reached');
    expect(banner.textContent).toContain('Only the first 5000 of 12000 indicators were hunted');

    const stat = screen.getByTestId('retro-no-hits-stat');
    expect(stat.textContent).toContain('2');
    expect(stat.textContent?.toLowerCase()).toContain('scanned subset');
  });

  it('omits truncation banner on a clean complete scan', async () => {
    const cleanResponse: RetroResponse = {
      submode: 'list',
      axis: 'indicator',
      total_hosts: 500,
      total_indicators: 1,
      rows: [sampleListRow()],
      no_hits: ['192.0.2.1', '192.0.2.2'],
      no_hits_total: 2,
    };
    mock.getRetro.mockResolvedValue(cleanResponse);

    const { container } = renderRetro({ submode: 'list' });

    const stat = await screen.findByTestId('retro-no-hits-stat');
    expect(screen.queryByTestId('retro-truncation-banner')).toBeNull();
    expect(stat.textContent).toContain('2');
    expect(stat.textContent?.toLowerCase()).toContain('no hits · collapsed');
    expect(container.textContent).toContain('1 hit · 2 no hits');
  });

  it('surfaces warning banner in summary submode and avoids clean empty-state wording on partial outage', async () => {
    const summaryOutage: RetroResponse = {
      submode: 'summary',
      axis: 'indicator',
      total_hosts: 100,
      partial: true,
      warnings: ['RETRO_INDICATOR_SOURCE_UNAVAILABLE: lookup source offline'],
    };
    mock.getRetro.mockResolvedValue(summaryOutage);

    const { container } = renderRetro({ submode: 'summary' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(within(banner).getByText('RETRO_INDICATOR_SOURCE_UNAVAILABLE')).toBeTruthy();
    expect(container.textContent).not.toContain('No retention hits for this indicator.');
    expect(container.textContent).toContain('cannot be confirmed clean');
  });

  it('surfaces warning banner and partial empty row in pivot submode when rows_truncated is true', async () => {
    const pivotTruncated: RetroResponse = {
      submode: 'pivot',
      axis: 'asset',
      total_hosts: 100,
      pivot_rows: [],
      rows_truncated: true,
      partial: true,
    };
    mock.getRetro.mockResolvedValue(pivotTruncated);

    const { container } = renderRetro({ submode: 'pivot', axis: 'asset' });

    const banner = await screen.findByTestId('retro-truncation-banner');
    expect(banner.textContent).toContain('100k row scan budget reached');
    expect(container.textContent).toContain('0+ assets · partial');
    expect(container.textContent).toContain('absence of rows does not confirm clean');
  });
});
