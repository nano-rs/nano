// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import {
  VisualizationRenderer,
  formatAxisTimeValue,
  formatCellValue,
  formatTooltipTimeLabel,
  getTimeAxisMeta,
} from './VisualizationRenderer';
import { RankedBarChart } from '@/components/search/RankedBarChart';

afterEach(cleanup);

describe('VisualizationRenderer cell and axis formatting (NAN-6251)', () => {
  it('comma-joins primitive arrays and JSON-encoded scalar array strings without JSON brackets/quotes and keeps object arrays & raw columns intact', () => {
    expect(formatCellValue(['threatfox'])).toBe('threatfox');
    expect(formatCellValue(['Blix Solutions AS'])).toBe('Blix Solutions AS');
    expect(formatCellValue(['a', 'b'])).toBe('a, b');
    expect(formatCellValue(['a', null, undefined, 'b'])).toBe('a, b');
    expect(formatCellValue([])).toBe('-');
    expect(formatCellValue([null, undefined])).toBe('-');
    expect(formatCellValue([{ a: 1 }])).toBe('[{"a":1}]');
    expect(formatCellValue({ a: 1 })).toBe('{"a":1}');

    // Gear-1 / Gear-2 DuckDB stringified scalar array leaves
    expect(formatCellValue('["threatfox"]', 'source')).toBe('threatfox');
    expect(formatCellValue('["Blix Solutions AS"]', 'asn_org')).toBe('Blix Solutions AS');
    expect(formatCellValue('["a","b"]', 'tags')).toBe('a, b');
    expect(formatCellValue('[]', 'tags')).toBe('-');
    expect(formatCellValue('[not json]', 'tags')).toBe('[not json]');
    expect(formatCellValue('[{"a":1}]', 'items')).toBe('[{"a":1}]');
    expect(formatCellValue('["threatfox"]', 'raw_data')).toBe('["threatfox"]');
    expect(formatCellValue('["threatfox"]', 'message')).toBe('["threatfox"]');
  });

  it('formats 13-digit epoch-ms timestamps on time columns while keeping numeric non-time columns unformatted', () => {
    const ms = 1798407706466; // 2026-12-27 21:41:46 UTC
    expect(formatCellValue(ms, 'last_seen')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(String(ms), 'first_seen')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(ms, 'timestamp')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(ms, 'created_at')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(ms, 'updated_at')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(ms, 'event_time_ms')).toBe('2026-12-27 21:41:46 UTC');
    expect(formatCellValue(ms, '_time')).toBe('2026-12-27 21:41:46 UTC');

    // Non-timestamp numeric columns stay raw unformatted values
    expect(formatCellValue(443, 'dst_port')).toBe('443');
    expect(formatCellValue(12840, 'count')).toBe('12840');
    expect(formatCellValue(ms, 'router_id')).toBe(String(ms));
    expect(formatCellValue(ms, 'dst_port')).toBe(String(ms));
    expect(formatCellValue(ms, 'count')).toBe(String(ms));
  });

  it('renders Table cells with formatted scalar arrays (JS + stringified), hides _time_bucket_ms, and formats last_seen UTC timestamps', () => {
    render(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          {
            _time_bucket_ms: 1798407706466,
            source: '["threatfox"]',
            asn_org: '["Blix Solutions AS"]',
            empty_tags: '[]',
            last_seen: 1798407706466,
            dst_port: 443,
            count: 42,
          },
        ]}
        columnOrder={['_time_bucket_ms', 'source', 'asn_org', 'empty_tags', 'last_seen', 'dst_port', 'count']}
      />,
    );

    const headers = screen.getAllByRole('columnheader').map((h) => h.textContent?.trim());
    expect(headers).not.toContain('_time_bucket_ms');
    expect(screen.getByText('threatfox')).toBeTruthy();
    expect(screen.getByText('Blix Solutions AS')).toBeTruthy();
    expect(screen.getByText('-')).toBeTruthy();
    expect(screen.getByText('2026-12-27 21:41:46 UTC')).toBeTruthy();
    expect(screen.getByText('443')).toBeTruthy();
    expect(screen.getByText('42')).toBeTruthy();
  });

  it('formats Area/Line/Bar epoch-ms, epoch-s, naive ISO, and ClickHouse space-separated UTC timestamps without local-tz drift', () => {
    const ms = Date.UTC(2026, 11, 27, 22, 15, 0); // 1798409700000
    const sec = Math.floor(ms / 1000); // 1798409700
    expect(formatAxisTimeValue(ms, { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue(String(ms), { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue(sec, { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue(String(sec), { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue(ms, { isTimeAxis: true, spanMultiDay: true })).toBe('Dec 27 22:15');
    expect(formatTooltipTimeLabel(ms, true)).toBe('2026-12-27 22:15:00 UTC');
    expect(formatTooltipTimeLabel(sec, true)).toBe('2026-12-27 22:15:00 UTC');

    // Naive ISO and ClickHouse space-separated timestamps must always render as UTC, never local time
    expect(formatAxisTimeValue('2026-12-27T22:15:00', { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue('2026-12-27 22:15:00', { isTimeAxis: true, spanMultiDay: false })).toBe('22:15');
    expect(formatAxisTimeValue('2026-12-27 22:15:00', { isTimeAxis: true, spanMultiDay: true })).toBe('Dec 27 22:15');
    expect(formatTooltipTimeLabel('2026-12-27T22:15:00', true)).toBe('2026-12-27 22:15:00 UTC');
    expect(formatTooltipTimeLabel('2026-12-27 22:15:00', true)).toBe('2026-12-27 22:15:00 UTC');

    // Non-time axis values pass through untouched; 13-digit ID columns never auto-detect as time axes
    expect(formatAxisTimeValue(443, { isTimeAxis: false, spanMultiDay: false })).toBe('443');
    expect(formatAxisTimeValue(ms, { isTimeAxis: false, spanMultiDay: false })).toBe(String(ms));
    expect(formatAxisTimeValue('10:00', { isTimeAxis: true, spanMultiDay: false })).toBe('10:00');
    expect(
      getTimeAxisMeta(
        [
          { router_id: 1798409700000, count: 5 },
          { router_id: 1798413300000, count: 9 },
        ],
        'router_id',
        false,
      ),
    ).toEqual({ isTimeAxis: false, spanMultiDay: false });
    expect(
      getTimeAxisMeta(
        [
          { _time: '2026-12-27 22:15:00', count: 5 },
          { _time: '2026-12-29 01:00:00', count: 9 },
        ],
        '_time',
        true,
      ),
    ).toEqual({ isTimeAxis: true, spanMultiDay: true });
  });

  it('aligns RankedBarChart labels left next to rank numbers', () => {
    const now = new Date('2026-12-27T21:00:00Z');
    render(
      <RankedBarChart
        results={[
          { id: '1', timestamp: now, source: 'stats', fields: { rule: 'accumulated_risk_threshold_exceeded', count: 14 } },
          { id: '2', timestamp: now, source: 'stats', fields: { rule: 'ssh_brute', count: 9 } },
        ]}
      />,
    );

    const label = screen
      .getAllByText('accumulated_risk_threshold_exceeded')
      .find((el) => el.getAttribute('title') === 'accumulated_risk_threshold_exceeded');
    expect(label).toBeTruthy();
    expect(label!.className).toContain('text-left');
    expect(label!.className).not.toContain('text-right');
  });
});
