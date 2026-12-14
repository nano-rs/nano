// SPDX-License-Identifier: AGPL-3.0-or-later

// The /alerts list: URL deep links set the filters, the time range and sort
// go to the server, bulk ids are chunked to the endpoint's cap, and "Load
// more" never duplicates a row.

import { describe, expect, it, vi } from 'vitest';
import { DetectionsApi } from '@/lib/api/detections';
import {
  appendPage,
  BULK_MAX_IDS,
  chunkIds,
  createdAfterFor,
  hasMoreAlerts,
  parseAlertsSearchParams,
  serverSortFor,
} from './alertsList';

describe('parseAlertsSearchParams', () => {
  it('reads status, severity, range and selected', () => {
    expect(parseAlertsSearchParams(new URLSearchParams('status=new&severity=high&range=7d&selected=alert_x'))).toEqual({
      status: 'new',
      severity: 'high',
      range: '7d',
      selected: 'alert_x',
    });
  });
  it('maps the dashboard words open / info', () => {
    const p = parseAlertsSearchParams(new URLSearchParams('status=open&severity=info'));
    expect([p.status, p.severity]).toEqual(['new', 'informational']);
  });
  it('falls back to all on unknown values', () => {
    expect(parseAlertsSearchParams(new URLSearchParams('status=bogus&severity=&range=9y'))).toEqual({
      status: 'all',
      severity: 'all',
      range: undefined,
      selected: undefined,
    });
  });
});

describe('createdAfterFor', () => {
  const now = Date.UTC(2026, 11, 5, 12, 0, 0);
  it('is the window start in RFC 3339', () => {
    expect(createdAfterFor('24h', now)).toBe('2026-12-04T12:00:00.000Z');
    expect(createdAfterFor('7d', now)).toBe('2026-11-28T12:00:00.000Z');
  });
  it('is absent for all time', () => {
    expect(createdAfterFor('all', now)).toBeUndefined();
  });
});

describe('serverSortFor', () => {
  it('asks for severity-first only for a descending severity sort', () => {
    expect(serverSortFor('severity', 'desc')).toBe('severity');
    expect(serverSortFor('severity', 'asc')).toBe('newest');
    expect(serverSortFor('created_at', 'desc')).toBe('newest');
  });
});

describe('bulk + paging helpers', () => {
  it('chunks to the bulk endpoint cap', () => {
    const ids = Array.from({ length: BULK_MAX_IDS * 2 + 1 }, (_, i) => `a${i}`);
    expect(chunkIds(ids).map((c) => c.length)).toEqual([BULK_MAX_IDS, BULK_MAX_IDS, 1]);
    expect(chunkIds([])).toEqual([]);
  });
  it('appends a page without duplicates', () => {
    expect(appendPage([{ id: 'a' }, { id: 'b' }], [{ id: 'b' }, { id: 'c' }]).map((r) => r.id)).toEqual(['a', 'b', 'c']);
  });
  it('treats byte-budget truncated partial pages as having more alerts', () => {
    expect(hasMoreAlerts(100, 100, false)).toBe(true);
    expect(hasMoreAlerts(37, 100, true)).toBe(true);
    expect(hasMoreAlerts(37, 100, false)).toBe(false);
    expect(hasMoreAlerts(0, 100, false)).toBe(false);
    expect(hasMoreAlerts(0, 100, true)).toBe(false);
  });
  it('reads X-Nano-Truncated from listAlertsPage and preserves exact offset progression', async () => {
    const request = vi.fn();
    const requestRaw = vi.fn();
    const detections = new DetectionsApi(request, requestRaw);

    const page1Alerts = Array.from({ length: 37 }, (_, i) => ({ id: `alert_${i}` }));
    requestRaw.mockResolvedValueOnce(
      new Response(JSON.stringify(page1Alerts), {
        status: 200,
        headers: { 'Content-Type': 'application/json', 'X-Nano-Truncated': 'true' },
      }),
    );

    const page1 = await detections.listAlertsPage({ limit: 100, offset: 0 });
    expect(page1.truncated).toBe(true);
    expect(page1.alerts).toHaveLength(37);
    expect(hasMoreAlerts(page1.alerts.length, 100, page1.truncated)).toBe(true);

    // Next page advances offset by actual returned count (37), not PAGE_SIZE (100).
    const page2Alerts = Array.from({ length: 12 }, (_, i) => ({ id: `alert_${37 + i}` }));
    requestRaw.mockResolvedValueOnce(
      new Response(JSON.stringify(page2Alerts), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    const page2 = await detections.listAlertsPage({ limit: 100, offset: page1.alerts.length });
    expect(requestRaw).toHaveBeenLastCalledWith('/api/alerts?limit=100&offset=37');
    expect(page2.truncated).toBe(false);
    expect(hasMoreAlerts(page2.alerts.length, 100, page2.truncated)).toBe(false);
    const merged = appendPage(page1.alerts, page2.alerts);
    expect(merged).toHaveLength(49);
  });
});
