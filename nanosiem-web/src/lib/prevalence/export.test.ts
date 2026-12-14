// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { beforeEach, describe, expect, it, vi } from 'vitest';

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock('@/lib/authenticated-fetch', () => ({ authenticatedFetch: fetchMock }));

import { fetchPrevalenceExport, prevalenceExportFilename, prevalenceExportQuery } from './export';

beforeEach(() => fetchMock.mockReset());

describe('prevalence export (NAN-6140)', () => {
  it('builds the query the endpoint takes', () => {
    expect(prevalenceExportQuery({ window: '24h', type: 'all' })).toBe('window=24h');
    expect(prevalenceExportQuery({ window: '7d', type: 'domain' })).toBe('window=7d&type=domain');
  });

  it('fetches with session credentials (authenticatedFetch), not window.open', async () => {
    fetchMock.mockResolvedValue(new Response('artifact,host_count\n', { status: 200 }));
    const blob = await fetchPrevalenceExport({ window: '24h' });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock.mock.calls[0][0]).toBe('/api/prevalence/export');
    expect(String(fetchMock.mock.calls[0][1])).toContain('/api/prevalence/export?window=24h');
    expect(await blob.text()).toContain('artifact');
  });

  it('throws a plain error on 403 / 500 instead of downloading', async () => {
    fetchMock.mockResolvedValue(new Response('Missing permission: prevalence:export', { status: 403 }));
    await expect(fetchPrevalenceExport({ window: '24h' })).rejects.toThrow(/permission/);
    fetchMock.mockResolvedValue(new Response('boom', { status: 500 }));
    await expect(fetchPrevalenceExport({ window: '24h' })).rejects.toThrow('boom');
  });

  it('names the file with the window and a UTC stamp', () => {
    expect(prevalenceExportFilename('24h', new Date('2026-12-05T10:00:00Z'))).toBe('prevalence-24h-2026-12-05T10-00-00.csv');
  });
});
