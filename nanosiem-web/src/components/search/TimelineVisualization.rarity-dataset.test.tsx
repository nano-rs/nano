// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// NAN-6140: slim rows that carry only `dst_endpoint.hostname` must still
// trigger the Rarity full-field fetch (hashes are never in the slim
// projection), and that fetch must re-run the query on the SAME dataset.
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, render, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const mocks = vi.hoisted(() => ({ scatter: vi.fn(), search: vi.fn() }));
vi.mock('@/hooks/use-api', () => ({ usePrevalenceScatterData: () => ({ mutate: mocks.scatter }) }));
vi.mock('@/hooks/use-internal-domains', () => ({ useInternalDomains: () => [] }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({ useSchemaFieldMap: () => ({ isOcsf: true, ready: true }) }));
vi.mock('@/lib/api', () => ({ api: { search: mocks.search, getAssetArtifacts: vi.fn() } }));

import { TimelineVisualization } from './TimelineVisualization';

globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;

const noop = () => {};
const START = Date.parse('2026-11-12T10:00:00.000Z');
const results = Array.from({ length: 3 }, (_, i) => ({
  id: `r${i}`,
  timestamp: new Date(START + i * 60_000),
  source: 'x',
  fields: { 'dst_endpoint.hostname': 'github.com' },
}));
const props = {
  timelineData: [], eventCount: results.length, collapsed: false, onToggleCollapsed: noop, chartType: 'bar' as const,
  onChartTypeChange: noop, onZoomIn: noop, onZoomOut: noop, onResetZoom: noop, onTimelineClick: noop,
  refAreaLeft: null, refAreaRight: null, onMouseDown: noop, onMouseMove: noop, onMouseUp: noop,
  results: results as never, hasSearched: true, timeWindow: '24h', query: 'dst_endpoint.hostname=*',
  timeRange: { start: '2026-11-12T10:00:00.000Z', end: '2026-11-12T11:00:00.000Z' },
  urlRarityView: true, onUrlRarityViewChange: noop,
};

beforeEach(() => {
  mocks.scatter.mockReset().mockResolvedValue({ hash_points: [], domain_points: [], ip_points: [], rarity_threshold: 3 });
  mocks.search.mockReset().mockResolvedValue({ results: [] });
});
afterEach(cleanup);

it('fetches full rows on the search dataset when slim rows only carry a hostname', async () => {
  render(<MemoryRouter><TimelineVisualization {...props} dataset="signals" /></MemoryRouter>);
  await waitFor(() => {
    const full = mocks.search.mock.calls.map(([r]) => r).find((r) => r.table_view === false);
    expect(full).toBeTruthy();
    expect(full.dataset).toBe('signals');
    expect(full.query).toBe('dst_endpoint.hostname=*');
  });
});

it('omits the dataset for the default logs dataset', async () => {
  render(<MemoryRouter><TimelineVisualization {...props} /></MemoryRouter>);
  await waitFor(() => {
    const full = mocks.search.mock.calls.map(([r]) => r).find((r) => r.table_view === false);
    expect(full).toBeTruthy();
    expect(full.dataset).toBeUndefined();
  });
});
