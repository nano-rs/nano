// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const mocks = vi.hoisted(() => ({
  scatter: vi.fn(),
  search: vi.fn(),
}));

vi.mock('@/hooks/use-api', () => ({ usePrevalenceScatterData: () => ({ mutate: mocks.scatter }) }));
vi.mock('@/hooks/use-internal-domains', () => ({ useInternalDomains: () => [] }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({ useSchemaFieldMap: () => ({ isOcsf: true, ready: true }) }));
vi.mock('@/lib/api', () => ({ api: { search: mocks.search, getAssetArtifacts: vi.fn() } }));

import { TimelineVisualization } from './TimelineVisualization';

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

const noop = () => {};
const START = Date.parse('2026-11-12T10:00:00.000Z');
const SHA = 'a'.repeat(64);

const MIXED_RESULTS = [
  {
    id: 'e1',
    timestamp: new Date(START + 60_000),
    source: 'sysmon',
    fields: {
      class_uid: 1007,
      'process.file.hashes.sha256': SHA,
      'process.parent_process.name': 'winword.exe',
      'process.name': 'powershell.exe',
      'src_endpoint.ip': '198.51.100.7',
      'dst_endpoint.ip': '203.0.113.10',
      'dst_endpoint.hostname': 'c2.evil.example.com',
    },
  },
  {
    id: 'e2',
    timestamp: new Date(START + 120_000),
    source: 'proxy',
    fields: {
      class_uid: 4002,
      'http_request.x_forwarded_for': '192.0.2.88, 10.0.0.1',
      'http_request.url.hostname': 'api.evil.example.com',
    },
  },
];

const baseProps = {
  timelineData: [],
  eventCount: MIXED_RESULTS.length,
  collapsed: false,
  onToggleCollapsed: noop,
  chartType: 'bar' as const,
  onChartTypeChange: noop,
  onZoomIn: noop,
  onZoomOut: noop,
  onResetZoom: noop,
  onTimelineClick: noop,
  refAreaLeft: null,
  refAreaRight: null,
  onMouseDown: noop,
  onMouseMove: noop,
  onMouseUp: noop,
  results: MIXED_RESULTS as never,
  hasSearched: true,
  timeWindow: '24h',
  query: '*',
  timeRange: { start: '2026-11-12T10:00:00.000Z', end: '2026-11-12T11:00:00.000Z' },
  urlRarityView: true,
  onUrlRarityViewChange: noop,
};

beforeEach(() => {
  mocks.scatter.mockReset();
  mocks.search.mockReset().mockResolvedValue({ results: [] });
});

afterEach(cleanup);

describe('TimelineVisualization — 8-kind ClickHouse gating & pending scatter', () => {
  it('omits hostCount:0 ghost dots and untracked kind chips when backend returns empty arrays (ClickHouse)', async () => {
    mocks.scatter.mockResolvedValue({
      hash_points: [
        {
          artifact: SHA,
          artifact_type: 'hash_sha256',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      domain_points: [
        {
          artifact: 'c2.evil.example.com',
          artifact_type: 'subdomain',
          host_count: 2,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 2,
          is_rare: true,
          prevalence_score: 20,
        },
        {
          artifact: 'api.evil.example.com',
          artifact_type: 'subdomain',
          host_count: 10,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 10,
          is_rare: false,
          prevalence_score: 80,
        },
      ],
      ip_points: [
        {
          artifact: '203.0.113.10',
          artifact_type: 'ip_address',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      registered_domain_points: [],
      src_ip_points: [],
      web_src_ip_points: [],
      process_points: [],
      parent_child_points: [],
      rarity_threshold: 3,
    });

    render(
      <MemoryRouter>
        <TimelineVisualization {...baseProps} />
      </MemoryRouter>,
    );

    // Only the 4 legacy artifacts (1 hash + 2 domains + 1 dst IP) should render.
    await waitFor(() => expect(screen.getByText('4 artifacts')).toBeTruthy());
    const dots = screen.getAllByTestId('rarity-dot');
    const types = new Set(dots.map((d) => d.getAttribute('data-artifact-type')));
    expect(types).toEqual(new Set(['hash', 'domain', 'ip']));
    // Untracked spool-only kind chips must NOT appear on ClickHouse.
    expect(screen.queryByRole('button', { name: /Parent→Child/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Process/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Src IP/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Web IP/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /eTLD\+1/i })).toBeNull();
  });

  it('plots extended kinds when backend returns non-empty arrays (NanoStore)', async () => {
    mocks.scatter.mockResolvedValue({
      hash_points: [
        {
          artifact: SHA,
          artifact_type: 'hash_sha256',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      domain_points: [
        {
          artifact: 'c2.evil.example.com',
          artifact_type: 'subdomain',
          host_count: 2,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 2,
          is_rare: true,
          prevalence_score: 20,
        },
        {
          artifact: 'api.evil.example.com',
          artifact_type: 'subdomain',
          host_count: 2,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 2,
          is_rare: true,
          prevalence_score: 20,
        },
      ],
      ip_points: [
        {
          artifact: '203.0.113.10',
          artifact_type: 'ip_address',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      registered_domain_points: [
        {
          artifact: 'example.com',
          artifact_type: 'registered_domain',
          host_count: 2,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 2,
          is_rare: true,
          prevalence_score: 20,
        },
      ],
      src_ip_points: [
        {
          artifact: '198.51.100.7',
          artifact_type: 'src_ip',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      web_src_ip_points: [
        {
          artifact: '192.0.2.88',
          artifact_type: 'web_src_ip',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      process_points: [
        {
          artifact: 'powershell.exe',
          artifact_type: 'process_name',
          host_count: 2,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 2,
          is_rare: true,
          prevalence_score: 20,
        },
      ],
      parent_child_points: [
        {
          artifact: 'winword.exe->powershell.exe',
          artifact_type: 'parent_child_process',
          host_count: 1,
          first_seen: '2026-11-12T09:00:00Z',
          last_seen: '2026-11-12T10:00:00Z',
          total_occurrences: 1,
          is_rare: true,
          prevalence_score: 10,
        },
      ],
      rarity_threshold: 3,
    });

    render(
      <MemoryRouter>
        <TimelineVisualization {...baseProps} />
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText('10 artifacts')).toBeTruthy());
    const dots = screen.getAllByTestId('rarity-dot');
    const types = new Set(dots.map((d) => d.getAttribute('data-artifact-type')));
    expect(types).toEqual(
      new Set([
        'hash',
        'domain',
        'registered_domain',
        'ip',
        'src_ip',
        'web_src_ip',
        'process_name',
        'parent_child_process',
      ]),
    );
  });

  it('includes registeredDomainPoints in pendingScatterData while scatter fetch is in flight', async () => {
    // Keep scatter fetch unresolved so pendingScatterData is rendered.
    mocks.scatter.mockImplementation(() => new Promise(() => {}));

    const regOnlyResults = [
      {
        id: 'rd1',
        timestamp: new Date(START + 60_000),
        source: 'dns',
        fields: {
          'process.file.hashes.sha256': SHA, // prevents slim full-fetch fallback
          'query.registered_domain': 'example.co.uk',
        },
      },
    ];

    render(
      <MemoryRouter>
        <TimelineVisualization {...baseProps} results={regOnlyResults as never} eventCount={1} />
      </MemoryRouter>,
    );

    await waitFor(() => {
      const dots = screen.getAllByTestId('rarity-dot');
      expect(dots.some((d) => d.getAttribute('data-artifact-type') === 'registered_domain')).toBe(true);
    });
  });
});
