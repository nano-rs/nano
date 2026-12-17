// @vitest-environment jsdom

// SPDX-License-Identifier: AGPL-3.0-or-later

// Aggregate match polish: the expanded grid hides engine plumbing
// (`_match_*` / `_nano_*`, still in Raw JSON), primitive arrays read as
// comma lists, numeric epoch time columns read as UTC, and a sparse aggregate
// preview is topped up with the row's own aliased columns.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { EventViewer } from './EventViewer';

vi.mock('@/hooks/useSchemaFieldMap', async () => {
  const { schemaFieldMap } = await import('@/lib/schema-fields');
  return {
    useSchemaFieldMap: () => ({
      ...schemaFieldMap('ocsf'),
      ready: true,
      unresolved: false,
      error: false,
      unresolvedReason: null,
      retry: () => {},
      guard: <A extends unknown[]>(fn: (...a: A) => void) => fn,
    }),
  };
});

const probeRow = {
  'src_endpoint.ip': '193.47.62.31',
  probe_hits: 4,
  unique_paths: 1,
  sample_paths: ['/.git/config'],
  countries: ['NL'],
  status_codes: ['403'],
  operations: ['Docker-GetManifest', 'Docker-HeadBlob', 'Docker-HeadManifest'],
  empty_list: [],
  first_seen: 1796496112000,
  last_seen: 1796496200000,
  _prevalence: { host_count: 2 },
  _match_kind: 'aggregate',
  _match_event_label: 'probe',
  _nano_window_bucket_start_ms: 1796496000000,
  _nano_late_arrival_backcheck: true,
};

const toast = vi.hoisted(() => vi.fn());
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));

function renderViewer(props: Partial<React.ComponentProps<typeof EventViewer>> = {}) {
  return render(
    <EventViewer
      events={[probeRow]}
      matchDetectedAt={new Date('2026-12-05T18:45:00Z')}
      hoveredId={null}
      onHover={() => {}}
      {...props}
    />,
  );
}

describe('EventViewer aggregate rows', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('tops up a sparse aggregate preview with aliased columns', () => {
    const { container } = renderViewer();
    const row = container.querySelector('button') as HTMLElement;
    const preview = within(row);
    expect(preview.getByText('src_endpoint.ip:')).toBeTruthy();
    expect(preview.getByText('probe_hits:')).toBeTruthy();
    expect(preview.getByText('unique_paths:')).toBeTruthy();
    expect(preview.getByText('sample_paths:')).toBeTruthy();
    expect(preview.getByText('countries:')).toBeTruthy();
    expect(preview.queryAllByText('src_endpoint.ip:')).toHaveLength(1);
  });

  it('a single row opens expanded: no plumbing fields, clean arrays, UTC epochs; Raw JSON keeps everything', () => {
    const { container } = renderViewer();

    const grid = container.querySelector('.grid') as HTMLElement;
    expect(grid).toBeTruthy();
    const g = within(grid);
    for (const k of ['_match_kind', '_match_event_label', '_nano_window_bucket_start_ms', '_nano_late_arrival_backcheck']) {
      expect(g.queryByText(`${k}:`)).toBeNull();
    }
    expect(g.getByText('_prevalence.host_count:')).toBeTruthy();

    expect(g.getByText('NL')).toBeTruthy();
    expect(g.getByText('403')).toBeTruthy();
    expect(g.getByText('Docker-GetManifest, Docker-HeadBlob, Docker-HeadManifest')).toBeTruthy();
    expect(grid.textContent).not.toMatch(/\["/);
    expect(grid.textContent).not.toContain('[]');

    expect(g.getByText('2026-12-05 18:41:52 UTC')).toBeTruthy();
    expect(g.getByText('2026-12-05 18:43:20 UTC')).toBeTruthy();
    expect(grid.textContent).not.toContain('1796496112000');

    // Raw JSON is stringified lazily only once toggled open.
    expect(container.querySelector('pre')).toBeNull();
    fireEvent.click(screen.getByText('Raw JSON'));
    const raw = container.querySelector('pre')?.textContent ?? '';
    expect(raw).toContain('"_match_kind": "aggregate"');
    expect(raw).toContain('"_nano_window_bucket_start_ms": 1796496000000');
    expect(raw).toContain('"first_seen": 1796496112000');
  });

  it('labels a single aggregate row "Aggregate summary" with its window, no #1', () => {
    const { container } = renderViewer({ isAggregate: true });
    expect(screen.getByText('Aggregate summary')).toBeTruthy();
    expect(screen.queryByText(/Contributing events/)).toBeNull();
    expect(screen.queryByText('#1')).toBeNull();
    const row = container.querySelector('button') as HTMLElement;
    expect(row.textContent).toContain('2026-12-05 18:41:52 → 18:43:20 UTC');
  });

  it('shows a Backcheck badge instead of a latency pill for late-arrival rows', () => {
    renderViewer({ isAggregate: true });
    expect(screen.getAllByText('Backcheck').length).toBeGreaterThan(0);
  });

  it('respects defaultExpandedSingle=false', () => {
    const { container } = renderViewer({ defaultExpandedSingle: false });
    expect(container.querySelector('.grid')).toBeNull();
  });

  it('says when stored events are a truncated sample of the matched total', () => {
    const events = Array.from({ length: 12 }, (_, i) => ({ id: `e${i}`, timestamp: '2026-12-05T18:00:00Z', 'src_endpoint.ip': `10.0.0.${i}` }));
    renderViewer({ events, totalEventCount: 4210, eventsTruncated: true });
    expect(screen.getByText('1–10 of 12 stored (4,210 matched · truncated)')).toBeTruthy();
  });

  it('copies a field value in one click', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    renderViewer();
    fireEvent.click(screen.getByRole('button', { name: 'Copy sample_paths' }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith('/.git/config'));
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Copied' })));
  });

  it('flattens OCSF enrichments object arrays (native and JSON-encoded) instead of dumping raw JSON', () => {
    const enrichmentPayload = [
      {
        data: {
          confidence: 65,
          ioc_type: 'ip:port',
          malware: 'win.cobalt_strike',
          threat_type: 'botnet_cc',
        },
        name: 'ioc_match',
        provider: 'threatfox',
        type: 'threat_intelligence',
        value: '185.12.59.118:80',
      },
    ];

    for (const enrichments of [enrichmentPayload, JSON.stringify(enrichmentPayload)]) {
      cleanup();
      const { container } = renderViewer({
        events: [
          {
            id: 'ev_enrich',
            time: 1796496112000,
            enrichments,
            'unmapped.jsonPayload.backendTargetProjectNumber': 'projects/792849002245',
            'unmapped.user': 'vendor-shadow-user',
            'unmapped.origin_source_types': ['gcp_audit'],
          },
        ],
      });
      const grid = container.querySelector('.grid') as HTMLElement;
      expect(grid).toBeTruthy();
      const g = within(grid);
      expect(g.getByText('enrichments.provider:')).toBeTruthy();
      expect(g.getByText('threatfox')).toBeTruthy();
      expect(g.getByText('enrichments.data.malware:')).toBeTruthy();
      expect(g.getByText('win.cobalt_strike')).toBeTruthy();
      expect(g.getByText('enrichments.data.confidence:')).toBeTruthy();
      expect(g.getByText('65')).toBeTruthy();
      expect(g.getByText('enrichments.value:')).toBeTruthy();
      expect(g.getByText('185.12.59.118:80')).toBeTruthy();
      expect(grid.textContent).not.toContain('[{"data"');

      // Long non-colliding unmapped field strips `unmapped.`, carries a `raw` badge,
      // and sits inside a flex-wrap row so the value gets full width instead of squashing.
      const longKey = g.getByText('jsonPayload.backendTargetProjectNumber:');
      expect(longKey.closest('.flex-wrap')).toBeTruthy();
      const badges = g.getAllByTestId('vendor-field-badge');
      expect(badges.length).toBe(2);
      // Colliding `unmapped.user` keeps its explicit `unmapped.` prefix.
      expect(g.getByText('unmapped.user:')).toBeTruthy();
      // Internal bookkeeping key stays hidden from the grid (still in Raw JSON).
      expect(g.queryByText(/origin_source_types/)).toBeNull();
    }
  });
});
