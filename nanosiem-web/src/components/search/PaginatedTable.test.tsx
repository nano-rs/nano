// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { PaginatedTable } from './PaginatedTable';

vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ resolveEntityType: () => undefined }),
}));
vi.mock('./IpIdentityPopover', () => ({
  IpIdentityPopover: ({ children }: { children?: React.ReactNode }) => <>{children}</>,
}));

afterEach(cleanup);

/** Rows numbered from `start` (global row index), like a server page at that offset. */
function rows(start: number, count: number) {
  return Array.from({ length: count }, (_, i) => ({
    id: `result-${start + i}`,
    timestamp: new Date('2026-12-01T00:00:00Z'),
    source: 'cloudflare',
    fields: { row: `r${start + i}`, 'src_endpoint.ip': '10.0.0.1' },
  }));
}

function bodyRows() {
  // First row of the table is the header row.
  return screen.getAllByRole('row').slice(1);
}

describe('PaginatedTable pagination (server-paged results)', () => {
  it('renders server-fetched page 2 instead of a blank table', () => {
    render(
      <PaginatedTable
        results={rows(50, 50) as never}
        resultsOffset={50}
        totalCount={500}
        currentPage={1}
        pageSize={50}
        columnOrder={['row', 'src_endpoint.ip']}
      />,
    );
    expect(bodyRows()).toHaveLength(50);
    expect(screen.getByText('r50')).toBeTruthy();
    expect(screen.getByText('r99')).toBeTruthy();
    expect(screen.getByText(/51–100 of 500/)).toBeTruthy();
    expect(screen.getByText('Page 2 of 10')).toBeTruthy();
  });

  it('renders the server-fetched last page (>>)', () => {
    render(
      <PaginatedTable
        results={rows(450, 50) as never}
        resultsOffset={450}
        totalCount={500}
        currentPage={9}
        pageSize={50}
        columnOrder={['row', 'src_endpoint.ip']}
      />,
    );
    expect(bodyRows()).toHaveLength(50);
    expect(screen.getByText('r450')).toBeTruthy();
    expect(screen.getByText('r499')).toBeTruthy();
    expect(screen.getByText(/451–500 of 500/)).toBeTruthy();
    expect(screen.getByText('Page 10 of 10')).toBeTruthy();
    expect((screen.getByTitle('Next page') as HTMLButtonElement).disabled).toBe(true);
  });

  it('still slices client-side when every row is loaded (offset 0)', () => {
    render(
      <PaginatedTable
        results={rows(0, 120) as never}
        totalCount={120}
        currentPage={1}
        pageSize={50}
        columnOrder={['row', 'src_endpoint.ip']}
      />,
    );
    expect(bodyRows()).toHaveLength(50);
    expect(screen.getByText('r50')).toBeTruthy();
    expect(screen.getByText('r99')).toBeTruthy();
    expect(screen.queryByText('r49')).toBeNull();
    expect(screen.queryByText('r100')).toBeNull();
    expect(screen.getByText(/51–100 of 120/)).toBeTruthy();
  });

  it('labels rows by their real position when the page is outside the loaded slice', () => {
    // A page/size that doesn't match the rows yet (rows 51-60 loaded, page 2
    // of size 10 requested): never relabel rows 51-60 as 11-20.
    render(
      <PaginatedTable
        results={rows(50, 10) as never}
        resultsOffset={50}
        totalCount={500}
        currentPage={1}
        pageSize={10}
        columnOrder={['row', 'src_endpoint.ip']}
      />,
    );
    expect(bodyRows()).toHaveLength(10);
    expect(screen.getByText('r50')).toBeTruthy();
    expect(screen.getByText(/51–60 of 500/)).toBeTruthy();
    expect(screen.getByText('Page 6 of 50')).toBeTruthy();
  });

  it('says a header sort orders the current page only, and resets on a new query', () => {
    const { rerender } = render(
      <PaginatedTable results={rows(50, 50) as never} resultsOffset={50} totalCount={500} currentPage={1} pageSize={50} columnOrder={['row', 'src_endpoint.ip']} />,
    );
    const header = screen.getByText('row').closest('th')!;
    expect(header.getAttribute('title')).toBe('Sorting current page');
    fireEvent.click(header); // asc
    fireEvent.click(header); // desc
    expect(bodyRows()[0].textContent).toContain('r99');

    rerender(
      <PaginatedTable results={rows(50, 50) as never} resultsOffset={50} totalCount={500} currentPage={1} pageSize={50} columnOrder={['src_endpoint.ip', 'row']} />,
    );
    expect(bodyRows()[0].textContent).toContain('r50');
  });

  it('changes page size via the styled Radix Rows per page select (NAN-6258)', async () => {
    window.HTMLElement.prototype.scrollIntoView = vi.fn();
    const onPageSizeChange = vi.fn();
    render(
      <PaginatedTable
        results={rows(0, 50) as never}
        totalCount={250}
        currentPage={0}
        pageSize={50}
        onPageSizeChange={onPageSizeChange}
        columnOrder={['row', 'src_endpoint.ip']}
      />,
    );

    const trigger = screen.getByRole('combobox', { name: 'Rows per page' });
    expect(trigger.textContent).toContain('50');
    fireEvent.keyDown(trigger, { key: 'Enter' });
    const opt100 = await screen.findByRole('option', { name: '100' });
    fireEvent.click(opt100);
    expect(onPageSizeChange).toHaveBeenCalledWith(100);
  });
});


describe('PaginatedTable cell formatting (NAN-6140)', () => {
  it('formats epoch-ms time columns as UTC, comma-joins arrays and hides _time_bucket_ms', () => {
    const last = Date.UTC(2026, 11, 3, 12, 30, 0);
    render(
      <PaginatedTable
        results={[
          {
            id: 'r0',
            timestamp: new Date(last),
            source: 'x',
            fields: { 'src_endpoint.ip': '10.0.0.9', last_seen: last, hosts: ['ws-1', 'ws-2'], _time_bucket_ms: last },
          },
        ] as never}
        totalCount={1}
        currentPage={0}
        pageSize={50}
      />,
    );
    expect(screen.getByText('2026-12-03 12:30:00 UTC')).toBeTruthy();
    expect(screen.getByText('ws-1, ws-2')).toBeTruthy();
    expect(screen.queryByText('_time_bucket_ms')).toBeNull();
    expect(screen.queryByText(String(last))).toBeNull();
  });

  it('preserves ext.* column headers under UDM schema profile while stripping unmapped.* under OCSF', () => {
    const udmClient = new QueryClient();
    udmClient.setQueryData(['schema-fields'], { schema: 'udm', fields: [] });
    const { unmount } = render(
      <QueryClientProvider client={udmClient}>
        <PaginatedTable
          results={[
            {
              id: 'r0',
              timestamp: new Date('2026-12-01T00:00:00Z'),
              source: 'x',
              fields: { 'ext.custom_tag': 'v1' },
            },
          ] as never}
          totalCount={1}
          currentPage={0}
          pageSize={50}
          columnOrder={['ext.custom_tag']}
        />
      </QueryClientProvider>,
    );
    expect(screen.getByText('ext.custom_tag')).toBeTruthy();
    unmount();

    const ocsfClient = new QueryClient();
    ocsfClient.setQueryData(['schema-fields'], { schema: 'ocsf', fields: [] });
    render(
      <QueryClientProvider client={ocsfClient}>
        <PaginatedTable
          results={[
            {
              id: 'r1',
              timestamp: new Date('2026-12-01T00:00:00Z'),
              source: 'x',
              fields: { 'unmapped.gcp_resource_type': 'gce_instance' },
            },
          ] as never}
          totalCount={1}
          currentPage={0}
          pageSize={50}
          columnOrder={['unmapped.gcp_resource_type']}
        />
      </QueryClientProvider>,
    );
    expect(screen.getByText('gcp_resource_type')).toBeTruthy();
    expect(screen.queryByText('unmapped.gcp_resource_type')).toBeNull();
  });
});

describe('PaginatedTable AI verdict text rendering (deslop Wave 2B)', () => {
  it('renders clear StatusText verdicts with semantic tones and zero colored left borders', () => {
    const { container } = render(
      <PaginatedTable
        results={[
          {
            id: 'v-mal',
            timestamp: new Date('2026-12-01T00:00:00Z'),
            source: 'x',
            fields: { host: 'srv-1', ai_verdict: 'MALICIOUS', ai_confidence: 0.92 },
          },
          {
            id: 'v-susp',
            timestamp: new Date('2026-12-01T00:00:00Z'),
            source: 'x',
            fields: { host: 'srv-2', ai_verdict: 'SUSPICIOUS', ai_confidence: 0.75 },
          },
          {
            id: 'v-benign',
            timestamp: new Date('2026-12-01T00:00:00Z'),
            source: 'x',
            fields: { host: 'srv-3', ai_verdict: 'BENIGN', ai_confidence: 0.99 },
          },
        ] as never}
        totalCount={3}
        currentPage={0}
        pageSize={50}
        columnOrder={['host', 'ai_verdict']}
      />,
    );

    // No colored left-border bars anywhere on rows.
    for (const tr of bodyRows()) {
      expect(tr.className).not.toMatch(/border-l-2/);
    }

    const verdicts = container.querySelectorAll('[data-slot="status-text"]');
    expect(verdicts).toHaveLength(3);
    expect(verdicts[0].getAttribute('data-tone')).toBe('danger');
    expect(verdicts[0].textContent).toBe('MALICIOUS');
    expect(verdicts[0].querySelector('[data-slot="status-dot"]')).not.toBeNull();

    expect(verdicts[1].getAttribute('data-tone')).toBe('warning');
    expect(verdicts[1].textContent).toBe('SUSPICIOUS');

    expect(verdicts[2].getAttribute('data-tone')).toBe('neutral');
    expect(verdicts[2].textContent).toBe('BENIGN');
    // Normal/benign verdict has no colored indicator dot.
    expect(verdicts[2].querySelector('[data-slot="status-dot"]')).toBeNull();
  });

  it('renders error verdicts with neutral dot and preserves visibility when columnOrder omits ai_verdict', () => {
    const { container } = render(
      <PaginatedTable
        results={[
          {
            id: 'v-tp',
            timestamp: new Date('2026-12-01T00:00:00Z'),
            source: 'x',
            fields: { host: 'srv-9', ai_verdict: 'TP', ai_confidence: 0.85 },
          },
          {
            id: 'v-err',
            timestamp: new Date('2026-12-01T00:00:00Z'),
            source: 'x',
            fields: { host: 'srv-10', ai_verdict: 'PARSE_ERROR', ai_confidence: 0.1 },
          },
        ] as never}
        totalCount={2}
        currentPage={0}
        pageSize={50}
        columnOrder={['host']}
      />,
    );
    expect(screen.getByText('TP')).toBeTruthy();
    expect(screen.getByText('PARSE_ERROR')).toBeTruthy();
    const dangerVerdict = container.querySelector('[data-slot="status-text"][data-tone="danger"]');
    const errorVerdict = container.querySelector('[data-slot="status-text"][data-tone="neutral"]');
    expect(dangerVerdict).not.toBeNull();
    expect(errorVerdict).not.toBeNull();
    expect(errorVerdict?.querySelector('[data-slot="status-dot"]')).not.toBeNull();
    for (const tr of bodyRows()) {
      expect(tr.className).not.toMatch(/border-l-2/);
    }
  });
});
