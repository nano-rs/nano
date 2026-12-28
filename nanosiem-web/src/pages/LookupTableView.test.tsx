// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { Link, MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { LookupTableView } from './LookupTableView';
import type { LookupTable, ScheduledJob } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  tableDetail: null as LookupTable | null,
  tableByName: new Map<string, LookupTable>(),
  rowsPage: {
    rows: [] as Record<string, unknown>[],
    total: 0,
    page: 1,
    page_size: 50,
    total_pages: 1,
  },
  usage: [] as Array<{ rule_id: string; rule_name: string }>,
  ingestion: null as ScheduledJob | null,
  permissions: new Set<string>(['lookup:view', 'lookup:create', 'lookup:edit', 'lookup:delete', 'detections:view']),
  queryLookup: vi.fn(),
  addRows: vi.fn(),
  updateRow: vi.fn(),
  deleteRow: vi.fn(),
  deleteTable: vi.fn(),
  triggerIngestion: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u-1', email: 'alice@example.com', name: 'Alice Smith' },
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/contexts/pivt-page', () => ({ usePivtPage: () => {} }));

vi.mock('@/hooks/use-api', () => ({
  useLookupTable: (name: string | undefined) => ({
    data: (name ? mocks.tableByName.get(name) : undefined) ?? mocks.tableDetail,
    loading: false,
    refetch: vi.fn(),
  }),
  useLookupRows: () => ({ data: mocks.rowsPage, loading: false, refetch: vi.fn() }),
  useLookupUsage: (name: string | undefined) => ({ data: name ? mocks.usage : null }),
  useLookupQuery: () => ({ mutate: mocks.queryLookup, loading: false }),
  useAddLookupRows: () => ({ mutate: mocks.addRows }),
  useUpdateLookupRow: () => ({ mutate: mocks.updateRow }),
  useDeleteLookupRow: () => ({ mutate: mocks.deleteRow }),
  useDeleteLookupTable: () => ({ mutate: mocks.deleteTable }),
  useLookupIngestion: () => ({ data: mocks.ingestion, loading: false, refetch: vi.fn() }),
  useUpsertLookupIngestion: () => ({ mutate: vi.fn(), loading: false }),
  useDeleteLookupIngestion: () => ({ mutate: vi.fn() }),
  useTriggerLookupIngestion: () => ({ mutate: mocks.triggerIngestion, loading: false }),
  useToggleLookupIngestion: () => ({ mutate: vi.fn() }),
  useValidateCron: () => ({ mutate: vi.fn() }),
}));

const sampleTable: LookupTable = {
  id: 'tbl_1',
  name: 'asset_owners',
  description: 'Corporate asset ownership table',
  table_name: 'lookup_asset_owners',
  columns: [
    { name: 'ip', data_type: 'text', nullable: false },
    { name: 'owner', data_type: 'text', nullable: true },
  ],
  primary_key: 'ip',
  row_count: 2,
  size_bytes: 1536,
  created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-02T14:30:00Z',
  created_by: { id: 'u-1', name: 'Alice Smith', email: 'alice@example.com' },
};

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location-probe">{loc.pathname + loc.search}</div>;
}

function renderView(name = 'asset_owners') {
  return render(
    <MemoryRouter initialEntries={[`/rules/lookup-tables/${name}`]}>
      <LocationProbe />
      <Routes>
        <Route path="/rules/lookup-tables" element={<div data-testid="list-route">List route</div>} />
        <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  mocks.tableDetail = null;
  mocks.tableByName = new Map();
  mocks.rowsPage = { rows: [], total: 0, page: 1, page_size: 50, total_pages: 1 };
  mocks.usage = [];
  mocks.ingestion = null;
  mocks.permissions = new Set(['lookup:view', 'lookup:create', 'lookup:edit', 'lookup:delete', 'detections:view']);
});

describe('LookupTableView MasterDetailLayout & InspectorCard', () => {
  it('renders full-width by default with InspectorCard closed and no pinned aside rail', () => {
    mocks.tableDetail = sampleTable;
    mocks.rowsPage = {
      rows: [
        { _row_id: '1', ip: '10.0.0.1', owner: 'secops' },
        { _row_id: '2', ip: '10.0.0.2', owner: 'netops' },
      ],
      total: 2,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };

    const { container } = renderView();

    // Canonical PageHeader + MetaRow
    const heading = screen.getByRole('heading', { level: 1 });
    expect(heading.textContent).toBe('asset_owners');
    expect(screen.getByText('pk: ip')).toBeTruthy();
    expect(screen.getByText('Corporate asset ownership table')).toBeTruthy();

    // Details toggle defaults closed; no pinned aside rendered
    const detailsBtn = screen.getByTestId('lookup-details-toggle');
    expect(detailsBtn.getAttribute('aria-pressed')).toBe('false');
    expect(screen.queryByTestId('lookup-detail-inspector-card')).toBeNull();
    expect(container.querySelector('aside')).toBeNull();
  });

  it('opens adjacent InspectorCard on Details click with facts, Usage links, and Danger zone, and dismisses via close button or Escape', () => {
    mocks.tableDetail = sampleTable;
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 2,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };
    mocks.usage = [{ rule_id: 'rule-99', rule_name: 'Unowned Asset Login' }];

    renderView();

    const detailsBtn = screen.getByTestId('lookup-details-toggle');
    fireEvent.click(detailsBtn);
    expect(detailsBtn.getAttribute('aria-pressed')).toBe('true');

    const card = screen.getByTestId('lookup-detail-inspector-card');
    expect(card.tagName).toBe('ASIDE');
    expect(card.getAttribute('data-inspector-card')).toBe('');
    expect(card.textContent).not.toContain('\u2014');

    expect(within(card).getByTestId('lookup-detail-source').textContent).toContain('Local table');
    expect(within(card).getByTestId('lookup-detail-rows').textContent).toBe('2');
    expect(within(card).getByTestId('lookup-detail-columns').textContent).toBe('2');
    expect(within(card).getByTestId('lookup-detail-size').textContent).toBe('1.5 KB');
    expect(within(card).getByTestId('lookup-detail-format').textContent).toBe('-');
    expect(within(card).getByTestId('lookup-detail-ownership').textContent).toContain('Alice Smith');
    expect(within(card).getByTestId('lookup-detail-usage').textContent).toBe('1 rule');

    const ruleLink = within(card).getByRole('link', { name: 'Unowned Asset Login' });
    expect(ruleLink.getAttribute('href')).toBe('/rules/rule-99');
    expect(within(card).getByTestId('lookup-delete-permanently-btn')).toBeTruthy();

    // Close button dismisses cleanly.
    fireEvent.click(within(card).getByTestId('lookup-detail-inspector-close'));
    expect(screen.queryByTestId('lookup-detail-inspector-card')).toBeNull();
    expect(detailsBtn.getAttribute('aria-pressed')).toBe('false');

    // Re-open and dismiss with Escape.
    fireEvent.click(detailsBtn);
    expect(screen.getByTestId('lookup-detail-inspector-card')).toBeTruthy();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('lookup-detail-inspector-card')).toBeNull();
    expect(detailsBtn.getAttribute('aria-pressed')).toBe('false');
  });

  it('does not dismiss Details inspector when pressing Escape to cancel an active grid cell edit', () => {
    mocks.tableDetail = sampleTable;
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };

    renderView();

    fireEvent.click(screen.getByTestId('lookup-details-toggle'));
    expect(screen.getByTestId('lookup-detail-inspector-card')).toBeTruthy();

    fireEvent.click(screen.getByTestId('lookup-cell-0-owner'));
    const cellInput = screen.getByDisplayValue('secops');
    fireEvent.keyDown(cellInput, { key: 'Escape' });

    // Cell editor closed, but Details inspector stayed open.
    expect(screen.queryByDisplayValue('secops')).toBeNull();
    expect(screen.getByTestId('lookup-detail-inspector-card')).toBeTruthy();
  });

  it('hides Replace data when user has lookup:edit without lookup:create while keeping grid edits enabled', () => {
    mocks.tableDetail = sampleTable;
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };
    mocks.permissions = new Set(['lookup:view', 'lookup:edit']);

    renderView();

    expect(screen.queryByRole('button', { name: /Replace data/i })).toBeNull();
    expect(screen.getByRole('button', { name: /Paste/i })).toBeTruthy();
    expect(screen.getByTestId('lookup-add-row')).toBeTruthy();

    fireEvent.click(screen.getByTestId('lookup-cell-0-owner'));
    expect(screen.getByDisplayValue('secops')).toBeTruthy();
  });

  it('falls back to email initials for Ownership avatar and resets local view state when :name route changes', () => {
    const emailOnlyOwnerTable: LookupTable = {
      ...sampleTable,
      id: 'tbl_1',
      name: 'asset_owners',
      created_by: { id: 'u-1', name: '', email: 'ops@example.com' },
    };
    const secondTable: LookupTable = {
      ...sampleTable,
      id: 'tbl_2',
      name: 'geo_feed',
      description: 'Second table',
      table_name: 'lookup_geo_feed',
    };
    mocks.tableByName.set('asset_owners', emailOnlyOwnerTable);
    mocks.tableByName.set('geo_feed', secondTable);
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };

    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/asset_owners']}>
        <Link to="/rules/lookup-tables/geo_feed">Switch table</Link>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    // Open Details, verify email initials fallback and compact UTC timestamp.
    fireEvent.click(screen.getByTestId('lookup-details-toggle'));
    const card = screen.getByTestId('lookup-detail-inspector-card');
    expect(within(card).getByTestId('lookup-detail-ownership').textContent).toContain('OP');
    expect(within(card).getByText('Nov 2, 14:30 UTC')).toBeTruthy();

    // Populate search value and active cell before switching :name.
    const searchInput = screen.getByPlaceholderText('Look up by ip…') as HTMLInputElement;
    fireEvent.change(searchInput, { target: { value: '10.0.0.1' } });
    fireEvent.click(screen.getByTestId('lookup-cell-0-owner'));
    expect(screen.getByDisplayValue('secops')).toBeTruthy();

    // Navigate directly to a different lookup table: inspector, search, and cell edit reset cleanly.
    fireEvent.click(screen.getByRole('link', { name: 'Switch table' }));
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('geo_feed');
    expect(screen.queryByTestId('lookup-detail-inspector-card')).toBeNull();
    expect((screen.getByPlaceholderText('Look up by ip…') as HTMLInputElement).value).toBe('');
    expect(screen.queryByDisplayValue('secops')).toBeNull();
  });

  it('hides Replace data, Paste, Add row, and Danger zone when user lacks edit/delete permissions', () => {
    mocks.tableDetail = sampleTable;
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };
    mocks.permissions = new Set(['lookup:view']);

    renderView();

    expect(screen.queryByRole('button', { name: /Replace data/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /Paste/i })).toBeNull();
    expect(screen.queryByTestId('lookup-add-row')).toBeNull();

    fireEvent.click(screen.getByTestId('lookup-details-toggle'));
    const card = screen.getByTestId('lookup-detail-inspector-card');
    expect(within(card).queryByTestId('lookup-delete-permanently-btn')).toBeNull();
    expect(within(card).queryByText(/Danger zone/i)).toBeNull();
    expect(within(card).queryByTestId('lookup-detail-usage')).toBeNull();
  });

  it('confirms and deletes the lookup table from Danger zone in InspectorCard', async () => {
    mocks.tableDetail = sampleTable;
    mocks.deleteTable.mockResolvedValue({ success: true });

    renderView();

    fireEvent.click(screen.getByTestId('lookup-details-toggle'));
    fireEvent.click(screen.getByTestId('lookup-delete-permanently-btn'));

    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(mocks.deleteTable).toHaveBeenCalledWith('asset_owners'));
    await waitFor(() => expect(screen.getByTestId('location-probe').textContent).toBe('/rules/lookup-tables'));
  });

  it('displays URL source details and triggers Refresh now inside Details inspector when ingestion is configured', async () => {
    mocks.tableDetail = sampleTable;
    mocks.ingestion = {
      id: 'job_1',
      name: 'asset_owners ingestion',
      cron_expression: '0 * * * *',
      url: 'https://feeds.example.com/assets.csv',
      connection_id: null,
      destination: { type: 'lookup', table_name: 'asset_owners', primary_key: 'ip', mode: 'replace' },
      parser_config: { format: 'csv', has_header: true },
      retry_policy: { max_retries: 3, retry_delay_secs: 60 },
      enabled: true,
      lookup_table_name: 'asset_owners',
      created_at: '2026-11-01T00:00:00Z',
      updated_at: '2026-11-02T00:00:00Z',
    };
    mocks.triggerIngestion.mockResolvedValue({ status: 'success', records_ingested: 4 });

    renderView();

    fireEvent.click(screen.getByTestId('lookup-details-toggle'));
    const card = screen.getByTestId('lookup-detail-inspector-card');
    expect(within(card).getByTestId('lookup-detail-source').textContent).toContain('URL import');
    expect(within(card).getByTestId('lookup-detail-source').textContent).toContain('https://feeds.example.com/assets.csv');
    expect(within(card).getByTestId('lookup-detail-format').textContent).toBe('csv');

    fireEvent.click(within(card).getByRole('button', { name: 'Refresh now' }));
    await waitFor(() => expect(mocks.triggerIngestion).toHaveBeenCalledWith('asset_owners'));
  });

  it('preserves key lookup search and Clear behavior', async () => {
    mocks.tableDetail = sampleTable;
    mocks.queryLookup.mockResolvedValue({
      found: true,
      fields: { ip: '10.0.0.1', owner: 'secops' },
    });

    renderView();

    const searchInput = screen.getByPlaceholderText('Look up by ip…');
    fireEvent.change(searchInput, { target: { value: '10.0.0.1' } });
    fireEvent.click(screen.getByRole('button', { name: 'Search' }));

    await waitFor(() =>
      expect(mocks.queryLookup).toHaveBeenCalledWith({
        table_name: 'asset_owners',
        key_field: 'ip',
        key_value: '10.0.0.1',
      }),
    );
    expect(await screen.findByText('secops')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
    expect(screen.queryByText('secops')).toBeNull();
  });
});
