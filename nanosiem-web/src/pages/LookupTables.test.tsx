// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { LookupTables } from './LookupTables';
import { queryReferencesLookupTable } from './lookup-table-helpers';
import { LookupTableView } from './LookupTableView';
import type { LookupTable } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  tables: [] as LookupTable[],
  detections: [] as Array<{ id: string; name: string; query: string; archived?: boolean }>,
  ingestionByTable: new Map<string, unknown>(),
  tableDetail: null as LookupTable | null,
  rowsPage: { rows: [] as Record<string, unknown>[], total: 0, page: 1, page_size: 50, total_pages: 1 },
  usage: [] as Array<{ rule_id: string; rule_name: string }>,
  usageHookCalls: [] as Array<string | undefined>,
  updateRow: vi.fn(),
  deleteTable: vi.fn(),
  refetchTables: vi.fn(),
  permissions: new Set<string>(['lookup:view', 'lookup:create', 'lookup:edit', 'lookup:delete', 'detections:view']),
  user: { id: 'u-1', email: 'alice@example.com', name: 'Alice' } as { id: string; email: string; name: string } | null,
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: mocks.user,
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));

vi.mock('@/lib/api', () => ({
  api: {
    listDetections: vi.fn(async () => mocks.detections),
    getLookupIngestion: vi.fn(async (name: string) => mocks.ingestionByTable.get(name) ?? null),
  },
}));

vi.mock('@/hooks/use-api', () => ({
  useLookupTables: () => ({ data: mocks.tables, loading: false, refetch: mocks.refetchTables }),
  useDeleteLookupTable: () => ({ mutate: mocks.deleteTable }),
  useLookupTable: () => ({ data: mocks.tableDetail, loading: false, refetch: vi.fn() }),
  useLookupRows: () => ({ data: mocks.rowsPage, loading: false, refetch: vi.fn() }),
  useLookupUsage: (name: string | undefined) => {
    mocks.usageHookCalls.push(name);
    return { data: name ? mocks.usage : null };
  },
  useLookupQuery: () => ({ mutate: vi.fn(), loading: false }),
  useAddLookupRows: () => ({ mutate: vi.fn() }),
  useUpdateLookupRow: () => ({ mutate: mocks.updateRow }),
  useDeleteLookupRow: () => ({ mutate: vi.fn() }),
  useLookupIngestion: () => ({ data: null, loading: false, refetch: vi.fn() }),
  useUpsertLookupIngestion: () => ({ mutate: vi.fn(), loading: false }),
  useDeleteLookupIngestion: () => ({ mutate: vi.fn() }),
  useTriggerLookupIngestion: () => ({ mutate: vi.fn(), loading: false }),
  useToggleLookupIngestion: () => ({ mutate: vi.fn() }),
  useValidateCron: () => ({ mutate: vi.fn() }),
}));

const tableMine: LookupTable = {
  id: 't1',
  name: 'asset_owners',
  description: 'Corporate assets',
  table_name: 'lookup_asset_owners',
  columns: [
    { name: 'ip', data_type: 'text', nullable: false },
    { name: 'owner', data_type: 'text', nullable: true },
  ],
  primary_key: 'ip',
  row_count: 10,
  size_bytes: 512,
  created_at: '2026-11-01T00:00:00Z',
  updated_at: '2026-11-02T00:00:00Z',
  created_by: { id: 'u-1', name: 'Alice', email: 'alice@example.com' },
};

const tableOther: LookupTable = {
  ...tableMine,
  id: 't2',
  name: 'geo_feed',
  description: 'External geo table',
  table_name: 'lookup_geo_feed',
  row_count: 250,
  size_bytes: 2048,
  updated_at: '2026-11-01T12:00:00Z',
  created_by: { id: 'u-2', name: 'Bob', email: 'bob@example.com' },
};

function LocationProbe() {
  const loc = useLocation();
  return <div data-testid="location-probe">{loc.pathname + loc.search}</div>;
}

function renderListPage() {
  return render(
    <MemoryRouter initialEntries={['/rules/lookup-tables']}>
      <LocationProbe />
      <Routes>
        <Route path="/rules/lookup-tables" element={<LookupTables />} />
        <Route path="/rules/lookup-tables/:name" element={<div data-testid="detail-route">Detail route</div>} />
        <Route path="/rules/lookup-tables/new" element={<div data-testid="new-route">New route</div>} />
      </Routes>
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  mocks.tables = [];
  mocks.detections = [];
  mocks.ingestionByTable = new Map();
  mocks.tableDetail = null;
  mocks.rowsPage = { rows: [], total: 0, page: 1, page_size: 50, total_pages: 1 };
  mocks.usage = [];
  mocks.usageHookCalls = [];
  mocks.permissions = new Set(['lookup:view', 'lookup:create', 'lookup:edit', 'lookup:delete', 'detections:view']);
  mocks.user = { id: 'u-1', email: 'alice@example.com', name: 'Alice' };
});

describe('LookupTables', () => {
  it('detects nPL lookup references accurately', () => {
    expect(queryReferencesLookupTable('* | lookup asset_owners src_endpoint.ip AS ip', 'asset_owners')).toBe(true);
    expect(queryReferencesLookupTable('ioc in lookup("asset_owners")', 'asset_owners')).toBe(true);
    expect(queryReferencesLookupTable('* | inputlookup lookup://asset_owners', 'asset_owners')).toBe(true);
    expect(queryReferencesLookupTable('src_endpoint.ip IN @asset_owners', 'asset_owners')).toBe(true);
    expect(queryReferencesLookupTable('* | lookup asset_owners_v2 src_endpoint.ip', 'asset_owners')).toBe(false);
  });

  it('wires Mine / In use / Unused scopes, URL source tag, and RBAC guards', async () => {
    mocks.tables = [tableMine, tableOther];
    mocks.detections = [{ id: 'r1', name: 'Asset alert', query: '* | lookup asset_owners src_endpoint.ip' }];
    mocks.ingestionByTable.set('geo_feed', { id: 'j1', url: 'https://feeds.example/geo.csv', enabled: true });

    render(
      <MemoryRouter>
        <LookupTables />
      </MemoryRouter>,
    );

    expect(await screen.findByText('asset_owners')).toBeTruthy();
    expect(screen.getByText('geo_feed')).toBeTruthy();
    expect(await screen.findByText('1 rule')).toBeTruthy();

    // Filter to Mine: only Alice's table remains.
    fireEvent.click(screen.getByRole('button', { name: /Mine/ }));
    expect(screen.getByText('asset_owners')).toBeTruthy();
    expect(screen.queryByText('geo_feed')).toBeNull();

    // Filter to Unused: only geo_feed remains.
    fireEvent.click(screen.getByRole('button', { name: /Unused/ }));
    expect(screen.getByText('geo_feed')).toBeTruthy();
    expect(screen.queryByText('asset_owners')).toBeNull();
  });

  it('hides Create button and usage pills when user lacks permissions', async () => {
    mocks.permissions = new Set(['lookup:view']);
    mocks.tables = [tableMine];

    render(
      <MemoryRouter>
        <LookupTables />
      </MemoryRouter>,
    );

    expect(await screen.findByText('asset_owners')).toBeTruthy();
    expect(screen.queryByText('New lookup table')).toBeNull();
    expect(screen.queryByRole('button', { name: /In use/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /Unused/ })).toBeNull();
  });

  it('opens adjacent InspectorCard on row click, supports ArrowDown/ArrowUp/Escape keyboard nav, and navigates via Open table', async () => {
    mocks.tables = [tableMine, tableOther];
    mocks.detections = [{ id: 'r1', name: 'Asset alert', query: '* | lookup asset_owners src_endpoint.ip' }];
    mocks.ingestionByTable.set('geo_feed', { id: 'j1', url: 'https://feeds.example/geo.csv', enabled: true });

    renderListPage();

    expect(await screen.findByText('asset_owners')).toBeTruthy();
    expect(await screen.findByText('1 rule')).toBeTruthy();
    expect(screen.queryByTestId('lookup-inspector-card')).toBeNull();

    // Clicking the row opens the inline InspectorCard beside the table.
    const rows = screen.getAllByTestId('lookup-table-row');
    fireEvent.click(rows[0]);

    const card = screen.getByTestId('lookup-inspector-card');
    expect(rows[0].getAttribute('data-selected')).toBe('true');
    expect(card.textContent).toContain('asset_owners');
    expect(card.textContent).toContain('Corporate assets');
    expect(card.textContent).not.toContain('\u2014');
    expect(within(card).getByTestId('lookup-inspector-rows').textContent).toBe('10');
    expect(within(card).getByTestId('lookup-inspector-size').textContent).toBe('512 B');
    expect(within(card).getByTestId('lookup-inspector-source').textContent).toBe('Local');
    expect(within(card).getByTestId('lookup-inspector-owner').textContent).toBe('Alice');
    expect(within(card).getByTestId('lookup-inspector-usage').textContent).toBe('1 rule');
    expect(within(card).getByTestId('lookup-inspector-updated').textContent).toBe('Nov 2, 00:00 UTC');
    expect(within(card).getByTestId('lookup-inspector-updated').getAttribute('title')).toBe(
      'Nov 2, 2026, 00:00:00 UTC',
    );
    expect(within(card).getByTestId('lookup-inspector-replace-link').getAttribute('href')).toBe(
      '/rules/lookup-tables/new?update=asset_owners',
    );
    expect(within(card).getByTestId('lookup-inspector-delete-btn')).toBeTruthy();

    // ArrowDown steps selection to geo_feed, ArrowUp steps back, Escape dismisses.
    fireEvent.keyDown(window, { key: 'ArrowDown' });
    const nextCard = screen.getByTestId('lookup-inspector-card');
    expect(nextCard.textContent).toContain('geo_feed');
    expect(within(nextCard).getByTestId('lookup-inspector-rows').textContent).toBe('250');
    expect(within(nextCard).getByTestId('lookup-inspector-source').textContent).toContain('URL');
    expect(within(nextCard).getByTestId('lookup-inspector-owner').textContent).toBe('Bob');
    expect(within(nextCard).getByTestId('lookup-inspector-usage').textContent).toBe('0 rules');

    fireEvent.keyDown(window, { key: 'ArrowUp' });
    expect(screen.getByTestId('lookup-inspector-card').textContent).toContain('asset_owners');

    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByTestId('lookup-inspector-card')).toBeNull();

    // Re-open and click "Open table" to navigate to the detail view.
    fireEvent.click(rows[0]);
    fireEvent.click(screen.getByTestId('lookup-inspector-open-btn'));
    expect(screen.getByTestId('location-probe').textContent).toBe('/rules/lookup-tables/asset_owners');
  });

  it('navigates directly on table name link click and row double-click, but ignores double-click on Row actions', async () => {
    mocks.tables = [tableMine, tableOther];
    const { unmount } = renderListPage();

    const nameLink = await screen.findByRole('link', { name: 'asset_owners' });
    fireEvent.click(nameLink);
    expect(screen.getByTestId('location-probe').textContent).toBe('/rules/lookup-tables/asset_owners');

    unmount();
    renderListPage();
    await screen.findByText('geo_feed');
    const rows = screen.getAllByTestId('lookup-table-row');

    // Double-clicking Row actions trigger or its cell must not trigger row navigation.
    const rowActionsBtn = within(rows[0]).getByRole('button', { name: 'Row actions' });
    fireEvent.doubleClick(rowActionsBtn);
    fireEvent.doubleClick(rowActionsBtn.closest('td')!);
    expect(screen.getByTestId('location-probe').textContent).toBe('/rules/lookup-tables');

    fireEvent.doubleClick(rows[1]);
    expect(screen.getByTestId('location-probe').textContent).toBe('/rules/lookup-tables/geo_feed');
  });

  it('syncs DOM focus across rows on ArrowDown so Tab -> Enter -> ArrowDown -> Enter acts on the newly selected row', async () => {
    mocks.tables = [tableMine, tableOther];
    renderListPage();

    await screen.findByText('asset_owners');
    const rows = screen.getAllByTestId('lookup-table-row');

    // Focus Row 0 and press Enter to open inspector for asset_owners.
    rows[0].focus();
    expect(document.activeElement).toBe(rows[0]);
    fireEvent.keyDown(rows[0], { key: 'Enter' });
    expect(screen.getByTestId('lookup-inspector-card').textContent).toContain('asset_owners');

    // ArrowDown moves both selection and DOM focus to Row 1 (geo_feed).
    fireEvent.keyDown(rows[0], { key: 'ArrowDown' });
    expect(screen.getByTestId('lookup-inspector-card').textContent).toContain('geo_feed');
    expect(document.activeElement).toBe(rows[1]);

    // Pressing Enter on the active element toggles Row 1 closed rather than snapping back to Row 0.
    fireEvent.keyDown(document.activeElement!, { key: 'Enter' });
    expect(screen.queryByTestId('lookup-inspector-card')).toBeNull();
  });

  it('clears selection when selected table is filtered out or deleted', async () => {
    mocks.tables = [tableMine, tableOther];
    mocks.detections = [{ id: 'r1', name: 'Asset alert', query: '* | lookup asset_owners src_endpoint.ip' }];
    mocks.deleteTable.mockResolvedValue({ success: true });

    renderListPage();

    expect(await screen.findByText('1 rule')).toBeTruthy();
    const rows = screen.getAllByTestId('lookup-table-row');
    fireEvent.click(rows[0]);
    expect(screen.getByTestId('lookup-inspector-card').textContent).toContain('asset_owners');

    // Filtering to Unused hides asset_owners and clears selection even after switching back to All.
    fireEvent.click(screen.getByRole('button', { name: /Unused/ }));
    await waitFor(() => expect(screen.queryByTestId('lookup-inspector-card')).toBeNull());
    fireEvent.click(screen.getByRole('button', { name: /All/ }));
    expect(screen.queryByTestId('lookup-inspector-card')).toBeNull();

    // Select again and delete from the InspectorCard footer.
    fireEvent.click(screen.getAllByTestId('lookup-table-row')[0]);
    fireEvent.click(screen.getByTestId('lookup-inspector-delete-btn'));
    const dialog = await screen.findByRole('alertdialog');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete' }));

    await waitFor(() => expect(mocks.deleteTable).toHaveBeenCalledWith('asset_owners'));
    await waitFor(() => expect(screen.queryByTestId('lookup-inspector-card')).toBeNull());
  });

  it('respects RBAC for Replace data and Delete actions in InspectorCard', async () => {
    mocks.tables = [tableMine];
    mocks.permissions = new Set(['lookup:view', 'lookup:edit']);

    renderListPage();

    const rows = await screen.findAllByTestId('lookup-table-row');
    fireEvent.click(rows[0]);

    const card = screen.getByTestId('lookup-inspector-card');
    expect(within(card).getByTestId('lookup-inspector-open-btn')).toBeTruthy();
    expect(within(card).queryByTestId('lookup-inspector-replace-link')).toBeNull();
    expect(within(card).queryByTestId('lookup-inspector-delete-btn')).toBeNull();
  });
});

describe('LookupTableView', () => {
  it('queues rapid keyboard-nav cell saves without dropping edits or clobbering sibling cells', async () => {
    mocks.tableDetail = tableMine;
    mocks.rowsPage = {
      rows: [{ _row_id: '1', ip: '10.0.0.1', owner: 'secops' }],
      total: 1,
      page: 1,
      page_size: 50,
      total_pages: 1,
    };
    let resolveFirst!: () => void;
    const firstPromise = new Promise<void>((res) => {
      resolveFirst = res;
    });
    mocks.updateRow.mockImplementationOnce(() => firstPromise).mockResolvedValueOnce({ success: true });

    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/asset_owners']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    // Edit cell (0, ip) and press Tab while first save is still in-flight.
    fireEvent.click(screen.getByTestId('lookup-cell-0-ip'));
    const input1 = screen.getByDisplayValue('10.0.0.1');
    fireEvent.change(input1, { target: { value: '10.0.0.2' } });
    fireEvent.keyDown(input1, { key: 'Tab' });

    // Edit cell (0, owner) immediately and press Enter BEFORE first save resolves.
    const input2 = screen.getByDisplayValue('secops');
    fireEvent.change(input2, { target: { value: 'netops' } });
    fireEvent.keyDown(input2, { key: 'Enter' });

    resolveFirst();
    await waitFor(() => expect(mocks.updateRow).toHaveBeenCalledTimes(2));
    expect(mocks.updateRow.mock.calls[0][0].fields).toEqual({ ip: '10.0.0.2', owner: 'secops' });
    // Second save MUST preserve the edited `ip` instead of reverting it to `10.0.0.1`!
    expect(mocks.updateRow.mock.calls[1][0].fields).toEqual({ ip: '10.0.0.2', owner: 'netops' });
  });

  it('gates useLookupUsage on detections:view, links referencing rules, and enforces lookup:edit/delete RBAC', () => {
    mocks.tableDetail = tableMine;
    mocks.usage = [{ rule_id: 'rule-42', rule_name: 'Suspicious Asset Access' }];
    mocks.permissions = new Set(['lookup:view', 'detections:view']);

    const { unmount } = render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/asset_owners']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );

    // Details inspector starts closed by default so the grid gets full width.
    expect(screen.queryByTestId('lookup-detail-inspector-card')).toBeNull();
    fireEvent.click(screen.getByTestId('lookup-details-toggle'));

    const ruleLink = screen.getByRole('link', { name: 'Suspicious Asset Access' });
    expect(ruleLink.getAttribute('href')).toBe('/rules/rule-42');
    expect(screen.queryByText('Replace data')).toBeNull();
    expect(screen.queryByText('Paste')).toBeNull();
    expect(screen.queryByTestId('lookup-add-row')).toBeNull();
    expect(screen.queryByText(/delete permanently/i)).toBeNull();

    unmount();
    mocks.usageHookCalls = [];
    mocks.permissions = new Set(['lookup:view']);
    render(
      <MemoryRouter initialEntries={['/rules/lookup-tables/asset_owners']}>
        <Routes>
          <Route path="/rules/lookup-tables/:name" element={<LookupTableView />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(mocks.usageHookCalls.length).toBeGreaterThan(0);
    expect(mocks.usageHookCalls.every((v) => v === undefined)).toBe(true);
  });
});
