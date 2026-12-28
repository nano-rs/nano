// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-6112: Log Sources entry points back into Add Feed. A draft's
 * "Finish setup" returns to the saved session; setups left before a draft
 * existed are listed under "In progress"; admins see and discard others'.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

const mocks = vi.hoisted(() => ({ list: vi.fn(), discard: vi.fn(), sources: [] as unknown[] }));
const access = vi.hoisted(() => ({ permissions: new Set<string>() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u1' }, hasPermission: (permission: string) => access.permissions.has(permission) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }), toast: vi.fn() }));
vi.mock('@/hooks/use-api', () => ({
  useLogSources: () => ({ data: mocks.sources, loading: false, refetch: vi.fn() }),
  useIngestionHistory: () => ({ data: [] }),
  useDeleteLogSource: () => ({ mutate: vi.fn() }),
  useToggleLogSource: () => ({ mutate: vi.fn() }),
  useDeployLogSource: () => ({ mutate: vi.fn() }),
  useUndeployLogSource: () => ({ mutate: vi.fn() }),
}));
vi.mock('@/hooks/use-deploy-job', () => ({ useDeployJob: () => null }));
vi.mock('@/components/log-sources/IngestionActivityChart', () => ({ IngestionActivityChart: () => null }));
vi.mock('@/components/log-sources/UnassignedSources', () => ({ UnassignedSources: () => null }));
vi.mock('@/components/add-data/LogSourcesPageShell', () => ({
  LogSourcesPageShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    logSourceConnect: { listStatus: async () => [] },
    listSourceConfigs: async () => [],
    connectorFeeds: { list: async () => [] },
    sourceScopes: { listRestricted: async () => ({ restricted: [] }) },
    addFeedSessions: { list: mocks.list, discard: mocks.discard },
  },
}));

import { LogSources } from './LogSources';

const NOW = new Date().toISOString();
const session = (over: Record<string, unknown>) => ({
  user_id: 'u1', user_name: 'Me', log_source_id: null, step: 'details', title: '', revision: 1, created_at: NOW, updated_at: NOW,
  log_source_name: null, log_source_lifecycle_status: null, ...over,
});
const draft = (id: string, name: string) => ({
  id, name, source_type: 'routed', match_values: [name.toLowerCase()], enabled: true, deployed: false, lifecycle_status: 'draft',
  validated: false, namespace: 'default', created_at: NOW, updated_at: NOW,
});

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/ingestion/log-sources']}>
        <LogSources />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  access.permissions = new Set(['log_sources:view', 'log_sources:create', 'log_sources:edit']);
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
  mocks.sources = [draft('lsrc_saved', 'Vercel'), draft('lsrc_plain', 'Okta')];
  mocks.list.mockReset().mockImplementation(async (opts: { scope?: string } = {}) => ({
    can_manage_all: access.permissions.has('log_sources:delete'),
    sessions:
      opts.scope === 'all'
        ? [session({ id: 's-other', user_id: 'u2', user_name: 'Alice', title: 'Zscaler', step: 'transport' })]
        : [
            session({ id: 's-early', title: 'Cloudflare', step: 'transport' }),
            session({ id: 's-draft', log_source_id: 'lsrc_saved', log_source_lifecycle_status: 'draft', step: 'review', title: 'Vercel' }),
          ],
  }));
  mocks.discard.mockReset().mockResolvedValue({ id: 'x' });
});
afterEach(cleanup);

it('a draft with saved progress offers "Finish setup" back to that session', async () => {
  renderPage();
  await waitFor(() => expect(mocks.list).toHaveBeenCalled());
  const links = await screen.findAllByTestId('continue-setup');
  expect(links.every((l) => l.textContent?.includes('Finish setup'))).toBe(true);
  await waitFor(() =>
    expect(links.map((l) => l.getAttribute('href'))).toContain('/ingestion/log-sources/new?session=s-draft&source_id=lsrc_saved&stage_hint=review'),
  );
  // A draft without saved progress keeps the old deep link.
  expect(links.map((l) => l.getAttribute('href'))).toContain('/ingestion/log-sources/new?source_id=lsrc_plain&stage_hint=connect');
});

it('"In progress" lists setups left before a draft existed', async () => {
  renderPage();
  const list = await screen.findByTestId('in-progress-setups');
  const rows = within(list).getAllByTestId('in-progress-own');
  expect(rows).toHaveLength(1); // the draft-attached one is in the table instead
  expect(rows[0].textContent).toContain('Cloudflare');
  expect(rows[0].textContent).toContain('How data arrives');
  expect(within(rows[0]).getByRole('link', { name: /Finish setup/ }).getAttribute('href')).toBe('/ingestion/log-sources/new?session=s-early');
  expect(within(list).queryAllByTestId('in-progress-other')).toHaveLength(0);
  // Not an admin: the everyone list is never asked for.
  expect(mocks.list).not.toHaveBeenCalledWith({ scope: 'all' });

  fireEvent.click(within(rows[0]).getByRole('button', { name: 'Discard' }));
  const dialog = await screen.findByRole('alertdialog');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Discard' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-early'));
});

it('admins also see other users\' setups and can discard them, but not open them', async () => {
  access.permissions.add('log_sources:delete');
  renderPage();
  const other = await screen.findByTestId('in-progress-other');
  expect(mocks.list).toHaveBeenCalledWith({ scope: 'all' });
  expect(other.textContent).toContain('Zscaler');
  expect(other.textContent).toContain('Alice');
  expect(within(other).queryByRole('link')).toBeNull();
  fireEvent.click(within(other).getByRole('button', { name: 'Discard' }));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog.textContent).toContain('Alice');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Discard' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-other'));
});

it('shows nothing extra when there is no saved progress', async () => {
  mocks.list.mockResolvedValue({ can_manage_all: false, sessions: [] });
  renderPage();
  await waitFor(() => expect(mocks.list).toHaveBeenCalled());
  expect(screen.queryByTestId('in-progress-setups')).toBeNull();
});

// NAN-6112 review P1-1: each action is offered only with the permission it needs.
it('an edit-only role can resume its draft sessions and discard, but not finish an early setup', async () => {
  access.permissions = new Set(['log_sources:view', 'log_sources:edit']);
  renderPage();
  const row = await screen.findByTestId('in-progress-own');
  expect(within(row).queryByRole('link', { name: /Finish setup/ })).toBeNull();
  expect(within(row).getByRole('button', { name: 'Discard' })).toBeTruthy();
  // The draft link carries stage_hint=review, which the route lets log_sources:edit open.
  const links = await screen.findAllByTestId('continue-setup');
  await waitFor(() => expect(links.map((l) => l.getAttribute('href'))).toContain('/ingestion/log-sources/new?session=s-draft&source_id=lsrc_saved&stage_hint=review'));
  const { sourceOnboardingPermission } = await import('@/lib/add-data-sources');
  expect(sourceOnboardingPermission('?session=s-draft&source_id=lsrc_saved&stage_hint=review')).toBe('log_sources:edit');
});

it('a view-only role sees its saved setups but is offered no action that would be refused', async () => {
  access.permissions = new Set(['log_sources:view']);
  renderPage();
  const row = await screen.findByTestId('in-progress-own');
  expect(within(row).queryByRole('link')).toBeNull();
  expect(within(row).queryByRole('button')).toBeNull();
});

it('drops the Feed index badge and duplicate header stats while highlighting the Pending deploy filter chip in amber (UI-022)', async () => {
  mocks.sources = [
    {
      ...draft('lsrc_pending', 'CloudTrail'),
      lifecycle_status: 'active',
      validated: true,
      deployed: true,
      enabled: true,
      deployed_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-02T00:00:00Z',
    },
  ];
  renderPage();
  await waitFor(() => expect(mocks.list).toHaveBeenCalled());
  expect(screen.queryByText(/Feed index/i)).toBeNull();
  // Only one "Pending deploy" control exists (the clickable filter chip), and it carries semantic warning highlight.
  const pendingButtons = screen.getAllByRole('button', { name: /Pending deploy/ });
  expect(pendingButtons).toHaveLength(1);
  expect(pendingButtons[0].getAttribute('data-warn')).toBe('true');
  expect(pendingButtons[0].className).toContain('text-warning');
});

it('shows plain calm Deployed text for healthy deployed sources and syncs filters to URL searchParams', async () => {
  mocks.sources = [
    {
      ...draft('lsrc_healthy', 'Okta System Log'),
      lifecycle_status: 'active',
      validated: true,
      deployed: true,
      enabled: true,
      deployed_at: '2026-01-02T00:00:00Z',
      updated_at: '2026-01-01T00:00:00Z',
    },
    {
      ...draft('lsrc_draft_only', 'Draft Firewall'),
      lifecycle_status: 'draft',
      validated: false,
      deployed: false,
      enabled: false,
    },
  ];
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/ingestion/log-sources?status=deployed&q=Okta']}>
        <LogSources />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await waitFor(() => expect(mocks.list).toHaveBeenCalled());
  const nameEl = await screen.findByText('Okta System Log');
  expect(screen.queryByText('Draft Firewall')).toBeNull();
  const row = nameEl.closest('tr')!;
  const statusEl = within(row).getByText('Deployed');
  expect(statusEl.className).not.toContain('bg-emerald');
  expect(statusEl.className).not.toContain('bg-success');
  expect(statusEl.className).not.toContain('border');
});

it('opens inline InspectorCard on row click with source type, health, last error, quick actions, and Esc close (NAN-6151)', async () => {
  mocks.sources = [
    {
      ...draft('lsrc_err', 'Broken Syslog'),
      lifecycle_status: 'active',
      validated: false,
      deployed: false,
      enabled: true,
      validation_error: 'Invalid VRL mapping at line 4',
    },
    draft('lsrc_saved', 'Vercel'),
  ];
  renderPage();
  await waitFor(() => expect(mocks.list).toHaveBeenCalled());

  expect(screen.queryByTestId('log-source-inspector-card')).toBeNull();
  const brokenName = await screen.findByText('Broken Syslog');
  fireEvent.click(brokenName.closest('tr')!);

  const card = screen.getByTestId('log-source-inspector-card');
  expect(card.textContent).toContain('Broken Syslog');
  expect(within(card).getByTestId('log-source-inspector-type').textContent).toContain('routed');
  expect(card.textContent).toContain('Invalid VRL mapping at line 4');
  expect(within(card).getByTestId('log-source-inspector-configure-link').getAttribute('href')).toBe(
    '/ingestion/log-sources/lsrc_err',
  );
  expect(within(card).getByTestId('log-source-inspect-full-btn')).toBeTruthy();

  // ArrowDown moves to Vercel draft and shows Finish setup quick action; Esc closes.
  fireEvent.keyDown(window, { key: 'ArrowDown' });
  const nextCard = screen.getByTestId('log-source-inspector-card');
  expect(nextCard.textContent).toContain('Vercel');
  expect(within(nextCard).getByTestId('log-source-inspector-setup-link')).toBeTruthy();

  fireEvent.keyDown(window, { key: 'Escape' });
  expect(screen.queryByTestId('log-source-inspector-card')).toBeNull();
});
