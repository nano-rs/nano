// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * UI-015: RetroHunt must show "Loading feeds…" while the feeds query is pending
 * instead of falsely stating "No feeds have synced yet."
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  listRetroHuntFeeds: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    listRetroHuntFeeds: mocks.listRetroHuntFeeds,
  },
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/contexts/pivt-page', () => ({ usePivtPage: () => {} }));

import { RetroHunt } from './RetroHunt';

function renderNewRetroHunt() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/rules/retro-hunt/new']}>
        <Routes>
          <Route path="/rules/retro-hunt/new" element={<RetroHunt />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(cleanup);

describe('RetroHunt feeds loading state (UI-015)', () => {
  it('renders "Loading feeds…" while pending and only shows empty copy once resolved empty', async () => {
    let resolveFeeds: (v: string[]) => void = () => {};
    mocks.listRetroHuntFeeds.mockImplementation(
      () => new Promise<string[]>((r) => { resolveFeeds = r; }),
    );

    renderNewRetroHunt();
    expect(screen.getByText('Loading feeds…')).toBeTruthy();
    expect(screen.queryByText('No feeds have synced yet.')).toBeNull();

    resolveFeeds([]);
    expect(await screen.findByText('No feeds have synced yet.')).toBeTruthy();
    expect(screen.queryByText('Loading feeds…')).toBeNull();
  });

  it('renders synced feed chips once loaded', async () => {
    mocks.listRetroHuntFeeds.mockResolvedValue(['threatfox', 'urlhaus']);
    renderNewRetroHunt();
    expect(await screen.findByRole('button', { name: 'threatfox' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'urlhaus' })).toBeTruthy();
    expect(screen.queryByText('No feeds have synced yet.')).toBeNull();
  });
});
