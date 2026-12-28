// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, useLocation, useNavigate } from 'react-router-dom';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { SetupRedirect } from './SetupRedirect';

const status = vi.fn();
let go: ReturnType<typeof useNavigate>;
function Page() {
  go = useNavigate();
  return <p>{useLocation().pathname}</p>;
}
const show = (path: string) =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <SetupRedirect>
        <Page />
      </SetupRedirect>
    </MemoryRouter>,
  );
const answer = (initialized: boolean, has_users: boolean) => ({ ok: true, json: async () => ({ initialized, has_users }) });

beforeEach(() => {
  status.mockReset();
  vi.stubGlobal('fetch', status);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

test('an instance that is set up is checked once, not on every navigation', async () => {
  status.mockResolvedValue(answer(true, true));
  show('/search');
  await screen.findByText('/search');
  act(() => void go('/rules'));
  act(() => void go('/cases'));
  await screen.findByText('/cases');
  expect(status).toHaveBeenCalledTimes(1);
});

test('a new instance goes to /setup', async () => {
  status.mockResolvedValue(answer(false, false));
  show('/search');
  await screen.findByText('/setup');
});

test('a check that failed is tried again on the next navigation', async () => {
  status.mockRejectedValueOnce(new Error('offline')).mockResolvedValue(answer(true, true));
  show('/search');
  await screen.findByText('/search');
  act(() => void go('/rules'));
  await waitFor(() => expect(status).toHaveBeenCalledTimes(2));
  await screen.findByText('/rules');
});
