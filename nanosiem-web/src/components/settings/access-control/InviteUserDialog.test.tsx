// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/** The one-time password sheet: it can't close mid-save, and nothing can submit once the password is shown. */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, test, vi } from 'vitest';

const mocks = vi.hoisted(() => ({ createUser: vi.fn() }));
vi.mock('@/lib/api', () => ({ api: { createUser: (...a: unknown[]) => mocks.createUser(...a) } }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

import { InviteUserDialog } from './InviteUserDialog';

afterEach(cleanup);

test('stays open while saving, then shows the password until the admin closes it', async () => {
  let finish: () => void = () => undefined;
  mocks.createUser.mockImplementation(() => new Promise<void>((resolve) => { finish = resolve; }));
  const onClose = vi.fn();
  const onCreated = vi.fn();
  const groups: never[] = [];
  render(<InviteUserDialog open groups={groups} onClose={onClose} onCreated={onCreated} />);

  const email = screen.getByPlaceholderText('person@acme.io');
  fireEvent.change(email, { target: { value: 'ana@acme.io' } });
  fireEvent.keyDown(email, { key: 'Enter' });
  expect(mocks.createUser).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: 'Create user' }));
  await waitFor(() => expect(mocks.createUser).toHaveBeenCalledTimes(1));
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
  expect(onClose).not.toHaveBeenCalled();

  finish();
  const shown = await screen.findByTestId('invite-temp-password');
  expect(shown.textContent).toBe(mocks.createUser.mock.calls[0][0].password);
  expect(screen.queryByRole('button', { name: 'Create user' })).toBeNull();
  fireEvent.submit(shown.closest('form')!);
  fireEvent.click(screen.getByRole('button', { name: 'Copy' }));
  expect(mocks.createUser).toHaveBeenCalledTimes(1);

  fireEvent.click(screen.getAllByRole('button', { name: 'Close' })[0]);
  await waitFor(() => expect(onClose).toHaveBeenCalledTimes(1));
  expect(onCreated).toHaveBeenCalledTimes(1);
});
