// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-6265: Save query, Saved queries and Search jobs used to be plain divs:
// no dialog role, and Tab walked out into the page behind them.
import { useState, type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SavedQueriesPalette } from './SavedQueriesPalette';
import { SaveQueryDialog, type SaveQueryValues } from './SaveQueryDialog';
import { SearchJobsModal } from './SearchJobsModal';

const jobs = vi.hoisted(() => ({ list: vi.fn() }));
vi.mock('@/lib/api', () => ({ api: { listSearchJobs: jobs.list } }));

// The dialog's checkbox measures itself; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;

afterEach(cleanup);

type DialogState = { open: boolean; onOpenChange: (open: boolean) => void };

function Opener({ children }: { children: (state: DialogState) => ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>
        Open it
      </button>
      {children({ open, onOpenChange: setOpen })}
    </>
  );
}

function openWith(children: (state: DialogState) => ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <Opener>{children}</Opener>
    </QueryClientProvider>,
  );
  const opener = screen.getByRole('button', { name: 'Open it' });
  opener.focus();
  fireEvent.click(opener);
  return opener;
}

const save = (onSave: (values: SaveQueryValues) => Promise<void> = async () => {}, canShare = true) =>
  function SaveCase(state: DialogState) {
    return <SaveQueryDialog {...state} canShare={canShare} timeRangeLabel="-24h" onSave={onSave} />;
  };

describe('Search dialogs', () => {
  it.each([
    ['Save query', save(), () => screen.getByLabelText('Name')],
    [
      'Saved queries',
      (state: DialogState) => <SavedQueriesPalette {...state} savedSearches={[]} onSelectQuery={() => {}} />,
      () => screen.getByLabelText('Search saved queries'),
    ],
    [
      'Search jobs',
      (state: DialogState) => <SearchJobsModal {...state} />,
      () => screen.getByRole('button', { name: 'Close' }),
    ],
  ])('%s is a named dialog that takes focus, closes on Escape and gives focus back', async (name, body, first) => {
    jobs.list.mockResolvedValue([]);
    const opener = openWith(body);
    const dialog = await screen.findByRole('dialog', { name: new RegExp(name) });
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect(document.activeElement).toBe(first());
    // The page behind is hidden from screen readers while the dialog is open.
    expect(opener.closest('[aria-hidden="true"]')).not.toBeNull();
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(opener));
  });

  it('keeps the save dialog open, with the reason, when saving fails', async () => {
    const onSave = vi.fn(async () => {
      throw new Error('A saved query with this name already exists');
    });
    openWith(save(onSave));
    const name = await screen.findByLabelText('Name');
    fireEvent.change(name, { target: { value: 'failed logins' } });
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Save query' }));
    });
    expect(screen.getByRole('alert').textContent).toContain('already exists');
    expect((name as HTMLInputElement).value).toBe('failed logins');
    expect(onSave).toHaveBeenCalledWith({ name: 'failed logins', description: '', shared: false });
  });

  it('stays open while a save is running, so a failure is seen', async () => {
    let fail: (err: Error) => void = () => {};
    openWith(save(() => new Promise<void>((_, reject) => { fail = reject; })));
    const name = await screen.findByLabelText('Name');
    fireEvent.change(name, { target: { value: 'failed logins' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save query' }));
    fireEvent.keyDown(name, { key: 'Escape' });
    expect(screen.getByRole('dialog')).toBeTruthy();
    await act(async () => fail(new Error('Server is busy')));
    expect(screen.getByRole('alert').textContent).toContain('Server is busy');
  });

  it.each([true, false])('offers sharing only to a user who may share (canShare=%s)', async (canShare) => {
    const onSave = vi.fn(async () => {});
    openWith(save(onSave, canShare));
    fireEvent.change(await screen.findByLabelText('Name'), { target: { value: 'failed logins' } });
    const share = screen.queryByRole('checkbox');
    expect(share !== null).toBe(canShare);
    if (share) fireEvent.click(share);
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Save query' }));
    });
    expect(onSave).toHaveBeenCalledWith({ name: 'failed logins', description: '', shared: canShare });
  });

  it('does not save a query without a name', async () => {
    const onSave = vi.fn(async () => {});
    openWith(save(onSave));
    const name = await screen.findByLabelText('Name');
    fireEvent.change(name, { target: { value: '   ' } });
    fireEvent.submit(name.closest('form')!);
    expect((screen.getByRole('button', { name: 'Save query' }) as HTMLButtonElement).disabled).toBe(true);
    expect(onSave).not.toHaveBeenCalled();
  });
});
