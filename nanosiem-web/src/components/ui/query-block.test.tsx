// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const { copyText } = vi.hoisted(() => ({ copyText: vi.fn() }));
vi.mock('@/lib/clipboard', () => ({ copyText }));

import { QueryBlock } from './query-block';

const QUERY = 'class_uid=3002 | stats count by user.name';
const renderBlock = (props = {}) =>
  render(
    <MemoryRouter>
      <QueryBlock query={QUERY} {...props} />
    </MemoryRouter>,
  );

describe('QueryBlock', () => {
  beforeEach(() => vi.clearAllMocks());
  afterEach(cleanup);

  it('shows the query with nPL colors and its rows', () => {
    const { container } = renderBlock({ rows: [{ left: 'm.reyes', right: '9' }] });
    expect(container.querySelector('code')?.textContent).toBe(QUERY);
    expect(container.querySelector('[data-syntax-token="pipe"]')).toBeTruthy();
    expect(screen.getByRole('listitem').textContent).toBe('m.reyes9');
  });

  it('copies the query without following the search link', async () => {
    copyText.mockResolvedValue(true);
    renderBlock({ href: '/search#q=x', linkTestId: 'open' });
    const copy = screen.getByRole('button', { name: 'Copy query' });
    expect(copy.closest('a')).toBeNull();
    expect(screen.getByTestId('open').getAttribute('href')).toBe('/search#q=x');
    fireEvent.click(copy);
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeTruthy();
    expect(copyText).toHaveBeenCalledWith(QUERY);
  });

  it('says when the copy failed', async () => {
    copyText.mockResolvedValue(false);
    renderBlock();
    fireEvent.click(screen.getByRole('button', { name: 'Copy query' }));
    expect(await screen.findByRole('button', { name: 'Copy failed' })).toBeTruthy();
  });

  it('has no search link when there is no href', () => {
    renderBlock({ href: null });
    expect(screen.queryByRole('link')).toBeNull();
  });

  it('does not schedule a reset timer if unmounted while copy is pending', async () => {
    let resolveCopy!: (ok: boolean) => void;
    copyText.mockReturnValue(
      new Promise<boolean>((resolve) => {
        resolveCopy = resolve;
      }),
    );
    const { unmount } = renderBlock();
    fireEvent.click(screen.getByRole('button', { name: 'Copy query' }));
    unmount();

    const timeoutSpy = vi.spyOn(window, 'setTimeout');
    try {
      resolveCopy(true);
      await Promise.resolve();
      await Promise.resolve();
      expect(timeoutSpy).not.toHaveBeenCalled();
    } finally {
      timeoutSpy.mockRestore();
    }
  });
});
