// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { act, cleanup, render, screen } from '@testing-library/react';
import { Component, Suspense, useEffect, useState, type ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const reload = vi.hoisted(() => vi.fn());
vi.mock('./reload-route-chunk', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./reload-route-chunk')>();
  return {
    ...actual,
    // The real rule, minus the page reload jsdom cannot do.
    reloadRouteChunk: (error: unknown) => {
      if (!actual.isChunkLoadError(error)) throw error;
      reload();
    },
  };
});

import { lazyWithRetry, lazyWithRetryNamed } from './lazyWithRetry';

const mounts = vi.fn();
function Page({ name }: { name: string }) {
  const [clicks, setClicks] = useState(0);
  useEffect(() => mounts(), []);
  return <button onClick={() => setClicks((n) => n + 1)}>{`${name} ${clicks}`}</button>;
}
class Boundary extends Component<{ children: ReactNode }, { message?: string }> {
  state: { message?: string } = {};
  static getDerivedStateFromError(error: Error) {
    return { message: error.message };
  }
  render() {
    return this.state.message ? <p>{this.state.message}</p> : this.props.children;
  }
}
const show = (page: ReactNode) => (
  <Boundary>
    <Suspense fallback={<p>loading</p>}>{page}</Suspense>
  </Boundary>
);
const chunkError = () => new TypeError('Failed to fetch dynamically imported module: /assets/x.js');

beforeEach(() => {
  reload.mockReset();
  mounts.mockReset();
});
afterEach(cleanup);

describe('lazyWithRetry', () => {
  it('shows the loading state, then the page', async () => {
    const Lazy = lazyWithRetry(async () => ({ default: Page }));
    render(show(<Lazy name="rules" />));
    expect(screen.getByText('loading')).toBeTruthy();
    expect(await screen.findByText('rules 0')).toBeTruthy();
    expect(mounts).toHaveBeenCalledTimes(1);
  });

  it('renders a preloaded page at once and fetches it only once', async () => {
    const load = vi.fn(async () => ({ default: Page }));
    const Lazy = lazyWithRetry(load);
    await Promise.all([Lazy.preload(), Lazy.preload()]);
    render(show(<Lazy name="rules" />));
    expect(screen.queryByText('loading')).toBeNull();
    expect(screen.getByText('rules 0')).toBeTruthy();
    expect(load).toHaveBeenCalledTimes(1);
  });

  it('keeps a mounted page mounted, state and all, when it re-renders after loading', async () => {
    const Lazy = lazyWithRetry(async () => ({ default: Page }));
    const view = render(show(<Lazy name="rules" />));
    const button = await screen.findByText('rules 0');
    act(() => button.click());
    await act(() => Lazy.preload());
    view.rerender(show(<Lazy name="cases" />));
    expect(screen.getByText('cases 1')).toBeTruthy();
    expect(mounts).toHaveBeenCalledTimes(1);
  });

  it('a failed preload does not reload the page, and opening it tries again', async () => {
    const load = vi.fn().mockRejectedValueOnce(chunkError()).mockResolvedValue({ default: Page });
    const Lazy = lazyWithRetry<typeof Page>(load);
    await Lazy.preload();
    expect(reload).not.toHaveBeenCalled();
    render(show(<Lazy name="rules" />));
    expect(await screen.findByText('rules 0')).toBeTruthy();
    expect(reload).not.toHaveBeenCalled();
  });

  it('reloads the page when the code cannot be fetched on open', async () => {
    const Lazy = lazyWithRetry<typeof Page>(() => Promise.reject(chunkError()));
    render(show(<Lazy name="rules" />));
    await vi.waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    expect(screen.getByText('loading')).toBeTruthy();
  });
});

describe('lazyWithRetryNamed', () => {
  it('renders the named export', async () => {
    const Lazy = lazyWithRetryNamed(async () => ({ Page }), 'Page');
    render(show(<Lazy name="hunts" />));
    expect(await screen.findByText('hunts 0')).toBeTruthy();
  });

  it('says which export is missing instead of reloading', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const Lazy = lazyWithRetryNamed(async () => ({}) as { Page: typeof Page }, 'Page');
    render(show(<Lazy name="hunts" />));
    expect(await screen.findByText(/missing named export 'Page'/)).toBeTruthy();
    expect(reload).not.toHaveBeenCalled();
  });
});
