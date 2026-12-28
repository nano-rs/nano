// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { cleanup, fireEvent, render, renderHook, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const enclave = vi.hoisted(() => ({ base: '' }));
vi.mock('@/lib/enclave-isolation', () => ({ getEnclaveBasePath: () => enclave.base }));

import { preloadOnIntent, preloadPage, registerPages, usePreloadWhenIdle } from './route-preload';

const page = () => ({ preload: vi.fn(async () => {}) });
const pages = { '/': page(), '/search': page(), '/cases/search': page(), '/cases/:id': page() };

beforeEach(() => {
  vi.useFakeTimers();
  enclave.base = '';
  Object.values(pages).forEach((p) => p.preload.mockClear());
  registerPages(pages);
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  window.history.replaceState(null, '', '/');
});

describe('preloadPage', () => {
  it('picks the page the router would, and ignores paths without one', async () => {
    await preloadPage('/cases/search');
    await preloadPage('/cases/case_7');
    await preloadPage('/nowhere');
    expect(pages['/cases/search'].preload).toHaveBeenCalledTimes(1);
    expect(pages['/cases/:id'].preload).toHaveBeenCalledTimes(1);
    expect(pages['/'].preload).not.toHaveBeenCalled();
  });

  it('reads a link inside an enclave', () => {
    enclave.base = '/t/acme';
    render(<nav {...preloadOnIntent}><a href={`${enclave.base}/search?q=1`}>Search</a></nav>);
    fireEvent.pointerOver(screen.getByText('Search'));
    expect(pages['/search'].preload).toHaveBeenCalledTimes(1);
  });
});

it('preloads a nav link on hover and on keyboard focus, but not a link to another site', () => {
  render(
    <nav {...preloadOnIntent}>
      <a href="/search"><span>Search</span></a>
      <a href="/cases/search">Cases</a>
      <a href="https://nano.rs/search">Docs</a>
      <button>Collapse</button>
    </nav>,
  );
  fireEvent.pointerOver(screen.getByText('Docs'));
  fireEvent.pointerOver(screen.getByText('Collapse'));
  expect(pages['/search'].preload).not.toHaveBeenCalled();
  fireEvent.pointerOver(screen.getByText('Search'));
  expect(pages['/search'].preload).toHaveBeenCalledTimes(1);
  fireEvent.focus(screen.getByText('Cases'));
  expect(pages['/cases/search'].preload).toHaveBeenCalledTimes(1);
});

describe('usePreloadWhenIdle', () => {
  it('waits for the open page, then loads one page at a time', async () => {
    let finish = () => {};
    pages['/'].preload.mockImplementationOnce(() => new Promise<void>((resolve) => (finish = resolve)));
    renderHook(() => usePreloadWhenIdle(['/', '/search']));
    await vi.advanceTimersByTimeAsync(900);
    expect(pages['/'].preload).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(5_000);
    expect(pages['/'].preload).toHaveBeenCalledTimes(1);
    expect(pages['/search'].preload).not.toHaveBeenCalled();
    finish();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(pages['/search'].preload).toHaveBeenCalledTimes(1);
  });

  it('stops when the shell unmounts', async () => {
    renderHook(() => usePreloadWhenIdle(['/search'])).unmount();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(pages['/search'].preload).not.toHaveBeenCalled();
  });

  it.each([{ saveData: true }, { effectiveType: '3g' }])('does nothing on a %o connection', async (connection) => {
    vi.stubGlobal('navigator', { connection });
    renderHook(() => usePreloadWhenIdle(['/search']));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(pages['/search'].preload).not.toHaveBeenCalled();
  });
});

it('every link in the main rail has a page to preload', () => {
  const read = (file: string) => readFileSync(path.join(process.cwd(), 'src', file), 'utf8');
  const layout = read('components/layout/AppLayout.tsx');
  const table = read('App.tsx').match(/registerPages\(\{([\s\S]*?)\n\}\);/)![1];
  const hrefs = [...layout.matchAll(/\bname: '[^']+', href: '([^']+)'/g)].map((m) => m[1]);
  expect(hrefs.length).toBeGreaterThan(15);
  expect(hrefs.filter((href) => !table.includes(`'${href}':`))).toEqual([]);
});
