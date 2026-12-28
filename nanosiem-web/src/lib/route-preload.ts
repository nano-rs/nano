// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Fetch a page's code before the click that opens it (NAN-6183), so its first
 * visit skips the download and the loading state.
 *
 * App registers which page each path opens. The rail decides which paths to
 * preload: it already holds only links the user may open. The page in the address
 * bar is left alone: on a slow connection, fetching it before the shell has
 * painted delayed the first paint and showed the page no sooner.
 */
import { useEffect, type SyntheticEvent } from 'react';
import { matchRoutes } from 'react-router-dom';
import { getEnclaveBasePath } from '@/lib/enclave-isolation';

interface Preloadable {
  preload: () => Promise<void>;
}

let routes: Array<{ path: string; page: Preloadable }> = [];

/** `pages` maps route patterns (`/cases/:id`) to the lazy page they render. */
export function registerPages(pages: Record<string, Preloadable>): void {
  routes = Object.entries(pages).map(([path, page]) => ({ path, page }));
}

/** Preload the page at an app path. Unknown paths do nothing; never rejects. */
export async function preloadPage(path: string): Promise<void> {
  const match = matchRoutes(routes, path)?.at(-1);
  await (match?.route as (typeof routes)[number] | undefined)?.page.preload();
}

/** An app path without the enclave prefix the browser shows. */
function appPath(pathname: string): string {
  const base = getEnclaveBasePath();
  return base && pathname.startsWith(`${base}/`) ? pathname.slice(base.length) : pathname;
}

function preloadLink(event: SyntheticEvent): void {
  const link = (event.target as Element).closest<HTMLAnchorElement>('a[href]');
  if (link && link.origin === window.location.origin) void preloadPage(appPath(link.pathname));
}

/** Spread on a nav: hovering or focusing one of its links preloads the page. */
export const preloadOnIntent = { onPointerOver: preloadLink, onFocus: preloadLink };

/** Let the page that is open finish loading first. */
const IDLE_START_MS = 1_000;

function isSlowOrMetered(): boolean {
  const connection = (navigator as { connection?: { saveData?: boolean; effectiveType?: string } }).connection;
  return Boolean(connection?.saveData) || /2g|3g/.test(connection?.effectiveType ?? '');
}

/** Preload these paths one at a time while the browser has nothing to do. */
export function usePreloadWhenIdle(paths: readonly string[]): void {
  const key = paths.join('\n');
  useEffect(() => {
    if (!key || isSlowOrMetered()) return;
    let stopped = false;
    const queue = key.split('\n');
    const whenIdle = window.requestIdleCallback?.bind(window) ?? ((run: () => void) => window.setTimeout(run, 200));
    const next = () => {
      const path = queue.shift();
      if (stopped || path === undefined) return;
      void preloadPage(path).then(() => whenIdle(next));
    };
    const timer = window.setTimeout(() => whenIdle(next), IDLE_START_MS);
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, [key]);
}
