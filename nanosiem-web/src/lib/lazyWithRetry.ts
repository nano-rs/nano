// SPDX-License-Identifier: AGPL-3.0-or-later
import { createElement, lazy, useState, type ComponentProps, type ComponentType, type ReactElement } from 'react';
import { reloadRouteChunk } from './reload-route-chunk';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyComponent = ComponentType<any>;

export interface LazyComponent<T extends AnyComponent> {
  (props: ComponentProps<T>): ReactElement;
  /**
   * Fetch the code ahead of time. Never rejects and never reloads the page: if
   * it fails, opening the component tries again and handles the failure then.
   */
  preload: () => Promise<void>;
}

/**
 * React.lazy for code split out of the first load. After a deploy the old chunk
 * files may be gone, so a failed load refreshes the page to get the new build.
 *
 * Once the code is here the component renders at once. React.lazy alone would
 * still suspend on its first render and hold the loading state for 300 ms.
 */
function lazyComponent<T extends AnyComponent>(load: () => Promise<T>): LazyComponent<T> {
  let loaded: T | undefined;
  let pending: Promise<T> | undefined;
  const fetchOnce = () =>
    (pending ??= load().then(
      (component) => (loaded = component),
      (error) => {
        pending = undefined;
        throw error;
      },
    ));

  const Lazy = lazy(() =>
    fetchOnce().then(
      (component) => ({ default: component }),
      (error) => {
        reloadRouteChunk(error);
        // The page is reloading: never resolve, so no error flashes first.
        return new Promise<{ default: T }>(() => {});
      },
    ),
  );

  function Preloadable(props: ComponentProps<T>) {
    // Chosen once per mount: switching from Lazy to the loaded component later
    // would remount the page and lose its state.
    const [Component] = useState<AnyComponent>(() => loaded ?? Lazy);
    return createElement(Component, props);
  }
  Preloadable.preload = () => fetchOnce().then(() => {}, () => {});
  return Preloadable;
}

export function lazyWithRetry<T extends AnyComponent>(importFn: () => Promise<{ default: T }>): LazyComponent<T> {
  return lazyComponent(() => importFn().then((module) => module.default));
}

/**
 * Variant for named exports.
 *
 * NAN-998: throw loudly if the named export is missing (e.g. caller mismatched
 * `lazyWithRetryNamed(...'Foo')` against a file with only `export default`).
 * Otherwise it paints a blank page with React error #306, which is hard to
 * trace. `reloadRouteChunk` rethrows this one: it is not a failed download.
 */
export function lazyWithRetryNamed<K extends string, T extends AnyComponent>(
  importFn: () => Promise<Record<K, T>>,
  namedExport: K,
): LazyComponent<T> {
  return lazyComponent(() =>
    importFn().then((module) => {
      const exported = module[namedExport];
      if (exported === undefined) {
        throw new Error(
          `lazyWithRetryNamed: module is missing named export '${namedExport}'. ` +
            `Did the file only export default? Use lazyWithRetry instead.`,
        );
      }
      return exported;
    }),
  );
}
