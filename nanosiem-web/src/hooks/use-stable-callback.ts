// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useLayoutEffect, useRef } from 'react';

/**
 * A function whose identity never changes but that always runs the callback
 * from the latest committed render. Lets a memoized child take a callback that
 * closes over fast-changing state (the search text) without re-rendering on
 * every change and without ever acting on an old value.
 *
 * Call it from event handlers and timers. A render that changes the callback
 * would still see the previous one until it commits.
 */
export function useStableCallback<Args extends unknown[], Result>(
  callback: (...args: Args) => Result,
): (...args: Args) => Result {
  const latest = useRef(callback);
  useLayoutEffect(() => {
    latest.current = callback;
  });
  return useCallback((...args: Args) => latest.current(...args), []);
}
