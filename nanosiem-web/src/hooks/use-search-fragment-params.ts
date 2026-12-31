// SPDX-License-Identifier: AGPL-3.0-or-later
import { useCallback, useEffect, useMemo } from 'react';
import { createSearchParams, useLocation, useNavigate, type NavigateOptions, type URLSearchParamsInit } from 'react-router-dom';

import { isOutsideArrival, OUTSIDE_ARRIVAL_STATE } from '@/lib/search-auto-run';
import { readSearchFragment } from '@/lib/search-fragment';
export { readSearchFragment } from '@/lib/search-fragment';

export function useSearchFragmentParams(): [URLSearchParams, (next: URLSearchParamsInit, options?: NavigateOptions) => void] {
  const location = useLocation();
  const navigate = useNavigate();
  const params = useMemo(() => readSearchFragment(location.search, location.hash), [location.search, location.hash]);
  const setParams = useCallback((next: URLSearchParamsInit, options?: NavigateOptions) => {
    const hash = createSearchParams(next).toString();
    // A replace gives the entry a new in-app key. Keep the mark of an arrival from
    // outside, or a reload would run a linked query the user never ran (NAN-6321).
    const carried = options?.replace && isOutsideArrival({ key: location.key, state: location.state })
      ? { ...options, state: { ...(location.state as object | null), ...(options.state as object | null), ...OUTSIDE_ARRIVAL_STATE } }
      : options;
    navigate({ pathname: location.pathname, search: '', hash: hash ? `#${hash}` : '' }, carried);
  }, [navigate, location.pathname, location.key, location.state]);

  // Router replace uses history.replaceState in the browser, preserving Back.
  // Legacy links must reach the SPA before this compatibility migration can run.
  useEffect(() => {
    if (location.search) setParams(params, { replace: true, state: location.state });
  }, [location.search, location.state, params, setParams]);
  return [params, setParams];
}
