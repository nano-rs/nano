// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
// NAN-6183: the shell and the page read these together; they share one request.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const h = vi.hoisted(() => ({
  user: { id: 'alice' } as { id: string } | null,
  health: vi.fn(),
  cases: vi.fn(),
  progress: vi.fn(),
  ai: vi.fn(),
}));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ user: h.user, hasPermission: () => true }) }));
vi.mock('@/lib/api', async (orig) => ({
  ...(await orig<typeof import('@/lib/api')>()),
  api: {
    getSiemHealthLatest: h.health,
    getMyCases: h.cases,
    getAiAvailability: h.ai,
    onboarding: { getProgress: h.progress },
  },
}));

import { SessionQueryCacheGuard } from '@/components/session/SessionQueryCacheGuard';
import { useMelodStatus, useMyCases, useOnboardingProgress, useSiemHealthLatest } from './use-api';

let client: QueryClient;
const wrapper = ({ children }: { children: ReactNode }) => (
  <QueryClientProvider client={client}>
    <SessionQueryCacheGuard />
    {children}
  </QueryClientProvider>
);

beforeEach(() => {
  client = new QueryClient();
  h.user = { id: 'alice' };
  h.health.mockReset().mockResolvedValue({ overall_status: 'healthy' });
  h.cases.mockReset().mockResolvedValue([{ id: 'c1' }]);
  h.progress.mockReset().mockResolvedValue(null);
  h.ai.mockReset().mockResolvedValue({ connected: true });
});
afterEach(cleanup);

describe('shared reads', () => {
  it.each([
    ['siem health', useSiemHealthLatest, h.health],
    ['AI availability', useMelodStatus, h.ai],
    ['onboarding progress', useOnboardingProgress, h.progress],
    ['my cases', () => useMyCases(20), h.cases],
  ])('%s: components mounted together send one request', async (_name, useIt, call) => {
    const { result } = renderHook(() => [useIt(), useIt(), useIt()], { wrapper });
    expect(result.current[2].loading).toBe(true);
    await waitFor(() => expect(result.current.every((r) => !r.loading)).toBe(true));
    expect(call).toHaveBeenCalledTimes(1);
  });

  it('a later mount reuses fresh status, but checks cases again behind the cached answer', async () => {
    const first = renderHook(() => [useSiemHealthLatest(), useMyCases(20)] as const, { wrapper });
    await waitFor(() => expect(first.result.current[1].data).toHaveLength(1));
    first.unmount();
    h.cases.mockResolvedValue([{ id: 'c1' }, { id: 'c2' }]);
    const second = renderHook(() => [useSiemHealthLatest(), useMyCases(20)] as const, { wrapper });
    expect(second.result.current[1].loading).toBe(false);
    expect(second.result.current[1].data).toHaveLength(1);
    await waitFor(() => expect(second.result.current[1].data).toHaveLength(2));
    expect(h.health).toHaveBeenCalledTimes(1);
  });

  it('refetch updates every reader, and reports a failure without dropping the data', async () => {
    const { result } = renderHook(() => [useMelodStatus(), useMelodStatus()], { wrapper });
    await waitFor(() => expect(result.current[0].data).toEqual({ connected: true }));
    h.ai.mockResolvedValue({ connected: false });
    await act(() => result.current[0].refetch());
    await waitFor(() => expect(result.current[1].data).toEqual({ connected: false }));
    h.ai.mockRejectedValue(new Error('down'));
    await act(() => result.current[1].refetch());
    await waitFor(() => expect(result.current[0].error?.message).toContain('down'));
    expect(result.current[0].data).toEqual({ connected: false });
  });

  it('a role that may not read it never sees the cached answer', async () => {
    const { result, rerender } = renderHook(({ skip }) => useSiemHealthLatest({ skip }), {
      wrapper,
      initialProps: { skip: false },
    });
    await waitFor(() => expect(result.current.data).not.toBeNull());
    rerender({ skip: true });
    expect(result.current.data).toBeNull();
    await act(() => result.current.refetch());
    expect(h.health).toHaveBeenCalledTimes(1);
  });

  it('the next user gets their own answer, not the cached one', async () => {
    // The page unmounts on a user change; the guard around it does not.
    let showPage = true;
    const seen: unknown[] = [];
    function Page() {
      seen.push(useSiemHealthLatest().data);
      return null;
    }
    const app = renderHook(() => null, {
      wrapper: ({ children }) => wrapper({ children: <>{showPage && <Page />}{children}</> }),
    });
    await waitFor(() => expect(seen.at(-1)).toEqual({ overall_status: 'healthy' }));

    showPage = false;
    h.user = { id: 'bob' };
    app.rerender();
    h.health.mockResolvedValue({ overall_status: 'critical' });
    seen.length = 0;
    showPage = true;
    app.rerender();
    await waitFor(() => expect(seen.at(-1)).toEqual({ overall_status: 'critical' }));
    expect(seen).not.toContainEqual({ overall_status: 'healthy' });
  });
});
