// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { renderHook, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState, type ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  getAlertCounts: vi.fn(),
  getAlertVelocity: vi.fn(),
  listTuningProposals: vi.fn(),
  getHealthSeries: vi.fn(),
  getSiemHealthLatest: vi.fn(),
  getMyCases: vi.fn(),
  listLookupTables: vi.fn(),
  getIngestionHistory: vi.fn(),
  iocList: vi.fn(),
  soarRunVolume: vi.fn(),
  soarFlows: vi.fn(),
  authFetch: vi.fn(),
  getServiceUrl: vi.fn<(path: string) => string>(() => '/t/globex'),
}));

vi.mock('@/lib/api', () => ({
  api: {
    getAlertCounts: apiMocks.getAlertCounts,
    getAlertVelocity: apiMocks.getAlertVelocity,
    listTuningProposals: apiMocks.listTuningProposals,
    getHealthSeries: apiMocks.getHealthSeries,
    getSiemHealthLatest: apiMocks.getSiemHealthLatest,
    getMyCases: apiMocks.getMyCases,
    listLookupTables: apiMocks.listLookupTables,
    getIngestionHistory: apiMocks.getIngestionHistory,
    iocLists: { list: apiMocks.iocList },
    soar: {
      getRunVolume: apiMocks.soarRunVolume,
      getFlows: apiMocks.soarFlows,
    },
  },
}));

vi.mock('@/lib/api/utils', () => ({
  getServiceUrl: (path: string) => apiMocks.getServiceUrl(path),
}));

vi.mock('@/lib/authenticated-fetch', () => ({
  authenticatedFetch: (...args: unknown[]) => apiMocks.authFetch(...args),
}));

import { useNavReadouts } from './use-nav-readouts';
import type { Capabilities } from '@/hooks/use-capabilities';

function Wrapper({ children }: { children: ReactNode }) {
  const [client] = useState(() => new QueryClient());
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

const ALL_CAPS = new Proxy({} as Capabilities, { get: () => true });

beforeEach(() => {
  Object.values(apiMocks).forEach((fn) => fn.mockReset());
  apiMocks.getServiceUrl.mockReturnValue('/t/globex');
  apiMocks.getAlertCounts.mockResolvedValue({ new: 14 });
  apiMocks.getAlertVelocity.mockResolvedValue([
    { bucket_start: '2026-12-19T11:00:00Z', count: 5 },
    { bucket_start: '2026-12-19T12:00:00Z', count: 9 },
  ]);
  apiMocks.listTuningProposals.mockResolvedValue([
    { status: 'proposed' },
    { status: 'test_passed' },
    { status: 'pr_pending' },
    { status: 'promoted' },
    { status: 'rejected' },
  ]);
  apiMocks.getHealthSeries.mockResolvedValue([{ state: 'stale' }, { state: 'healthy' }]);
  apiMocks.getSiemHealthLatest.mockResolvedValue({ overall_status: 'warning' });
  apiMocks.getMyCases.mockResolvedValue([]);
  apiMocks.listLookupTables.mockResolvedValue([]);
  apiMocks.getIngestionHistory.mockResolvedValue([]);
  apiMocks.iocList.mockResolvedValue({ usage: { indicators: 0 } });
  apiMocks.soarRunVolume.mockResolvedValue({
    buckets: [{ start: '2026-12-19T12:00:00Z', runs: 3 }],
  });
  apiMocks.soarFlows.mockResolvedValue({ flows: [{ id: 'f1' }, { id: 'f2' }] });
  apiMocks.authFetch.mockResolvedValue({
    ok: true,
    json: async () => ({
      tactics: [
        { tactic_id: 'TA0001', tactic_name: 'Initial Access', short_name: 'initial-access', total_techniques: 10, covered_techniques: 6 },
      ],
    }),
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('useNavReadouts runtime permission gating & enclave URL routing', () => {
  test('never calls getAlertVelocity without alerts:view (even with detections:view)', async () => {
    const perms = new Set(['detections:view']);
    renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => perms.has(p),
        capabilities: ALL_CAPS,
        openSection: 'detections',
        automationEnabled: false,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );

    await waitFor(() => {
      expect(apiMocks.listTuningProposals).toHaveBeenCalledTimes(1);
    });
    expect(apiMocks.listTuningProposals).toHaveBeenCalledWith({ limit: 100 });
    expect(apiMocks.getAlertVelocity).not.toHaveBeenCalled();
    expect(apiMocks.getAlertCounts).not.toHaveBeenCalled();
    expect(apiMocks.getSiemHealthLatest).not.toHaveBeenCalled();
    expect(apiMocks.authFetch).not.toHaveBeenCalled();
  });

  test('routes MITRE coverage through getServiceUrl (enclave-safe) and surfaces server warning status', async () => {
    const perms = new Set([
      'alerts:view',
      'detections:view',
      'mitre:view',
      'settings:system',
      'log_sources:view',
    ]);
    const { result } = renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => perms.has(p),
        capabilities: ALL_CAPS,
        openSection: 'detections',
        automationEnabled: false,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );

    await waitFor(() => {
      expect(result.current.platformProblemStatus).toBe('warning');
      expect(result.current.alertsChip).toBe('14');
      expect(result.current.silentSourcesCount).toBe(1);
      expect(result.current.tuningPendingLabel).toBe('3');
      expect(result.current.ruleHits12h).toHaveLength(12);
      expect(result.current.mitreCoverage?.coveredCount).toBe(1);
    });

    expect(apiMocks.authFetch).toHaveBeenCalledWith(
      '/api/mitre/coverage?view=summary',
      '/t/globex/api/mitre/coverage?view=summary',
      expect.objectContaining({ headers: { Accept: 'application/json' } }),
    );
  });

  test('never polls /api/soar/runs/volume or /api/soar/flows without soar:view, soar capability, or when SOAR is off', async () => {
    // 1) Missing soar:view (e.g. playbooks:view or settings:system only)
    const noSoarView = new Set(['playbooks:view', 'settings:system']);
    const r1 = renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => noSoarView.has(p),
        capabilities: ALL_CAPS,
        openSection: 'automation',
        automationEnabled: true,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(apiMocks.soarRunVolume).not.toHaveBeenCalled();
    expect(apiMocks.soarFlows).not.toHaveBeenCalled();
    r1.unmount();

    // 2) SOAR off (automationEnabled: false) even with soar:view
    const withSoarView = new Set(['soar:view']);
    const r2 = renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => withSoarView.has(p),
        capabilities: ALL_CAPS,
        openSection: 'automation',
        automationEnabled: false,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(apiMocks.soarRunVolume).not.toHaveBeenCalled();
    expect(apiMocks.soarFlows).not.toHaveBeenCalled();
    r2.unmount();

    // 3) SOAR capability off
    const noSoarCap = { ...({} as Capabilities), soar: false };
    const r3 = renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => withSoarView.has(p),
        capabilities: noSoarCap,
        openSection: 'automation',
        automationEnabled: true,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(apiMocks.soarRunVolume).not.toHaveBeenCalled();
    expect(apiMocks.soarFlows).not.toHaveBeenCalled();
    r3.unmount();

    // 4) Enabled + soar capability + soar:view -> polls cleanly
    const { result } = renderHook(() =>
      useNavReadouts({
        hasPermission: (p) => withSoarView.has(p),
        capabilities: ALL_CAPS,
        openSection: 'automation',
        automationEnabled: true,
        isDemoUser: false,
        enabled: true,
      }),
      { wrapper: Wrapper },
    );
    await waitFor(() => {
      expect(result.current.automationFlowsCount).toBe(2);
      expect(result.current.automationRuns12h).toHaveLength(12);
    });
  });

  test('a late soar/settings answer does not load the open Rules group again', async () => {
    const perms = new Set(['alerts:view', 'detections:view', 'mitre:view', 'lookup:view', 'enrichments:view', 'soar:view']);
    const { result, rerender } = renderHook(
      ({ automationEnabled }) =>
        useNavReadouts({
          hasPermission: (p) => perms.has(p),
          capabilities: ALL_CAPS,
          openSection: 'detections',
          automationEnabled,
          isDemoUser: false,
        }),
      { wrapper: Wrapper, initialProps: { automationEnabled: false } },
    );
    await waitFor(() => expect(result.current.mitreCoverage?.coveredCount).toBe(1));
    rerender({ automationEnabled: true });
    await new Promise((resolve) => setTimeout(resolve, 20));
    for (const call of [apiMocks.getAlertVelocity, apiMocks.listLookupTables, apiMocks.iocList, apiMocks.authFetch]) {
      expect(call).toHaveBeenCalledTimes(1);
    }
    expect(apiMocks.soarFlows).not.toHaveBeenCalled();
  });

  test('a shell remount (leaving Settings) reuses the readouts; a failed read is tried again', async () => {
    const perms = new Set(['alerts:view', 'settings:system']);
    const client = new QueryClient();
    const shared = ({ children }: { children: ReactNode }) => (
      <QueryClientProvider client={client}>{children}</QueryClientProvider>
    );
    const mount = () =>
      renderHook(
        () =>
          useNavReadouts({
            hasPermission: (p) => perms.has(p),
            capabilities: ALL_CAPS,
            openSection: null,
            automationEnabled: false,
            isDemoUser: false,
          }),
        { wrapper: shared },
      );
    apiMocks.getSiemHealthLatest.mockRejectedValueOnce(new Error('503'));
    const first = mount();
    await waitFor(() => expect(first.result.current.alertsChip).toBe('14'));
    first.unmount();

    const second = mount();
    await waitFor(() => expect(second.result.current.platformProblemStatus).toBe('warning'));
    expect(second.result.current.alertsChip).toBe('14');
    expect(apiMocks.getAlertCounts).toHaveBeenCalledTimes(1);
    expect(apiMocks.getSiemHealthLatest).toHaveBeenCalledTimes(2);
  });
});
