// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { renderHook, waitFor } from '@testing-library/react';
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
  authFetch: vi.fn(),
  getServiceUrl: vi.fn((_path: string) => '/t/globex'),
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
      '/api/mitre/coverage',
      '/t/globex/api/mitre/coverage',
      expect.objectContaining({ headers: { Accept: 'application/json' } }),
    );
  });
});
