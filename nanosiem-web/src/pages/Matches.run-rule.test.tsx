// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { Matches } from './Matches';

const query = vi.hoisted(
  () =>
    'metadata.log_source=ops_shared_apps | eval x=1 | where x=1 | stats count by metadata.product.name, metadata.tenant_uid | where count>0 | table count',
);

vi.mock('@/hooks/use-api', () => ({
  useDetection: () => ({
    data: {
      id: 'r',
      name: 'ops',
      query,
      severity: 'high',
      mode: 'live',
      lookback_minutes: 15,
      mitre_tactics: [],
      mitre_techniques: [],
      tags: [],
      created_at: '2026-10-17T00:00:00Z',
      updated_at: '2026-10-17T00:00:00Z',
      match_count: 1,
    },
    loading: false,
    error: null,
  }),
  useDetectionMatches: () => ({
    data: {
      total: 1,
      matches: [
        {
          id: 'm',
          detected_at: '2026-10-17T13:00:00Z',
          severity: 'high',
          status: 'open',
          event_count: 1,
          events: [{ time: '2026-10-17T12:00:00Z', 'device.hostname': 'ops-node-1' }],
        },
      ],
    },
    loading: false,
    error: null,
  }),
  useAlerts: () => ({ data: [] }),
  useDetectionStats: () => ({ data: {} }),
  useTodayCounts: () => ({ data: {} }),
  useRuleDispositionStats: () => ({ data: null }),
  usePauseDetection: () => ({ mutate: vi.fn(), loading: false }),
  useResumeDetection: () => ({ mutate: vi.fn(), loading: false }),
  usePromoteDetection: () => ({ mutate: vi.fn(), loading: false }),
  useDemoteDetection: () => ({ mutate: vi.fn(), loading: false }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { cases: false } }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ schema: 'ocsf', resolveEntityType: vi.fn() }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));

afterEach(cleanup);

function Location() {
  return <output>{useLocation().hash.slice(1)}</output>;
}

it('opens contributing-event search over the match time window from the expanded row', () => {
  render(
    <MemoryRouter initialEntries={['/rules/r/matches?match=m']}>
      <Routes>
        <Route path="/rules/:id/matches" element={<Matches />} />
        <Route path="/search" element={<Location />} />
      </Routes>
    </MemoryRouter>,
  );

  fireEvent.click(screen.getByRole('button', { name: 'Open in search' }));
  const params = new URLSearchParams(screen.getByRole('status').textContent!);
  expect(params.get('q')).toContain('metadata.log_source=ops_shared_apps');
  expect(params.get('start')).toBe('2026-10-17T11:45:00.000Z');
  expect(params.get('end')).toBe('2026-10-17T12:01:00.000Z');
});
