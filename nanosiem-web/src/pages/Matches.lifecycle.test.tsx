// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DetectionRule } from '@/lib/api/types';
import { Matches } from './Matches';

const mock = vi.hoisted(() => ({
  mode: 'staging' as DetectionRule['mode'],
  lifecyclePending: false,
  pause: vi.fn(),
  resume: vi.fn(),
  promote: vi.fn(),
  demote: vi.fn(),
  toast: vi.fn(),
  refetch: vi.fn(),
}));

function rule(mode = mock.mode): DetectionRule {
  return {
    id: 'rule_one',
    name: 'lifecycle_rule',
    query: 'metadata.log_source="test"',
    severity: 'high',
    mode,
    schedule_cron: '*/5 * * * *',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-11-06T00:00:00Z',
    updated_at: '2026-11-06T00:00:00Z',
    match_count: 0,
  };
}

vi.mock('@/hooks/use-api', () => ({
  useDetection: () => ({ data: rule(), loading: false, error: null, refetch: mock.refetch }),
  useDetectionMatches: () => ({ data: { matches: [], total: 0 }, loading: false, error: null }),
  useAlerts: () => ({ data: [] }),
  useDetectionStats: () => ({ data: {} }),
  useTodayCounts: () => ({ data: {} }),
  useRuleDispositionStats: () => ({ data: null }),
  usePauseDetection: () => ({ mutate: mock.pause, loading: false }),
  useResumeDetection: () => ({ mutate: mock.resume, loading: false }),
  usePromoteDetection: () => ({ mutate: mock.promote, loading: mock.lifecyclePending }),
  useDemoteDetection: () => ({ mutate: mock.demote, loading: false }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { cases: false } }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mock.toast }) }));
vi.mock('@/hooks/useSchemaEntityMap', () => ({
  useSchemaEntityMap: () => ({ schema: 'ocsf', resolveEntityType: vi.fn() }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  definePivtAction: (spec: unknown) => spec,
  usePivtPage: vi.fn(),
}));

function renderMatches() {
  render(
    <MemoryRouter initialEntries={['/rules/rule_one/matches']}>
      <Routes>
        <Route path="/rules/:id/matches" element={<Matches />} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  mock.mode = 'staging';
  mock.lifecyclePending = false;
  mock.pause.mockReset();
  mock.resume.mockReset();
  mock.promote.mockReset();
  mock.demote.mockReset();
  mock.toast.mockReset();
  mock.refetch.mockReset();
});

afterEach(cleanup);

describe('Matches lifecycle consumer', () => {
  it.each([
    ['live', 'Pause', 'pause'],
    ['alerting', 'Pause', 'pause'],
    ['paused', 'Set live', 'resume'],
  ] as const)('guards %s -> %s with the rendered source mode', async (from, btnLabel, action) => {
    mock.mode = from;
    const mutation = action === 'resume' ? mock.resume : mock.pause;
    mutation.mockResolvedValue(rule(action === 'resume' ? 'live' : 'paused'));
    renderMatches();

    fireEvent.click(screen.getByRole('button', { name: btnLabel }));

    await waitFor(() =>
      expect(mutation).toHaveBeenCalledWith({ id: 'rule_one', expectedMode: from }),
    );
  });

  it.each([
    ['staging', 'Set live', 'live'],
    ['live', 'Start alerting', 'alerting'],
  ] as const)(
    'promotes %s with an expected-mode guard and reports returned %s mode',
    async (from, btnLabel, to) => {
      mock.mode = from;
      mock.promote.mockResolvedValue(rule(to));
      renderMatches();

      fireEvent.click(screen.getByRole('button', { name: btnLabel }));

      await waitFor(() =>
        expect(mock.promote).toHaveBeenCalledWith({ id: 'rule_one', expectedMode: from }),
      );
      expect(mock.toast).toHaveBeenCalledWith(
        expect.objectContaining({ title: `Rule mode: ${to}` }),
      );
    },
  );

  it('demotes alerting via Stop alerting', async () => {
    mock.mode = 'alerting';
    mock.demote.mockResolvedValue(rule('live'));
    renderMatches();

    fireEvent.click(screen.getByRole('button', { name: 'Stop alerting' }));

    await waitFor(() =>
      expect(mock.demote).toHaveBeenCalledWith({ id: 'rule_one', expectedMode: 'alerting' }),
    );
  });

  it('disables the lifecycle action while the guarded request is pending', () => {
    mock.lifecyclePending = true;
    renderMatches();
    expect(
      (screen.getByRole('button', { name: 'Set live' }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });
});
