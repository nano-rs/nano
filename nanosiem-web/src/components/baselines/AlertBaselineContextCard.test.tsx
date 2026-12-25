// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  continuousBaselines: true,
  permissions: new Set<string>(['prevalence:view']),
  getEntityBaseline: vi.fn(),
  listEpisodes: vi.fn(),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilitiesOptional: () => ({
    edition: 'enterprise',
    version: '2.7.3',
    capabilities: { continuousBaselines: mocks.continuousBaselines },
  }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.permissions.has(p),
  }),
}));

vi.mock('@/lib/api', () => ({
  api: {
    baselines: {
      getEntityBaseline: (...args: unknown[]) => mocks.getEntityBaseline(...args),
      listEpisodes: (...args: unknown[]) => mocks.listEpisodes(...args),
    },
  },
}));

import { AlertBaselineContextCard } from './AlertBaselineContextCard';

beforeEach(() => {
  mocks.continuousBaselines = true;
  mocks.permissions = new Set(['prevalence:view']);
  mocks.getEntityBaseline.mockReset().mockResolvedValue({
    tenant: 'default',
    subject: 'web-1',
    coverage: 'established',
    active_days: 19,
    total_events: 4200,
    baseline_version: 1,
    erasure_generation: 0,
    privileged_budget_30d: 0,
    privileged_budget_saturated: false,
    volume_median_log_q: 8.1,
    volume_mad_log_q: 1.2,
    novelty_rate_28d: 0.04,
    contributing_sources: ['sysmon'],
    normal_behaviors: [],
  });
  mocks.listEpisodes.mockReset().mockResolvedValue({
    items: [
      {
        id: 'ep_alert_01',
        fingerprint: 'fp_web1',
        title: 'Unexpected outbound shell from web-1',
        primarySubject: 'web-1',
        primarySubjectKind: 'host',
        families: ['process', 'network'],
        relations: ['process.host_parent_child'],
        deviationCount: 3,
        maxSurpriseBits: 13.2,
        priorityScore: 0.94,
        coverage: 'established',
        activeDays: 19,
        shadow: false,
        privileged: true,
        status: 'escalated',
        originSourceTypes: ['sysmon'],
        firstSeen: '2026-12-22T10:00:00Z',
        lastSeen: '2026-12-22T10:30:00Z',
        benignChecks: [],
      },
    ],
    total: 1,
    shadowCount: 0,
    baselineVersion: 1,
    supportsDeviations: true,
  });
});

afterEach(cleanup);

describe('AlertBaselineContextCard', () => {
  it('fetches exact-subject episodes and renders deep links to episode, explorer, and deviations search', async () => {
    render(
      <MemoryRouter>
        <AlertBaselineContextCard entities={[{ value: 'web-1', type: 'host' }]} />
      </MemoryRouter>,
    );

    const card = await screen.findByTestId('alert-baseline-context-card');
    expect(card.textContent).toContain('Baseline context');
    const epLink = (await screen.findByTestId('alert-baseline-episode-link')) as HTMLAnchorElement;
    expect(epLink.getAttribute('href')).toBe('/baselines?episode=ep_alert_01');
    expect(
      (screen.getByTestId('alert-baseline-explorer-link') as HTMLAnchorElement).getAttribute('href'),
    ).toBe('/baselines?tab=baselines&subject=web-1');
    expect(
      decodeURIComponent(
        (screen.getByTestId('alert-baseline-search-deviations') as HTMLAnchorElement).getAttribute('href') ?? '',
      ),
    ).toContain('dataset=deviations');
    expect(mocks.listEpisodes).toHaveBeenCalledWith(
      {
        subject: 'web-1',
        subject_exact: true,
        limit: 10,
        window_hours: 168,
      },
      expect.any(AbortSignal),
    );
  });

  it('renders nothing and issues zero API calls when continuousBaselines is false or permission missing', () => {
    mocks.continuousBaselines = false;
    const { container } = render(
      <MemoryRouter>
        <AlertBaselineContextCard entities={[{ value: 'web-1', type: 'host' }]} />
      </MemoryRouter>,
    );
    expect(container.firstChild).toBeNull();
    expect(mocks.getEntityBaseline).not.toHaveBeenCalled();
    expect(mocks.listEpisodes).not.toHaveBeenCalled();

    cleanup();
    mocks.continuousBaselines = true;
    mocks.permissions = new Set();
    const { container: c2 } = render(
      <MemoryRouter>
        <AlertBaselineContextCard entities={[{ value: 'web-1', type: 'host' }]} />
      </MemoryRouter>,
    );
    expect(c2.firstChild).toBeNull();
    expect(mocks.getEntityBaseline).not.toHaveBeenCalled();
  });
});
