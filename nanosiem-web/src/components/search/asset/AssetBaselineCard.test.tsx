// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { EntityBaselineSummary } from '@/lib/api/baselines';

const mocks = vi.hoisted(() => ({
  continuousBaselines: true,
  hasProvider: true,
  getEntityBaseline: vi.fn(),
  listEpisodes: vi.fn(),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilitiesOptional: () =>
    mocks.hasProvider
      ? {
          edition: 'enterprise',
          version: '2.7.3-rc.1',
          capabilities: { continuousBaselines: mocks.continuousBaselines },
        }
      : null,
}));

vi.mock('@/lib/api', () => ({
  api: {
    baselines: {
      getEntityBaseline: (...args: unknown[]) => mocks.getEntityBaseline(...args),
      listEpisodes: (...args: unknown[]) => mocks.listEpisodes(...args),
    },
  },
}));

import { AssetBaselineCard } from './AssetBaselineCard';

const THIN_ENTITY: EntityBaselineSummary = {
  tenant: 'default',
  subject: 'new-hire@example.com',
  coverage: 'thin',
  active_days: 2,
  total_events: 85,
  first_seen_day: 20422,
  last_seen_day: 20424,
  baseline_version: 2,
  erasure_generation: 0,
  privileged_budget_30d: 1,
  privileged_budget_saturated: false,
  volume_median_log_q: 12.0,
  volume_mad_log_q: 2.0,
  novelty_rate_28d: 0.42,
  contributing_sources: ['okta'],
  normal_behaviors: [
    {
      relation: 'auth.user_app',
      subject: 'new-hire@example.com',
      object: 'slack',
      first_seen_day: 20422,
      last_seen_day: 20424,
      day_bitmap: 3,
      block_bitmap: 7,
      active_days: 2,
      active_blocks: 3,
      count: 14,
      unreviewed_days: 0,
      flags: 0,
      contributing_sources: ['okta'],
    },
  ],
};

beforeEach(() => {
  mocks.continuousBaselines = true;
  mocks.hasProvider = true;
  mocks.getEntityBaseline.mockReset().mockResolvedValue(THIN_ENTITY);
  mocks.listEpisodes.mockReset().mockResolvedValue({
    items: [],
    total: 0,
    shadowCount: 0,
    baselineVersion: 2,
    supportsDeviations: true,
  });
});

afterEach(cleanup);

describe('AssetBaselineCard', () => {
  it('renders Normal for this entity with loud coverage banner on thin history and lists habitual behaviors', async () => {
    render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="new-hire@example.com" />
      </MemoryRouter>,
    );

    const card = await screen.findByTestId('asset-baseline-card');
    expect(card.textContent).toContain('Normal for this entity');
    await waitFor(() => {
      expect(screen.getByTestId('coverage-banner-thin')).toBeTruthy();
      expect(screen.getByText('slack')).toBeTruthy();
      expect(screen.getByText('1/64')).toBeTruthy();
      const relationCell = screen.getByText('Application sign-in');
      expect(relationCell.getAttribute('title')).toBe('auth.user_app');
      expect(screen.queryByText('auth.user_app')).toBeNull();
    });
    expect(mocks.getEntityBaseline).toHaveBeenCalledWith(
      'new-hire@example.com',
      12,
      expect.any(AbortSignal),
    );
  });

  it('renders nothing and makes zero API calls when continuousBaselines is false', () => {
    mocks.continuousBaselines = false;
    const { container } = render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="alice@example.com" />
      </MemoryRouter>,
    );
    expect(container.firstChild).toBeNull();
    expect(mocks.getEntityBaseline).not.toHaveBeenCalled();
  });

  it('surfaces API failure with role=alert instead of pretending empty', async () => {
    mocks.getEntityBaseline.mockRejectedValueOnce(new Error('ledger unavailable'));
    render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="alice@example.com" />
      </MemoryRouter>,
    );

    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('ledger unavailable');
  });

  it('normalizes backend coverage="ready" using active_days without showing a low-coverage banner', async () => {
    mocks.getEntityBaseline.mockResolvedValueOnce({
      ...THIN_ENTITY,
      coverage: 'ready',
      active_days: 5,
    });
    render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="new-hire@example.com" />
      </MemoryRouter>,
    );
    expect(await screen.findByTestId('coverage-badge-warming')).toBeTruthy();
    expect(screen.queryByTestId('coverage-banner-none')).toBeNull();
    expect(screen.queryByTestId('coverage-banner-thin')).toBeNull();

    cleanup();
    mocks.getEntityBaseline.mockResolvedValueOnce({
      ...THIN_ENTITY,
      coverage: 'ready',
      active_days: 20,
    });
    render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="new-hire@example.com" />
      </MemoryRouter>,
    );
    expect(await screen.findByTestId('coverage-badge-established')).toBeTruthy();
  });

  it('queries active episodes with subject_exact=true and links to episode + deviations search', async () => {
    mocks.listEpisodes.mockResolvedValueOnce({
      items: [
        {
          id: 'ep_active_1',
          fingerprint: 'fp_1',
          title: 'Unusual app sign-in on new-hire@example.com',
          primarySubject: 'new-hire@example.com',
          primarySubjectKind: 'user',
          families: ['identity'],
          relations: ['auth.user_app'],
          deviationCount: 4,
          maxSurpriseBits: 10.6,
          priorityScore: 0.88,
          coverage: 'thin',
          activeDays: 2,
          shadow: false,
          privileged: false,
          status: 'escalated',
          originSourceTypes: ['okta'],
          firstSeen: '2026-12-22T10:00:00Z',
          lastSeen: '2026-12-22T11:00:00Z',
          benignChecks: [],
        },
      ],
      total: 1,
      shadowCount: 0,
      baselineVersion: 2,
      supportsDeviations: true,
    });

    render(
      <MemoryRouter>
        <AssetBaselineCard identifierValue="new-hire@example.com" />
      </MemoryRouter>,
    );

    const epLink = (await screen.findByTestId('asset-baseline-episode-link')) as HTMLAnchorElement;
    expect(epLink.getAttribute('href')).toBe('/baselines?episode=ep_active_1');
    expect(screen.getByTestId('asset-baseline-recent-deviations').textContent).toContain('4');
    const searchLink = screen.getByTestId('asset-baseline-search-deviations-link') as HTMLAnchorElement;
    expect(searchLink.getAttribute('href')).toContain('/search#q=');
    expect(decodeURIComponent(searchLink.getAttribute('href') ?? '')).toContain('dataset=deviations');
    expect(mocks.listEpisodes).toHaveBeenCalledWith(
      {
        subject: 'new-hire@example.com',
        subject_exact: true,
        limit: 10,
        window_hours: 168,
      },
      expect.any(AbortSignal),
    );
  });
});
