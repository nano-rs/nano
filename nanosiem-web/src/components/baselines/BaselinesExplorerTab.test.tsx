// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { EntityBaselineSummary } from '@/lib/api/baselines';

const mocks = vi.hoisted(() => ({
  getEntityBaseline: vi.fn(),
  getHostRoutesBaseline: vi.fn(),
  listEntityTags: vi.fn(),
  upsertEntityTag: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    baselines: {
      getEntityBaseline: (...args: unknown[]) => mocks.getEntityBaseline(...args),
      getHostRoutesBaseline: (...args: unknown[]) => mocks.getHostRoutesBaseline(...args),
      listEntityTags: (...args: unknown[]) => mocks.listEntityTags(...args),
      upsertEntityTag: (...args: unknown[]) => mocks.upsertEntityTag(...args),
    },
  },
}));

import { BaselinesExplorerTab } from './BaselinesExplorerTab';

const ENTITY_SUMMARY: EntityBaselineSummary = {
  tenant: 'default',
  subject: 'alice@example.com',
  coverage: 'established',
  active_days: 21,
  total_events: 420,
  first_seen_day: 20400,
  last_seen_day: 20421,
  baseline_version: 2,
  erasure_generation: 0,
  privileged_budget_30d: 2,
  privileged_budget_saturated: false,
  volume_median_log_q: 9.0,
  volume_mad_log_q: 1.5,
  novelty_rate_28d: 0.08,
  contributing_sources: ['okta', 'sysmon'],
  normal_behaviors: [
    {
      relation: 'process.host_parent_child',
      subject: 'alice@example.com',
      object: 'sshd -> bash',
      first_seen_day: 20400,
      last_seen_day: 20421,
      day_bitmap: 15,
      block_bitmap: 31,
      active_days: 21,
      active_blocks: 40,
      count: 112,
      unreviewed_days: 0,
      flags: 0,
      contributing_sources: ['sysmon'],
    },
    {
      relation: 'cloud.principal_api_operation',
      subject: 'alice@example.com',
      object: 's3:GetObject',
      first_seen_day: 20401,
      last_seen_day: 20421,
      day_bitmap: 15,
      block_bitmap: 31,
      active_days: 18,
      active_blocks: 30,
      count: 85,
      unreviewed_days: 0,
      flags: 0,
      contributing_sources: ['aws_cloudtrail'],
    },
  ],
};

async function selectRadixOption(trigger: HTMLElement, optionName: string | RegExp) {
  fireEvent.click(trigger);
  fireEvent.click(await screen.findByRole('option', { name: optionName }));
}

beforeEach(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  Element.prototype.scrollIntoView = vi.fn();
  Element.prototype.hasPointerCapture = () => false;
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
  mocks.getEntityBaseline.mockReset().mockResolvedValue(ENTITY_SUMMARY);
  mocks.getHostRoutesBaseline.mockReset();
  mocks.listEntityTags.mockReset().mockResolvedValue({
    items: [
      {
        id: 'tag_alice',
        entityKind: 'user',
        entityValue: 'alice@example.com',
        tier: 'tier0',
        cohort: 'secops-admins',
        notes: 'Break-glass admin',
        createdAt: '2026-12-20T00:00:00Z',
        updatedAt: '2026-12-20T00:00:00Z',
      },
    ],
    total: 1,
  });
  mocks.upsertEntityTag.mockReset().mockResolvedValue({
    id: 'tag_alice',
    entityKind: 'user',
    entityValue: 'alice@example.com',
    tier: 'tier1',
    cohort: 'platform-eng',
    notes: 'Updated owner',
    createdAt: '2026-12-20T00:00:00Z',
    updatedAt: '2026-12-24T00:00:00Z',
  });
});

afterEach(cleanup);

describe('BaselinesExplorerTab', () => {
  it('renders human relation labels with raw dotted relation keys preserved in title tooltips', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <BaselinesExplorerTab initialSubject="alice@example.com" />
      </QueryClientProvider>,
    );

    await screen.findByTestId('entity-baseline-results');

    const parentChildCell = screen.getByText('Parent → child');
    expect(parentChildCell.getAttribute('title')).toBe('process.host_parent_child');
    expect(screen.queryByText('process.host_parent_child')).toBeNull();

    const cloudApiCell = screen.getByText('Cloud API call');
    expect(cloudApiCell.getAttribute('title')).toBe('cloud.principal_api_operation');
    expect(screen.queryByText('cloud.principal_api_operation')).toBeNull();
  });

  it('displays entity Tier and Cohort badges and lets analysts tag the entity with explicit Entity Kind', async () => {
    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <BaselinesExplorerTab initialSubject="alice@example.com" />
      </QueryClientProvider>,
    );

    const results = await screen.findByTestId('entity-baseline-results');
    await waitFor(() => {
      expect(within(results).getByTestId('entity-tier-badge').textContent).toBe('Tier-0');
      expect(within(results).getByTestId('entity-kind-badge').textContent).toBe('user');
      expect(within(results).getByTestId('entity-cohort-badge').textContent).toBe('secops-admins');
    });

    fireEvent.click(within(results).getByTestId('entity-tag-btn'));
    const dialog = await screen.findByTestId('entity-tag-dialog');

    const kindSelect = within(dialog).getByTestId('entity-tag-kind-select');
    expect(kindSelect.getAttribute('role')).toBe('combobox');
    expect(kindSelect.textContent).toContain('User');

    await selectRadixOption(within(dialog).getByLabelText('Tier'), 'Tier-1 (elevated)');
    fireEvent.change(within(dialog).getByLabelText('Cohort'), { target: { value: 'platform-eng' } });
    fireEvent.change(within(dialog).getByLabelText('Notes'), { target: { value: 'Updated owner' } });
    fireEvent.click(within(dialog).getByTestId('entity-tag-save-btn'));

    await waitFor(() => {
      expect(mocks.upsertEntityTag).toHaveBeenCalledWith({
        entityKind: 'user',
        entityValue: 'alice@example.com',
        tier: 'tier1',
        cohort: 'platform-eng',
        notes: 'Updated owner',
      });
    });
  });

  it('requires explicit Entity Kind selection for untagged usernames without @ instead of guessing host', async () => {
    mocks.getEntityBaseline.mockResolvedValue({
      ...ENTITY_SUMMARY,
      subject: 'jdoe',
    });
    mocks.listEntityTags.mockResolvedValue({ items: [], total: 0 });
    mocks.upsertEntityTag.mockResolvedValue({
      id: 'tag_jdoe',
      entityKind: 'user',
      entityValue: 'jdoe',
      tier: 'tier0',
      cohort: null,
      notes: null,
      createdAt: '2026-12-24T00:00:00Z',
      updatedAt: '2026-12-24T00:00:00Z',
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <BaselinesExplorerTab initialSubject="jdoe" />
      </QueryClientProvider>,
    );

    const results = await screen.findByTestId('entity-baseline-results');
    fireEvent.click(within(results).getByTestId('entity-tag-btn'));
    const dialog = await screen.findByTestId('entity-tag-dialog');

    // Entity Kind MUST start empty rather than silently guessing 'host' for `jdoe`.
    const kindSelect = within(dialog).getByTestId('entity-tag-kind-select');
    expect(kindSelect.getAttribute('role')).toBe('combobox');
    expect(kindSelect.hasAttribute('data-placeholder')).toBe(true);
    expect(kindSelect.textContent).toContain('Select entity kind...');

    // Submitting without choosing Entity Kind is blocked inline and never submits 'host'.
    fireEvent.click(within(dialog).getByTestId('entity-tag-save-btn'));
    expect(await within(dialog).findByTestId('entity-tag-kind-error')).toBeTruthy();
    expect(kindSelect.getAttribute('aria-invalid')).toBe('true');
    expect(mocks.upsertEntityTag).not.toHaveBeenCalled();

    // Selecting User + Tier-0 submits the exact chosen kind.
    await selectRadixOption(kindSelect, 'User');
    expect(kindSelect.getAttribute('aria-invalid')).toBe('false');
    await selectRadixOption(within(dialog).getByLabelText('Tier'), 'Tier-0 (crown jewel)');
    fireEvent.click(within(dialog).getByTestId('entity-tag-save-btn'));

    await waitFor(() => {
      expect(mocks.upsertEntityTag).toHaveBeenCalledWith({
        entityKind: 'user',
        entityValue: 'jdoe',
        tier: 'tier0',
      });
    });
  });

  it('switches to Web & API routes via Radix Select and opens inline route inspector on row click', async () => {
    mocks.getHostRoutesBaseline.mockResolvedValue({
      tenant: 'default',
      host: 'portal.corp.example',
      route_cap: 512,
      overflow_active: false,
      erasure_generation: 0,
      baseline_version: 2,
      spa_catch_all_fingerprint: null,
      routes: [
        {
          route_template: '/api/v2/orders/{id}',
          admitted: true,
          request_count: 9800,
          distinct_clients_est: 410,
          discarded_id_cardinality_est: 2350,
          status_2xx: 9700,
          status_3xx: 0,
          status_4xx: 90,
          status_5xx: 10,
          catch_all_404s: 4,
          waf_blocked: 12,
          waf_blocked_ratio: 0.0012,
          low_bot_score: 20,
          bot_score_observed: 9800,
          low_bot_score_ratio: 0.002,
          method_mask: 3,
          query_param_names: ['page', 'sort'],
          fast_lane_ewma_peak: 2.4,
        },
      ],
    });

    const queryClient = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={queryClient}>
        <BaselinesExplorerTab />
      </QueryClientProvider>,
    );

    await selectRadixOption(screen.getByLabelText('Baseline explorer mode'), 'Web & API routes');
    fireEvent.change(screen.getByLabelText('Host name'), {
      target: { value: 'portal.corp.example' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Inspect' }));

    const results = await screen.findByTestId('host-routes-results');
    const row = within(results).getByTestId('host-route-row');
    expect(within(row).getByText('/api/v2/orders/{id}')).toBeTruthy();
    expect(within(row).getByText('Admitted')).toBeTruthy();

    fireEvent.click(row);
    const inspector = await within(results).findByTestId('route-inspector-card');
    expect(within(inspector).getByText('2,350')).toBeTruthy();
    expect(within(inspector).getByText('page, sort')).toBeTruthy();
    expect(within(inspector).getByText('2.40')).toBeTruthy();

    fireEvent.click(within(inspector).getByTestId('route-inspector-close'));
    expect(within(results).queryByTestId('route-inspector-card')).toBeNull();
  });
});
