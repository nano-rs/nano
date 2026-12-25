// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import type { SearchAdmissionConfig, SearchQueryLimitsConfig } from '@/lib/api/types';

const mock = vi.hoisted(() => ({
  admission: {
    data: null as SearchAdmissionConfig | null,
    loading: false,
    error: null as Error | null,
    refetch: vi.fn(),
  },
  limits: {
    data: null as SearchQueryLimitsConfig | null,
    loading: false,
    error: null as Error | null,
    refetch: vi.fn(),
  },
  updateAdmission: vi.fn(),
  updateLimits: vi.fn(),
  toast: vi.fn(),
  storageEngine: 'clickhouse' as string | undefined,
}));

vi.mock('@/hooks/use-api', () => ({
  useSearchAdmissionConfig: () => mock.admission,
  useUpdateSearchAdmissionConfig: () => ({ mutate: mock.updateAdmission, loading: false }),
  useSearchQueryLimits: () => mock.limits,
  useUpdateSearchQueryLimits: () => ({ mutate: mock.updateLimits, loading: false }),
}));
vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({ storageEngine: mock.storageEngine, managed: false, airGap: false }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mock.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/components/ui/term', () => ({ Term: ({ children }: { children: unknown }) => children }));
vi.mock('@/enterprise/components/glossary/EnterpriseTerm', () => ({
  EnterpriseTerm: ({ children }: { children: unknown }) => children,
}));

import { SearchSettings } from './SearchSettings';

const defaultAdmission = (): SearchAdmissionConfig => ({
  global_adhoc_limit: 30,
  per_user_limit: 10,
  max_queue_depth: 100,
  queue_timeout_seconds: 300,
  interactive_max_execution_time: 300,
  interactive_max_memory_gb: 20,
  analytics_max_execution_time: 3600,
  analytics_max_memory_gb: 50,
  realtime_max_execution_time: 30,
  realtime_max_memory_gb: 5,
});

const defaultLimits = (): SearchQueryLimitsConfig => ({
  max_group_array_size: 100,
  max_mvexpand_rows: 100000,
  max_post_processing_groups: 1000000,
  max_streaming_cache_rows: 50000,
  block_on_cost_errors: false,
  ai_search_allowed_commands: [],
});

beforeEach(() => {
  vi.clearAllMocks();
  mock.storageEngine = 'clickhouse';
  mock.admission = { data: defaultAdmission(), loading: false, error: null, refetch: vi.fn() };
  mock.limits = { data: defaultLimits(), loading: false, error: null, refetch: vi.fn() };
  mock.updateAdmission.mockResolvedValue(defaultAdmission());
  mock.updateLimits.mockResolvedValue(defaultLimits());
});
afterEach(cleanup);

test('surfaces query limits error instead of masking with defaults', () => {
  mock.limits = {
    data: null,
    loading: false,
    error: new Error('500 query limits unavailable'),
    refetch: vi.fn(),
  };

  render(<SearchSettings />);
  const errBox = screen.getByTestId('query-limits-load-error');
  expect(errBox.textContent).toContain('500 query limits unavailable');
  fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
  expect(mock.limits.refetch).toHaveBeenCalledTimes(1);
});

test('omits dead Resource budgets controls, labels ClickHouse-only cost toggle, uses nano/spool copy, and reports 60s apply window', async () => {
  render(<SearchSettings />);
  expect(screen.queryByText('Resource budgets')).toBeNull();
  expect(screen.getByText('ClickHouse only')).toBeTruthy();
  expect(document.body.textContent).toContain('nano/spool');
  expect(document.body.textContent).not.toMatch(/\bnanostore\b/i);

  const globalInput = screen.getByLabelText('Global ad-hoc limit');
  fireEvent.change(globalInput, { target: { value: '40' } });
  fireEvent.click(screen.getByRole('button', { name: /Save admission settings/i }));

  await waitFor(() => expect(mock.updateAdmission).toHaveBeenCalled());
  expect(mock.toast).toHaveBeenCalledWith(
    expect.objectContaining({
      title: 'Admission settings saved',
      description: expect.stringContaining('within 60 seconds'),
    }),
  );
});

test('hides ClickHouse-only cost-analysis toggle on nano/spool while preserving its value on save', async () => {
  mock.storageEngine = 'nanostore';
  mock.limits = {
    data: { ...defaultLimits(), block_on_cost_errors: true },
    loading: false,
    error: null,
    refetch: vi.fn(),
  };

  render(<SearchSettings />);
  expect(screen.queryByLabelText('Block queries with cost-analysis errors')).toBeNull();
  expect(screen.queryByText('ClickHouse only')).toBeNull();

  fireEvent.change(screen.getByLabelText('Max array aggregation size'), { target: { value: '250' } });
  fireEvent.click(screen.getByRole('button', { name: /Save query limits/i }));

  await waitFor(() =>
    expect(mock.updateLimits).toHaveBeenCalledWith(
      expect.objectContaining({
        max_group_array_size: 250,
        block_on_cost_errors: true,
      }),
    ),
  );
});
