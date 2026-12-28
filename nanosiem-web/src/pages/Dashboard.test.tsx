// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const mockHooks = vi.hoisted(() => ({
  useMelodStatus: vi.fn(),
  useMyCases: vi.fn(),
  useUnassignedCases: vi.fn(),
  useRecentNotebooks: vi.fn(),
  useSiemHealthLatest: vi.fn(),
  useDetectionHealthSummary: vi.fn(),
  useNoisyRules: vi.fn(),
  useIngestionHistory: vi.fn(),
  useRecentAuditChanges: vi.fn(),
  useMitreCoverage: vi.fn(),
}));

const mockEnv = vi.hoisted(() => ({
  capabilities: { cases: true, melod: true, notebooks: true, siemHealth: true },
  permissions: new Set([
    'cases:view',
    'detections:view',
    'detections:edit',
    'detections:create',
    'mitre:view',
    'notebooks:view',
    'search:view',
    'melod:notebook',
    'audit:view',
    'settings:view',
    'system:view',
    'ingestion:view',
  ]),
}));

vi.mock('@/hooks/use-api', () => ({
  useMelodStatus: mockHooks.useMelodStatus,
  useMyCases: mockHooks.useMyCases,
  useUnassignedCases: mockHooks.useUnassignedCases,
  useRecentNotebooks: mockHooks.useRecentNotebooks,
  useSiemHealthLatest: mockHooks.useSiemHealthLatest,
  useDetectionHealthSummary: mockHooks.useDetectionHealthSummary,
  useNoisyRules: mockHooks.useNoisyRules,
  useIngestionHistory: mockHooks.useIngestionHistory,
  useRecentAuditChanges: mockHooks.useRecentAuditChanges,
}));
vi.mock('@/hooks/useMitreData', () => ({
  useMitreCoverage: mockHooks.useMitreCoverage,
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockEnv.permissions.has(p),
    user: { id: 'u1', name: 'Dan Analyst', email: 'dan@example.com' },
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: mockEnv.capabilities }),
}));
vi.mock('@/contexts/pivt-page', () => ({
  usePivtPage: vi.fn(),
}));
vi.mock('@/components/DemoHints', () => ({
  HomeDemoHint: () => null,
}));
vi.mock('@/components/dashboard/QuickPivotIntake', () => ({
  QuickPivotIntake: () => <div data-testid="quick-pivot-intake" />,
}));

import { Dashboard } from './Dashboard';

afterEach(cleanup);

describe('Dashboard Home (Wave 2A deslop)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockEnv.capabilities = { cases: true, melod: true, notebooks: true, siemHealth: true };
    mockHooks.useMelodStatus.mockReturnValue({ data: { connected: true } });
    mockHooks.useMyCases.mockReturnValue({
      data: [
        {
          id: 'c1',
          case_number: 42,
          title: 'Outbound C2 beacon',
          severity: 'critical',
          status: 'in_progress',
          alert_count: 5,
          created_at: new Date().toISOString(),
          last_activity_at: new Date().toISOString(),
        },
      ],
    });
    mockHooks.useUnassignedCases.mockReturnValue({ data: [] });
    mockHooks.useRecentNotebooks.mockReturnValue({
      data: [
        {
          id: 'nb1',
          title: 'Threat hunt notes',
          entry_count: 4,
          updated_at: new Date().toISOString(),
        },
      ],
    });
    mockHooks.useSiemHealthLatest.mockReturnValue({ data: { ingestion_score: 96 } });
    mockHooks.useDetectionHealthSummary.mockReturnValue({
      data: { needs_tuning: 2, noisy_count: 1, silent_count: 1 },
    });
    mockHooks.useNoisyRules.mockReturnValue({
      data: { rules: [{ rule_id: 'r1', rule_name: 'noisy_dns', match_count: 400, trend: 'up' }] },
    });
    mockHooks.useIngestionHistory.mockReturnValue({
      data: [{ timestamp: '2026-12-23T12:00:00Z', count: 1200 }],
    });
    mockHooks.useRecentAuditChanges.mockReturnValue({
      data: {
        logs: [
          {
            id: 'a1',
            timestamp: new Date().toISOString(),
            user_name: 'dan',
            action: 'rule.updated',
            resource_name: 'ssh_brute',
            source: 'detection',
            success: true,
          },
          {
            id: 'a2',
            timestamp: new Date().toISOString(),
            user_name: 'bot',
            action: 'ingest.sync',
            resource_name: 'aws',
            source: 'system',
            success: false,
          },
        ],
      },
    });
    mockHooks.useMitreCoverage.mockReturnValue({
      data: {
        tactics: [{ tactic_name: 'Initial Access', covered_techniques: 1, total_techniques: 3 }],
        techniques: [{ rule_count: 0 }, { rule_count: 2 }],
        summary: { covered_techniques: 1, total_techniques: 2 },
      },
    });
  });

  it('removes slop hints, pivt intake banner, repeated attention count, and severity left accents', () => {
    const { container } = render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );

    // Canonical PageHeader h1 greeting
    expect(screen.getByRole('heading', { level: 1 }).textContent).toContain('Dan');

    // Removed slop strings
    expect(screen.queryByText(/Notebook or Search/i)).toBeNull();
    expect(screen.queryByText(/click to open/i)).toBeNull();
    expect(screen.queryByText(/things need your attention/i)).toBeNull();
    expect(screen.queryByText(/thing needs your attention/i)).toBeNull();

    // No colored left-border accents or middle-dot separators anywhere on Home
    expect(container.querySelector('[class*="border-l-"]')).toBeNull();
    expect(container.textContent).not.toContain('·');

    // Pulse cards show clean numbers and StatusText for Ingest
    expect(screen.getByText('For you today')).toBeTruthy();
    expect(screen.getByText('96%')).toBeTruthy();
    expect(screen.getByText('Healthy')).toBeTruthy();

    // Case row uses SeverityBadge and StatusText instead of left-border accent
    expect(screen.getByText('Outbound C2 beacon')).toBeTruthy();
    expect(screen.getByText('Critical')).toBeTruthy();
    expect(screen.getByText('In progress')).toBeTruthy();

    // Activity feed highlights only failures with StatusText
    expect(screen.getByText('Failed')).toBeTruthy();
  });

  it('skips melod status query and renders QuickPivotIntake in open-core mode', () => {
    mockEnv.capabilities = { cases: false, melod: false, notebooks: false, siemHealth: false };
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );

    expect(mockHooks.useMelodStatus).toHaveBeenCalledWith({ skip: true });
    expect(screen.getByTestId('quick-pivot-intake')).toBeTruthy();
  });

  it('links parser_forge_* Recent Activity rows to Log Sources revisions only when caller has parsers:view (NAN-6185)', () => {
    mockHooks.useRecentAuditChanges.mockReturnValue({
      data: {
        logs: [
          {
            id: 'a-forge',
            timestamp: new Date().toISOString(),
            user_name: 'system',
            action: 'parser_forge_auto_promote',
            resource_name: 'github_webhook_ocsf',
            source: 'etch',
            success: true,
          },
        ],
      },
    });

    // Without parsers:view -> not a clickable link
    mockEnv.permissions.delete('parsers:view');
    const { unmount } = render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(screen.getByText('github_webhook_ocsf')).toBeTruthy();
    expect(screen.getByText('github_webhook_ocsf').closest('a')).toBeNull();
    unmount();

    // With parsers:view -> clickable link to Log Sources revisions sheet
    mockEnv.permissions.add('parsers:view');
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    const link = screen.getByText('github_webhook_ocsf').closest('a');
    expect(link).not.toBeNull();
    expect(link?.getAttribute('href')).toBe(
      '/ingestion/log-sources?etch_parser=github_webhook_ocsf',
    );
  });

  it('requests MITRE coverage with view=summary and derives uncovered count from summary totals (NAN-6182 / NAN-6188)', () => {
    mockHooks.useMitreCoverage.mockReturnValue({
      data: {
        tactics: [{ tactic_name: 'Initial Access', covered_techniques: 2, total_techniques: 5 }],
        techniques: [],
        summary: { covered_techniques: 12, total_techniques: 20 },
      },
    });
    render(
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>,
    );
    expect(mockHooks.useMitreCoverage).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ skip: false, view: 'summary' }),
    );
    expect(screen.getByText('8 techniques with no live rule')).toBeTruthy();
  });
});
