// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { SourceOnboardingOverview } from '@/lib/api';

const mockApi = vi.hoisted(() => ({
  list: vi.fn(),
  update: vi.fn(),
  exportCsv: vi.fn(),
}));

const mockAuth = vi.hoisted(() => ({
  permissions: new Set(['log_sources:view', 'log_sources:edit']),
}));

const mockToast = vi.hoisted(() => vi.fn());

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    api: {
      sourceOnboarding: {
        list: mockApi.list,
        update: mockApi.update,
        exportCsv: mockApi.exportCsv,
      },
    },
  };
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockAuth.permissions.has(p),
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mockToast }),
}));

import { SourceOnboarding } from './SourceOnboarding';

const FIXTURE: SourceOnboardingOverview = {
  backend: 'nano_spool',
  generatedAt: '2026-12-22T22:00:00Z',
  items: [
    {
      sourceKey: 'okta_system_log',
      displayName: 'Okta System Log',
      vendor: 'Okta',
      category: 'identity',
      status: 'completed',
      owner: 'iam-team',
      targetDate: '2026-12-20',
      priority: 1,
      wave: 'Wave 1',
      notes: '',
      requiredOcsfClasses: [3002, 3003],
      linkedLogSourceId: 'lsrc_okta',
      linkedLogSourceName: 'Okta System Log',
      telemetry: {
        state: 'flowing',
        eps: 8.5,
        eventsLast24h: 72000,
        lastEventAt: '2026-12-22T21:58:00Z',
        parseSuccessPct: 99.6,
        parseFallbacks24h: 0,
        parseErrors24h: 0,
        backend: 'nano_spool',
      },
      liveRuleCount: 7,
      migratedRuleCount: 1,
      progress: {
        c1: true,
        c2: true,
        c3: true,
        c4: true,
        c5: true,
        issue: false,
        ready: false,
        stage: 'Complete',
        late: false,
        parsingKnown: true,
      },
      updatedAt: '2026-12-22T22:00:00Z',
    },
    {
      sourceKey: 'crowdstrike_fdr',
      displayName: 'CrowdStrike FDR',
      vendor: 'CrowdStrike',
      category: 'endpoint',
      status: 'in_progress',
      owner: 'edr-ops',
      targetDate: '2026-12-29',
      priority: 1,
      wave: 'Wave 1',
      notes: 'VRL parser in review',
      requiredOcsfClasses: [1007, 4001],
      linkedLogSourceId: 'lsrc_cs',
      linkedLogSourceName: 'CrowdStrike FDR',
      telemetry: {
        state: 'receiving_unparsed',
        eps: 12.1,
        eventsLast24h: 45200,
        lastEventAt: '2026-12-22T21:59:00Z',
        parseSuccessPct: 62.0,
        parseFallbacks24h: 12000,
        parseErrors24h: 400,
        backend: 'nano_spool',
      },
      liveRuleCount: 0,
      migratedRuleCount: 4,
      progress: {
        c1: true,
        c2: true,
        c3: false,
        c4: true,
        c5: false,
        issue: true,
        ready: false,
        stage: 'Receiving unparsed',
        late: false,
        parsingKnown: true,
      },
      updatedAt: '2026-12-22T22:00:00Z',
    },
    {
      sourceKey: 'aws_cloudtrail',
      displayName: 'AWS CloudTrail',
      vendor: 'AWS',
      category: 'cloud',
      status: 'planned',
      owner: '',
      targetDate: null,
      priority: 2,
      wave: 'Wave 2',
      notes: '',
      requiredOcsfClasses: [6003],
      linkedLogSourceId: null,
      linkedLogSourceName: null,
      telemetry: {
        state: 'missing',
        eps: null,
        eventsLast24h: null,
        lastEventAt: null,
        parseSuccessPct: null,
        parseFallbacks24h: null,
        parseErrors24h: null,
        backend: 'nano_spool',
      },
      liveRuleCount: 3,
      migratedRuleCount: 5,
      progress: {
        c1: false,
        c2: false,
        c3: false,
        c4: true,
        c5: false,
        issue: false,
        ready: false,
        stage: 'Not connected',
        late: false,
        parsingKnown: false,
      },
      updatedAt: '2026-12-22T22:00:00Z',
    },
  ],
  summary: {
    total: 3,
    flowing: 1,
    receivingUnparsed: 1,
    stale: 0,
    missing: 1,
    completed: 1,
    ready: 0,
    withDetections: 3,
    totalMigratedRules: 10,
  },
};

function LocationProbe() {
  const { search } = useLocation();
  return <div data-testid="location-search">{search}</div>;
}

function renderTracker(embedded = true, initialEntry = '/ingestion/migration?tab=onboarding') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <LocationProbe />
        <Routes>
          <Route path="/ingestion/migration" element={<SourceOnboarding embedded={embedded} />} />
          <Route path="/ingestion/log-sources/new" element={<div data-testid="new-source-route">New Source</div>} />
          <Route path="/ingestion/log-sources/:id" element={<div data-testid="source-detail-route">Detail</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeAll(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

beforeEach(() => {
  mockAuth.permissions = new Set(['log_sources:view', 'log_sources:edit']);
  mockToast.mockReset();
  mockApi.list.mockReset().mockResolvedValue(FIXTURE);
  mockApi.update.mockReset().mockResolvedValue({ ...FIXTURE.items[2], owner: 'cloud-sec' });
  mockApi.exportCsv.mockReset().mockResolvedValue({
    blob: new Blob(['source_key,telemetry_state\naws_cloudtrail,missing\n'], { type: 'text/csv' }),
    filename: 'source-onboarding.csv',
  });
});

afterEach(cleanup);

describe('SourceOnboarding tracker', () => {
  it('displays live telemetry statuses, C1-C5 progress stages, OCSF 1.10 classes, rule counts, and missing-source 1-click onboard deep links', async () => {
    renderTracker();

    await waitFor(() => {
      expect(screen.getByTestId('onboarding-row-aws_cloudtrail')).toBeTruthy();
    });

    const ctRow = screen.getByTestId('onboarding-row-aws_cloudtrail');
    expect(ctRow.textContent).toContain('Missing');
    expect(ctRow.textContent).toContain('Not connected');
    expect(ctRow.textContent).toContain('6003 API Activity');
    expect(ctRow.textContent).toContain('waiting on source');

    const csRow = screen.getByTestId('onboarding-row-crowdstrike_fdr');
    expect(csRow.textContent).toContain('Unparsed');
    expect(csRow.textContent).toContain('Receiving unparsed');
    expect(csRow.textContent).toContain('1007 Process');
    expect(csRow.textContent).toContain('4001 Network');

    const onboardLink = screen.getByTestId('onboard-source-link-aws_cloudtrail');
    expect(onboardLink.getAttribute('href')).toBe('/ingestion/log-sources/new?source=aws_cloudtrail');

    // Filter to Missing only — synced into URL searchParams while preserving tab=onboarding
    fireEvent.click(screen.getByRole('button', { name: /^Missing\s*1$/i }));
    expect(screen.getByTestId('onboarding-row-aws_cloudtrail')).toBeTruthy();
    expect(screen.queryByTestId('onboarding-row-okta_system_log')).toBeNull();
    await waitFor(() => {
      const search = screen.getByTestId('location-search').textContent ?? '';
      expect(search).toContain('tab=onboarding');
      expect(search).toContain('status=missing');
    });

    // No raw C1–C5 or nano/spool engine jargon
    expect(screen.queryByText(/C1–C5/i)).toBeNull();
    expect(screen.queryByText(/nano\/spool/i)).toBeNull();
  });

  it('restores status and search filters from URL searchParams', async () => {
    renderTracker(true, '/ingestion/migration?tab=onboarding&status=receiving_unparsed&q=crowdstrike');

    await waitFor(() => {
      expect(screen.getByTestId('onboarding-row-crowdstrike_fdr')).toBeTruthy();
    });
    expect(screen.queryByTestId('onboarding-row-aws_cloudtrail')).toBeNull();
    expect(screen.queryByTestId('onboarding-row-okta_system_log')).toBeNull();

    // Clearing search removes q from URL
    fireEvent.change(screen.getByLabelText('Filter sources'), { target: { value: '' } });
    await waitFor(() => {
      const search = screen.getByTestId('location-search').textContent ?? '';
      expect(search).not.toContain('q=');
      expect(search).toContain('status=receiving_unparsed');
    });
  });

  it('updates source planning metadata via camelCase PATCH and exports formula-safe CSV', async () => {
    const createObjectURL = vi.fn(() => 'blob:mock-csv');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { ...URL, createObjectURL, revokeObjectURL });
    const anchorClickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    renderTracker();

    await waitFor(() => {
      expect(screen.getByTestId('onboarding-row-aws_cloudtrail')).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId('source-onboarding-export-csv'));
    await waitFor(() => {
      expect(mockApi.exportCsv).toHaveBeenCalledTimes(1);
    });
    expect(createObjectURL).toHaveBeenCalled();
    expect(anchorClickSpy).toHaveBeenCalledTimes(1);
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:mock-csv');
    anchorClickSpy.mockRestore();

    fireEvent.click(screen.getByRole('button', { name: 'Edit AWS CloudTrail' }));
    const ownerInput = await screen.findByLabelText('Owner');
    expect(screen.getByText(/Live telemetry \(read-only\)/i)).toBeTruthy();
    expect(screen.getAllByText(/Local event storage/i).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/nano_spool/)).toBeNull();
    expect(screen.queryByText(/nano\/spool/)).toBeNull();
    fireEvent.change(ownerInput, { target: { value: 'cloud-sec' } });
    fireEvent.change(screen.getByLabelText('Notes'), { target: { value: 'Waiting on S3 bucket policy' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save plan' }));

    await waitFor(() => {
      expect(mockApi.update).toHaveBeenCalledWith('aws_cloudtrail', {
        owner: 'cloud-sec',
        status: 'planned',
        priority: 2,
        wave: 'Wave 2',
        notes: 'Waiting on S3 bucket policy',
      });
    });

    vi.unstubAllGlobals();
  });

  it('renders a calm icon-led empty state with zero em-dashes when no sources are tracked yet', async () => {
    mockApi.list.mockResolvedValueOnce({
      backend: 'nano_spool',
      generatedAt: '2026-12-24T08:00:00Z',
      items: [],
      summary: {
        total: 0,
        flowing: 0,
        receivingUnparsed: 0,
        stale: 0,
        missing: 0,
        completed: 0,
        ready: 0,
        withDetections: 0,
        totalMigratedRules: 0,
      },
    });

    renderTracker();

    const empty = await screen.findByTestId('source-onboarding-empty-state');
    expect(empty.textContent).toContain('No tracked sources yet');
    expect(empty.textContent).not.toContain('—');
    expect(screen.queryByRole('table')).toBeNull();
    expect(screen.getByRole('link', { name: /Add log source/i }).getAttribute('href')).toBe(
      '/ingestion/log-sources/new',
    );
    expect(screen.getByRole('link', { name: /Migrate SIEM rules/i }).getAttribute('href')).toBe(
      '/ingestion/migration?tab=workbench',
    );
  });

  it('routes /ingestion/log-sources/onboarding to /ingestion/migration?tab=onboarding in App.tsx', () => {
    const appSource = readFileSync(resolve(__dirname, '../App.tsx'), 'utf8');
    expect(appSource).toContain('path="/ingestion/migration"');
    expect(appSource).toContain(
      'path="/ingestion/log-sources/onboarding" element={<QueryPreservingRedirect to="/ingestion/migration?tab=onboarding" />}',
    );
    expect(appSource).not.toContain(
      'path="/ingestion/log-sources/onboarding" element={<Navigate to="/ingestion/log-sources" replace />}',
    );
  });
});
