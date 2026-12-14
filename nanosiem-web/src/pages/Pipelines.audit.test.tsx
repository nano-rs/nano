// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  listLogSources: vi.fn(),
  getStatus: vi.fn(),
  listStatus: vi.fn(),
  navigate: vi.fn(),
}));

vi.mock('react-router-dom', async (orig) => {
  const actual = await orig<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => mocks.navigate };
});
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: () => true,
  }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: () => {} }));
vi.mock('@/lib/api', () => ({
  api: {
    listLogSources: mocks.listLogSources,
    logSourceConnect: {
      listStatus: mocks.listStatus,
      getStatus: mocks.getStatus,
    },
    pipelines: {
      capabilities: async () => ({
        tap: { available: true, maxSeconds: 30, maxEvents: 50 },
        previewOnly: [],
      }),
    },
  },
}));

import { Pipelines } from './Pipelines';
import { newPipelineStep } from '@/components/pipelines/pipeline-catalog';
import { PipelineReleaseReview } from '@/components/pipelines/PipelineReleases';
import { PipelineTapPanel } from '@/components/pipelines/PipelineTap';
import { PipelineStepSettings } from '@/components/pipelines/PipelineSteps';

beforeAll(() => {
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

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('Pipelines audit fixes', () => {
  it('routes Add source button to /ingestion/log-sources/new instead of dead /wizard', async () => {
    mocks.listLogSources.mockResolvedValue([]);
    mocks.listStatus.mockResolvedValue([]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Pipelines />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const btn = await screen.findByRole('button', { name: /Add source/i });
    fireEvent.click(btn);
    expect(mocks.navigate).toHaveBeenCalledWith('/ingestion/log-sources/new');
  });

  it('uses OCSF field names (user.email_addr and .activity_name) in pipeline step templates', () => {
    const maskStep = newPipelineStep('mask');
    const redactStep = newPipelineStep('redact');
    const filterStep = newPipelineStep('filter');
    expect(JSON.stringify(maskStep)).toContain('user.email_addr');
    expect(JSON.stringify(redactStep)).toContain('user.email_addr');
    expect(JSON.stringify(maskStep)).not.toContain('"user.email"');
    expect(JSON.stringify(filterStep)).toContain('.activity_name');
    expect(JSON.stringify(filterStep)).not.toContain('.event.action');
  });

  it('keeps Publish release disabled whenever previewOnly steps are enabled', () => {
    const onPublish = vi.fn();
    render(
      <PipelineReleaseReview
        open
        canPublish
        pending={false}
        stale={false}
        error={null}
        onOpenChange={vi.fn()}
        onPublish={onPublish}
        plan={{
          revision: 3,
          fingerprint: 'fp1',
          activeVersion: 2,
          activeVrl: '. = .',
          snapshot: {
            sourceId: 'lsrc_1',
            expectedUpdatedAt: '2026-12-01T00:00:00Z',
            parserVrl: '. = .',
            extensionVrl: null,
            extensionEnabled: false,
          },
          validation: { valid: true, errors: [], warnings: [] },
          previewOnly: [{ kind: 'lookup', reason: 'not supported in live runtime yet' }],
          steps: [
            {
              id: 's1',
              name: 'Enrich asset',
              kind: 'lookup',
              enabled: true,
              config: { table: 'assets' },
            } as never,
          ],
        }}
      />,
    );
    const publishBtn = screen.getByRole('button', { name: /Publish release/i }) as HTMLButtonElement;
    expect(publishBtn.disabled).toBe(true);
    expect(screen.getByText(/Publishing is disabled while these steps are enabled/i)).toBeTruthy();
    fireEvent.click(publishBtn);
    expect(onPublish).not.toHaveBeenCalled();
  });

  it('labels nano/spool tap accurately and surfaces partial_failure / relay_failures warnings', () => {
    render(
      <PipelineTapPanel
        sourceName="Okta"
        canTap
        capabilities={{
          supportedSteps: [],
          preview: true,
          previewDegraded: false,
          runtime: 'nano/spool',
          tap: { available: true, maxSeconds: 30, maxEvents: 50 },
          previewOnly: [],
        } as never}
        tap={{
          state: 'completed',
          component: 'nano/spool:okta',
          ended: 'partial_failure',
          relayFailures: 2,
          events: [{ id: '1', input: { message: 'hello' } }],
        }}
        onStart={vi.fn()}
        onCancel={vi.fn()}
        onPreview={vi.fn()}
      />,
    );
    const label = screen.getByTestId('tap-source-label');
    expect(label.textContent).toContain('ingested events (nano/spool:okta)');
    expect(screen.getByText(/partial capture/i)).toBeTruthy();
    expect(screen.getByText(/2 ingest relay/i)).toBeTruthy();
  });

  it('resyncs JsonConfigField local text when step value changes externally', () => {
    const stepA = {
      id: 'step-combine-1',
      name: 'Combine events',
      kind: 'combine' as const,
      enabled: true,
      config: {
        keys: ['src_endpoint.ip'],
        merge: { 'metadata.product.name': 'EdgeFW' },
        maxEvents: 100,
        timeoutSec: 5,
        countField: 'unmapped.event_count',
      },
    };
    const stepB = {
      ...stepA,
      config: {
        ...stepA.config,
        merge: { 'metadata.product.name': 'CloudFW' },
      },
    };

    const { rerender } = render(
      <PipelineStepSettings
        step={stepA as never}
        readOnly={false}
        supported
        onChange={vi.fn()}
      />,
    );
    const textareas = screen.getAllByRole('textbox') as HTMLTextAreaElement[];
    const jsonBox = textareas.find((el) => el.value.includes('EdgeFW'));
    expect(jsonBox).toBeTruthy();

    rerender(
      <PipelineStepSettings
        step={stepB as never}
        readOnly={false}
        supported
        onChange={vi.fn()}
      />,
    );
    const updatedBox = (screen.getAllByRole('textbox') as HTMLTextAreaElement[]).find((el) =>
      el.value.includes('CloudFW'),
    );
    expect(updatedBox).toBeTruthy();
  });
});
