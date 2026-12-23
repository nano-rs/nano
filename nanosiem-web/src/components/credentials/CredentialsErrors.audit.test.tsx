// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  listCredentials: vi.fn(),
  listSpecs: vi.fn(),
  listSourceConfigs: vi.fn(),
  listFeeds: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: () => true,
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/lib/api', () => ({
  api: {
    listCredentials: mocks.listCredentials,
    listSourceConfigs: mocks.listSourceConfigs,
    connectorFeeds: {
      listSpecs: mocks.listSpecs,
      list: mocks.listFeeds,
    },
  },
}));

import { CredentialsManager } from './CredentialsManager';
import { ConnectorCredentialFields } from './ConnectorCredentialFields';

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('Credentials error state audit fixes', () => {
  it('renders an error alert with Retry instead of EmptyState when api.listCredentials fails', async () => {
    mocks.listCredentials.mockRejectedValueOnce(new Error('KMS unreachable'));
    mocks.listSourceConfigs.mockResolvedValue([]);
    mocks.listFeeds.mockResolvedValue([]);

    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <CredentialsManager providers={['aws_s3', 'gcp_pubsub']} addProviders={['aws_s3', 'gcp_pubsub']} />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const err = await screen.findByTestId('credentials-load-error');
    expect(err.textContent).toContain('KMS unreachable');
    expect(screen.queryByText(/No credentials stored yet/i)).toBeNull();

    // UI-007: no duplicate unlabeled refresh icon button in CredentialsManager toolbar
    const unlabeledButtons = screen
      .getAllByRole('button')
      .filter((btn) => !btn.textContent?.trim() && !btn.getAttribute('aria-label'));
    expect(unlabeledButtons).toHaveLength(0);

    mocks.listCredentials.mockResolvedValueOnce({ credentials: [] });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await waitFor(() => expect(screen.queryByTestId('credentials-load-error')).toBeNull());
  });

  it('renders a connector schema error alert with Retry instead of false missing-provider message', async () => {
    mocks.listSpecs.mockRejectedValueOnce(new Error('specs timeout'));
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <ConnectorCredentialFields provider="okta" values={{}} onChange={vi.fn()} />
      </QueryClientProvider>,
    );

    const err = await screen.findByTestId('connector-fields-error');
    expect(err.textContent).toContain('specs timeout');
    expect(screen.queryByText(/No connector uses the okta provider/i)).toBeNull();
  });
});
