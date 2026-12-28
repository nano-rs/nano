// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * NAN-6188 Part 2:
 * - CredentialsManager (Create & Rotate AWS role forms): optional editable External ID
 *   with Generate + Copy, blank on self-hosted and omitted from payload when blank
 * - IngestTokensPanel: avoids redundant repeated source name when identical to route key,
 *   and displays impacted log source inside the Revoke ConfirmDialog
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { CloudCredential } from '@/lib/api';

const mocks = vi.hoisted(() => ({
  listCredentials: vi.fn(),
  createCredential: vi.fn(),
  rotateCredential: vi.fn(),
  listSourceConfigs: vi.fn(),
  listFeeds: vi.fn(),
  listSpecs: vi.fn(),
  listIngestTokens: vi.fn(),
  revokeIngestToken: vi.fn(),
  getIngestEndpoint: vi.fn(),
  toast: vi.fn(),
  hostedIngest: false,
  copyText: vi.fn(),
}));

vi.mock('@/lib/hosted-ingest', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/hosted-ingest')>();
  return {
    ...actual,
    isHostedHttpsOnlyIngest: () => mocks.hostedIngest,
  };
});
vi.mock('@/lib/clipboard', () => ({
  copyText: (...args: unknown[]) => mocks.copyText(...args),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {
    status?: number;
  },
  api: {
    listCredentials: mocks.listCredentials,
    createCredential: mocks.createCredential,
    rotateCredential: mocks.rotateCredential,
    listSourceConfigs: mocks.listSourceConfigs,
    connectorFeeds: {
      list: mocks.listFeeds,
      listSpecs: mocks.listSpecs,
    },
    ingestTokens: {
      list: mocks.listIngestTokens,
      revoke: mocks.revokeIngestToken,
      rotate: vi.fn(),
      create: vi.fn(),
      bind: vi.fn(),
      bindInstallToken: vi.fn(),
      setInstallTokenStrict: vi.fn(),
      setInstallTokenEnabled: vi.fn(),
    },
    getIngestEndpoint: mocks.getIngestEndpoint,
  },
}));

import { CredentialsManager, RotateCredentialForm } from './CredentialsManager';
import { AwsExternalIdField, generateAwsExternalId } from './AwsExternalIdField';
import { IngestTokensPanel } from '@/components/add-data/IngestTokensPanel';

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocks.listCredentials.mockReset().mockResolvedValue({ credentials: [] });
  mocks.createCredential.mockReset().mockResolvedValue({ id: 'cred_new_aws' });
  mocks.rotateCredential.mockReset().mockResolvedValue({});
  mocks.listSourceConfigs.mockReset().mockResolvedValue([]);
  mocks.listFeeds.mockReset().mockResolvedValue([]);
  mocks.listSpecs.mockReset().mockResolvedValue([]);
  mocks.getIngestEndpoint.mockReset().mockResolvedValue({ hostname: 'ingest.example.com' });
  mocks.listIngestTokens.mockReset().mockResolvedValue({
    delivery: 'file',
    install_token: { name: 'Install token', state: 'active', enabled: true, mode: 'bound', route_key: 'default_src' },
    sources: [{ source_id: 'src_1', name: 'cloudflare', route_key: 'cloudflare', enabled: true, deployed: true }],
    tokens: [
      {
        credential_id: 'tok_1',
        name: 'cloudflare-edge',
        token_prefix: 'nit_cf01',
        state: 'active',
        revocable: true,
        route_key: 'cloudflare',
        source_name: 'cloudflare',
        request_count: 1450,
        created_at: '2026-12-20T00:00:00Z',
        last_used_at: '2026-12-25T10:00:00Z',
      },
      {
        credential_id: 'tok_2',
        name: 'fw-dc1',
        token_prefix: 'nit_fw01',
        state: 'active',
        revocable: true,
        route_key: 'palo_alto_panos',
        source_name: 'Palo Alto Perimeter',
        request_count: 320,
        created_at: '2026-12-20T00:00:00Z',
        last_used_at: '2026-12-25T10:00:00Z',
      },
    ],
  });
  mocks.revokeIngestToken.mockReset().mockResolvedValue({});
  mocks.toast.mockReset();
  mocks.hostedIngest = false;
  mocks.copyText.mockReset().mockResolvedValue(true);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('AWS self-hosted optional editable External ID (NAN-6188)', () => {
  it('allows blank or custom/generated External ID in CredentialsManager Create AWS form', async () => {
    wrap(
      <CredentialsManager
        providers={['aws_s3', 'gcp_pubsub', 'kafka', 'azure_event_hubs']}
        addProviders={['aws_s3', 'gcp_pubsub', 'kafka', 'azure_event_hubs']}
      />,
    );

    fireEvent.click((await screen.findAllByRole('button', { name: /Add credential/i }))[0]);
    const nameInput = await screen.findByPlaceholderText(/AWS Prod CloudTrail/i);
    fireEvent.change(nameInput, { target: { value: 'self-hosted-aws-role' } });

    const roleInput = screen.getByPlaceholderText(/arn:aws:iam::123456789012:role\/nano-ingest/i);
    fireEvent.change(roleInput, { target: { value: 'arn:aws:iam::111122223333:role/nano-pull' } });

    // External ID starts blank and editable on self-hosted
    const extInput = screen.getByTestId('aws-external-id-input') as HTMLInputElement;
    expect(extInput.readOnly).toBe(false);
    expect(extInput.value).toBe('');

    fireEvent.click(screen.getByRole('button', { name: /Create credential/i }));
    await waitFor(() => expect(mocks.createCredential).toHaveBeenCalledTimes(1));
    expect(mocks.createCredential.mock.calls[0][0].credentials).toEqual({
      assume_role_arn: 'arn:aws:iam::111122223333:role/nano-pull',
      external_id: undefined,
    });
  });

  it('opens RotateCredentialForm on keys for non-external-id creds and on role for role creds, with optional editable External ID', () => {
    const onSubmit = vi.fn();
    const staticKeyCred: CloudCredential = {
      id: 'cred_aws_1',
      name: 'AWS Prod',
      provider: 'aws_s3',
      region: 'us-east-1',
      external_id: null,
      active_version: 1,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    };

    wrap(
      <RotateCredentialForm
        cred={staticKeyCred}
        submitting={false}
        onCancel={vi.fn()}
        onSubmit={onSubmit}
      />,
    );

    // Without external_id, Rotate opens on Access key posture (never mis-defaults static keys to Role)
    expect(screen.getByPlaceholderText('AKIA…')).toBeTruthy();

    // Switching to Assume role exposes optional editable External ID + Generate
    fireEvent.click(screen.getByText('Assume role'));
    const roleInput = screen.getByPlaceholderText(/arn:aws:iam::123456789012:role\/nano-ingest/i);
    fireEvent.change(roleInput, { target: { value: 'arn:aws:iam::111122223333:role/nano-pull-v2' } });

    const extInput = screen.getByTestId('aws-external-id-input') as HTMLInputElement;
    expect(extInput.readOnly).toBe(false);
    expect(extInput.value).toBe('');

    // Generate mints nano-* ID and passes it through
    fireEvent.click(screen.getByTestId('aws-external-id-generate'));
    const generated = extInput.value;
    expect(generated).toMatch(/^nano-/);

    fireEvent.click(screen.getByRole('button', { name: /Rotate & activate/i }));
    expect(onSubmit).toHaveBeenCalledWith(
      expect.objectContaining({
        credentials: {
          assume_role_arn: 'arn:aws:iam::111122223333:role/nano-pull-v2',
          external_id: generated,
        },
      }),
    );

    // Role credential with existing external_id opens directly on Assume role
    cleanup();
    wrap(
      <RotateCredentialForm
        cred={{ ...staticKeyCred, external_id: 'nano-existing-ext-id' }}
        submitting={false}
        onCancel={vi.fn()}
        onSubmit={vi.fn()}
      />,
    );
    expect((screen.getByTestId('aws-external-id-input') as HTMLInputElement).value).toBe(
      'nano-existing-ext-id',
    );
  });

  it('enforces read-only mandatory External ID on hosted deployments and uses crypto.getRandomValues fallback', async () => {
    mocks.hostedIngest = true;
    const onChange = vi.fn();
    wrap(<AwsExternalIdField value="" onChange={onChange} />);

    // Auto-populates when blank on hosted
    await waitFor(() => expect(onChange).toHaveBeenCalledWith(expect.stringMatching(/^nano-/)));
    const input = screen.getByTestId('aws-external-id-input') as HTMLInputElement;
    expect(input.readOnly).toBe(true);
    expect(screen.getByTestId('aws-external-id-generate').textContent).toContain('Regenerate');

    // Verify crypto.getRandomValues fallback works when randomUUID is missing (plain HTTP origin)
    const origRandomUuid = crypto.randomUUID;
    Object.defineProperty(crypto, 'randomUUID', { value: undefined, configurable: true });
    try {
      const id = generateAwsExternalId();
      expect(id).toMatch(/^nano-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    } finally {
      Object.defineProperty(crypto, 'randomUUID', { value: origRandomUuid, configurable: true });
    }
  });
});

describe('IngestTokensPanel polish (NAN-6188)', () => {
  it('omits redundant repeated source name in rows and surfaces impacted source in Revoke ConfirmDialog', async () => {
    wrap(<IngestTokensPanel />);

    const rows = await screen.findAllByTestId('ingest-token-row');
    expect(rows).toHaveLength(2);

    // Row 1 has route_key="cloudflare" & source_name="cloudflare" -> should render "cloudflare" once in Source cell
    const cfSourceCell = rows[0].querySelectorAll('td')[1];
    expect(cfSourceCell.textContent?.trim()).toBe('cloudflare');

    // Row 2 has distinct route_key & source_name -> renders both cleanly
    const fwSourceCell = rows[1].querySelectorAll('td')[1];
    expect(fwSourceCell.textContent).toContain('palo_alto_panos');
    expect(fwSourceCell.textContent).toContain('Palo Alto Perimeter');

    // Clicking Revoke opens ConfirmDialog naming what stops receiving events
    fireEvent.click(within(rows[1]).getByRole('button', { name: 'Revoke' }));
    const impact = await screen.findByTestId('revoke-token-impact');
    expect(impact.textContent).toContain('What stops receiving events');
    expect(impact.textContent).toContain('Palo Alto Perimeter');
    expect(impact.textContent).toContain('palo_alto_panos');
  });
});
