// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const mocks = vi.hoisted(() => ({
  listCredentials: vi.fn(async () => ({
    credentials: [
      { id: 'cred_saved_aws', name: 'AWS Prod', provider: 'aws_s3', region: 'us-east-1', active_version: 1, created_at: '', updated_at: '' },
    ],
  })),
  testPullSource: vi.fn(),
  createCredential: vi.fn(),
  createSourceConfig: vi.fn(),
  updateSourceConfig: vi.fn(),
  toggleSourceConfig: vi.fn(),
  deploySourceConfig: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: vi.fn() }),
}));
vi.mock('@/lib/api', () => ({
  api: {
    listCredentials: mocks.listCredentials,
    testPullSource: mocks.testPullSource,
    createCredential: mocks.createCredential,
    createSourceConfig: mocks.createSourceConfig,
    updateSourceConfig: mocks.updateSourceConfig,
    toggleSourceConfig: mocks.toggleSourceConfig,
    deploySourceConfig: mocks.deploySourceConfig,
  },
}));

import { CloudPullSetup } from './CloudPullSetup';

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function renderSetup(props: Partial<React.ComponentProps<typeof CloudPullSetup>> = {}) {
  const onComplete = props.onComplete ?? vi.fn();
  const onSamplesPulled = props.onSamplesPulled ?? vi.fn();
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <CloudPullSetup onComplete={onComplete} onSamplesPulled={onSamplesPulled} {...props} />
    </QueryClientProvider>,
  );
  return { onComplete, onSamplesPulled };
}

describe('CloudPullSetup', () => {
  it('tests inline SQS credentials non-destructively, previews live samples, and saves + deploys atomically', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      latency_ms: 118,
      provider: 'aws_sqs',
      summary: 'Connected to AWS SQS queue · peeked 2 samples (non-destructive)',
      samples: [
        '{"event":"login","user":"dan"}',
        '{"event":"logout","user":"dan"}',
      ],
      messages_inspected: 2,
    });
    mocks.createCredential.mockResolvedValue({ id: 'cred_new_1', name: 'sec-queue-creds', provider: 'aws_s3' });
    mocks.createSourceConfig.mockResolvedValue({
      id: 'sc_new_1',
      name: 'sec-queue',
      config_type: 'aws_sqs',
      enabled: false,
      deployed: false,
      connection_config: { queue_url: 'https://sqs.us-west-2.amazonaws.com/123456789012/sec-queue', region: 'us-west-2' },
    });
    mocks.toggleSourceConfig.mockResolvedValue({
      id: 'sc_new_1',
      name: 'sec-queue',
      config_type: 'aws_sqs',
      enabled: true,
      deployed: false,
      connection_config: { queue_url: 'https://sqs.us-west-2.amazonaws.com/123456789012/sec-queue', region: 'us-west-2' },
    });
    mocks.deploySourceConfig.mockResolvedValue({ success: true, message: 'Deployed' });

    const { onComplete, onSamplesPulled } = renderSetup({ initialProvider: 'aws_sqs' });

    // Cross-account IAM Role is the default AWS auth posture; switch to Access keys for this test.
    fireEvent.click(screen.getByRole('button', { name: 'Access keys' }));

    fireEvent.change(screen.getByLabelText(/SQS Queue URL/i), {
      target: { value: 'https://sqs.us-west-2.amazonaws.com/123456789012/sec-queue' },
    });
    fireEvent.change(screen.getByLabelText(/Access Key ID/i), {
      target: { value: 'AKIAIOSFODNN7EXAMPLE' },
    });
    fireEvent.change(screen.getByLabelText(/Secret Access Key/i), {
      target: { value: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' },
    });

    fireEvent.click(screen.getByTestId('test-pull-button'));

    await waitFor(() => expect(mocks.testPullSource).toHaveBeenCalledTimes(1));
    expect(mocks.testPullSource).toHaveBeenCalledWith(
      expect.objectContaining({
        config_type: 'aws_sqs',
        connection_config: expect.objectContaining({
          queue_url: 'https://sqs.us-west-2.amazonaws.com/123456789012/sec-queue',
          region: 'us-west-2',
        }),
        inline_credential: {
          access_key_id: 'AKIAIOSFODNN7EXAMPLE',
          secret_access_key: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        },
      }),
    );

    const banner = await screen.findByTestId('test-pull-result');
    expect(banner.textContent).toContain('118ms');
    expect(banner.textContent).toContain('2 live samples pulled');
    // Scrollable PullSampleViewer pretty-prints Event 1 without line-clamp and switches to Event 2.
    const viewer = screen.getByTestId('pull-sample-viewer');
    const content = screen.getByTestId('pull-sample-content');
    expect(content.className).not.toContain('line-clamp');
    expect(content.textContent).toContain('"event": "login"');
    fireEvent.click(screen.getByTestId('sample-tab-2'));
    expect(screen.getByTestId('pull-sample-content').textContent).toContain('"event": "logout"');
    fireEvent.click(screen.getByTestId('sample-format-raw'));
    expect(screen.getByTestId('pull-sample-content').textContent).toBe('{"event":"logout","user":"dan"}');
    expect(viewer.textContent).toContain('Event 2 / 2');

    expect(onSamplesPulled).toHaveBeenCalledWith([
      '{"event":"login","user":"dan"}',
      '{"event":"logout","user":"dan"}',
    ]);

    fireEvent.click(screen.getByTestId('save-pull-button'));

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(mocks.createCredential).toHaveBeenCalledWith(
      expect.objectContaining({
        provider: 'aws_s3',
        region: 'us-west-2',
      }),
    );
    expect(mocks.createSourceConfig).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'sec-queue',
        config_type: 'aws_sqs',
        credential_id: 'cred_new_1',
      }),
    );
    expect(mocks.toggleSourceConfig).toHaveBeenCalledWith('sc_new_1', true);
    expect(mocks.deploySourceConfig).toHaveBeenCalledWith('sc_new_1');
    expect(onComplete).toHaveBeenCalledWith(
      expect.objectContaining({
        sourceConfig: expect.objectContaining({ id: 'sc_new_1', enabled: true, deployed: true }),
        samples: ['{"event":"login","user":"dan"}', '{"event":"logout","user":"dan"}'],
      }),
    );
  });

  it('surfaces actionable error and hint when testPullSource fails', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: false,
      latency_ms: 85,
      provider: 'aws_sqs',
      summary: 'Connection test failed',
      samples: [],
      messages_inspected: 0,
      error: 'AWS returned 403 Forbidden: AccessDenied',
      hint: 'Ensure the IAM principal has sqs:ReceiveMessage permission on this queue.',
    });

    renderSetup({ initialProvider: 'aws_sqs' });
    fireEvent.click(screen.getByTestId('cred-mode-ambient'));
    fireEvent.change(screen.getByLabelText(/SQS Queue URL/i), {
      target: { value: 'https://sqs.us-east-1.amazonaws.com/123456789012/locked-queue' },
    });
    fireEvent.click(screen.getByTestId('test-pull-button'));

    const banner = await screen.findByTestId('test-pull-result');
    expect(banner.textContent).toContain('AccessDenied');
    expect(banner.textContent).toContain('sqs:ReceiveMessage');
  });

  it('mounts cleanly on non-HTTPS LAN origins where crypto.randomUUID is unavailable', () => {
    const orig = Object.getOwnPropertyDescriptor(globalThis.crypto, 'randomUUID');
    Object.defineProperty(globalThis.crypto, 'randomUUID', {
      value: undefined,
      configurable: true,
    });
    try {
      renderSetup({ initialProvider: 'aws_s3' });
      expect(screen.getByTestId('cloud-pull-setup')).toBeTruthy();
    } finally {
      if (orig) Object.defineProperty(globalThis.crypto, 'randomUUID', orig);
    }
  });

  it('pre-fills existing pull source in edit mode, tests via source_config_id, and updates + redeploys on save', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      latency_ms: 92,
      provider: 'gcp_pubsub',
      summary: 'Connected to GCP Pub/Sub · peeked 1 sample',
      samples: ['{"protoPayload":{"methodName":"SetIamPolicy"}}'],
      messages_inspected: 1,
    });
    mocks.updateSourceConfig.mockResolvedValue({
      id: 'sc_pubsub_1',
      name: 'GCP Audit Updated',
      config_type: 'gcp_pubsub',
      enabled: true,
      deployed: true,
      credential_id: 'cred_gcp_1',
      connection_config: { project: 'nano-byoc-test', subscription: 'nano-pull-test-sub', ack_deadline_secs: 600 },
      created_at: '2026-11-29T00:00:00Z',
      updated_at: '2026-11-29T01:00:00Z',
    });
    mocks.deploySourceConfig.mockResolvedValue({ success: true, message: 'Deployed' });

    const { onComplete } = renderSetup({
      editingConfig: {
        id: 'sc_pubsub_1',
        name: 'GCP Audit',
        config_type: 'gcp_pubsub',
        enabled: true,
        deployed: true,
        credential_id: 'cred_gcp_1',
        connection_config: { project: 'nano-byoc-test', subscription: 'nano-pull-test-sub', ack_deadline_secs: 600 },
        created_at: '2026-11-29T00:00:00Z',
        updated_at: '2026-11-29T00:00:00Z',
      },
      lockProvider: true,
    });

    expect((screen.getByLabelText(/GCP Project ID/i) as HTMLInputElement).value).toBe('nano-byoc-test');
    expect((screen.getByLabelText(/^Subscription/i) as HTMLInputElement).value).toBe('nano-pull-test-sub');
    expect(screen.getByTestId('save-pull-button').textContent).toContain('Save & apply');

    // Unmodified test uses saved-config source_config_id path.
    fireEvent.click(screen.getByTestId('test-pull-button'));
    await waitFor(() =>
      expect(mocks.testPullSource).toHaveBeenCalledWith({
        source_config_id: 'sc_pubsub_1',
        max_samples: 8,
      }),
    );

    fireEvent.change(screen.getByLabelText(/Pull source name/i), {
      target: { value: 'GCP Audit Updated' },
    });
    fireEvent.click(screen.getByTestId('save-pull-button'));

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(mocks.updateSourceConfig).toHaveBeenCalledWith(
      'sc_pubsub_1',
      expect.objectContaining({
        name: 'GCP Audit Updated',
        credential_id: 'cred_gcp_1',
        expected_updated_at: '2026-11-29T00:00:00Z',
      }),
    );
    expect(mocks.deploySourceConfig).toHaveBeenCalledWith('sc_pubsub_1');
  });

  it('defaults AWS inline auth to Cross-account IAM Role with optional editable External ID omitted when blank (NAN-6188)', async () => {
    mocks.testPullSource.mockResolvedValue({
      ok: true,
      latency_ms: 42,
      provider: 'aws_s3',
      summary: 'Connected',
      samples: [],
      messages_inspected: 0,
    });

    renderSetup({ initialProvider: 'aws_s3' });

    // Default posture is Cross-account IAM Role, with blank editable External ID on self-hosted.
    const roleInput = screen.getByLabelText(/IAM Role ARN/i) as HTMLInputElement;
    const extInput = screen.getByTestId('aws-external-id-input') as HTMLInputElement;
    expect(extInput.readOnly).toBe(false);
    expect(extInput.value).toBe('');
    expect(screen.queryByTestId('aws-external-id-copy')).toBeNull();

    fireEvent.change(screen.getByLabelText(/SQS Queue URL/i), {
      target: { value: 'https://sqs.us-east-1.amazonaws.com/123456789012/trail-q' },
    });
    fireEvent.change(roleInput, {
      target: { value: 'arn:aws:iam::123456789012:role/nano-puller' },
    });

    // Blank External ID must be omitted from inline_credential payload.
    fireEvent.click(screen.getByTestId('test-pull-button'));
    await waitFor(() => expect(mocks.testPullSource).toHaveBeenCalledTimes(1));
    const firstPayload = mocks.testPullSource.mock.calls[0][0].inline_credential as Record<string, unknown>;
    expect(firstPayload).toEqual({ assume_role_arn: 'arn:aws:iam::123456789012:role/nano-puller' });
    expect('external_id' in firstPayload).toBe(false);

    // Generate mints a nano-* External ID, reveals Copy, and includes it in the payload.
    fireEvent.click(screen.getByTestId('aws-external-id-generate'));
    expect(extInput.value).toMatch(/^nano-/);
    expect(screen.getByTestId('aws-external-id-copy')).toBeTruthy();

    // Operator can also edit External ID freely.
    fireEvent.change(extInput, { target: { value: 'custom-org-ext-42' } });
    fireEvent.click(screen.getByTestId('test-pull-button'));
    await waitFor(() => expect(mocks.testPullSource).toHaveBeenCalledTimes(2));
    expect(mocks.testPullSource.mock.calls[1][0].inline_credential).toEqual({
      assume_role_arn: 'arn:aws:iam::123456789012:role/nano-puller',
      external_id: 'custom-org-ext-42',
    });

    // Switching from Role to Access keys must NOT leak stale assume_role_arn into payload (P2-8)
    fireEvent.click(screen.getByRole('button', { name: 'Access keys' }));
    fireEvent.change(screen.getByLabelText(/Access Key ID/i), { target: { value: 'AKIAKEYSONLY' } });
    fireEvent.change(screen.getByLabelText(/Secret Access Key/i), { target: { value: 'secret-only' } });
    fireEvent.click(screen.getByTestId('test-pull-button'));
    await waitFor(() => expect(mocks.testPullSource).toHaveBeenCalledTimes(3));
    const keysPayload = mocks.testPullSource.mock.calls[2][0].inline_credential as Record<string, unknown>;
    expect(keysPayload).toEqual({
      access_key_id: 'AKIAKEYSONLY',
      secret_access_key: 'secret-only',
    });
    expect('assume_role_arn' in keysPayload).toBe(false);
  });

  it('defaults CrowdStrike FDR inline auth to Access keys instead of IAM Role (P1-3)', () => {
    renderSetup({ initialProvider: 'crowdstrike_fdr' });
    expect(screen.getByLabelText(/Access Key ID/i)).toBeTruthy();
    expect(screen.queryByLabelText(/IAM Role ARN/i)).toBeNull();
  });
});
