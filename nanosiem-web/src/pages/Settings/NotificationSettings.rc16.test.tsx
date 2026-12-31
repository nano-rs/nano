// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// jsdom lacks ResizeObserver; Radix Checkbox measures itself inside a form.
if (!('ResizeObserver' in globalThis)) {
  (globalThis as Record<string, unknown>).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
}

const mocks = vi.hoisted(() => ({
  listWebhooks: vi.fn(),
  createWebhook: vi.fn(),
  updateWebhook: vi.fn(),
  deleteWebhook: vi.fn(),
  testWebhook: vi.fn(),
  listDeliveries: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    webhooks: {
      listWebhooks: (...a: unknown[]) => mocks.listWebhooks(...a),
      createWebhook: (...a: unknown[]) => mocks.createWebhook(...a),
      updateWebhook: (...a: unknown[]) => mocks.updateWebhook(...a),
      deleteWebhook: (...a: unknown[]) => mocks.deleteWebhook(...a),
      testWebhook: (...a: unknown[]) => mocks.testWebhook(...a),
      listDeliveries: (...a: unknown[]) => mocks.listDeliveries(...a),
      getNotificationConfig: vi.fn().mockResolvedValue(null),
      listEventTypes: vi.fn().mockResolvedValue([]),
    },
  },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));

import { NotificationSettings } from './NotificationSettings';

const genericWebhook = {
  id: 'wh_1',
  name: 'SOC Webhook',
  channel_type: 'generic' as const,
  url: 'https://hooks.example.com/ingest',
  url_host: 'hooks.example.com',
  has_url: true,
  has_secret: true,
  has_headers: true,
  headers: null,
  enabled: true,
  event_types: ['alert.created'],
  severity_filter: ['high', 'critical'],
  channel_config: null,
  created_at: '2026-01-01T00:00:00Z',
  updated_at: '2026-01-01T00:00:00Z',
};

beforeEach(() => {
  vi.clearAllMocks();
  mocks.listWebhooks.mockResolvedValue([genericWebhook]);
  mocks.updateWebhook.mockResolvedValue(genericWebhook);
  mocks.listDeliveries.mockResolvedValue([]);
});

afterEach(() => {
  cleanup();
});

describe('NotificationSettings (P1/P2)', () => {
  it('sends empty severity_filter [] when clearing severities and supports clearing stored headers/secret', async () => {
    render(<NotificationSettings />);
    fireEvent.click(await screen.findByText('SOC Webhook'));
    // Uncheck both selected severities ('high' and 'critical') to reset to All.
    fireEvent.click(await screen.findByRole('button', { name: 'high' }));
    fireEvent.click(screen.getByRole('button', { name: 'critical' }));

    // Check clear stored custom headers and clear stored signing secret.
    fireEvent.click(screen.getByLabelText(/Clear stored custom headers/i));
    fireEvent.click(screen.getByLabelText(/Clear stored signing secret/i));

    fireEvent.click(screen.getByRole('button', { name: /Save Changes/i }));

    await waitFor(() => expect(mocks.updateWebhook).toHaveBeenCalledTimes(1));
    expect(mocks.updateWebhook).toHaveBeenCalledWith(
      'wh_1',
      expect.objectContaining({
        severity_filter: [],
        headers: {},
        secret: '',
      }),
    );
  });

  it('shows error state with Retry when listDeliveries fails', async () => {
    mocks.listDeliveries.mockRejectedValueOnce(new Error('Delivery log query failed'));
    render(<NotificationSettings />);
    await screen.findByText('SOC Webhook');

    fireEvent.click(screen.getByTitle('Delivery log'));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('Delivery log query failed');
    expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
  });

  it('renders only one Add channel button when the channel list is empty (UI-024)', async () => {
    mocks.listWebhooks.mockResolvedValueOnce([]);
    render(<NotificationSettings />);
    await screen.findByText('No notification channels');
    expect(screen.getAllByRole('button', { name: /Add channel/i })).toHaveLength(1);
    expect(screen.getAllByTestId('add-channel')).toHaveLength(1);
  });

  it('explains that View in nano links require configuring Deep link base URL when unset (NAN-6366)', async () => {
    render(<NotificationSettings />);
    fireEvent.click(await screen.findByTestId('add-channel'));
    const hint = await screen.findByTestId('channel-missing-base-url-hint');
    expect(hint.textContent).toContain('View in nano');
    expect(hint.textContent).toContain('Deep link base URL');
  });
});
