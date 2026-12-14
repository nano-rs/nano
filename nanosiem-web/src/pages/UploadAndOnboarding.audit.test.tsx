// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';

const mocks = vi.hoisted(() => ({
  uploadHistory: { data: null as unknown, loading: false, error: null as Error | null, refetch: vi.fn() },
  onboardingProgress: {
    data: {
      user_id: 'u1',
      current_step: 'ai_setup',
      completed_steps: [] as string[],
      skipped_steps: [] as string[],
      step_data: {},
      dismissed: false,
      completed_at: null,
      created_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-01T00:00:00Z',
    },
    loading: false,
    refetch: vi.fn(),
  },
  onboardingStatus: {
    data: {
      has_ai_provider: false,
      has_org_context: false,
      has_users: true,
      has_sso: false,
      has_log_sources: true,
      has_parsers: false,
      has_search_history: false,
    } as Record<string, boolean> | null,
    error: null as Error | null,
    refetch: vi.fn(),
  },
  systemConfig: { data: { deployment_mode: 'self_hosted' } as { deployment_mode?: string } | null },
  completeStep: vi.fn(),
  skipStep: vi.fn(),
  dismissOnboarding: vi.fn(),
  toast: vi.fn(),
  navigate: vi.fn(),
}));

vi.mock('react-router-dom', async (orig) => {
  const actual = await orig<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => mocks.navigate };
});
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: () => true }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/use-tier', () => ({ useTierContext: () => ({ hasSso: true }) }));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { melod: true, sso: true } }),
}));
vi.mock('@/hooks/use-refetch-on-focus', () => ({ useRefetchOnFocus: () => {} }));
vi.mock('@/hooks/use-api', () => ({
  useUploadHistory: () => mocks.uploadHistory,
  useOnboardingProgress: () => mocks.onboardingProgress,
  useOnboardingStatus: () => mocks.onboardingStatus,
  useSystemConfig: () => mocks.systemConfig,
  useCompleteOnboardingStep: () => ({ mutate: mocks.completeStep }),
  useSkipOnboardingStep: () => ({ mutate: mocks.skipStep }),
  useDismissOnboarding: () => ({ mutate: mocks.dismissOnboarding }),
}));

import { UploadHistory } from '@/components/upload/UploadHistory';
import { OnboardingWizard } from './OnboardingWizard';

beforeEach(() => {
  mocks.uploadHistory = { data: null, loading: false, error: null, refetch: vi.fn() };
  mocks.onboardingStatus = {
    data: {
      has_ai_provider: false,
      has_org_context: false,
      has_users: true,
      has_sso: false,
      has_log_sources: true,
      has_parsers: false,
      has_search_history: false,
    },
    error: null,
    refetch: vi.fn(),
  };
  mocks.systemConfig = { data: { deployment_mode: 'self_hosted' } };
  mocks.completeStep.mockReset().mockResolvedValue({});
  mocks.skipStep.mockReset().mockResolvedValue({});
  mocks.dismissOnboarding.mockReset().mockResolvedValue({});
  mocks.toast.mockReset();
  mocks.navigate.mockReset();
});

afterEach(() => {
  cleanup();
});

describe('UploadHistory & OnboardingWizard audit fixes', () => {
  it('UploadHistory surfaces error state with Retry and formats dates in UTC without dead Logs filter', () => {
    mocks.uploadHistory = {
      data: null,
      loading: false,
      error: new Error('history db down'),
      refetch: vi.fn(),
    };
    const { rerender } = render(<UploadHistory />);
    const err = screen.getByTestId('upload-history-error');
    expect(err.textContent).toContain('history db down');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(mocks.uploadHistory.refetch).toHaveBeenCalledTimes(1);

    mocks.uploadHistory = {
      data: [
        {
          id: 'upl_1',
          filename: 'assets.csv',
          file_format: 'csv',
          file_size: 2048,
          destination_type: 'lookup',
          destination_name: 'corp_assets',
          status: 'completed',
          records_total: 10,
          records_success: 10,
          records_failed: 0,
          created_at: '2026-12-01T14:30:00Z',
          completed_at: '2026-12-01T14:30:02Z',
        },
      ],
      loading: false,
      error: null,
      refetch: vi.fn(),
    };
    rerender(<UploadHistory />);
    expect(screen.getByText('Date (UTC)')).toBeTruthy();
    expect(screen.queryByText('All Types')).toBeNull();
    expect(screen.getByText(/2026/)).toBeTruthy();
  });

  it('OnboardingWizard completes steps sequentially (no concurrent RMW race) and toasts errors', async () => {
    let inFlight = 0;
    let maxInFlight = 0;
    mocks.completeStep.mockImplementation(async () => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      await new Promise((r) => setTimeout(r, 10));
      inFlight -= 1;
    });

    render(
      <MemoryRouter>
        <OnboardingWizard />
      </MemoryRouter>,
    );

    fireEvent.click(screen.getByRole('button', { name: /Finish early/i }));
    await waitFor(() => expect(mocks.dismissOnboarding).toHaveBeenCalledTimes(1));
    expect(mocks.completeStep).toHaveBeenCalledTimes(2);
    expect(maxInFlight).toBe(1);
    expect(mocks.navigate).toHaveBeenCalledWith('/');
  });

  it('OnboardingWizard shows statusError banner, toasts dismiss failures, and fixes managed AI todo label + Skip focus-visible', async () => {
    mocks.systemConfig = { data: { deployment_mode: 'managed' } };
    mocks.onboardingStatus = {
      data: null,
      error: new Error('status probe 503'),
      refetch: vi.fn(),
    };
    mocks.dismissOnboarding.mockRejectedValueOnce(new Error('database readonly'));

    render(
      <MemoryRouter>
        <OnboardingWizard />
      </MemoryRouter>,
    );

    const statusErr = screen.getByTestId('onboarding-status-error');
    expect(statusErr.textContent).toContain('status probe 503');
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(mocks.onboardingStatus.refetch).toHaveBeenCalledTimes(1);

    // Managed mode must not falsely claim "Automatically configured" when not done
    expect(screen.queryByText('Automatically configured')).toBeNull();

    // Skip buttons are keyboard-accessible via focus-visible:opacity-100
    const skipButtons = screen.getAllByRole('button', { name: /^Skip$/ });
    expect(skipButtons.length).toBeGreaterThan(0);
    expect(skipButtons[0].className).toContain('focus-visible:opacity-100');

    // Mutation errors surface as destructive toasts instead of silently logging
    fireEvent.click(screen.getByRole('button', { name: /Dismiss/i }));
    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          description: 'database readonly',
          variant: 'destructive',
        }),
      ),
    );
  });
});
