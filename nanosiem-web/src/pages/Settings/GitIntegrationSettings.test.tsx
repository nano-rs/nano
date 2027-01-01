// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, waitFor, fireEvent } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { GitIntegrationSettings, safeGitHubUrl } from './GitIntegrationSettings';
import type { GitIntegration } from '@/lib/api/git-integrations';

class MockResizeObserver {
  observe() {}
  unobserve() {}
  disconnect() {}
}
globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;

const mockState = vi.hoisted(() => ({
  canManage: true,
  airGap: false,
  toast: vi.fn(),
  list: vi.fn(),
  get: vi.fn(),
  listRuns: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  remove: vi.fn(),
  testConnection: vi.fn(),
  syncNow: vi.fn(),
  getGithubAppManifest: vi.fn(),
  completeGithubAppCallback: vi.fn(),
}));

vi.mock('@/lib/api/git-integrations', () => ({
  gitIntegrationsApi: {
    list: (...args: unknown[]) => mockState.list(...args),
    get: (...args: unknown[]) => mockState.get(...args),
    listRuns: (...args: unknown[]) => mockState.listRuns(...args),
    create: (...args: unknown[]) => mockState.create(...args),
    update: (...args: unknown[]) => mockState.update(...args),
    remove: (...args: unknown[]) => mockState.remove(...args),
    testConnection: (...args: unknown[]) => mockState.testConnection(...args),
    syncNow: (...args: unknown[]) => mockState.syncNow(...args),
    getGithubAppManifest: (...args: unknown[]) => mockState.getGithubAppManifest(...args),
    completeGithubAppCallback: (...args: unknown[]) =>
      mockState.completeGithubAppCallback(...args),
  },
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (perm: string) => perm === 'settings:system' && mockState.canManage,
  }),
}));

vi.mock('@/hooks/use-air-gap', () => ({
  useAirGap: () => mockState.airGap,
  useDeploymentFlags: () => ({
    airGap: mockState.airGap,
    managed: false,
    aiGateway: false,
    storageEngine: 'nanostore',
  }),
}));

vi.mock('@/contexts/pivt-page', () => ({
  usePivtPage: () => {},
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mockState.toast }),
}));

function makeIntegration(over: Partial<GitIntegration> = {}): GitIntegration {
  return {
    id: 'int-1',
    name: 'SIEM GitOps',
    owner: 'acme-sec',
    repo: 'siem-content',
    base_branch: 'main',
    auth_mode: 'pat',
    sync_mode: 'strict',
    enabled: true,
    auto_activate_new_rules: false,
    manifest_path_overrides: {},
    has_credentials: true,
    has_webhook_secret: false,
    github_app_id: null,
    github_installation_id: null,
    last_synced_sha: null,
    last_synced_at: null,
    last_sync_status: null,
    last_sync_error: null,
    created_by: null,
    created_at: '2026-12-30T00:00:00Z',
    updated_at: '2026-12-30T00:00:00Z',
    ...over,
  };
}

describe('GitIntegrationSettings', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockState.canManage = true;
    mockState.airGap = false;
  });

  afterEach(() => {
    cleanup();
    window.history.replaceState({}, '', '/');
  });

  it('renders WizardShell Step 1 Auth Mode cards when disconnected and supports arrow-key navigation', async () => {
    mockState.list.mockResolvedValueOnce({ integrations: [] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    const stepAuth = await screen.findByTestId('git-wizard-step-auth');
    expect(stepAuth).toBeTruthy();

    const manifestCard = screen.getByTestId('git-wizard-auth-github_app_manifest');
    const patCard = screen.getByTestId('git-wizard-auth-pat');
    const managedCard = screen.getByTestId('git-wizard-auth-github_app_managed');

    expect(manifestCard.textContent).toContain('GitHub App (1-Click Setup)');
    expect(manifestCard.textContent).toContain('Recommended for self-hosted');
    expect(patCard.textContent).toContain('Fine-Grained PAT');
    expect(managedCard.textContent).toContain('GitHub App (Managed)');

    expect(manifestCard.getAttribute('aria-pressed')).toBe('false');
    expect(patCard.getAttribute('aria-pressed')).toBe('false');
    expect(managedCard.getAttribute('aria-pressed')).toBe('false');

    // Keyboard roving focus across auth mode cards
    manifestCard.focus();
    fireEvent.keyDown(manifestCard, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(patCard);
    fireEvent.keyDown(patCard, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(managedCard);
    fireEvent.keyDown(managedCard, { key: 'Home' });
    expect(document.activeElement).toBe(manifestCard);
  });

  it('walks Auth Mode -> Repository & Credentials -> Sync Policy -> Save & Test Connection -> Done', async () => {
    const saved = makeIntegration({
      id: 'int-1',
      name: 'SIEM GitOps',
      owner: 'acme-sec',
      repo: 'siem-content',
      base_branch: 'main',
      auth_mode: 'pat',
      sync_mode: 'auto',
      auto_activate_new_rules: true,
      has_webhook_secret: true,
    });

    mockState.list.mockResolvedValueOnce({ integrations: [] });
    mockState.create.mockResolvedValueOnce(saved);
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Verified read/write access to acme-sec/siem-content.',
    });
    mockState.list.mockResolvedValue({ integrations: [saved] });
    mockState.get.mockResolvedValue({ integration: saved, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });
    mockState.syncNow.mockResolvedValueOnce({
      run_id: 'run-1',
      commit_sha: 'abcdef1234567890',
      status: 'succeeded',
      files_scanned: 4,
      rejected_unsafe_paths: [],
      rules_created: 2,
      rules_updated: 1,
      rules_unchanged: 0,
      rules_rejected: 0,
      parsers_applied: 1,
      etch_recipes_applied: 0,
      playbooks_applied: 0,
      hunts_applied: 0,
      soar_packs_applied: 0,
      soar_packs_requiring_egress_review: 0,
      soar_flows_validated: 0,
      errors: [],
    });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    // Step 1: pick Fine-Grained PAT -> advances smoothly to Step 2
    fireEvent.click(await screen.findByTestId('git-wizard-auth-pat'));
    expect(screen.getByTestId('git-wizard-step-repo')).toBeTruthy();
    expect(screen.getByTestId('wizard-step-btn-auth').textContent).toContain('Fine-Grained PAT');

    // Step 2: shows PAT field and NOT Installation ID
    expect(screen.getByLabelText(/Fine-Grained PAT/)).toBeTruthy();
    expect(screen.queryByLabelText(/GitHub Installation ID/)).toBeNull();

    // Validation blocks advancing with empty owner/repo/PAT
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(screen.getByText('GitHub owner or organization is required.')).toBeTruthy();
    expect(screen.getByText('Repository name is required.')).toBeTruthy();
    expect(screen.getByText('Fine-Grained PAT is required to connect this repository.')).toBeTruthy();

    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.change(screen.getByLabelText(/Fine-Grained PAT/), {
      target: { value: 'github_pat_test_secret' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // Step 3: Sync policy
    expect(screen.getByTestId('git-wizard-step-policy')).toBeTruthy();
    expect(screen.getByTestId('wizard-step-btn-repo').textContent).toContain(
      'acme-sec/siem-content',
    );
    expect(screen.getByTestId('git-wizard-policy-strict').getAttribute('aria-pressed')).toBe('true');
    fireEvent.click(screen.getByTestId('git-wizard-policy-auto'));
    expect(screen.getByTestId('git-wizard-policy-auto').getAttribute('aria-pressed')).toBe('true');

    fireEvent.click(screen.getByRole('switch', { name: 'Auto-activate newly pulled rules' }));
    fireEvent.change(screen.getByLabelText(/Inbound webhook secret/), {
      target: { value: 'whsec_12345' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // Step 4: Review & Save & Test Connection
    expect(screen.getByTestId('git-wizard-step-verify')).toBeTruthy();
    expect(screen.getByTestId('wizard-step-btn-policy').textContent).toContain('Auto');
    expect(screen.getByTestId('git-wizard-review-summary').textContent).toContain(
      'acme-sec/siem-content @ main',
    );

    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));

    await waitFor(() => {
      expect(mockState.create).toHaveBeenCalledWith(
        expect.objectContaining({
          name: 'SIEM GitOps',
          owner: 'acme-sec',
          repo: 'siem-content',
          base_branch: 'main',
          auth_mode: 'pat',
          sync_mode: 'auto',
          enabled: true,
          auto_activate_new_rules: true,
          pat_token: 'github_pat_test_secret',
          webhook_secret: 'whsec_12345',
        }),
      );
      expect(mockState.testConnection).toHaveBeenCalledWith('int-1');
    });

    const resultCard = await screen.findByTestId('git-wizard-test-result');
    expect(resultCard.textContent).toContain('Connection verified');
    expect(resultCard.textContent).toContain('Verified read/write access to acme-sec/siem-content.');
    expect(resultCard.textContent).toContain('Read access');
    expect(resultCard.textContent).toContain('Write access');

    // Optional Sync now works on Step 4
    fireEvent.click(screen.getByTestId('git-wizard-sync-btn'));
    await waitFor(() => {
      expect(mockState.syncNow).toHaveBeenCalledWith('int-1');
    });

    // Done opens the connected management overview
    fireEvent.click(screen.getByTestId('git-wizard-done-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme-sec/siem-content');
      expect(screen.getByTestId('git-connection-summary')).toBeTruthy();
    });
  });

  it('keeps user on Step 4 when testConnection fails and retries via update without duplicating create', async () => {
    const initialSaved = makeIntegration({
      id: 'int-recover',
      owner: 'acme-sec',
      repo: 'wrong-repo',
      auth_mode: 'pat',
    });
    const fixedSaved = makeIntegration({
      id: 'int-recover',
      owner: 'acme-sec',
      repo: 'right-repo',
      auth_mode: 'pat',
    });

    mockState.list.mockResolvedValueOnce({ integrations: [] });
    mockState.create.mockResolvedValueOnce(initialSaved);
    mockState.testConnection.mockResolvedValueOnce({
      success: false,
      can_read: false,
      can_write: false,
      default_branch: null,
      private: false,
      error_code: 'not_found',
      message: 'Repository acme-sec/wrong-repo not found or token lacks access.',
    });
    mockState.list.mockResolvedValueOnce({ integrations: [initialSaved] });
    mockState.get.mockResolvedValue({ integration: initialSaved, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });

    mockState.update.mockResolvedValueOnce(fixedSaved);
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Repository acme-sec/right-repo reachable.',
    });
    mockState.list.mockResolvedValue({ integrations: [fixedSaved] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByTestId('git-wizard-auth-pat'));
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'wrong-repo' } });
    fireEvent.change(screen.getByLabelText(/Fine-Grained PAT/), {
      target: { value: 'pat_first_try' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // First Save & Test: create succeeds, testConnection fails -> stays on Step 4 with error card
    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));
    const failCard = await screen.findByTestId('git-wizard-test-result');
    expect(failCard.textContent).toContain('Connection check failed');
    expect(failCard.textContent).toContain(
      'Repository acme-sec/wrong-repo not found or token lacks access.',
    );
    expect(failCard.textContent).toContain('not_found');
    expect(screen.getByTestId('git-wizard-step-verify')).toBeTruthy();

    // Go back to Step 2 via review summary Edit button, fix repo name (keep stored PAT)
    fireEvent.click(screen.getByRole('button', { name: 'Edit repository and credentials' }));
    expect(screen.getByTestId('git-wizard-step-repo')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'right-repo' } });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // Retry Save & Test -> MUST call update(), NEVER duplicate create()!
    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));
    await waitFor(() => {
      expect(mockState.create).toHaveBeenCalledTimes(1);
      expect(mockState.update).toHaveBeenCalledTimes(1);
      expect(mockState.update).toHaveBeenCalledWith(
        'int-recover',
        expect.objectContaining({
          owner: 'acme-sec',
          repo: 'right-repo',
          auth_mode: 'pat',
        }),
      );
      expect(mockState.testConnection).toHaveBeenCalledTimes(2);
    });

    const okCard = await screen.findByTestId('git-wizard-test-result');
    expect(okCard.textContent).toContain('Connection verified');

    // Standalone Test connection button is available once saved & clean
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Standalone test passed.',
    });
    fireEvent.click(screen.getByTestId('git-wizard-test-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('git-wizard-test-result').textContent).toContain(
        'Standalone test passed.',
      );
    });
  });

  it('validates positive integer GitHub Installation ID for Managed App mode', async () => {
    const saved = makeIntegration({
      id: 'int-managed',
      auth_mode: 'github_app_managed',
      github_installation_id: 54321098,
    });
    mockState.list.mockResolvedValueOnce({ integrations: [] });
    mockState.create.mockResolvedValueOnce(saved);
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Managed installation OK.',
    });
    mockState.list.mockResolvedValue({ integrations: [saved] });
    mockState.get.mockResolvedValue({ integration: saved, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_managed'));
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.change(screen.getByLabelText('GitHub Installation ID'), {
      target: { value: '123abc' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    expect(screen.getByText('GitHub Installation ID must be a positive integer.')).toBeTruthy();

    fireEvent.change(screen.getByLabelText('GitHub Installation ID'), {
      target: { value: '54321098' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(screen.getByTestId('git-wizard-step-policy')).toBeTruthy();

    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));
    await waitFor(() => {
      expect(mockState.create).toHaveBeenCalledWith(
        expect.objectContaining({
          auth_mode: 'github_app_managed',
          github_installation_id: 54321098,
        }),
      );
    });
  });

  it('captures manifest code + CSRF state, strips URL immediately, resumes at Step 2, and completes callback (P0-4)', async () => {
    const appInt = makeIntegration({
      id: 'int-app',
      auth_mode: 'github_app_manifest',
      has_webhook_secret: true,
      github_app_id: 777,
    });

    mockState.list.mockResolvedValueOnce({ integrations: [] });
    mockState.completeGithubAppCallback.mockResolvedValueOnce({
      integration: appInt,
      app_slug: 'acme-nano-siem',
      app_html_url: 'https://github.com/apps/acme-nano-siem',
      install_url: 'https://github.com/apps/acme-nano-siem/installations/new',
    });
    mockState.list.mockResolvedValue({ integrations: [appInt] });
    mockState.get.mockResolvedValue({ integration: appInt, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });

    function LocationProbe() {
      const loc = useLocation();
      return <div data-testid="location-search">{loc.search}</div>;
    }

    render(
      <MemoryRouter initialEntries={['/settings/git?code=gh_code_123&state=csrf_state_hex']}>
        <LocationProbe />
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      // Immediately stripped from URL query string
      expect(screen.getByTestId('location-search').textContent).toBe('');
      // Resumed cleanly at Step 2 with highlighted callback card
      expect(screen.getByTestId('git-wizard-step-repo')).toBeTruthy();
      expect(screen.getByTestId('git-manifest-callback-card')).toBeTruthy();
      expect(screen.getByRole('button', { name: 'Complete GitHub App setup' })).toBeTruthy();
    });

    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.click(screen.getByRole('button', { name: 'Complete GitHub App setup' }));

    await waitFor(() => {
      expect(mockState.completeGithubAppCallback).toHaveBeenCalledWith(
        expect.objectContaining({
          code: 'gh_code_123',
          state: 'csrf_state_hex',
          owner: 'acme-sec',
          repo: 'siem-content',
        }),
      );
      // Advances to Step 4 with safe install URL banner
      expect(screen.getByTestId('git-wizard-step-verify')).toBeTruthy();
      expect(screen.getByTestId('git-app-install-notice').textContent).toContain(
        'https://github.com/apps/acme-nano-siem/installations/new',
      );
    });
  });

  it('preserves /t/<slug> enclave base path in GitHub App manifest public_base_url while keeping root installs bare', async () => {
    const submitSpy = vi
      .spyOn(HTMLFormElement.prototype, 'submit')
      .mockImplementation(() => {});

    try {
      // Root deployment: no trailing slash, no enclave prefix
      window.history.replaceState({}, '', '/settings/git');
      mockState.list.mockResolvedValueOnce({ integrations: [] });
      mockState.getGithubAppManifest.mockResolvedValueOnce({
        manifest: { name: 'SIEM GitOps' },
        register_url: 'https://github.com/settings/apps/new',
        state: 'csrf_root',
      });

      const { unmount } = render(
        <MemoryRouter>
          <GitIntegrationSettings />
        </MemoryRouter>,
      );

      fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_manifest'));
      fireEvent.click(screen.getByTestId('git-launch-manifest-btn'));

      await waitFor(() => {
        expect(mockState.getGithubAppManifest).toHaveBeenCalledWith(
          expect.objectContaining({
            public_base_url: window.location.origin.replace(/\/+$/, ''),
          }),
        );
      });
      unmount();

      // Hosted enclave deployment: preserves `/t/<slug>` prefix without trailing slash
      window.history.replaceState({}, '', '/t/acme-enclave/settings/git');
      mockState.list.mockResolvedValueOnce({ integrations: [] });
      mockState.getGithubAppManifest.mockResolvedValueOnce({
        manifest: { name: 'SIEM GitOps' },
        register_url: 'https://github.com/settings/apps/new',
        state: 'csrf_enclave',
      });

      render(
        <MemoryRouter>
          <GitIntegrationSettings />
        </MemoryRouter>,
      );

      fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_manifest'));
      fireEvent.click(screen.getByTestId('git-launch-manifest-btn'));

      await waitFor(() => {
        expect(mockState.getGithubAppManifest).toHaveBeenCalledWith(
          expect.objectContaining({
            public_base_url: `${window.location.origin.replace(/\/+$/, '')}/t/acme-enclave`,
          }),
        );
      });
    } finally {
      submitSpy.mockRestore();
    }
  });

  it('handles missing-state manifest callback cleanly without dead-end UI and blocks callback exchange', async () => {
    mockState.list.mockResolvedValueOnce({ integrations: [] });

    render(
      <MemoryRouter initialEntries={['/settings/git?code=gh_code_without_state']}>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    const callbackNotice = await screen.findByTestId('git-manifest-callback-card');
    expect(callbackNotice.textContent).toContain('Incomplete GitHub App callback');
    expect(
      (screen.getByRole('button', { name: 'Complete GitHub App setup' }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);

    // Restart button IS visible and enabled so user is never dead-ended
    const restartBtn = screen.getByTestId('git-launch-manifest-btn') as HTMLButtonElement;
    expect(restartBtn.disabled).toBe(false);

    // Clicking Continue is blocked with an inline validation alert
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(
      screen.getByText(/Register your GitHub App on GitHub first/),
    ).toBeTruthy();
    expect(mockState.completeGithubAppCallback).not.toHaveBeenCalled();
  });

  it('hides manual webhook secret and skips premature testConnection during fresh manifest Step 2 -> 3 -> 4 registration', async () => {
    const appInt = makeIntegration({
      id: 'int-manifest-step4',
      owner: 'acme-sec',
      repo: 'siem-content',
      auth_mode: 'github_app_manifest',
      sync_mode: 'auto',
      has_webhook_secret: true,
      github_app_id: 888,
      github_installation_id: null,
    });
    mockState.list.mockResolvedValueOnce({ integrations: [] });
    mockState.completeGithubAppCallback.mockResolvedValueOnce({
      integration: appInt,
      app_slug: 'acme-nano-siem',
      app_html_url: 'https://github.com/apps/acme-nano-siem',
      install_url: 'https://github.com/apps/acme-nano-siem/installations/new',
    });
    mockState.list.mockResolvedValue({ integrations: [appInt] });
    mockState.get.mockResolvedValue({ integration: appInt, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });

    render(
      <MemoryRouter initialEntries={['/settings/git?code=gh_code_step4&state=csrf_step4']}>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await screen.findByTestId('git-manifest-callback-card');
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // Step 3: manual webhook secret input is omitted; auto-generated note is shown
    expect(screen.getByTestId('git-wizard-step-policy')).toBeTruthy();
    expect(screen.queryByLabelText(/Inbound webhook secret/)).toBeNull();
    expect(screen.getByTestId('git-manifest-auto-webhook-note')).toBeTruthy();

    fireEvent.click(screen.getByTestId('git-wizard-policy-auto'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));

    // Step 4: summary reflects auto-generated webhook secret and CTA reads "Register GitHub App"
    expect(screen.getByTestId('git-wizard-review-summary').textContent).toContain(
      'Generated on App registration',
    );
    const registerBtn = screen.getByTestId('git-wizard-save-and-test-btn');
    expect(registerBtn.textContent).toContain('Register GitHub App');
    fireEvent.click(registerBtn);

    await waitFor(() => {
      expect(mockState.completeGithubAppCallback).toHaveBeenCalledWith(
        expect.objectContaining({
          code: 'gh_code_step4',
          state: 'csrf_step4',
          sync_mode: 'auto',
        }),
      );
      expect(screen.getByTestId('git-app-install-notice').textContent).toContain(
        'https://github.com/apps/acme-nano-siem/installations/new',
      );
      expect(screen.getByTestId('git-wizard-done-btn')).toBeTruthy();
    });
    // Must NOT fire premature testConnection before user installs the App
    expect(mockState.testConnection).not.toHaveBeenCalled();
  });

  it('refuses to submit GitHub App manifest to untrusted host via safeGitHubUrl without submitting form', async () => {
    const submitSpy = vi
      .spyOn(HTMLFormElement.prototype, 'submit')
      .mockImplementation(() => {});

    try {
      mockState.list.mockResolvedValueOnce({ integrations: [] });
      mockState.getGithubAppManifest.mockResolvedValueOnce({
        manifest: { name: 'nano' },
        register_url: 'https://evil.example/settings/apps/new',
        state: 'csrf_state_1',
      });

      render(
        <MemoryRouter>
          <GitIntegrationSettings />
        </MemoryRouter>,
      );

      fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_manifest'));
      fireEvent.click(screen.getByTestId('git-launch-manifest-btn'));

      await waitFor(() => {
        expect(mockState.toast).toHaveBeenCalledWith(
          expect.objectContaining({
            title: 'Invalid GitHub registration URL',
            variant: 'destructive',
          }),
        );
      });
      expect(submitSpy).not.toHaveBeenCalled();
    } finally {
      submitSpy.mockRestore();
    }
  });

  it('blocks unregistered manifest on Step 2, supports editing PAT with blank secret, enforces fresh PAT on mode switch, and omits 1-click launch when active', async () => {
    // Part A: disconnected unregistered github_app_manifest blocks Continue on Step 2
    mockState.list.mockResolvedValueOnce({ integrations: [] });
    const first = render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );
    fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_manifest'));
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme-sec' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'siem-content' } });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(screen.getByText(/Register your GitHub App on GitHub first/)).toBeTruthy();
    expect(screen.getByTestId('git-wizard-step-repo')).toBeTruthy();
    first.unmount();

    // Part B: editing existing PAT integration with blank PAT + changed sync_mode + webhook secret cleared after save
    const existingPat = makeIntegration({
      id: 'int-edit-pat',
      owner: 'acme-sec',
      repo: 'siem-content',
      auth_mode: 'pat',
      sync_mode: 'strict',
      has_credentials: true,
    });
    const updatedPat = {
      ...existingPat,
      sync_mode: 'auto' as const,
      has_webhook_secret: true,
    };
    mockState.list.mockResolvedValueOnce({ integrations: [existingPat] });
    mockState.get.mockResolvedValue({ integration: existingPat, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });
    mockState.update.mockResolvedValueOnce(updatedPat);
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Verified.',
    });
    mockState.list.mockResolvedValue({ integrations: [updatedPat] });

    const second = render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );
    await screen.findByTestId('git-repo-slug');
    fireEvent.click(screen.getByTestId('git-edit-setup-btn'));

    // Picking 1-Click GitHub App while an existing integration is active omits launch button & shows disconnect note
    fireEvent.click(screen.getByTestId('git-wizard-auth-github_app_manifest'));
    expect(screen.queryByTestId('git-launch-manifest-btn')).toBeNull();
    expect(screen.getByTestId('git-manifest-disconnect-first-note')).toBeTruthy();

    // Return to Step 1 -> keep PAT, leave PAT blank, change sync_mode to auto + enter webhook secret
    fireEvent.click(screen.getByTestId('git-wizard-back-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-auth-pat'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-policy-auto'));
    fireEvent.change(screen.getByLabelText(/Inbound webhook secret/), {
      target: { value: 'whsec_rotated' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));

    await waitFor(() => {
      expect(mockState.update).toHaveBeenCalledWith(
        'int-edit-pat',
        expect.objectContaining({
          auth_mode: 'pat',
          sync_mode: 'auto',
          webhook_secret: 'whsec_rotated',
        }),
      );
      const payload = mockState.update.mock.calls[0]?.[1] as Record<string, unknown>;
      expect(payload.pat_token).toBeUndefined();
      // isDirty resets cleanly -> Done button shown
      expect(screen.getByTestId('git-wizard-done-btn')).toBeTruthy();
    });

    // Navigating back confirms secret inputs were cleared after save
    fireEvent.click(screen.getByTestId('git-wizard-back-btn'));
    expect(
      (screen.getByLabelText(/Inbound webhook secret/) as HTMLInputElement).value,
    ).toBe('');
    fireEvent.click(screen.getByTestId('git-wizard-back-btn'));
    expect((screen.getByLabelText(/Fine-Grained PAT/) as HTMLInputElement).value).toBe('');
    second.unmount();

    // Part C: switching existing github_app_manifest -> pat requires a fresh PAT & omits 1-click button on manifest
    const existingManifest = makeIntegration({
      id: 'int-manifest-existing',
      owner: 'acme-sec',
      repo: 'siem-content',
      auth_mode: 'github_app_manifest',
      github_app_id: 4242,
      github_installation_id: 9999,
      has_credentials: true,
    });
    mockState.list.mockResolvedValue({ integrations: [existingManifest] });
    mockState.get.mockResolvedValue({ integration: existingManifest, rolling_prs: [] });
    mockState.listRuns.mockResolvedValue({ runs: [] });
    mockState.update.mockResolvedValueOnce(existingManifest);
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Verified.',
    });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );
    await screen.findByTestId('git-repo-slug');
    fireEvent.click(screen.getByTestId('git-edit-setup-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-auth-github_app_manifest'));
    expect(screen.queryByRole('button', { name: 'Register GitHub App on GitHub' })).toBeNull();
    expect(screen.getByText(/Disconnect this integration from the overview first/)).toBeTruthy();

    // Clearing optional Installation ID & saving re-syncs from server response so isDirty does not stick true
    fireEvent.change(screen.getByLabelText(/GitHub Installation ID/), { target: { value: '' } });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-save-and-test-btn'));
    await waitFor(() => {
      expect(screen.getByTestId('git-wizard-done-btn')).toBeTruthy();
    });

    // Switch to PAT -> requires fresh PAT on Step 2
    fireEvent.click(screen.getByTestId('wizard-step-btn-auth'));
    fireEvent.click(screen.getByTestId('git-wizard-auth-pat'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(
      screen.getByText('Fine-Grained PAT is required to connect this repository.'),
    ).toBeTruthy();
  });

  it('renders connected management overview with rolling PRs, sync history, Test, Sync, Edit setup, and Disconnect', async () => {
    const integration = makeIntegration({
      id: 'int-2',
      name: 'prod-gitops',
      owner: 'acme',
      repo: 'siem',
      base_branch: 'main',
      auth_mode: 'github_app_manifest',
      sync_mode: 'auto',
      has_webhook_secret: true,
      github_app_id: 4242,
      github_installation_id: 9999,
      last_synced_sha: 'abcdef1234567890',
      last_synced_at: '2026-12-30T10:00:00Z',
      last_sync_status: 'succeeded',
    });
    mockState.list.mockResolvedValue({ integrations: [integration] });
    mockState.get.mockResolvedValue({
      integration,
      rolling_prs: [
        {
          id: 'pr-1',
          integration_id: 'int-2',
          domain: 'rules',
          branch_name: 'nano/sync/rules',
          pr_number: 42,
          pr_url: 'https://github.com/acme/siem/pull/42',
          head_sha: '112233445566',
          state: 'open',
          change_count: 3,
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T10:00:00Z',
        },
      ],
    });
    mockState.listRuns.mockResolvedValue({
      runs: [
        {
          id: 'run-1',
          integration_id: 'int-2',
          direction: 'pull',
          trigger: 'webhook',
          commit_sha: 'abcdef1234567890',
          pr_number: null,
          pr_url: null,
          domain: null,
          files_changed: 5,
          status: 'succeeded',
          summary_json: {},
          error: null,
          started_at: '2026-12-30T10:00:00Z',
          completed_at: '2026-12-30T10:00:04Z',
        },
      ],
    });
    mockState.testConnection.mockResolvedValueOnce({
      success: true,
      can_read: true,
      can_write: true,
      default_branch: 'main',
      private: true,
      error_code: null,
      message: 'Connected to acme/siem.',
    });
    mockState.syncNow.mockResolvedValueOnce({
      run_id: 'run-2',
      commit_sha: '1234567890abcdef',
      status: 'succeeded',
      files_scanned: 3,
      rejected_unsafe_paths: [],
      rules_created: 1,
      rules_updated: 0,
      rules_unchanged: 2,
      rules_rejected: 0,
      parsers_applied: 0,
      etch_recipes_applied: 0,
      playbooks_applied: 0,
      hunts_applied: 0,
      soar_packs_applied: 0,
      soar_packs_requiring_egress_review: 0,
      soar_flows_validated: 0,
      errors: [],
    });
    mockState.remove.mockResolvedValueOnce(undefined);

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme/siem');
      expect(screen.getByTestId('git-connection-summary')).toBeTruthy();
      expect(screen.getByText('nano/sync/rules')).toBeTruthy();
      expect(screen.getByText('#42')).toBeTruthy();
      expect(screen.getByText('webhook')).toBeTruthy();
    });

    // Quick action: Test connection
    fireEvent.click(screen.getByRole('button', { name: 'Test connection' }));
    expect((await screen.findByTestId('git-overview-test-result')).textContent).toContain(
      'Connected to acme/siem.',
    );

    // Quick action: Sync now
    fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));
    await waitFor(() => {
      expect(mockState.syncNow).toHaveBeenCalledWith('int-2');
    });

    // Quick action: Edit setup re-opens wizard pre-populated, Back to overview returns
    fireEvent.click(screen.getByTestId('git-edit-setup-btn'));
    expect(screen.getByTestId('git-integration-wizard')).toBeTruthy();
    expect(
      screen.getByTestId('git-wizard-auth-github_app_manifest').getAttribute('aria-pressed'),
    ).toBe('true');
    fireEvent.click(screen.getByTestId('git-wizard-overview-btn'));
    expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme/siem');

    // Quick action: Disconnect opens ConfirmDialog and returns to Step 1 wizard after confirm
    mockState.list.mockResolvedValueOnce({ integrations: [] });
    fireEvent.click(screen.getByRole('button', { name: 'Disconnect Git integration' }));
    expect(screen.getByText('Disconnect customer Git repository?')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));

    await waitFor(() => {
      expect(mockState.remove).toHaveBeenCalledWith('int-2');
      expect(screen.getByTestId('git-wizard-step-auth')).toBeTruthy();
    });
  });

  it('rejects non-GitHub, javascript, data, userinfo, and non-default-port URLs via safeGitHubUrl and avoids rendering unsafe PR links (P1-6)', async () => {
    expect(safeGitHubUrl('https://github.com/acme/siem/pull/42')).toBe(
      'https://github.com/acme/siem/pull/42',
    );
    expect(safeGitHubUrl('https://github.com:443/acme/siem/pull/42')).toBe(
      'https://github.com/acme/siem/pull/42',
    );
    expect(safeGitHubUrl('javascript:alert(1)')).toBeNull();
    expect(safeGitHubUrl('data:text/html,<script>alert(1)</script>')).toBeNull();
    expect(safeGitHubUrl('http://github.com/acme/siem/pull/42')).toBeNull();
    expect(safeGitHubUrl('https://evil.example/acme/siem')).toBeNull();
    expect(safeGitHubUrl('https://github.com.evil.example/settings/apps/new')).toBeNull();
    expect(safeGitHubUrl('https://user:pass@github.com/acme/siem')).toBeNull();
    expect(safeGitHubUrl('https://evil.com@github.com/acme/siem')).toBeNull();
    expect(safeGitHubUrl('https://github.com:8443/acme/siem')).toBeNull();

    const disabledInt = makeIntegration({
      id: 'int-disabled',
      name: 'old-disabled',
      owner: 'old-org',
      repo: 'old-repo',
      enabled: false,
      has_credentials: false,
    });
    const enabledInt = makeIntegration({
      id: 'int-enabled',
      name: 'active-prod',
      owner: 'acme',
      repo: 'siem-prod',
      enabled: true,
    });

    mockState.list.mockResolvedValueOnce({ integrations: [disabledInt, enabledInt] });
    mockState.get.mockResolvedValueOnce({
      integration: enabledInt,
      rolling_prs: [
        {
          id: 'pr-xss',
          integration_id: 'int-enabled',
          domain: 'rules',
          branch_name: 'nano/sync/rules',
          pr_number: 99,
          pr_url: 'javascript:alert(1)',
          head_sha: '112233445566',
          state: 'open',
          change_count: 1,
          created_at: '2026-12-30T09:00:00Z',
          updated_at: '2026-12-30T10:00:00Z',
        },
      ],
    });
    mockState.listRuns.mockResolvedValueOnce({ runs: [] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      // P2-7: prefers the enabled integration over disabled integrations[0]
      expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme/siem-prod');
      expect(screen.getByText('#99')).toBeTruthy();
    });
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();
  });

  it('renders clean read-only state (not editable wizard) for non-admins when disconnected or connected', async () => {
    mockState.canManage = false;
    mockState.list.mockResolvedValueOnce({ integrations: [] });

    const { unmount } = render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('git-readonly-empty')).toBeTruthy();
      expect(screen.getByTestId('git-readonly-notice')).toBeTruthy();
    });
    expect(screen.queryByTestId('git-integration-wizard')).toBeNull();
    unmount();

    // Non-admin with an active integration sees read-only overview with disabled controls & no Edit setup
    const integration = makeIntegration({ owner: 'acme', repo: 'readonly-repo' });
    mockState.list.mockResolvedValueOnce({ integrations: [integration] });
    mockState.get.mockResolvedValueOnce({ integration, rolling_prs: [] });
    mockState.listRuns.mockResolvedValueOnce({ runs: [] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme/readonly-repo');
    });
    expect(screen.queryByTestId('git-edit-setup-btn')).toBeNull();
    expect(
      (screen.getByRole('button', { name: 'Test connection' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole('button', { name: 'Sync now' }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole('button', { name: 'Disconnect Git integration' }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it('disables write and outbound controls on air-gapped deployments (disconnected wizard and connected overview)', async () => {
    mockState.airGap = true;

    // Disconnected air-gap wizard disables Register GitHub App on GitHub AND Save & Test Connection
    mockState.list.mockResolvedValueOnce({ integrations: [] });
    const disconnected = render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByTestId('git-wizard-auth-github_app_manifest'));
    expect(
      (screen.getByTestId('git-launch-manifest-btn') as HTMLButtonElement).disabled,
    ).toBe(true);

    fireEvent.click(screen.getByTestId('git-wizard-back-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-auth-pat'));
    fireEvent.change(screen.getByLabelText('GitHub owner'), { target: { value: 'acme' } });
    fireEvent.change(screen.getByLabelText('Repository'), { target: { value: 'airgap-repo' } });
    fireEvent.change(screen.getByLabelText(/Fine-Grained PAT/), {
      target: { value: 'pat_airgap' },
    });
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(
      (screen.getByTestId('git-wizard-save-and-test-btn') as HTMLButtonElement).disabled,
    ).toBe(true);
    disconnected.unmount();

    // Connected air-gap overview disables Test connection, Sync now, and wizard test/sync actions
    const integration = makeIntegration({ owner: 'acme', repo: 'airgap-repo' });
    mockState.list.mockResolvedValueOnce({ integrations: [integration] });
    mockState.get.mockResolvedValueOnce({ integration, rolling_prs: [] });
    mockState.listRuns.mockResolvedValueOnce({ runs: [] });

    render(
      <MemoryRouter>
        <GitIntegrationSettings />
      </MemoryRouter>,
    );

    await waitFor(() => {
      expect(screen.getByTestId('git-repo-slug').textContent).toBe('acme/airgap-repo');
    });
    expect(screen.getByText(/Air-gapped mode is active/)).toBeTruthy();
    expect(
      (screen.getByRole('button', { name: 'Test connection' }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole('button', { name: 'Sync now' }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    fireEvent.click(screen.getByTestId('git-edit-setup-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-auth-pat'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    fireEvent.click(screen.getByTestId('git-wizard-next-btn'));
    expect(
      (screen.getByTestId('git-wizard-test-btn') as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(
      (screen.getByTestId('git-wizard-sync-btn') as HTMLButtonElement).disabled,
    ).toBe(true);
  });
});
