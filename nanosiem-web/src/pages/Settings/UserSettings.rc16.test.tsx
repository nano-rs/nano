// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const mocks = vi.hoisted(() => ({
  perms: new Set<string>(),
  preferences: {
    default_time_range: '24h',
    default_landing_page: '/dashboard',
    search_mode: 'sql' as 'npl' | 'sql',
  },
  updatePreferences: vi.fn(),
  getMfaStatus: vi.fn(),
  setupMfa: vi.fn(),
  verifyMfaSetup: vi.fn(),
  disableMfa: vi.fn(),
  regenerateBackupCodes: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  api: {
    auth: {
      getMfaStatus: (...a: unknown[]) => mocks.getMfaStatus(...a),
      setupMfa: (...a: unknown[]) => mocks.setupMfa(...a),
      verifyMfaSetup: (...a: unknown[]) => mocks.verifyMfaSetup(...a),
      disableMfa: (...a: unknown[]) => mocks.disableMfa(...a),
      regenerateBackupCodes: (...a: unknown[]) => mocks.regenerateBackupCodes(...a),
    },
  },
}));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1', username: 'analyst', email: 'analyst@example.com', roles: ['analyst'] },
    hasPermission: (p: string) => mocks.perms.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mocks.perms.has(p)),
  }),
}));
vi.mock('@/contexts/UserPreferencesContext', () => ({
  useUserPreferences: () => ({
    preferences: mocks.preferences,
    updatePreferences: mocks.updatePreferences,
    loading: false,
  }),
}));
vi.mock('@/hooks/use-api', () => ({
  useResetOnboarding: () => ({ mutate: vi.fn(), loading: false }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));
vi.mock('next-themes', () => ({ useTheme: () => ({ theme: 'dark', setTheme: vi.fn() }) }));

import { UserSettings } from './UserSettings';

beforeEach(() => {
  vi.clearAllMocks();
  mocks.perms = new Set();
  mocks.preferences = {
    default_time_range: '24h',
    default_landing_page: '/dashboard',
    search_mode: 'sql',
  };
  mocks.updatePreferences.mockResolvedValue(undefined);
  mocks.getMfaStatus.mockResolvedValue({
    mfa_enabled: false,
    mfa_enforced: false,
    grace_period_ends_at: null,
    backup_codes_remaining: 0,
  });
});

afterEach(() => {
  cleanup();
});

describe('UserSettings (P1/P2)', () => {
  it('shows valid DuckDB OCSF SQL preview, hides Workspace settings for non-admins, and avoids hardcoded saved footer', async () => {
    mocks.perms = new Set(['search:execute']);
    render(
      <MemoryRouter>
        <UserSettings />
      </MemoryRouter>,
    );

    await waitFor(() => expect(mocks.getMfaStatus).toHaveBeenCalled());
    // Valid DuckDB OCSF SQL preview (no legacy ClickHouse/UDM FROM events WHERE source_type=).
    const body = document.body.textContent ?? '';
    expect(body).toContain('ocsf_events');
    expect(body).toContain('"metadata.log_source"');
    expect(body).toContain('"actor.user.name"');
    expect(body).not.toContain('FROM events');
    expect(body).not.toContain('source_type');

    // Non-admin does NOT see dead-end Workspace settings links.
    expect(screen.queryByRole('link', { name: /Workspace settings/i })).toBeNull();
    // Initial idle footer does not falsely claim "changes saved · just now".
    expect(body).not.toContain('changes saved · just now');
    // UI-024: visible copy uses nano/spool instead of nanostore.
    expect(body).not.toMatch(/\bnanostore\b/i);
  });

  it('shows Workspace settings link for admins and surfaces MFA status load error with Retry', async () => {
    mocks.perms = new Set(['settings:view']);
    mocks.getMfaStatus.mockRejectedValueOnce(new Error('MFA endpoint 503'));

    render(
      <MemoryRouter>
        <UserSettings />
      </MemoryRouter>,
    );

    expect(screen.getAllByRole('link', { name: /Workspace settings/i }).length).toBeGreaterThan(0);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('MFA endpoint 503');
    expect(screen.getByRole('button', { name: /Retry/i })).toBeTruthy();
  });

  it('does not render fake QR SVG when qr_code_base64 is absent, and surfaces real regenerateBackupCodes error', async () => {
    mocks.setupMfa.mockResolvedValue({
      secret: 'JBSWY3DPEHPK3PXP',
      qr_code_base64: '',
      otpauth_uri: 'otpauth://totp/nano:analyst?secret=JBSWY3DPEHPK3PXP',
    });

    render(
      <MemoryRouter>
        <UserSettings />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByRole('button', { name: /Enable two-factor authentication/i }));
    await waitFor(() => expect(mocks.setupMfa).toHaveBeenCalled());
    expect(screen.getByText(/QR code image is unavailable/i)).toBeTruthy();
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeTruthy();

    // Regenerate backup codes surfaces real server error rather than hardcoded "Invalid password".
    cleanup();
    mocks.getMfaStatus.mockResolvedValue({
      mfa_enabled: true,
      mfa_enforced: false,
      grace_period_ends_at: null,
      backup_codes_remaining: 4,
    });
    mocks.regenerateBackupCodes.mockRejectedValueOnce(new Error('Rate limit exceeded'));

    render(
      <MemoryRouter>
        <UserSettings />
      </MemoryRouter>,
    );

    fireEvent.click(await screen.findByRole('button', { name: /Regenerate/i }));
    fireEvent.change(screen.getByPlaceholderText(/Current password/i), { target: { value: 'secret123' } });
    fireEvent.click(screen.getByRole('button', { name: /Generate new codes/i }));
    await waitFor(() =>
      expect(mocks.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          variant: 'destructive',
          description: 'Rate limit exceeded',
        }),
      ),
    );
  });
});
