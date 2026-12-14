// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  SETTINGS_SECTIONS,
  isSectionChildVisible,
  isSectionVisible,
  type SectionVisibilityContext,
} from './sections';

const mocks = vi.hoisted(() => ({
  perms: new Set<string>(['settings:view', 'settings:system', 'audit:view', 'users:view']),
  health: { overall_status: 'healthy' as string | undefined, status: 'healthy' as string | undefined },
  recentAudit: { data: { logs: [] as unknown[] }, loading: false, error: null as { message: string } | null },
  user: { name: 'Alice', username: 'alice', email: 'alice@example.com', roles: ['analyst'] },
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mocks.perms.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mocks.perms.has(p)),
    user: mocks.user,
    isDemoUser: false,
  }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'open',
    capabilities: { melod: true, sso: true, agentLane: true, soar: true },
  }),
}));
vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({ airGapped: false, managed: false }),
}));
vi.mock('@/hooks/use-api', () => ({
  useSiemHealthLatest: () => ({ data: mocks.health }),
  useRecentAuditChanges: () => mocks.recentAudit,
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => undefined }));
vi.mock('@/components/settings/LastBackupCard', () => ({ LastBackupCard: () => null }));
vi.mock('../RailThemeSwitcher', () => ({ RailThemeStrip: () => null }));
vi.mock('@/enterprise/components/pivt/PivtSummon', () => ({ PivtSummon: () => null }));

import { SettingsStatusBar } from './SettingsStatusBar';
import { SettingsRail } from './SettingsRail';
import { SettingsTopbar } from './SettingsTopbar';
import { RecentChangesDrawer } from './RecentChangesDrawer';
import { SettingsLanding } from '@/pages/Settings/SettingsLanding';

const wrap = (ui: React.ReactNode, initialEntries = ['/settings']) => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
};

beforeEach(() => {
  mocks.perms = new Set(['settings:view', 'settings:system', 'audit:view', 'users:view']);
  mocks.health = { overall_status: 'healthy', status: 'healthy' };
  mocks.recentAudit = { data: { logs: [] }, loading: false, error: null };
});

afterEach(() => {
  cleanup();
});

describe('SettingsStatusBar (P1)', () => {
  it('reads overall_status and hides "changes replicated" when unhealthy or degraded', () => {
    mocks.health = { overall_status: 'unhealthy', status: 'healthy' };
    wrap(<SettingsStatusBar />);
    expect(screen.getByText(/platform unhealthy/i)).toBeTruthy();
    expect(screen.queryByText(/changes replicated/i)).toBeNull();

    cleanup();
    mocks.health = { overall_status: 'degraded', status: 'healthy' };
    wrap(<SettingsStatusBar />);
    expect(screen.getByText(/audit log degraded/i)).toBeTruthy();
    expect(screen.queryByText(/changes replicated/i)).toBeNull();

    cleanup();
    mocks.health = { overall_status: 'healthy', status: 'unhealthy' };
    wrap(<SettingsStatusBar />);
    expect(screen.getByText(/audit log healthy/i)).toBeTruthy();
    expect(screen.getByText(/changes replicated/i)).toBeTruthy();
  });
});

describe('sections.ts RBAC & copy alignment (P1)', () => {
  it('removes audit:view from Access Control and gates Sessions on sessions:admin', () => {
    const access = SETTINGS_SECTIONS.find((s) => s.id === 'access')!;
    expect(Array.isArray(access.permissions) && access.permissions.includes('audit:view')).toBe(false);
    expect(Array.isArray(access.permissions) && access.permissions.includes('sessions:admin')).toBe(true);

    const ctx = (set: Set<string>): SectionVisibilityContext => ({
      hasPermission: (p: string) => set.has(p),
      hasAnyPermission: (ps: string[]) => ps.some((p) => set.has(p)),
      capabilities: {} as SectionVisibilityContext['capabilities'],
      edition: 'open',
      isDemoUser: false,
      isAirGap: false,
    });
    expect(isSectionVisible(access, ctx(new Set(['audit:view'])))).toBe(false);
    expect(isSectionVisible(access, ctx(new Set(['sessions:admin'])))).toBe(true);

    const sessionsChild = access.children!.find((c) => c.id === 'access-sessions')!;
    expect(isSectionChildVisible(sessionsChild, ctx(new Set(['users:view'])))).toBe(false);
    expect(isSectionChildVisible(sessionsChild, ctx(new Set(['sessions:admin'])))).toBe(true);
  });

  it('aligns AI Models and Monitoring child permissions and Source Scopes OCSF description', () => {
    const ai = SETTINGS_SECTIONS.find((s) => s.id === 'ai')!;
    const models = ai.children!.find((c) => c.id === 'ai-models')!;
    const monitoring = ai.children!.find((c) => c.id === 'ai-monitoring')!;
    expect(models.permissions).toEqual(['settings:agent_models', 'settings:ai']);
    expect(monitoring.permissions).toBe('settings:system');

    const sourceScopes = SETTINGS_SECTIONS.find((s) => s.id === 'source-scopes')!;
    expect(sourceScopes.desc).toContain('metadata.log_source');
    expect(sourceScopes.desc).not.toContain('source_type');
  });
});

describe('SettingsLanding, SettingsRail, SettingsTopbar & RecentChangesDrawer (P1/P2)', () => {
  it('filters unauthorized children from LandingSearch, drops misleading ⌘K badge, and surfaces recent changes error', () => {
    mocks.perms = new Set(['users:view', 'audit:view']);
    mocks.recentAudit = { data: { logs: [] }, loading: false, error: { message: 'Audit service unreachable' } };

    wrap(<SettingsLanding />);
    // Misleading ⌘K badge removed.
    expect(screen.queryByText('⌘K')).toBeNull();
    // Recent changes failure renders visible alert instead of silent empty state.
    expect(screen.getByRole('alert').textContent).toContain('Audit service unreachable');

    // LandingSearch must NOT leak unauthorized Sessions child to a users:view-only user.
    const searchInput = screen.getByPlaceholderText(/Search all settings/i);
    fireEvent.focus(searchInput);
    fireEvent.change(searchInput, { target: { value: 'Sessions' } });
    expect(screen.queryByText('Access Control › Sessions')).toBeNull();
  });

  it('links SettingsRail profile footer to /settings/user and shows Account breadcrumb in SettingsTopbar', () => {
    wrap(
      <>
        <SettingsRail onBackToApp={() => undefined} />
        <SettingsTopbar
          onOpenAudit={() => undefined}
          auditOpen={false}
          pivt={{ open: false, unread: 0, toggle: () => undefined } as never}
        />
      </>,
      ['/settings/user'],
    );
    const profileLink = screen.getByText('Alice').closest('a');
    expect(profileLink?.getAttribute('href')).toBe('/settings/user');
    expect(screen.getByText('Account')).toBeTruthy();
  });

  it('routes webhook and enrichment entries in RecentChangesDrawer to live destinations', () => {
    mocks.recentAudit = {
      data: {
        logs: [
          {
            id: 'e1',
            timestamp: new Date().toISOString(),
            action: 'webhook_updated',
            resource_type: 'webhook',
            resource_name: 'Slack SOC',
            success: true,
          },
          {
            id: 'e2',
            timestamp: new Date().toISOString(),
            action: 'enrichment_updated',
            resource_type: 'enrichment',
            resource_name: 'AbuseIPDB',
            success: true,
          },
        ],
      },
      loading: false,
      error: null,
    };

    wrap(<RecentChangesDrawer open onClose={() => undefined} />);
    expect(screen.getByText(/Slack SOC/)).toBeTruthy();
    expect(screen.getByText(/AbuseIPDB/)).toBeTruthy();
  });
});
