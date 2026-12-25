// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  SETTINGS_GROUPS,
  SETTINGS_SECTIONS,
  isSectionChildVisible,
  isSectionVisible,
  resolveActiveSection,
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

describe('SettingsStatusBar (P1 / UI-013)', () => {
  it('reports overall platform health linked to /platform/health without fake audit-log or replication claims', () => {
    mocks.health = { overall_status: 'unhealthy', status: 'healthy' };
    wrap(<SettingsStatusBar />);
    const unhealthyLink = screen.getByRole('link', { name: /platform unhealthy/i });
    expect(unhealthyLink.getAttribute('href')).toBe('/platform/health');
    expect(screen.queryByText(/changes replicated/i)).toBeNull();

    cleanup();
    mocks.health = { overall_status: 'degraded', status: 'healthy' };
    wrap(<SettingsStatusBar />);
    const warnLink = screen.getByRole('link', { name: /platform warning/i });
    expect(warnLink.getAttribute('href')).toBe('/platform/health');
    expect(screen.queryByText(/audit log degraded/i)).toBeNull();
    expect(screen.queryByText(/changes replicated/i)).toBeNull();

    cleanup();
    mocks.health = { overall_status: 'healthy', status: 'unhealthy' };
    wrap(<SettingsStatusBar />);
    const healthyLink = screen.getByRole('link', { name: /platform healthy/i });
    expect(healthyLink.getAttribute('href')).toBe('/platform/health');
    expect(screen.queryByText(/audit log healthy/i)).toBeNull();
    expect(screen.queryByText(/changes replicated/i)).toBeNull();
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

  it('places Administration first in Settings groups and registers Automation under Workspace', () => {
    expect(SETTINGS_GROUPS.map((g) => g.id)).toEqual(['admin', 'workspace', 'detection']);
    const soar = SETTINGS_SECTIONS.find((s) => s.id === 'soar');
    expect(soar?.group).toBe('workspace');
    expect(soar?.href).toBe('/settings/soar');
    expect(soar?.label).toBe('Automation');
  });

  it('aligns AI Providers/Models permissions, drops Monitoring/Postgres/Airgap sidebar entries, and uses nano/spool copy', () => {
    const ai = SETTINGS_SECTIONS.find((s) => s.id === 'ai')!;
    const providers = ai.children!.find((c) => c.id === 'ai-providers')!;
    const models = ai.children!.find((c) => c.id === 'ai-models')!;
    expect(providers.permissions).toEqual(['settings:ai_providers', 'settings:system']);
    expect(models.permissions).toEqual(['settings:agent_models', 'settings:ai']);
    expect(ai.children!.find((c) => c.id === 'ai-monitoring')).toBeUndefined();

    const storage = SETTINGS_SECTIONS.find((s) => s.id === 'storage')!;
    expect(storage.label).toBe('Storage & Retention');
    expect(storage.href).toBe('/settings/storage');
    expect(storage.children).toBeUndefined();

    expect(SETTINGS_SECTIONS.find((s) => s.id === 'airgap-import')).toBeUndefined();

    const sourceScopes = SETTINGS_SECTIONS.find((s) => s.id === 'source-scopes')!;
    expect(sourceScopes.desc).toContain('metadata.log_source');
    expect(sourceScopes.desc).not.toContain('source_type');

    // Queues & Routing live inside Case Management (no standalone queues section).
    expect(SETTINGS_SECTIONS.find((s) => s.id === 'queues')).toBeUndefined();
    const caseMgmt = SETTINGS_SECTIONS.find((s) => s.id === 'case-mgmt')!;
    expect(caseMgmt.children?.map((c) => [c.id, c.href])).toEqual([
      ['case-mgmt-general', '/settings/cases?tab=general'],
      ['case-mgmt-grouping', '/settings/cases?tab=grouping'],
      ['case-mgmt-sla', '/settings/cases?tab=sla'],
      ['case-mgmt-queues', '/settings/cases?tab=queues'],
      ['case-mgmt-routing', '/settings/cases?tab=routing'],
    ]);
    expect(resolveActiveSection('/settings/cases', '?tab=queues')).toEqual({
      sectionId: 'case-mgmt-queues',
      parentId: 'case-mgmt',
    });
    expect(resolveActiveSection('/settings/cases', '?tab=routing')).toEqual({
      sectionId: 'case-mgmt-routing',
      parentId: 'case-mgmt',
    });
    expect(resolveActiveSection('/settings/cases/queues', '')).toEqual({
      sectionId: 'case-mgmt-queues',
      parentId: 'case-mgmt',
    });
    expect(resolveActiveSection('/settings/cases/queues', '?tab=routing')).toEqual({
      sectionId: 'case-mgmt-routing',
      parentId: 'case-mgmt',
    });
  });
});

describe('SettingsLanding, SettingsRail, SettingsTopbar & RecentChangesDrawer (P1/P2)', () => {
  it('filters unauthorized children from LandingSearch, drops misleading ⌘K badge, and surfaces recent changes error', () => {
    mocks.perms = new Set(['users:view', 'audit:view']);
    mocks.recentAudit = { data: { logs: [] }, loading: false, error: { message: 'Audit service unreachable' } };

    wrap(<SettingsLanding />);
    // Misleading ⌘K badge and hard-coded all-clear attention box removed (UI-003).
    expect(screen.queryByText('⌘K')).toBeNull();
    expect(screen.queryByText(/Nothing needs attention right now/i)).toBeNull();
    // Recent changes failure renders visible alert instead of silent empty state.
    expect(screen.getByRole('alert').textContent).toContain('Audit service unreachable');

    // LandingSearch uses rounded-md (not rounded-xl, UI-033) and must NOT leak unauthorized Sessions child.
    const searchInput = screen.getByPlaceholderText(/Search all settings/i);
    expect(searchInput.closest('.rounded-xl')).toBeNull();
    expect(searchInput.closest('.rounded-md')).toBeTruthy();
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
    expect(screen.getByTestId('settings-rail').className).toContain('nano-left-nav');
    expect(profileLink?.className).toContain('nano-nav-user');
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

  it('hides duplicate sidebar search and header Recent changes on /settings landing, routes ⌘K to landing search, and keeps both on sub-pages (UI-022)', () => {
    mocks.recentAudit = { data: { logs: [{ id: 'c1', timestamp: new Date().toISOString(), action: 'rule_created', success: true }] }, loading: false, error: null };

    wrap(
      <>
        <SettingsRail onBackToApp={() => undefined} />
        <SettingsTopbar
          onOpenAudit={() => undefined}
          auditOpen={false}
          pivt={{ open: false, unread: 0, toggle: () => undefined } as never}
        />
        <SettingsLanding />
      </>,
      ['/settings'],
    );

    // On /settings landing: sidebar search & topbar Recent changes trigger are hidden.
    expect(screen.queryByPlaceholderText('Search settings…')).toBeNull();
    expect(screen.queryByTitle('Recent configuration changes')).toBeNull();

    // ⌘K focuses the landing page search input.
    const landingSearch = screen.getByPlaceholderText(/Search all settings/i);
    expect(document.activeElement).not.toBe(landingSearch);
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(landingSearch);

    // On settings sub-pages: both sidebar search and topbar Recent changes trigger remain intact.
    cleanup();
    wrap(
      <>
        <SettingsRail onBackToApp={() => undefined} />
        <SettingsTopbar
          onOpenAudit={() => undefined}
          auditOpen={false}
          pivt={{ open: false, unread: 0, toggle: () => undefined } as never}
        />
      </>,
      ['/settings/storage'],
    );
    const railSearch = screen.getByPlaceholderText('Search settings…');
    expect(railSearch).toBeTruthy();
    expect(screen.getByTitle('Recent configuration changes')).toBeTruthy();
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).toBe(railSearch);
  });

  it('renders grouped blocked-request summary cleanly in SettingsLanding and RecentChangesDrawer (UI-021)', () => {
    mocks.recentAudit = {
      data: {
        logs: [
          {
            id: 'summary:auth_denied',
            timestamp: new Date().toISOString(),
            action: 'auth_denied',
            resource_type: 'audit_log',
            resource_name: '46 blocked requests',
            message: '46 blocked requests',
            success: false,
          },
          {
            id: 'c1',
            timestamp: new Date().toISOString(),
            action: 'webhook_updated',
            resource_type: 'webhook',
            resource_name: 'PagerDuty',
            success: true,
          },
        ],
      },
      loading: false,
      error: null,
    };

    wrap(<SettingsLanding />, ['/settings']);
    expect(screen.getByTestId('recent-changes-blocked-summary').textContent).toContain('46 blocked requests');
    expect(screen.getByText('PagerDuty')).toBeTruthy();

    cleanup();
    wrap(<RecentChangesDrawer open onClose={() => undefined} />, ['/settings/storage']);
    expect(screen.getByTestId('drawer-blocked-summary').textContent).toContain('46 blocked requests');
    expect(screen.getByText(/PagerDuty/)).toBeTruthy();
  });
});
