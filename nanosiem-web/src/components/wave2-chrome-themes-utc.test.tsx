// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { ChartStyle } from '@/components/ui/chart';
import { getModeColor, getSeverityColor, getStatusColor } from '@/lib/ui-colors';
import { buildHeatmapDays, formatUTCDate } from '@/lib/date-utils';
import {
  NOTIFICATION_ICONS,
  NOTIFICATION_TONE,
  NotificationBell,
  resolveNotificationVisual,
  resolveSafeNotificationLink,
} from '@/components/NotificationBell';
import { BreadcrumbProvider } from '@/contexts/BreadcrumbContext';
import { AppBreadcrumbs, useCurrentPageTitle } from '@/components/layout/AppBreadcrumbs';
import { CasesDemoHint, DetectionsDemoHint, HomeDemoHint } from '@/components/DemoHints';
import { DemoBanner } from '@/components/DemoBanner';
import { MarketplacePageShell } from '@/components/marketplace/MarketplaceShell';
import { RecentChangesDrawer } from '@/components/layout/settings/RecentChangesDrawer';

const mocks = vi.hoisted(() => ({
  edition: 'enterprise' as 'open' | 'enterprise',
  capabilities: {
    cases: true,
    notebooks: true,
    risk: true,
    melod: true,
    customEnrichment: true,
    agentEnrichment: true,
    aiTuning: true,
    playbooks: true,
    incidents: true,
    siemHealth: true,
    sso: true,
    observabilityConvergence: true,
    iocLists: true,
    soar: true,
    threatIntel: true,
    agentLane: true,
    complianceExport: true,
    hunts: true,
    storageTiering: true,
  },
  perms: new Set<string>(['notifications:view', 'cases:view', 'alerts:view', 'settings:system']),
  isDemoUser: false,
  pivtToggle: vi.fn(),
  pivtSwitch: vi.fn(),
  getNotifications: vi.fn(),
  getUnreadCount: vi.fn(),
  demoSessionPromise: null as Promise<{ remaining_hours: number }> | null,
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1', name: 'Alice Analyst', email: 'alice@example.com', roles: ['analyst'] },
    logout: vi.fn(),
    hasPermission: (p: string) => mocks.perms.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mocks.perms.has(p)),
    isDemoUser: mocks.isDemoUser,
  }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: mocks.edition,
    version: '2.5.0',
    capabilities: mocks.capabilities,
  }),
  useCapabilitiesOptional: () => ({
    edition: mocks.edition,
    version: '2.5.0',
    capabilities: mocks.capabilities,
  }),
}));

vi.mock('@/hooks/use-api', () => ({
  useOnboardingProgress: () => ({ data: null }),
  useSiemHealthLatest: () => ({ data: { overall_status: 'healthy' } }),
  useRecentAuditChanges: () => ({ data: { logs: [] }, loading: false, error: null }),
}));

vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({ airGap: false, managed: false, aiGateway: false, storageEngine: 'clickhouse' }),
}));

vi.mock('@/enterprise/contexts/NotebookContext', () => ({ useNotebookOptional: () => null }));
vi.mock('@/enterprise/hooks/use-pivt-state', () => ({
  usePivtState: () => ({
    mode: 'hidden',
    isOpen: false,
    toggle: mocks.pivtToggle,
    switchDockFloat: mocks.pivtSwitch,
    open: vi.fn(),
    close: vi.fn(),
    setMode: vi.fn(),
  }),
}));
vi.mock('@/enterprise/components/pivt/PivtShellOverlay', () => ({
  PivtShellOverlay: ({ children }: { children: React.ReactNode }) => (
    <div data-testid="pivt-shell-overlay">{children}</div>
  ),
}));
vi.mock('@/enterprise/components/pivt/PivtSummon', () => ({ PivtSummon: () => null }));
vi.mock('@/enterprise/pages/Automation/automation-nav', () => ({
  AUTOMATION_SECTION_ICON: () => null,
  useAutomationNav: () => ({ items: [], pendingApprovals: null, soarEnabled: false, soarLoading: false }),
}));
vi.mock('@/enterprise/pages/Automation/ApprovalsBell', () => ({ ApprovalsBell: () => null }));
vi.mock('@/enterprise/hooks/use-hunts-nav-counts', () => ({ useHuntsNavCounts: () => ({}) }));
vi.mock('@/components/DiskSpaceBanner', () => ({ DiskSpaceBanner: () => <div data-testid="banner-disk" /> }));
vi.mock('@/components/LicenseBanner', () => ({ LicenseBanner: () => <div data-testid="banner-license" /> }));
vi.mock('@/components/UpdateAvailableBanner', () => ({ UpdateAvailableBanner: () => <div data-testid="banner-update" /> }));
vi.mock('@/components/BackupStatusBanner', () => ({ BackupStatusBanner: () => <div data-testid="banner-backup" /> }));
vi.mock('@/components/CapacityWarningBanner', () => ({ CapacityWarningBanner: () => <div data-testid="banner-capacity" /> }));
vi.mock('@/components/support/HelpMenu', () => ({ HelpMenu: () => null }));
vi.mock('@/components/VersionBadge', () => ({ VersionBadge: () => null }));
vi.mock('@/components/layout/RailThemeSwitcher', () => ({
  RailThemeStrip: () => null,
  RailThemeFlyout: () => null,
}));
vi.mock('@/components/layout/StatusBar', () => ({ StatusBar: () => null }));
vi.mock('@/components/shared/CommandPalette', () => ({ CommandPalette: () => null }));
vi.mock('@/lib/api', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...original,
    api: {
      ...original.api,
      getNotifications: (...args: unknown[]) => mocks.getNotifications(...args),
      getUnreadNotificationCount: (...args: unknown[]) => mocks.getUnreadCount(...args),
      markNotificationRead: vi.fn().mockResolvedValue({}),
      markAllNotificationsRead: vi.fn().mockResolvedValue({ marked_count: 0 }),
      getLicenseStatus: vi.fn().mockResolvedValue(null),
      demo: {
        getSessionStatus: () =>
          mocks.demoSessionPromise ?? Promise.resolve({ remaining_hours: 12 }),
      },
    },
  };
});

import { SettingsLayout } from '@/components/layout/settings/SettingsLayout';
import { AppLayout } from '@/components/layout/AppLayout';

function withProviders(ui: React.ReactNode, initialEntries = ['/']) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  localStorage.clear();
  mocks.edition = 'enterprise';
  mocks.capabilities = {
    cases: true,
    notebooks: true,
    risk: true,
    melod: true,
    customEnrichment: true,
    agentEnrichment: true,
    aiTuning: true,
    playbooks: true,
    incidents: true,
    siemHealth: true,
    sso: true,
    observabilityConvergence: true,
    iocLists: true,
    soar: true,
    threatIntel: true,
    agentLane: true,
    complianceExport: true,
    hunts: true,
    storageTiering: true,
  };
  mocks.perms = new Set(['notifications:view', 'cases:view', 'alerts:view', 'settings:system']);
  mocks.isDemoUser = false;
  mocks.pivtToggle.mockReset();
  mocks.pivtSwitch.mockReset();
  mocks.getNotifications.mockReset().mockResolvedValue({ notifications: [] });
  mocks.getUnreadCount.mockReset().mockResolvedValue({ count: 0 });
  mocks.demoSessionPromise = null;
});

afterEach(() => {
  cleanup();
});

describe('11-Theme ChartStyle & ui-colors light/dark contrast', () => {
  test('ChartStyle emits selectors for all 3 light themes and all 8 dark themes', () => {
    const { container } = render(
      <ChartStyle
        id="chart-events"
        config={{ events: { theme: { light: '#0891B2', dark: '#5EE7F0' } } }}
      />,
    );
    const css = container.querySelector('style')?.innerHTML ?? '';
    expect(css).toContain(':is(:root, .paper, .catppuccin-latte) [data-chart=chart-events]');
    for (const cls of ['.dark', '.matte', '.mono', '.dark-pink', '.dark-violet', '.dark-emerald', '.dark-amber', '.catppuccin-mocha']) {
      expect(css).toContain(cls);
    }
    expect(css).toContain('--color-events: #0891B2;');
    expect(css).toContain('--color-events: #5EE7F0;');
  });

  test('ui-colors helpers pair dark text shades with light-mode 700 shades', () => {
    for (const variant of ['light', 'dark'] as const) {
      expect(getSeverityColor('critical', variant)).toContain('text-red-700 dark:text-red-400');
      expect(getSeverityColor('medium', variant)).toContain('text-amber-700 dark:text-yellow-400');
      expect(getStatusColor('acknowledged', variant)).toContain('text-amber-700 dark:text-amber-400');
      expect(getStatusColor('closed', variant)).toContain('text-emerald-700 dark:text-emerald-400');
    }
    expect(getModeColor('alerting')).toContain('text-emerald-700 dark:text-emerald-400');
    expect(getModeColor('live')).toContain('text-cyan-700 dark:text-cyan-400');
    expect(getModeColor('staging')).toContain('text-muted-foreground');
  });
});

describe('SettingsLayout operational banners, melod gate, ⌘. shortcut & responsive grid', () => {
  test('mounts all operational banners and gates PivtShellOverlay + ⌘. on capabilities.melod', () => {
    mocks.capabilities.melod = true;
    withProviders(<SettingsLayout><div>body</div></SettingsLayout>, ['/settings']);
    expect(screen.getByTestId('banner-disk')).toBeTruthy();
    expect(screen.getByTestId('banner-license')).toBeTruthy();
    expect(screen.getByTestId('banner-update')).toBeTruthy();
    expect(screen.getByTestId('banner-backup')).toBeTruthy();
    expect(screen.getByTestId('banner-capacity')).toBeTruthy();
    expect(screen.getByTestId('pivt-shell-overlay')).toBeTruthy();

    fireEvent.keyDown(document, { key: '.', metaKey: true });
    expect(mocks.pivtToggle).toHaveBeenCalledTimes(1);

    cleanup();
    mocks.capabilities.melod = false;
    mocks.pivtToggle.mockReset();
    withProviders(<SettingsLayout><div>body</div></SettingsLayout>, ['/settings']);
    expect(screen.queryByTestId('pivt-shell-overlay')).toBeNull();
    fireEvent.keyDown(document, { key: '.', metaKey: true });
    expect(mocks.pivtToggle).not.toHaveBeenCalled();
  });

  test('renders mobile menu trigger for narrow viewports', () => {
    withProviders(<SettingsLayout><div>body</div></SettingsLayout>, ['/settings']);
    expect(screen.getByRole('button', { name: 'Open settings menu' })).toBeTruthy();
  });
});

describe('AppLayout Settings RBAC derivation & ⌘B editor protection', () => {
  test.each([
    ['source_scopes:view', '/settings/source-scopes'],
    ['agentlane:manage', '/settings/agentlane'],
    ['compliance:export', '/settings/compliance/evidence-pack'],
    ['soar:view', '/settings/soar'],
  ])('role with only %s sees Settings rail link pointing at %s', (perm, expectedHref) => {
    mocks.perms = new Set([perm]);
    withProviders(<AppLayout><div>page</div></AppLayout>, ['/search']);
    const link = screen.getByRole('link', { name: 'Settings' });
    expect(link.getAttribute('href')).toBe(expectedHref);
  });

  test('playbooks:view alone does not render a Settings rail link', () => {
    mocks.perms = new Set(['playbooks:view']);
    withProviders(<AppLayout><div>page</div></AppLayout>, ['/playbooks']);
    expect(screen.queryByRole('link', { name: 'Settings' })).toBeNull();
  });

  test('⌘B toggles sidebar outside inputs but does not hijack text inputs or CodeMirror', () => {
    withProviders(
      <AppLayout>
        <input data-testid="plain-input" />
        <div className="cm-editor"><div data-testid="cm-inner" tabIndex={0} /></div>
      </AppLayout>,
      ['/search'],
    );
    const rail = screen.getByTestId('app-rail');
    expect(rail.className).toContain('w-[244px]');

    // Inside input -> ignored
    fireEvent.keyDown(screen.getByTestId('plain-input'), { key: 'b', ctrlKey: true });
    expect(rail.className).toContain('w-[244px]');

    // Inside CodeMirror -> ignored
    fireEvent.keyDown(screen.getByTestId('cm-inner'), { key: 'b', ctrlKey: true });
    expect(rail.className).toContain('w-[244px]');

    // Outside inputs (including Caps Lock uppercase B) -> toggles
    fireEvent.keyDown(document.body, { key: 'B', ctrlKey: true });
    expect(rail.className).toContain('w-[60px]');
  });
});

describe('DemoHints & DemoBanner fixes', () => {
  type NavRecord = { pathname: string; state: unknown };
  const navLog: NavRecord[] = [];
  function NavProbe() {
    const loc = useLocation();
    navLog.push({ pathname: loc.pathname, state: loc.state });
    return null;
  }

  test('DemoHints routes Test a Query to /rules/editor and Create a Case / Cases to /inbox', () => {
    mocks.isDemoUser = true;
    navLog.length = 0;
    withProviders(
      <>
        <DetectionsDemoHint />
        <CasesDemoHint />
        <HomeDemoHint />
        <Routes><Route path="*" element={<NavProbe />} /></Routes>
      </>,
      ['/'],
    );

    fireEvent.click(screen.getByRole('button', { name: /Test a Query/i }));
    expect(navLog.at(-1)?.pathname).toBe('/rules/editor');

    fireEvent.click(screen.getByRole('button', { name: /Create a Case/i }));
    expect(navLog.at(-1)).toEqual({ pathname: '/inbox', state: { openNewCase: true } });

    fireEvent.click(screen.getByRole('button', { name: /^Cases$/i }));
    expect(navLog.at(-1)?.pathname).toBe('/inbox');
  });

  test('DemoBanner does not flash "1m remaining" before expiry status loads', async () => {
    mocks.isDemoUser = true;
    let resolveStatus!: (v: { remaining_hours: number }) => void;
    mocks.demoSessionPromise = new Promise((res) => { resolveStatus = res; });

    withProviders(<DemoBanner />);
    expect(screen.getByText(/Demo instance with sample data/i)).toBeTruthy();
    expect(screen.queryByText(/1m remaining/i)).toBeNull();

    await act(async () => {
      resolveStatus({ remaining_hours: 4 });
    });
    expect(await screen.findByText('4h remaining')).toBeTruthy();
  });
});

describe('NotificationBell error state, 4 new backend types, safe links & UTC tooltip', () => {
  test('registers icons and danger/warn tones for all 4 new backend NotificationType variants', () => {
    expect(NOTIFICATION_ICONS.disk_pressure_warning).toBeTruthy();
    expect(NOTIFICATION_ICONS.disk_pressure_partition_dropped).toBeTruthy();
    expect(NOTIFICATION_ICONS.case_escalated).toBeTruthy();
    expect(NOTIFICATION_ICONS.stuck_query_detected).toBeTruthy();
    expect(NOTIFICATION_ICONS.baseline_episode_escalated).toBeTruthy();
    expect(NOTIFICATION_TONE.disk_pressure_warning).toBe('warn');
    expect(NOTIFICATION_TONE.disk_pressure_partition_dropped).toBe('danger');
    expect(NOTIFICATION_TONE.case_escalated).toBe('danger');
    expect(NOTIFICATION_TONE.stuck_query_detected).toBe('warn');
    expect(NOTIFICATION_TONE.baseline_episode_escalated).toBe('danger');

    expect(
      resolveNotificationVisual({
        notification_type: 'system',
        metadata: { kind: 'proposal_auto_promoted_clean' },
      }).tone,
    ).toBe('good');
    expect(
      resolveNotificationVisual({
        notification_type: 'system',
        metadata: { kind: 'etch_quarantine_auto_forged' },
      }).tone,
    ).toBe('good');
    expect(
      resolveNotificationVisual({
        notification_type: 'system',
        metadata: { kind: 'content_channel_auto_synced' },
      }).tone,
    ).toBe('good');
    expect(
      resolveNotificationVisual({
        notification_type: 'system',
        metadata: { kind: 'agent_detection_created' },
      }).tone,
    ).toBe('good');
    expect(
      resolveNotificationVisual({
        notification_type: 'system',
        metadata: { kind: 'agent_detection_auto_paused' },
      }).tone,
    ).toBe('warn');
  });

  test('resolveSafeNotificationLink blocks external URLs, protocol-relative URLs, and unauthorized destinations', () => {
    const has = (set: Set<string>) => (p: string) => set.has(p);
    const hasAny = (set: Set<string>) => (ps: string[]) => ps.some((p) => set.has(p));
    const all = new Set(['cases:view', 'alerts:view', 'settings:storage', 'settings:retention']);

    expect(resolveSafeNotificationLink('https://evil.example/x', has(all), hasAny(all), { cases: true })).toBeNull();
    expect(resolveSafeNotificationLink('//evil.example/x', has(all), hasAny(all), { cases: true })).toBeNull();
    expect(resolveSafeNotificationLink('/alerts/../settings/storage', has(new Set(['alerts:view'])), hasAny(new Set(['alerts:view'])), {})).toBeNull();
    expect(resolveSafeNotificationLink('/cases/123', has(all), hasAny(all), { cases: false })).toBeNull();
    expect(resolveSafeNotificationLink('/cases/123', has(new Set()), hasAny(new Set()), { cases: true })).toBeNull();
    expect(resolveSafeNotificationLink('/cases/123', has(all), hasAny(all), { cases: true })).toBe('/cases/123');
    expect(resolveSafeNotificationLink('/alerts/abc', has(all), hasAny(all), {})).toBe('/alerts/abc');
    // Legacy /automation/playbooks now redirects to /automation/flows and uses soar:view.
    const pbOnly = new Set(['playbooks:view']);
    const soarView = new Set(['soar:view']);
    expect(resolveSafeNotificationLink('/automation/playbooks', has(pbOnly), hasAny(pbOnly), { playbooks: true, soar: false })).toBeNull();
    expect(resolveSafeNotificationLink('/automation/playbooks', has(soarView), hasAny(soarView), { soar: true })).toBe('/automation/playbooks');
    expect(resolveSafeNotificationLink('/automation/runs', has(pbOnly), hasAny(pbOnly), { playbooks: true, soar: true })).toBeNull();
  });

  test('shows honest error alert instead of empty state on API failure and UTC tooltip on items', async () => {
    mocks.getNotifications.mockRejectedValueOnce(new Error('Service unavailable'));
    withProviders(<NotificationBell />);
    fireEvent.click(screen.getByTestId('notification-bell'));
    expect(await screen.findByRole('alert')).toBeTruthy();
    expect(screen.getByText(/Failed to load notifications/i)).toBeTruthy();
    expect(screen.queryByText(/no notifications/i)).toBeNull();

    cleanup();
    mocks.getNotifications.mockResolvedValueOnce({
      notifications: [
        {
          id: 'n1',
          user_id: 'u1',
          notification_type: 'disk_pressure_partition_dropped',
          title: 'Partition dropped',
          message: 'Oldest partition removed',
          link: '/settings/storage',
          is_read: false,
          created_at: '2026-04-08T14:30:00Z',
        },
      ],
    });
    withProviders(<NotificationBell />);
    fireEvent.click(screen.getByTestId('notification-bell'));
    expect(await screen.findByText('Partition dropped')).toBeTruthy();
    await waitFor(() => {
      expect(screen.getByTitle('Apr 8, 2026, 14:30:00 UTC')).toBeTruthy();
    });
  });
});

describe('AppBreadcrumbs 404 title & route alignment', () => {
  function TitleProbe() {
    const title = useCurrentPageTitle();
    return (
      <>
        <span data-testid="page-title">{title}</span>
        <AppBreadcrumbs />
      </>
    );
  }

  test('returns Home on /, Not Found on unknown/removed paths, and Evidence Pack on /settings/compliance/evidence-pack', () => {
    withProviders(<BreadcrumbProvider><TitleProbe /></BreadcrumbProvider>, ['/']);
    expect(screen.getByTestId('page-title').textContent).toBe('Home');

    cleanup();
    withProviders(<BreadcrumbProvider><TitleProbe /></BreadcrumbProvider>, ['/does-not-exist']);
    expect(screen.getByTestId('page-title').textContent).toBe('Not Found');

    cleanup();
    withProviders(<BreadcrumbProvider><TitleProbe /></BreadcrumbProvider>, ['/help']);
    expect(screen.getByTestId('page-title').textContent).toBe('Not Found');

    cleanup();
    withProviders(<BreadcrumbProvider><TitleProbe /></BreadcrumbProvider>, ['/settings/compliance/evidence-pack']);
    expect(screen.getByTestId('page-title').textContent).toBe('Evidence Pack');

    // Settings ancestor segment is non-clickable so partial-permission users never hit Access Denied.
    cleanup();
    withProviders(<BreadcrumbProvider><TitleProbe /></BreadcrumbProvider>, ['/settings/soar']);
    expect(screen.getByTestId('page-title').textContent).toBe('Automation');
    expect(screen.getByText('Settings')).toBeTruthy();
    expect(screen.queryByRole('link', { name: 'Settings' })).toBeNull();
  });
});

describe('UTC date-utils helpers', () => {
  test('formatUTCDate always formats in UTC calendar date', () => {
    // 2026-04-08T01:00:00Z would be Apr 7 in US timezones if formatted locally
    expect(formatUTCDate('2026-04-08T01:00:00Z')).toBe('Apr 8, 2026 UTC');
    expect(formatUTCDate(null)).toBe('N/A');
    expect(formatUTCDate('not-a-date')).toBe('Invalid date');
  });

  test('buildHeatmapDays aligns labels with UTC dates', () => {
    const todayIso = new Date().toISOString().slice(0, 10);
    const days = buildHeatmapDays([{ date: todayIso, count: 42 }], 7);
    expect(days).toHaveLength(7);
    expect(days[6].value).toBe(42);
    const [, month, day] = todayIso.split('-').map(Number);
    expect(days[6].date).toBe(`${month}/${day}`);
  });
});

describe('MarketplaceShell ⌘K collision fix & RecentChangesDrawer Escape key', () => {
  test('MarketplaceShell leaves ⌘K alone and uses / outside inputs to focus search', () => {
    withProviders(
      <MarketplacePageShell
        repos={[]}
        airGap={false}
        statsStrip={<div />}
        chips={[]}
        categoryFilter="all"
        setCategoryFilter={() => undefined}
        searchQuery=""
        setSearchQuery={() => undefined}
        installedOnly={false}
        toggleInstalledOnly={() => undefined}
        sourcesMenu={<div />}
      >
        <div />
      </MarketplacePageShell>,
    );
    const input = document.getElementById('marketplace-search') as HTMLInputElement;
    expect(input).toBeTruthy();
    expect(document.activeElement).not.toBe(input);

    // ⌘K must NOT steal focus from the global CommandPalette
    fireEvent.keyDown(window, { key: 'k', metaKey: true });
    expect(document.activeElement).not.toBe(input);

    // Bare / outside an input focuses marketplace search
    fireEvent.keyDown(window, { key: '/' });
    expect(document.activeElement).toBe(input);
  });

  test('MarketplaceShell air-gap mode renders one direct import CTA without duplicate banner button or /settings/airgap-import links (UI-009)', () => {
    const platformImportClick = vi.fn();
    withProviders(
      <MarketplacePageShell
        repos={[]}
        airGap
        statsStrip={<div />}
        coverage={
          <button type="button" data-testid="platform-feeds-import" onClick={platformImportClick}>
            Import file
          </button>
        }
        chips={[]}
        categoryFilter="all"
        setCategoryFilter={() => undefined}
        searchQuery=""
        setSearchQuery={() => undefined}
        installedOnly={false}
        toggleInstalledOnly={() => undefined}
        sourcesMenu={<div />}
      >
        <div />
      </MarketplacePageShell>,
    );

    expect(document.querySelector('a[href="/settings/airgap-import"]')).toBeNull();
    const cta = screen.getByTestId('marketplace-airgap-import');
    expect(screen.queryByRole('button', { name: /^Import bundle$/i })).toBeNull();
    fireEvent.click(cta);
    expect(platformImportClick).toHaveBeenCalledTimes(1);
  });

  test('RecentChangesDrawer closes on Escape key', () => {
    const onClose = vi.fn();
    withProviders(<RecentChangesDrawer open onClose={onClose} />);
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(1);
  });
});
