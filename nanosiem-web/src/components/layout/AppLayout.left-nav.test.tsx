// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';
import { Blocks, History, Stamp, Workflow } from 'lucide-react';
import type { NavReadouts } from './use-nav-readouts';
import {
  bucketHourly12,
  buildMitreReadout,
  classifyPlatformProblem,
  formatAlertChip,
  formatCappedCount,
} from './use-nav-readouts';

const { Nothing } = vi.hoisted(() => ({ Nothing: () => null }));

const mock = vi.hoisted(() => ({
  perms: null as Set<string> | null,
  caps: {
    cases: true,
    playbooks: true,
    hunts: true,
    notebooks: true,
    risk: true,
    iocLists: true,
    aiTuning: true,
    melod: false,
  } as Record<string, boolean>,
  automationItems: [] as Array<{ name: string; href: string; icon: unknown }>,
  soarEnabled: true,
  pendingApprovals: null as string | null,
  huntsCounts: {} as Record<string, string>,
  readouts: {} as NavReadouts,
  navReadoutCalls: [] as Array<{ automationEnabled: boolean }>,
  resolvedTheme: 'catppuccin-mocha',
  setTheme: vi.fn(),
  isDemoUser: false,
  pivtOpen: false,
  pivtMode: 'hidden' as 'hidden' | 'docked' | 'floating',
}));

vi.mock('next-themes', () => ({
  useTheme: () => ({
    theme: mock.resolvedTheme,
    resolvedTheme: mock.resolvedTheme,
    setTheme: mock.setTheme,
  }),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1', name: 'Dan Admin', roles: ['Admin'] },
    logout: vi.fn(),
    hasPermission: (p: string) => !mock.perms || mock.perms.has(p),
    hasAnyPermission: (ps: string[]) => !mock.perms || ps.some((p) => mock.perms!.has(p)),
    isDemoUser: mock.isDemoUser,
  }),
}));

vi.mock('@/hooks/use-api', () => ({ useOnboardingProgress: () => ({ data: null }) }));
vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({ airGap: false, managed: false, aiGateway: false, storageEngine: 'nanostore' }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'enterprise',
    version: 'test',
    capabilities: new Proxy(mock.caps, { get: (t, k) => Boolean(t[String(k)]) }),
  }),
}));
vi.mock('@/enterprise/contexts/NotebookContext', () => ({ useNotebookOptional: () => null }));
vi.mock('@/enterprise/hooks/use-pivt-state', () => ({
  usePivtState: () => ({
    mode: mock.pivtMode,
    open: mock.pivtOpen,
    setOpen: vi.fn(),
    toggle: vi.fn(),
    close: vi.fn(),
    setMode: vi.fn(),
  }),
}));
vi.mock('@/enterprise/pages/Automation/automation-nav', () => ({
  AUTOMATION_SECTION_ICON: Workflow,
  useAutomationNav: () => ({
    items: mock.automationItems,
    pendingApprovals: mock.pendingApprovals,
    soarEnabled: mock.soarEnabled,
    soarLoading: false,
  }),
}));
vi.mock('@/enterprise/hooks/use-hunts-nav-counts', () => ({
  useHuntsNavCounts: (enabled: boolean) => (enabled ? mock.huntsCounts : {}),
}));
vi.mock('./use-nav-readouts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./use-nav-readouts')>();
  return {
    ...actual,
    useNavReadouts: (opts: { automationEnabled: boolean }) => {
      mock.navReadoutCalls.push({ automationEnabled: opts.automationEnabled });
      return mock.readouts;
    },
  };
});
vi.mock('@/enterprise/pages/Automation/ApprovalsBell', () => ({ ApprovalsBell: Nothing }));
vi.mock('@/enterprise/components/pivt/PivtSummon', () => ({ PivtSummon: Nothing }));
vi.mock('@/enterprise/components/pivt/PivtShellOverlay', () => ({ PivtShellOverlay: Nothing }));
vi.mock('@/components/NotificationBell', () => ({ NotificationBell: Nothing }));
vi.mock('@/components/support/HelpMenu', () => ({ HelpMenu: Nothing }));
vi.mock('@/components/VersionBadge', () => ({ VersionBadge: Nothing }));
vi.mock('@/components/DemoBanner', () => ({ DemoBanner: Nothing }));
vi.mock('@/components/LicenseBanner', () => ({ LicenseBanner: Nothing }));
vi.mock('@/components/UpdateAvailableBanner', () => ({ UpdateAvailableBanner: Nothing }));
vi.mock('@/components/BackupStatusBanner', () => ({ BackupStatusBanner: Nothing }));
vi.mock('@/components/DiskSpaceBanner', () => ({ DiskSpaceBanner: Nothing }));
vi.mock('@/components/CapacityWarningBanner', () => ({ CapacityWarningBanner: Nothing }));
vi.mock('@/components/enclave/EnclaveContextBanner', () => ({ EnclaveContextBanner: Nothing }));
vi.mock('@/components/layout/AppBreadcrumbs', () => ({
  AppBreadcrumbs: () => <span data-testid="mock-breadcrumbs">Home /</span>,
  useCurrentPageTitle: () => 'Search',
}));
vi.mock('@/components/layout/settings/SettingsLayout', () => ({ SettingsLayout: Nothing }));
vi.mock('@/components/shared/CommandPalette', () => ({ CommandPalette: Nothing }));
vi.mock('./StatusBar', () => ({ StatusBar: Nothing }));

import { AppLayout } from './AppLayout';

const navHistory: Array<{ pathname: string; state: unknown }> = [];
function LocationProbe() {
  const loc = useLocation();
  navHistory.push({ pathname: loc.pathname, state: loc.state });
  return <div data-testid="loc-path">{loc.pathname}</div>;
}

function renderShell(path = '/search') {
  navHistory.length = 0;
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AppLayout>
        <Routes>
          <Route path="*" element={<LocationProbe />} />
        </Routes>
      </AppLayout>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  localStorage.clear();
  mock.perms = null;
  mock.caps = {
    cases: true,
    playbooks: true,
    hunts: true,
    notebooks: true,
    risk: true,
    iocLists: true,
    aiTuning: true,
    melod: false,
  };
  mock.automationItems = [
    { name: 'Runs', href: '/automation/runs', icon: History },
    { name: 'Flows', href: '/automation/flows', icon: Workflow },
    { name: 'Approvals', href: '/automation/approvals', icon: Stamp },
    { name: 'Capabilities', href: '/automation/capabilities', icon: Blocks },
  ];
  mock.soarEnabled = true;
  mock.pendingApprovals = null;
  mock.huntsCounts = {};
  mock.readouts = {};
  mock.navReadoutCalls = [];
  mock.resolvedTheme = 'catppuccin-mocha';
  mock.setTheme.mockReset();
  mock.pivtOpen = false;
  mock.pivtMode = 'hidden';
  mock.isDemoUser = false;
});

afterEach(cleanup);

describe('Left nav redesign structure, interactions, and readouts', () => {
  test('renders Top, Respond, Detect, and Platform sections with every real group and sub-header', () => {
    renderShell('/search');
    const nav = screen.getByRole('navigation', { name: 'Main' });

    // Section labels in order
    const labels = Array.from(nav.querySelectorAll('.nano-nav-section-label')).map((el) => el.textContent);
    expect(labels).toEqual(['Respond', 'Detect', 'Platform']);

    // Top unlabeled links
    for (const name of ['Home', 'Getting Started', 'Search', 'Dashboards', 'Reports']) {
      expect(within(nav).getByRole('link', { name })).toBeTruthy();
    }

    // Respond section items
    expect(within(nav).getByRole('link', { name: 'Alerts' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Cases' })).toBeTruthy();
    expect(within(nav).getByRole('button', { name: 'Automation (beta)' })).toBeTruthy();
    expect(within(nav).getByRole('button', { name: 'Hunts (beta)' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Notebooks' })).toBeTruthy();

    // Detect section items
    expect(within(nav).getByRole('button', { name: 'Rules' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Risk' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Baselines' })).toBeTruthy();

    // Platform section items
    expect(within(nav).getByRole('link', { name: 'Observability' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Health' })).toBeTruthy();
    expect(within(nav).getByRole('button', { name: 'Ingestion' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Marketplace' })).toBeTruthy();
    expect(within(nav).getByRole('link', { name: 'Settings' })).toBeTruthy();

    // Open each group one at a time and verify every real sub-header exists
    fireEvent.click(within(nav).getByRole('button', { name: 'Automation (beta)' }));
    expect(within(screen.getByTestId('nav-automation-items')).getAllByRole('link').map((l) => l.textContent)).toEqual([
      'Runs',
      'Flows',
      'Approvals',
      'Capabilities',
    ]);

    fireEvent.click(within(nav).getByRole('button', { name: 'Rules' }));
    // Single-open accordion closes Automation when Rules opens
    expect(screen.queryByTestId('nav-automation-items')).toBeNull();
    expect(within(screen.getByTestId('nav-rules-items')).getAllByRole('link').map((l) => l.textContent)).toEqual([
      'All Rules',
      'Rule Editor',
      'Repositories',
      'Lookup Tables',
      'IOC Lists',
      'MITRE Coverage',
      'pivt Tuning',
      'Rule ideas',
    ]);

    fireEvent.click(within(nav).getByRole('button', { name: 'Ingestion' }));
    expect(within(screen.getByTestId('nav-ingestion-items')).getAllByRole('link').map((l) => l.textContent)).toEqual([
      'Log Sources',
      'Pipelines',
      'Migration',
      'Repositories',
    ]);
  });

  test('New search button and Cmd+/ shortcut open a fresh search without stealing Cmd+K', () => {
    renderShell('/alerts');
    const newSearchBtn = screen.getByTestId('nav-new-search');
    fireEvent.click(newSearchBtn);
    expect(screen.getByTestId('loc-path').textContent).toBe('/search');
    const afterClick = navHistory.at(-1);
    expect((afterClick?.state as { resetKey?: number })?.resetKey).toBeTypeOf('number');

    // Navigate elsewhere and trigger via Cmd+/
    fireEvent.click(screen.getByRole('link', { name: 'Home' }));
    expect(screen.getByTestId('loc-path').textContent).toBe('/');
    fireEvent.keyDown(document.body, { key: '/', metaKey: true });
    expect(screen.getByTestId('loc-path').textContent).toBe('/search');

    // Cmd+K must NOT trigger New search navigation
    fireEvent.click(screen.getByRole('link', { name: 'Home' }));
    fireEvent.keyDown(document.body, { key: 'k', metaKey: true });
    expect(screen.getByTestId('loc-path').textContent).toBe('/');
  });

  test('trace line tracks active item, hover, and keyboard focus using row index math', () => {
    renderShell('/rules/lookup-tables');
    const trace = screen.getByTestId('nav-rules-trace');
    // Lookup Tables is index 3 -> 14 + 3 * 28 = 98px
    expect(trace.className).toContain('is-visible');
    expect(trace.style.getPropertyValue('--trace-y')).toBe('98px');

    // Hover index 6 (pivt Tuning) -> 14 + 6 * 28 = 182px
    const aiTuningLink = screen.getByRole('link', { name: /^pivt Tuning/ });
    fireEvent.mouseEnter(aiTuningLink);
    expect(trace.style.getPropertyValue('--trace-y')).toBe('182px');

    // Mouse leave returns to active item (index 3 -> 98px)
    fireEvent.mouseLeave(screen.getByTestId('nav-rules-items'));
    expect(trace.style.getPropertyValue('--trace-y')).toBe('98px');

    // Keyboard focus on index 0 (All Rules) -> 14px
    const allRulesLink = screen.getByRole('link', { name: /^All Rules/ });
    fireEvent.focus(allRulesLink);
    expect(trace.style.getPropertyValue('--trace-y')).toBe('14px');

    // Blur returns to active item (98px)
    fireEvent.blur(allRulesLink);
    expect(trace.style.getPropertyValue('--trace-y')).toBe('98px');
  });

  test('closing a group that holds the current page highlights the parent and rolls up yellow counts', () => {
    mock.readouts = {
      alertsChip: '99+',
      tuningPendingCount: 5,
      tuningPendingLabel: '5',
      silentSourcesCount: 2,
      myCasesLabel: '4',
      ruleHits12h: [0, 2, 4, 8, 3, 5, 9, 12, 7, 4, 6, 3],
      mitreCoverage: {
        ticks: ['covered', 'partial', 'gap'],
        coveredCount: 2,
        totalCount: 3,
      },
    };
    mock.pendingApprovals = '3';
    renderShell('/rules/tuning');

    // Open Rules group shows "5 to review" on pivt Tuning and no parent sum
    expect(screen.getByRole('link', { name: 'pivt Tuning, 5 to review' })).toBeTruthy();
    expect(screen.queryByTestId('nav-rules-warn-sum')).toBeNull();
    // MITRE coverage accessible chart label
    expect(screen.getByRole('img', { name: '2 of 3 tactics covered' })).toBeTruthy();
    // Alerts chip
    expect(screen.getByTestId('nav-alerts-chip').textContent).toBe('99+');
    // Closed Automation and Ingestion groups show their yellow sums on parent rows
    expect(screen.getByTestId('nav-automation-warn-sum').textContent).toBe('3');
    expect(screen.getByTestId('nav-ingestion-warn-sum').textContent).toBe('2');

    // Close Rules -> parent becomes highlighted AND displays yellow sum "5"
    const rulesParent = screen.getByRole('button', { name: /^Rules/ });
    fireEvent.click(rulesParent);
    expect(rulesParent.getAttribute('aria-expanded')).toBe('false');
    expect(rulesParent.getAttribute('data-active')).toBe('true');
    expect(screen.getByTestId('nav-rules-warn-sum').textContent).toBe('5');
    expect(rulesParent.getAttribute('aria-label')).toBe('Rules, 5 waiting');
  });

  test('environment card hides Platform warning when healthy and renders it for server warning and critical states', () => {
    renderShell('/search');
    expect(screen.getByTestId('nav-environment-card')).toBeTruthy();
    expect(screen.queryByTestId('nav-platform-warning')).toBeNull();

    cleanup();
    mock.readouts = { platformProblemStatus: 'warning' };
    renderShell('/search');
    const warnLink = screen.getByTestId('nav-platform-warning');
    expect(warnLink.getAttribute('href')).toBe('/platform/health');
    expect(warnLink.textContent).toContain('Platform warning');

    cleanup();
    mock.readouts = { platformProblemStatus: 'critical' };
    renderShell('/search');
    const critLink = screen.getByTestId('nav-platform-warning');
    expect(critLink.getAttribute('href')).toBe('/platform/health');
    expect(critLink.textContent).toContain('Platform issue');
  });

  test('account menu exposes theme swatches and light/dark mode toggle alongside account actions', async () => {
    renderShell('/search');
    const userTrigger = screen.getByTestId('user-menu');
    fireEvent.pointerDown(userTrigger);
    fireEvent.click(userTrigger);

    await waitFor(() => {
      expect(screen.getByTestId('user-menu-theme')).toBeTruthy();
    });
    const modeToggle = screen.getByTestId('user-menu-appearance-toggle');
    expect(modeToggle.textContent).toContain('Light mode');
    fireEvent.click(modeToggle);
    expect(mock.setTheme).toHaveBeenCalledWith('light');
  });

  test('collapse toggle supports 244px, 60px icon rail, and full-hidden mode with top-bar restore pill', () => {
    mock.readouts = { alertsChip: '12', tuningPendingCount: 2, tuningPendingLabel: '2' };
    renderShell('/search');
    const rail = screen.getByTestId('app-rail');
    expect(rail.getAttribute('data-mode')).toBe('expanded');
    expect(rail.getAttribute('data-collapsed')).toBe('false');
    expect(screen.queryByTestId('nav-restore-pill')).toBeNull();

    // Expanded (244px) → collapsed icon rail (60px)
    fireEvent.click(screen.getByRole('button', { name: 'Collapse navigation' }));
    expect(rail.getAttribute('data-mode')).toBe('collapsed');
    expect(rail.getAttribute('data-collapsed')).toBe('true');
    expect(rail.className).toContain('w-[60px]');
    expect(screen.queryByTestId('nav-restore-pill')).toBeNull();
    // Collapsed rail retains the small "n" nano logo plus both Expand and Hide controls
    const collapsedLogo = within(rail).getByTestId('nav-collapsed-logo');
    expect(collapsedLogo.querySelector('svg')?.getAttribute('viewBox')).toBe('0 0 110.53 110.53');
    expect(within(rail).getByRole('button', { name: 'Expand navigation' })).toBeTruthy();
    // Collapsed rail shows indicator dots (Alerts chip + Rules yellow count)
    expect(rail.querySelectorAll('.nano-nav-dot').length).toBeGreaterThanOrEqual(2);

    // Collapsed (60px) → hidden (0px) with top-bar restore pill
    fireEvent.click(within(rail).getByRole('button', { name: 'Hide navigation' }));
    expect(rail.getAttribute('data-mode')).toBe('hidden');
    expect(rail.className).toContain('is-hidden');
    expect(rail.className).toContain('w-0');
    expect(rail.getAttribute('aria-hidden')).toBe('true');
    const pill = screen.getByTestId('nav-restore-pill');
    expect(pill.getAttribute('aria-label')).toBe('Expand navigation');

    // Click restore pill: hidden → expanded (244px), pill removed
    fireEvent.click(pill);
    expect(rail.getAttribute('data-mode')).toBe('expanded');
    expect(rail.getAttribute('data-collapsed')).toBe('false');
    expect(rail.className).toContain('w-[244px]');
    expect(screen.queryByTestId('nav-restore-pill')).toBeNull();

    // Cmd/Ctrl+Shift+B toggles directly between expanded and hidden
    fireEvent.keyDown(document.body, { key: 'B', metaKey: true, shiftKey: true });
    expect(rail.getAttribute('data-mode')).toBe('hidden');
    expect(screen.getByTestId('nav-restore-pill')).toBeTruthy();
    fireEvent.keyDown(document.body, { key: 'B', metaKey: true, shiftKey: true });
    expect(rail.getAttribute('data-mode')).toBe('expanded');
    expect(screen.queryByTestId('nav-restore-pill')).toBeNull();
  });

  test('TopBar renders AppBreadcrumbs before the current page title (UI-031)', () => {
    renderShell('/search');
    const header = screen.getByTestId('topbar-breadcrumb');
    const crumbs = within(header).getByTestId('mock-breadcrumbs');
    const title = within(header).getByText('Search');
    expect(title.getAttribute('aria-current')).toBe('page');
    expect(crumbs.compareDocumentPosition(title) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});

describe('use-nav-readouts pure helpers', () => {
  test('classifyPlatformProblem maps real server warning/critical and legacy degraded/unhealthy values', () => {
    expect(classifyPlatformProblem('healthy')).toBeUndefined();
    expect(classifyPlatformProblem('unknown')).toBeUndefined();
    expect(classifyPlatformProblem(undefined)).toBeUndefined();
    expect(classifyPlatformProblem('warning')).toBe('warning');
    expect(classifyPlatformProblem('degraded')).toBe('warning');
    expect(classifyPlatformProblem('critical')).toBe('critical');
    expect(classifyPlatformProblem('unhealthy')).toBe('critical');
  });

  test('formatCappedCount formats limit-100 queries as 99+', () => {
    expect(formatCappedCount(0)).toBeUndefined();
    expect(formatCappedCount(5)).toBe('5');
    expect(formatCappedCount(99)).toBe('99');
    expect(formatCappedCount(100)).toBe('99+');
  });

  test('formatAlertChip caps at 99+ and omits zero/invalid counts', () => {
    expect(formatAlertChip(0)).toBeUndefined();
    expect(formatAlertChip(-5)).toBeUndefined();
    expect(formatAlertChip(undefined)).toBeUndefined();
    expect(formatAlertChip(7)).toBe('7');
    expect(formatAlertChip(99)).toBe('99');
    expect(formatAlertChip(140)).toBe('99+');
  });

  test('bucketHourly12 returns 12 slots only when positive events exist in window', () => {
    const now = Date.parse('2026-12-19T12:15:00Z');
    expect(bucketHourly12([], now)).toBeUndefined();
    expect(bucketHourly12([{ timestamp: '2026-12-19T12:00:00Z', count: 0 }], now)).toBeUndefined();
    const buckets = bucketHourly12(
      [
        { timestamp: '2026-12-19T01:00:00Z', count: 5 },
        { timestamp: '2026-12-19T12:00:00Z', count: 12 },
      ],
      now,
    );
    expect(buckets).toHaveLength(12);
    expect(buckets?.[0]).toBe(5);
    expect(buckets?.[11]).toBe(12);
  });

  test('buildMitreReadout classifies covered, partial, and gap tactics accurately', () => {
    const res = buildMitreReadout([
      { tactic_id: 'TA0001', tactic_name: 'Initial Access', short_name: 'initial-access', total_techniques: 10, covered_techniques: 6 },
      { tactic_id: 'TA0002', tactic_name: 'Execution', short_name: 'execution', total_techniques: 10, covered_techniques: 2 },
      { tactic_id: 'TA0003', tactic_name: 'Persistence', short_name: 'persistence', total_techniques: 10, covered_techniques: 0 },
    ]);
    expect(res).toEqual({
      ticks: ['covered', 'partial', 'gap'],
      coveredCount: 2,
      totalCount: 3,
    });
  });

  test('left-nav.css is imported via index.css after tailwindcss so @layer base preflight never beats @layer components', async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    const indexCss = fs.readFileSync(path.resolve(__dirname, '../../index.css'), 'utf8');
    const appLayoutSrc = fs.readFileSync(path.resolve(__dirname, './AppLayout.tsx'), 'utf8');
    const settingsRailSrc = fs.readFileSync(path.resolve(__dirname, './settings/SettingsRail.tsx'), 'utf8');
    const tailwindPos = indexCss.indexOf('@import "tailwindcss"');
    const leftNavPos = indexCss.indexOf('@import "./components/layout/left-nav.css"');
    expect(tailwindPos).toBeGreaterThanOrEqual(0);
    expect(leftNavPos).toBeGreaterThan(tailwindPos);
    expect(appLayoutSrc).not.toContain("import './left-nav.css'");
    expect(settingsRailSrc).not.toMatch(/import\s+['"][^'"]*left-nav\.css['"]/);
  });

  test.each(['/automation/runs', '/automation/flows', '/automation/approvals', '/automation/capabilities'])(
    'route %s opens and highlights Automation instead of Cases',
    (path) => {
      renderShell(path);
      const autoItems = screen.getByTestId('nav-automation-items');
      const active = within(autoItems).getAllByRole('link').find((l) => l.getAttribute('aria-current') === 'page');
      expect(active).toBeTruthy();
      expect(screen.queryByTestId('nav-cases-items')).toBeNull();
    },
  );

  test('collapsed Automation flyout lights Flows when on /automation/flows', () => {
    localStorage.setItem('nanosiem-sidebar-collapsed', 'true');
    renderShell('/automation/flows');
    const trigger = screen.getByTestId('nav-automation').firstElementChild as HTMLElement;
    fireEvent.mouseEnter(trigger);
    const flowsItem = screen.getByRole('menuitem', { name: 'Flows' });
    expect(flowsItem.getAttribute('aria-current')).toBe('page');
  });

  test('passes automationNav.soarEnabled (not automationItems.length > 0) to useNavReadouts', () => {
    mock.automationItems = [{ name: 'Flows', href: '/automation/flows', icon: Workflow }];
    mock.soarEnabled = false;
    renderShell('/automation/flows');
    expect(mock.navReadoutCalls.at(-1)?.automationEnabled).toBe(false);
  });

  test.each(['/baselines', '/prevalence'])(
    'route %s highlights Baselines in the left nav',
    (path) => {
      renderShell(path);
      const nav = screen.getByRole('navigation', { name: 'Main' });
      const baselinesLink = within(nav).getByRole('link', { name: 'Baselines' });
      expect(baselinesLink.getAttribute('href')).toBe('/baselines');
      expect(baselinesLink.getAttribute('aria-current')).toBe('page');
    },
  );

  test('auto-collapses sidebar when pivt opens and restores when pivt closes (nanosiem-smart-sidebar)', async () => {
    localStorage.setItem('nanosiem-smart-sidebar', 'true');
    const view = renderShell('/search');
    expect(screen.getByRole('button', { name: /collapse navigation/i })).toBeTruthy();

    mock.pivtOpen = true;
    mock.pivtMode = 'docked';
    view.rerender(
      <MemoryRouter initialEntries={['/search']}>
        <AppLayout>
          <Routes>
            <Route path="*" element={<LocationProbe />} />
          </Routes>
        </AppLayout>
      </MemoryRouter>,
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /expand navigation/i })).toBeTruthy();
    });

    mock.pivtOpen = false;
    mock.pivtMode = 'hidden';
    view.rerender(
      <MemoryRouter initialEntries={['/search']}>
        <AppLayout>
          <Routes>
            <Route path="*" element={<LocationProbe />} />
          </Routes>
        </AppLayout>
      </MemoryRouter>,
    );
    await waitFor(() => {
      expect(screen.getByRole('button', { name: /collapse navigation/i })).toBeTruthy();
    });
  });
});
