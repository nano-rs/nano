// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
//
// NAN-5864: the command palette offers only commands whose page this build
// ships (open core has no Cases, Notebooks or Risk), shows no shortcut hints
// that nothing implements, and "Create New Case" lands on the Signal Inbox
// with the state that opens its New investigation flyout (/cases is a redirect
// that drops navigation state).
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, test, vi } from 'vitest';

const mock = vi.hoisted(() => ({ enterprise: false, isDemoUser: false, perms: new Set<string>() }));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => mock.perms.has(p), isDemoUser: mock.isDemoUser }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: mock.enterprise ? 'enterprise' : 'open',
    capabilities: new Proxy({}, { get: () => mock.enterprise }),
  }),
}));

import { CommandPalette } from './CommandPalette';

const ALL_PERMS = [
  'dashboards:view', 'cases:view', 'cases:create', 'search:view', 'search:execute',
  'detections:view', 'detections:create', 'alerts:view', 'risk:view', 'prevalence:view',
  'notebooks:view', 'notebooks:create', 'log_sources:view', 'parsers:view',
  'lookup:view', 'enrichments:view', 'hunts:view', 'playbooks:view', 'soar:view',
  'melod:chat', 'settings:ai', 'settings:webhooks', 'settings:system', 'users:view',
  'settings:retention',
];

let landed: { pathname: string; state: unknown } | null = null;
function Probe() {
  const loc = useLocation();
  landed = { pathname: loc.pathname, state: loc.state };
  return null;
}

function openPalette() {
  render(
    <MemoryRouter initialEntries={['/rules/coverage']}>
      <CommandPalette />
      <Routes><Route path="*" element={<Probe />} /></Routes>
    </MemoryRouter>,
  );
  act(() => {
    fireEvent.keyDown(document, { key: 'k', ctrlKey: true });
  });
}

const labels = () => screen.getAllByRole('option').map((o) => o.textContent?.trim());

beforeEach(() => {
  mock.perms = new Set(ALL_PERMS);
  mock.isDemoUser = false;
  landed = null;
  // cmdk measures with ResizeObserver and scrolls the active item into view.
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
  Element.prototype.scrollIntoView ??= () => {};
});
afterEach(cleanup);

describe('CommandPalette (NAN-5864)', () => {
  test('open core offers no command for a page it does not ship', () => {
    mock.enterprise = false;
    openPalette();
    const shown = labels();
    for (const gone of [
      'Go to Cases', 'Go to Risk Scoring', 'Go to Notebooks', 'Go to Hunts', 'Go to Playbooks',
      'Go to Automation', 'Go to pivt Tuning', 'Go to IOC Lists', 'Open pivt Assistant',
      'Create New Case', 'Create New Notebook', 'Case Settings', 'AI & pivt Settings',
    ]) {
      expect(shown).not.toContain(gone);
    }
    expect(shown).toEqual(expect.arrayContaining([
      'Go to Home', 'Go to Dashboards', 'Go to Search', 'Go to Reports', 'Go to Observability',
      'Go to Rules', 'Go to MITRE Coverage', 'Go to Lookup Tables', 'Go to Marketplace',
      'Go to Pipelines', 'Go to SIEM Health', 'Create New Rule', 'User Settings',
      'Notifications Settings', 'Storage Settings',
    ]));
  });

  test('enterprise offers them, without shortcut hints nothing implements', () => {
    mock.enterprise = true;
    openPalette();
    const shown = labels();
    expect(shown).toEqual(expect.arrayContaining([
      'Go to Cases', 'Go to Notebooks', 'Go to Hunts', 'Go to Automation',
      'Open pivt Assistant', 'Create New Case', 'Case Settings', 'AI & pivt Settings',
    ]));
    expect(shown).not.toContain('Go to Playbooks');
    expect(screen.queryByText('G C')).toBeNull();
    expect(screen.queryByText('G S')).toBeNull();
  });

  test('permissions still filter (including Home, Access Control anyPermission, Log Sources fallback, and melod:chat)', () => {
    mock.enterprise = true;
    mock.perms = new Set(['search:view']);
    openPalette();
    expect(labels()).toEqual(['Go to Home', 'Go to Search', 'Go to Reports', 'User Settings']);

    cleanup();
    // Without dashboards:view or search:view, Home is hidden; groups:view opens Access Control; credentials:view opens Log Sources
    mock.perms = new Set(['groups:view', 'credentials:view']);
    openPalette();
    const shown = labels();
    expect(shown).not.toContain('Go to Home');
    expect(shown).toContain('Access Control');
    expect(shown).toContain('Go to Log Sources');
    expect(shown).not.toContain('Open pivt Assistant');
  });

  test('a create command also needs the view permission of the page it lands on', () => {
    mock.enterprise = true;
    mock.perms = new Set(['cases:create', 'notebooks:create']);
    openPalette();
    expect(labels()).toEqual(['User Settings']);
    cleanup();
    mock.perms = new Set(['cases:view', 'cases:create', 'notebooks:view', 'notebooks:create']);
    openPalette();
    expect(labels()).toEqual(expect.arrayContaining(['Create New Case', 'Create New Notebook']));
  });

  test('PIVT commands require capabilities.melod + melod:chat and AI Settings hides from demo users', () => {
    mock.enterprise = true;
    mock.perms = new Set(['settings:ai', 'melod:chat']);
    mock.isDemoUser = true;
    openPalette();
    expect(labels()).toContain('Open pivt Assistant');
    expect(labels()).not.toContain('AI & pivt Settings');

    cleanup();
    mock.isDemoUser = false;
    mock.perms = new Set(['settings:ai']);
    openPalette();
    expect(labels()).not.toContain('Open pivt Assistant');
    expect(labels()).toContain('AI & pivt Settings');
  });

  test('opens with uppercase K (Caps Lock) and ignores Shift+Ctrl+K', () => {
    mock.enterprise = false;
    render(
      <MemoryRouter initialEntries={['/rules/coverage']}>
        <CommandPalette />
        <Routes><Route path="*" element={<Probe />} /></Routes>
      </MemoryRouter>,
    );
    act(() => {
      fireEvent.keyDown(document, { key: 'K', ctrlKey: true, shiftKey: true });
    });
    expect(screen.queryByRole('option')).toBeNull();
    act(() => {
      fireEvent.keyDown(document, { key: 'K', ctrlKey: true });
    });
    expect(screen.getAllByRole('option').length).toBeGreaterThan(0);
  });

  test('Create New Case opens the inbox with the New investigation state', () => {
    mock.enterprise = true;
    openPalette();
    act(() => {
      fireEvent.click(screen.getByRole('option', { name: 'Create New Case' }));
    });
    expect(landed).toEqual({ pathname: '/inbox', state: { openNewCase: true } });
  });
});
