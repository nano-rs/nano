// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
/**
 * Agent Lane API key preset, badge pill, Connect card, and nano/spool sidebar hiding tests.
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

const perms = vi.hoisted(() => ({ value: new Set<string>() }));
const envState = vi.hoisted(() => ({
  agentLane: true,
  storageEngine: 'nanostore' as string | undefined,
}));
const apiMock = vi.hoisted(() => ({
  listApiKeys: vi.fn(),
  listPermissions: vi.fn(),
  createApiKey: vi.fn(),
  getApiKeyUsage: vi.fn(),
  getApiKeyOwnerClamp: vi.fn(),
}));

vi.mock('@/lib/api', () => ({ api: apiMock }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => perms.value.has(p) }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: envState.agentLane ? 'enterprise' : 'open',
    version: 'test',
    capabilities: { agentLane: envState.agentLane },
  }),
}));
vi.mock('@/hooks/use-air-gap', () => ({
  useDeploymentFlags: () => ({
    airGap: false,
    managed: false,
    aiGateway: false,
    storageEngine: envState.storageEngine,
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

import type { PermissionInfo } from '@/lib/api';
import { CreateApiKeyDialog } from './CreateApiKeyDialog';
import { ApiKeysView } from './ApiKeysView';
import { ForgeAgentBundleSheet } from '@/components/parser/ForgeAgentBundleSheet';
import { AGENT_PRESET_PERMISSIONS, agentPresetGranted, agentPresetMissing, canUseAgentPreset } from './admin-preset';
import { SETTINGS_SECTIONS, isSectionVisible } from '@/components/layout/settings/sections';

const FULL_CATALOGUE: PermissionInfo[] = [
  'search:execute',
  'search:sql',
  'detections:view',
  'enrichments:view',
  'dashboards:view',
  'log_sources:view',
  'audit:view',
  'users:edit',
  'apikeys:create',
  'apikeys:view',
].map(id => ({
  id,
  name: id,
  category: id.split(':')[0],
  description: id,
}));

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

afterEach(() => {
  cleanup();
  perms.value = new Set();
  envState.agentLane = true;
  envState.storageEngine = 'nanostore';
  window.history.replaceState({}, '', '/');
  vi.clearAllMocks();
});

describe('Agent Lane API key preset (CreateApiKeyDialog)', () => {
  it('selects Agent Lane (AI) preset, shows read-only scope summary, requires expiry, and submits preset=agent', async () => {
    perms.value = new Set(FULL_CATALOGUE.map(p => p.id));
    apiMock.createApiKey.mockResolvedValue({
      id: 'key_01',
      key: 'nano_secret_agent_value',
      name: 'claude-soc',
      key_prefix: 'nano_sec',
      created_at: '2026-12-23T00:00:00Z',
      agent_lane: true,
    });
    const onCreated = vi.fn();

    render(<CreateApiKeyDialog open permissions={FULL_CATALOGUE} onClose={vi.fn()} onCreated={onCreated} />);
    fireEvent.change(screen.getByPlaceholderText('e.g. ci-deploy-robot'), { target: { value: 'claude-soc' } });
    fireEvent.click(screen.getByTestId('agent-preset'));

    const summary = screen.getByTestId('agent-preset-summary');
    expect(summary.textContent).toContain('isolated Agent Lane pool');
    expect(summary.textContent).toContain('never audit logs');
    for (const perm of AGENT_PRESET_PERMISSIONS) {
      expect(summary.textContent).toContain(perm);
    }
    expect(summary.textContent).not.toContain('audit:view');
    // Preset keys must expire; "Never" is omitted.
    expect(screen.queryByRole('button', { name: 'Never' })).toBeNull();

    const submit = screen.getByRole('button', { name: /create key/i }) as HTMLButtonElement;
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);

    await waitFor(() => expect(onCreated).toHaveBeenCalled());
    const body = apiMock.createApiKey.mock.calls[0][0];
    expect(body.preset).toBe('agent');
    expect(body.permissions).toEqual([]);
    expect(typeof body.expires_at).toBe('string');
  });

  it('disables Agent Lane (AI) card when creator lacks search:sql', () => {
    perms.value = new Set(['search:execute', 'detections:view', 'enrichments:view', 'dashboards:view', 'log_sources:view']);
    render(<CreateApiKeyDialog open permissions={FULL_CATALOGUE} onClose={vi.fn()} onCreated={vi.fn()} />);

    const card = screen.getByTestId('agent-preset') as HTMLButtonElement;
    expect(card.disabled).toBe(true);
    expect(screen.getByTestId('agent-preset-unavailable').textContent).toContain('search:sql');
    expect(agentPresetMissing(FULL_CATALOGUE, p => perms.value.has(p))).toEqual(['search:sql']);
    expect(canUseAgentPreset(FULL_CATALOGUE, p => perms.value.has(p))).toBe(false);
    expect(agentPresetGranted(FULL_CATALOGUE)).toHaveLength(6);
  });

  it('hides Agent Lane (AI) preset and collapses radiogroup to 2 columns on Open-Core and ClickHouse deployments', () => {
    perms.value = new Set(FULL_CATALOGUE.map(p => p.id));

    // Open-Core (agentLane capability off)
    envState.agentLane = false;
    envState.storageEngine = 'nanostore';
    render(<CreateApiKeyDialog open permissions={FULL_CATALOGUE} onClose={vi.fn()} onCreated={vi.fn()} />);
    expect(screen.queryByTestId('agent-preset')).toBeNull();
    expect(screen.queryByTestId('agent-preset-unavailable')).toBeNull();
    expect(screen.getByRole('radiogroup', { name: 'Access' }).className).toContain('grid-cols-2');
    cleanup();

    // ClickHouse (storageEngine !== 'nanostore')
    envState.agentLane = true;
    envState.storageEngine = 'clickhouse';
    render(<CreateApiKeyDialog open permissions={FULL_CATALOGUE} onClose={vi.fn()} onCreated={vi.fn()} />);
    expect(screen.queryByTestId('agent-preset')).toBeNull();
    expect(screen.getByRole('radiogroup', { name: 'Access' }).className).toContain('grid-cols-2');
    cleanup();

    // nano/spool + enterprise capability on -> 3-column chooser with Agent Lane (AI)
    envState.agentLane = true;
    envState.storageEngine = 'nanostore';
    render(<CreateApiKeyDialog open permissions={FULL_CATALOGUE} onClose={vi.fn()} onCreated={vi.fn()} />);
    expect(screen.getByTestId('agent-preset')).toBeTruthy();
    expect(screen.getByRole('radiogroup', { name: 'Access' }).className).toContain('grid-cols-3');
  });
});

describe('ApiKeysView Agent Lane badge & Connect card', () => {
  it('shows Agent Lane pill, Connect your AI agent card, and auto-selects newly created keys', async () => {
    perms.value = new Set(FULL_CATALOGUE.map(p => p.id));
    apiMock.listPermissions.mockResolvedValue(FULL_CATALOGUE);
    apiMock.getApiKeyUsage.mockResolvedValue({ days: 14, total: 0, series: [] });
    apiMock.getApiKeyOwnerClamp.mockResolvedValue({ mode: 'enforce' });
    const existingKey = {
      id: 'key_agent_1',
      name: 'codex-hunter',
      description: 'Read-only hunting agent',
      key_prefix: 'abcd1234',
      permissions: [...AGENT_PRESET_PERMISSIONS],
      enabled: true,
      expires_at: '2027-03-01T00:00:00Z',
      created_at: '2026-12-23T00:00:00Z',
      agent_lane: true,
    };
    const createdKeySummary = {
      id: 'key_agent_2',
      name: 'claude-live',
      description: '',
      key_prefix: 'revealed',
      permissions: [...AGENT_PRESET_PERMISSIONS],
      enabled: true,
      expires_at: '2027-03-23T00:00:00Z',
      created_at: '2026-12-23T00:00:00Z',
      agent_lane: true,
    };
    apiMock.listApiKeys
      .mockResolvedValueOnce({ total: 1, api_keys: [existingKey] })
      .mockResolvedValueOnce({ total: 2, api_keys: [existingKey, createdKeySummary] });
    apiMock.createApiKey.mockResolvedValue({
      id: 'key_agent_2',
      key: 'revealed_agent_secret_xyz',
      name: 'claude-live',
      key_prefix: 'revealed',
      created_at: '2026-12-23T00:00:00Z',
      agent_lane: true,
    });

    render(
      <MemoryRouter>
        <ApiKeysView />
      </MemoryRouter>,
    );

    const pills = await screen.findAllByTestId('agent-lane-key-pill');
    expect(pills.length).toBeGreaterThanOrEqual(2); // list row + detail header

    const detailConnect = screen.getByTestId('agent-lane-connect-card');
    expect(detailConnect.textContent).toContain('Connect your AI agent');
    expect(detailConnect.textContent).toContain('/api/agentlane/schema');
    expect(detailConnect.textContent).toContain('/api/agentlane/sql');
    expect(detailConnect.textContent).toContain('/api/agentlane/npl');
    expect(detailConnect.textContent).toContain('<your-api-key>');
    expect(detailConnect.textContent).not.toMatch(/\bnanostore\b/i);

    // Create a new Agent Lane key and verify reveal-once card embeds the live secret once
    // and the newly created key is automatically selected in the master/detail view.
    fireEvent.click(screen.getByTitle('New API key'));
    fireEvent.change(await screen.findByPlaceholderText('e.g. ci-deploy-robot'), {
      target: { value: 'claude-live' },
    });
    fireEvent.click(screen.getByTestId('agent-preset'));
    fireEvent.click(screen.getByRole('button', { name: /create key/i }));

    const revealCard = await screen.findByTestId('api-key-reveal-card');
    expect(within(revealCard).getByTestId('agent-lane-key-pill')).toBeTruthy();
    const revealConnect = within(revealCard).getByTestId('agent-lane-connect-card');
    expect(revealConnect.textContent).toContain('revealed_agent_secret_xyz');
    expect(revealConnect.textContent).toContain('/api/agentlane/schema');

    // Newly created key is auto-selected in the detail pane.
    await waitFor(() => {
      const selectedRow = screen.getAllByTestId('api-key-row').find(r => r.getAttribute('data-key-id') === 'key_agent_2');
      expect(selectedRow?.className).toContain('bg-foreground/[0.04]');
    });
  });

  it('preserves hosted /t/acme base path in copied Agent Lane and Forge curl snippets', async () => {
    window.history.replaceState({}, '', '/t/acme/settings/access-control?tab=api-keys');
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    });

    perms.value = new Set(FULL_CATALOGUE.map(p => p.id));
    apiMock.listPermissions.mockResolvedValue(FULL_CATALOGUE);
    apiMock.getApiKeyUsage.mockResolvedValue({ days: 14, total: 0, series: [] });
    apiMock.getApiKeyOwnerClamp.mockResolvedValue({ mode: 'enforce' });
    apiMock.listApiKeys.mockResolvedValue({
      total: 1,
      api_keys: [
        {
          id: 'key_agent_enclave',
          name: 'acme-agent',
          key_prefix: 'acme1234',
          permissions: [...AGENT_PRESET_PERMISSIONS],
          enabled: true,
          expires_at: '2027-03-01T00:00:00Z',
          created_at: '2026-12-23T00:00:00Z',
          agent_lane: true,
        },
      ],
    });

    render(
      <MemoryRouter>
        <ApiKeysView />
      </MemoryRouter>,
    );

    const schemaRow = await screen.findByTestId('agent-lane-snippet-schema');
    const sqlRow = screen.getByTestId('agent-lane-snippet-sql');
    const nplRow = screen.getByTestId('agent-lane-snippet-npl');

    expect(schemaRow.textContent).toContain('/t/acme/api/agentlane/schema');
    expect(sqlRow.textContent).toContain('/t/acme/api/agentlane/sql');
    expect(nplRow.textContent).toContain('/t/acme/api/agentlane/npl');

    fireEvent.click(within(schemaRow).getByRole('button', { name: /copy/i }));
    fireEvent.click(within(sqlRow).getByRole('button', { name: /copy/i }));
    fireEvent.click(within(nplRow).getByRole('button', { name: /copy/i }));

    expect(writeText).toHaveBeenNthCalledWith(1, expect.stringContaining('/t/acme/api/agentlane/schema'));
    expect(writeText).toHaveBeenNthCalledWith(2, expect.stringContaining('/t/acme/api/agentlane/sql'));
    expect(writeText).toHaveBeenNthCalledWith(3, expect.stringContaining('/t/acme/api/agentlane/npl'));

    // ForgeAgentBundleSheet also preserves /t/acme in validate/promote curl commands.
    cleanup();
    render(
      <ForgeAgentBundleSheet
        open
        onOpenChange={vi.fn()}
        logSourceSlug="acme_firewall"
        samples={['{"event":"allow"}']}
      />,
    );
    const preview = await screen.findByTestId('forge-agent-bundle-preview');
    expect(preview.textContent).toContain('/t/acme/api/parsers/forge/validate');
    expect(preview.textContent).toContain('/t/acme/api/parsers/forge/promote');
  });

  it('shows unavailable notice instead of Agent Lane connect card when Agent Lane is paused/unavailable or on ClickHouse', async () => {
    perms.value = new Set(FULL_CATALOGUE.map(p => p.id));
    apiMock.listPermissions.mockResolvedValue(FULL_CATALOGUE);
    apiMock.getApiKeyUsage.mockResolvedValue({ days: 14, total: 0, series: [] });
    apiMock.getApiKeyOwnerClamp.mockResolvedValue({ mode: 'enforce' });
    apiMock.listApiKeys.mockResolvedValue({
      total: 1,
      api_keys: [
        {
          id: 'key_agent_paused',
          name: 'paused-agent',
          key_prefix: 'abcd1234',
          permissions: [...AGENT_PRESET_PERMISSIONS],
          enabled: true,
          expires_at: '2027-03-01T00:00:00Z',
          created_at: '2026-12-23T00:00:00Z',
          agent_lane: true,
        },
      ],
    });

    // Open-Core / license paused
    envState.agentLane = false;
    envState.storageEngine = 'nanostore';
    render(
      <MemoryRouter>
        <ApiKeysView />
      </MemoryRouter>,
    );
    const notice = await screen.findByTestId('agent-lane-unavailable-notice');
    expect(notice.textContent).toContain('paused or unavailable');
    expect(screen.queryByTestId('agent-lane-connect-card')).toBeNull();
    cleanup();

    // ClickHouse
    envState.agentLane = true;
    envState.storageEngine = 'clickhouse';
    render(
      <MemoryRouter>
        <ApiKeysView />
      </MemoryRouter>,
    );
    const chNotice = await screen.findByTestId('agent-lane-unavailable-notice');
    expect(chNotice.textContent).toContain('ClickHouse');
    expect(screen.queryByTestId('agent-lane-connect-card')).toBeNull();
  });
});

describe('Settings sidebar hides standalone Agent Lane on nano/spool and while loading', () => {
  it('shows agentlane section only when storageEngine is confirmed clickhouse (fail-closed while loading)', () => {
    const section = SETTINGS_SECTIONS.find(s => s.id === 'agentlane')!;
    const baseCtx = {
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
      },
      edition: 'enterprise' as const,
      isDemoUser: false,
      isAirGap: false,
      hasPermission: () => true,
      hasAnyPermission: () => true,
    };

    expect(isSectionVisible(section, { ...baseCtx, storageEngine: 'nanostore' })).toBe(false);
    expect(isSectionVisible(section, { ...baseCtx, storageEngine: 'clickhouse' })).toBe(true);
    expect(isSectionVisible(section, baseCtx)).toBe(false);
  });
});
