// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  BaselinesApi,
  type BaselineDefinitionItem,
  type BaselineDefinitionsListResponse,
  type SyncBaselineDefinitionsResponse,
} from '@/lib/api/baselines';

const mocks = vi.hoisted(() => ({
  toast: vi.fn(),
  listDefinitions: vi.fn(),
  createDefinition: vi.fn(),
  updateDefinition: vi.fn(),
  deleteDefinition: vi.fn(),
  syncDefinitions: vi.fn(),
  getHealth: vi.fn(),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mocks.toast }),
}));

vi.mock('@/lib/api', () => ({
  api: {
    baselines: {
      listDefinitions: (...args: unknown[]) => mocks.listDefinitions(...args),
      createDefinition: (...args: unknown[]) => mocks.createDefinition(...args),
      updateDefinition: (...args: unknown[]) => mocks.updateDefinition(...args),
      deleteDefinition: (...args: unknown[]) => mocks.deleteDefinition(...args),
      syncDefinitions: (...args: unknown[]) => mocks.syncDefinitions(...args),
      getHealth: (...args: unknown[]) => mocks.getHealth(...args),
    },
  },
}));

import { BaselineDefinitionsTab } from './BaselineDefinitionsTab';

const BUILTIN_DEF: BaselineDefinitionItem = {
  slug: 'process.host_parent_child',
  version: 2,
  origin: 'builtin',
  channelId: null,
  name: 'Parent to child process',
  description: 'Flags unusual parent-to-child process spawn trees on endpoints.',
  family: 'process',
  mode: 'categorical',
  privileged: false,
  enabled: true,
  shadow: false,
  defaultEnabled: true,
  defaultShadow: false,
  spec: null,
  updatedBy: null,
  createdAt: '2026-12-01T00:00:00Z',
  updatedAt: '2026-12-20T10:00:00Z',
};

const PACK_DEF: BaselineDefinitionItem = {
  slug: 'cloud.s3_bucket_fanout',
  version: 3,
  origin: 'channel',
  channelId: 'baselines.main',
  name: 'S3 bucket access fan-out',
  description: 'Detects principals enumerating an unusual number of distinct S3 buckets.',
  family: 'cloud_iam',
  mode: 'cardinality',
  privileged: true,
  enabled: true,
  shadow: true,
  defaultEnabled: true,
  defaultShadow: true,
  spec: {
    match: {
      class_uids: [6003],
      source_types: ['aws_cloudtrail'],
      where: [{ field: 'api.service.name', op: 'eq', value: 's3' }],
    },
    subject: {
      fields: ['actor.user.uid', 'actor.user.name'],
      kind: 'iam_role',
      normalizer: 'lower',
    },
    object: {
      fields: ['resources.uid'],
      join: null,
      normalizer: 'lower',
    },
    metric: null,
    thresholds: {
      min_active_days: 5,
      surprise_floor_bits: 7,
      fanout_threshold: 12,
      fleet_common_damping: true,
    },
    limits: {
      max_edges_per_tenant: 25000,
    },
  },
  updatedBy: 'channel-sync',
  createdAt: '2026-12-10T00:00:00Z',
  updatedAt: '2026-12-22T08:00:00Z',
};

const CUSTOM_DEF: BaselineDefinitionItem = {
  slug: 'snowflake_schema_fanout',
  version: 1,
  origin: 'custom',
  channelId: null,
  name: 'Snowflake schema fan-out',
  description: 'Detects warehouse users querying unusual Snowflake schemas.',
  family: 'custom',
  mode: 'categorical',
  privileged: false,
  enabled: false,
  shadow: true,
  defaultEnabled: true,
  defaultShadow: false,
  spec: {
    match: {
      class_uids: [6003],
      source_types: ['snowflake'],
      where: [{ field: 'api.operation', op: 'in', values: ['SELECT', 'COPY'] }],
    },
    subject: {
      fields: ['actor.user.name'],
      kind: 'user',
      normalizer: 'lower',
    },
    object: {
      fields: ['unmapped.schema_name'],
      join: null,
      normalizer: 'lower',
    },
    metric: null,
    thresholds: {
      min_active_days: 3,
      surprise_floor_bits: 6,
      fleet_common_damping: true,
    },
  },
  updatedBy: 'alice@example.com',
  createdAt: '2026-12-21T00:00:00Z',
  updatedAt: '2026-12-22T12:00:00Z',
};

const SAMPLE_RESPONSE: BaselineDefinitionsListResponse = {
  items: [BUILTIN_DEF, PACK_DEF, CUSTOM_DEF],
  total: 3,
  enabledCount: 2,
  shadowCount: 2,
  builtinCount: 1,
  channelCount: 1,
  customCount: 1,
  channelStatus: {
    channelId: 'baselines.main',
    installedSequence: 42,
    installedCommit: 'abc1234',
    lastCheckedAt: '2026-12-23T15:00:00Z',
    lastAppliedAt: '2026-12-23T14:30:00Z',
    lastError: null,
  },
};

const SYNC_RESPONSE: SyncBaselineDefinitionsResponse = {
  channelId: 'baselines.main',
  outcome: 'applied',
  added: 2,
  updated: 1,
  unchanged: 9,
  pushedEndpoints: 2,
  pushErrors: [],
};

function renderTab() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <BaselineDefinitionsTab />
    </QueryClientProvider>,
  );
}

async function selectRadixOption(trigger: HTMLElement, optionName: string | RegExp) {
  fireEvent.click(trigger);
  fireEvent.click(await screen.findByRole('option', { name: optionName }));
}

beforeEach(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
  Element.prototype.scrollIntoView = vi.fn();
  Element.prototype.hasPointerCapture = () => false;
  Element.prototype.setPointerCapture = () => {};
  Element.prototype.releasePointerCapture = () => {};
  Object.defineProperty(window, 'matchMedia', {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
  mocks.toast.mockReset();
  mocks.listDefinitions.mockReset().mockResolvedValue(SAMPLE_RESPONSE);
  mocks.createDefinition.mockReset().mockImplementation(async (body) => ({
    slug: body.slug,
    version: 1,
    origin: 'custom',
    channelId: null,
    name: body.name,
    description: body.description ?? '',
    family: body.family,
    mode: body.mode,
    privileged: Boolean(body.privileged),
    enabled: body.enabled ?? true,
    shadow: body.shadow ?? false,
    defaultEnabled: true,
    defaultShadow: false,
    spec: body.spec,
    updatedBy: 'analyst@example.com',
    createdAt: '2026-12-23T16:00:00Z',
    updatedAt: '2026-12-23T16:00:00Z',
  }));
  mocks.updateDefinition.mockReset().mockImplementation(async (slug: string, patch) => {
    const existing = SAMPLE_RESPONSE.items.find((it) => it.slug === slug) ?? CUSTOM_DEF;
    return { ...existing, ...patch };
  });
  mocks.deleteDefinition.mockReset().mockResolvedValue(undefined);
  mocks.syncDefinitions.mockReset().mockResolvedValue(SYNC_RESPONSE);
  mocks.getHealth.mockReset().mockResolvedValue({
    windowDays: 30,
    overall: {
      confirmed: 2,
      benignFp: 6,
      precisionAtEscalation: 0.25,
      wilsonLowerBound: 0.07,
      totalEscalated: 8,
      totalTriaged: 12,
      totalAutoSuppressed: 0,
      escalationRate: 0.67,
      abstainRate: 0.08,
    },
    byRelation: [
      {
        relation: BUILTIN_DEF.slug,
        definitionName: BUILTIN_DEF.name,
        origin: 'builtin',
        channelId: null,
        family: 'process',
        shadow: false,
        enabled: true,
        confirmed: 2,
        benignFp: 6,
        ruledTotal: 8,
        autoSuppressedCount: 0,
        precision: 0.25,
        wilsonLowerBound: 0.07,
        wilsonUpperBound: 0.27,
        singleRelationRulings: 10,
        noisy: true,
        recommendedShadowDemotion: true,
        recommendedAction: 'move_to_shadow',
      },
    ],
    byPack: [
      {
        pack: 'builtin',
        definitionCount: 1,
        noisyCount: 1,
        confirmed: 2,
        benignFp: 6,
        ruledTotal: 8,
        autoSuppressedCount: 0,
        precision: 0.25,
        wilsonLowerBound: 0.07,
      },
    ],
    noisyEntities: [],
    activeChangeWindowsCount: 0,
    activeAgentSuppressionsCount: 0,
  });
});

afterEach(cleanup);

describe('BaselineDefinitionsTab', () => {
  it('lists built-in, pack, and custom definitions with quiet footer and Radix source/family/state/search filters', async () => {
    renderTab();

    const rows = await screen.findAllByTestId('baseline-definition-row');
    expect(rows).toHaveLength(3);

    expect(screen.getByTestId('definitions-count-footer').textContent).toContain('3 of 3 baselines');
    expect(screen.getByTestId('definitions-channel-status').textContent).toContain(
      'Synced from baselines.main (#42)',
    );

    // Built-in & pack cannot be deleted in inline inspector; custom has edit + delete
    fireEvent.click(rows[0]);
    let inspector = await screen.findByTestId('definition-inspector-card');
    expect(within(inspector).queryByTestId(`delete-definition-${BUILTIN_DEF.slug}`)).toBeNull();
    fireEvent.click(rows[1]);
    inspector = await screen.findByTestId('definition-inspector-card');
    expect(within(inspector).queryByTestId(`delete-definition-${PACK_DEF.slug}`)).toBeNull();
    fireEvent.click(rows[2]);
    inspector = await screen.findByTestId('definition-inspector-card');
    expect(within(inspector).getByTestId(`delete-definition-${CUSTOM_DEF.slug}`)).toBeTruthy();
    fireEvent.click(within(inspector).getByTestId('definition-inspector-close'));

    // Filter by Source: Pack via Radix Select
    await selectRadixOption(screen.getByLabelText('Definition source filter'), 'Pack');
    expect(screen.getAllByTestId('baseline-definition-row')).toHaveLength(1);
    expect(screen.getByText('S3 bucket access fan-out')).toBeTruthy();

    // Reset source to All sources and filter by Family: Custom
    await selectRadixOption(screen.getByLabelText('Definition source filter'), 'All sources');
    await selectRadixOption(screen.getByLabelText('Definition family filter'), 'Custom');
    expect(screen.getAllByTestId('baseline-definition-row')).toHaveLength(1);
    expect(screen.getByText('Snowflake schema fan-out')).toBeTruthy();

    // Reset family to All and filter by State: Disabled
    await selectRadixOption(screen.getByLabelText('Definition family filter'), 'All families');
    await selectRadixOption(screen.getByLabelText('Definition state filter'), 'Disabled');
    expect(screen.getAllByTestId('baseline-definition-row')).toHaveLength(1);
    expect(screen.getByText('Snowflake schema fan-out')).toBeTruthy();

    // Reset state to All and search by description/slug
    await selectRadixOption(screen.getByLabelText('Definition state filter'), 'All states');
    fireEvent.change(screen.getByLabelText('Search baseline definitions'), {
      target: { value: 'parent_child' },
    });
    expect(screen.getAllByTestId('baseline-definition-row')).toHaveLength(1);
    expect(screen.getByText('Parent to child process')).toBeTruthy();
  });

  it('toggles Enabled switch in table and Shadow/Live delivery in inline inspector via PATCH', async () => {
    renderTab();
    const rows = await screen.findAllByTestId('baseline-definition-row');

    const enableSwitch = screen.getByTestId(`enable-switch-${CUSTOM_DEF.slug}`);
    expect(enableSwitch.getAttribute('role')).toBe('switch');
    expect(enableSwitch.getAttribute('aria-checked')).toBe('false');

    fireEvent.click(enableSwitch);
    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith(CUSTOM_DEF.slug, { enabled: true });
    });

    // Click pack row -> switch Shadow -> Live inside inline inspector
    fireEvent.click(rows[1]);
    const packInspector = await screen.findByTestId('definition-inspector-card');
    fireEvent.click(within(packInspector).getByTestId(`delivery-live-${PACK_DEF.slug}`));
    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith(PACK_DEF.slug, { shadow: false });
    });

    // Click built-in row -> switch Live -> Shadow inside inline inspector
    fireEvent.click(rows[0]);
    const builtinInspector = await screen.findByTestId('definition-inspector-card');
    fireEvent.click(within(builtinInspector).getByTestId(`delivery-shadow-${BUILTIN_DEF.slug}`));
    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith(BUILTIN_DEF.slug, { shadow: true });
    });
  });

  it('syncs baseline packs via POST /sync and renders result banner', async () => {
    renderTab();
    await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(screen.getByTestId('sync-baseline-packs-btn'));

    await waitFor(() => {
      expect(mocks.syncDefinitions).toHaveBeenCalledTimes(1);
    });
    const banner = await screen.findByTestId('sync-packs-result');
    expect(banner.textContent).toContain('+2 added');
    expect(banner.textContent).toContain('1 updated');
    expect(banner.textContent).toContain('pushed to 2 endpoints');
  });

  it('creates a custom X->Y baseline via FormSheet, validates forbidden class UIDs 2004/2099, and sends POST payload', async () => {
    renderTab();
    await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(screen.getByTestId('new-baseline-definition-btn'));
    const sheet = await screen.findByTestId('baseline-definition-form-sheet');

    // Click starter preset "Process → Domain"
    fireEvent.click(within(sheet).getByTestId('definition-preset-process_domain'));
    expect(within(sheet).getByTestId('definition-plain-preview').textContent).toContain(
      'query.hostname',
    );
    expect((within(sheet).getByLabelText('OCSF Class UIDs') as HTMLInputElement).value).toBe('4003');

    // Open Advanced options to inspect auto-derived Slug & add a where clause
    fireEvent.click(within(sheet).getByTestId('definition-advanced-toggle'));
    expect((within(sheet).getByLabelText('Slug') as HTMLInputElement).value).toBe(
      'process_to_external_domain',
    );

    // Verify forbidden class UID 2004 is rejected inline
    fireEvent.change(within(sheet).getByLabelText('OCSF Class UIDs'), {
      target: { value: '2004, 4003' },
    });
    fireEvent.click(within(sheet).getByRole('button', { name: 'Create baseline' }));
    expect(await within(sheet).findByText(/2004 forbidden/i)).toBeTruthy();
    expect(mocks.createDefinition).not.toHaveBeenCalled();

    // Fix class UID and add a where clause
    fireEvent.change(within(sheet).getByLabelText('OCSF Class UIDs'), {
      target: { value: '4003' },
    });
    fireEvent.click(within(sheet).getByTestId('add-where-clause-btn'));
    fireEvent.change(within(sheet).getByLabelText('Where clause 1 field'), {
      target: { value: 'status_id' },
    });
    fireEvent.change(within(sheet).getByLabelText('Where clause 1 value'), {
      target: { value: '1' },
    });

    fireEvent.click(within(sheet).getByRole('button', { name: 'Create baseline' }));

    await waitFor(() => {
      expect(mocks.createDefinition).toHaveBeenCalledWith(
        expect.objectContaining({
          slug: 'process_to_external_domain',
          name: 'Process to external domain',
          family: 'network',
          mode: 'categorical',
          enabled: true,
          shadow: false,
          spec: expect.objectContaining({
            match: expect.objectContaining({
              class_uids: [4003],
              where: [{ field: 'status_id', op: 'eq', value: '1' }],
            }),
            subject: expect.objectContaining({
              fields: ['actor.process.name', 'device.hostname'],
              kind: 'process',
              normalizer: 'basename',
            }),
            object: expect.objectContaining({
              fields: ['query.hostname'],
              normalizer: 'registered_domain',
            }),
          }),
        }),
      );
    });
  });

  it('edits and deletes a custom baseline definition via inline inspector with ConfirmDialog', async () => {
    renderTab();
    const rows = await screen.findAllByTestId('baseline-definition-row');

    // Select custom row -> click Edit inside inline inspector card
    fireEvent.click(rows[2]);
    const inspector = await screen.findByTestId('definition-inspector-card');
    fireEvent.click(within(inspector).getByTestId(`edit-definition-${CUSTOM_DEF.slug}`));
    const sheet = await screen.findByTestId('baseline-definition-form-sheet');
    fireEvent.click(within(sheet).getByTestId('definition-advanced-toggle'));
    const slugInput = within(sheet).getByLabelText('Slug') as HTMLInputElement;
    expect(slugInput.disabled).toBe(true);
    expect(slugInput.value).toBe('snowflake_schema_fanout');

    fireEvent.change(within(sheet).getByLabelText('Name'), {
      target: { value: 'Snowflake schema access' },
    });
    fireEvent.click(within(sheet).getByRole('button', { name: 'Save changes' }));

    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith(
        'snowflake_schema_fanout',
        expect.objectContaining({
          name: 'Snowflake schema access',
          family: 'custom',
          mode: 'categorical',
        }),
      );
    });

    // Delete custom definition from inline inspector with ConfirmDialog
    fireEvent.click(within(inspector).getByTestId(`delete-definition-${CUSTOM_DEF.slug}`));
    const confirmBtn = await screen.findByRole('button', { name: 'Delete baseline' });
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(mocks.deleteDefinition).toHaveBeenCalledWith('snowflake_schema_fanout');
    });
  });

  it('opens inline inspector and read-only DetailSheet on pack row click and clones pack item as custom', async () => {
    renderTab();
    const rows = await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(rows[1]);
    const inspector = await screen.findByTestId('definition-inspector-card');
    expect(within(inspector).getByText('class_uid 6003')).toBeTruthy();
    expect(
      within(inspector).getByText('actor.user.uid, actor.user.name -> resources.uid'),
    ).toBeTruthy();

    fireEvent.click(within(inspector).getByTestId(`inspect-definition-${PACK_DEF.slug}`));
    const detail = await screen.findByTestId('baseline-definition-detail-sheet');
    expect(within(detail).getByText('aws_cloudtrail')).toBeTruthy();
    expect(within(detail).getByText('resources.uid, lower')).toBeTruthy();

    fireEvent.click(within(detail).getByTestId('clone-as-custom-btn'));

    const form = await screen.findByTestId('baseline-definition-form-sheet');
    fireEvent.click(within(form).getByTestId('definition-advanced-toggle'));
    expect((within(form).getByLabelText('Slug') as HTMLInputElement).value).toBe(
      'cloud_s3_bucket_fanout_custom',
    );
    expect((within(form).getByLabelText('OCSF Class UIDs') as HTMLInputElement).value).toBe('6003');
  });

  it('creates a volume mode baseline using metric field instead of object fields', async () => {
    renderTab();
    await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(screen.getByTestId('new-baseline-definition-btn'));
    const sheet = await screen.findByTestId('baseline-definition-form-sheet');

    fireEvent.click(within(sheet).getByTestId('definition-preset-data_volume_exfil'));
    expect((within(sheet).getByLabelText('Metric field') as HTMLInputElement).value).toBe(
      'traffic.bytes_out',
    );
    expect(within(sheet).queryByLabelText('Object fields')).toBeNull();

    fireEvent.click(within(sheet).getByRole('button', { name: 'Create baseline' }));

    await waitFor(() => {
      expect(mocks.createDefinition).toHaveBeenCalledWith(
        expect.objectContaining({
          slug: 'host_outbound_bytes_spike',
          mode: 'volume',
          spec: expect.objectContaining({
            object: null,
            metric: { field: 'traffic.bytes_out' },
            thresholds: expect.objectContaining({
              burst_multiplier: 4,
              burst_floor: 10485760,
            }),
          }),
        }),
      );
    });
  });

  it('enforces 1:1 threshold bounds matching backend definitions.rs and nano-spool caps', async () => {
    renderTab();
    await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(screen.getByTestId('new-baseline-definition-btn'));
    const sheet = await screen.findByTestId('baseline-definition-form-sheet');

    // Start from valid preset, switch to cardinality mode, and open Advanced -> Thresholds
    fireEvent.click(within(sheet).getByTestId('definition-preset-process_domain'));
    await selectRadixOption(within(sheet).getByLabelText('Mode'), 'Cardinality fan-out');
    fireEvent.click(within(sheet).getByTestId('definition-advanced-toggle'));
    fireEvent.click(within(sheet).getByRole('button', { name: /Thresholds & Safety Limits/i }));

    const minDaysInput = within(sheet).getByLabelText('min_active_days') as HTMLInputElement;
    const fanoutInput = within(sheet).getByLabelText('fanout_threshold') as HTMLInputElement;
    expect(minDaysInput.min).toBe('1');
    expect(minDaysInput.max).toBe('90');
    expect(fanoutInput.min).toBe('2');
    expect(fanoutInput.max).toBe('512');

    const formEl = sheet.querySelector('form')!;

    // min_active_days > 90 must fail inline validation (and never submit)
    fireEvent.change(minDaysInput, { target: { value: '91' } });
    fireEvent.submit(formEl);
    expect(await within(sheet).findByText(/min_active_days 1-90/i)).toBeTruthy();
    expect(mocks.createDefinition).not.toHaveBeenCalled();

    // Fix min_active_days, break fanout_threshold (> 512) -> must fail inline
    fireEvent.change(minDaysInput, { target: { value: '3' } });
    fireEvent.change(fanoutInput, { target: { value: '513' } });
    fireEvent.submit(formEl);
    expect(await within(sheet).findByText(/fanout_threshold 2-512/i)).toBeTruthy();
    expect(mocks.createDefinition).not.toHaveBeenCalled();

    // Fix fanout_threshold to max valid bound (512) -> succeeds!
    fireEvent.change(fanoutInput, { target: { value: '512' } });
    fireEvent.click(within(sheet).getByRole('button', { name: 'Create baseline' }));
    await waitFor(() => {
      expect(mocks.createDefinition).toHaveBeenCalledWith(
        expect.objectContaining({
          mode: 'cardinality',
          spec: expect.objectContaining({
            thresholds: expect.objectContaining({
              min_active_days: 3,
              fanout_threshold: 512,
            }),
          }),
        }),
      );
    });
  });

  it('displays 30d precision, noisy indicator, and Move to shadow action in inline inspector card', async () => {
    renderTab();
    const rows = await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(rows[0]);
    const inspector = await screen.findByTestId('definition-inspector-card');

    expect(
      await within(inspector).findByTestId(`definition-precision-${BUILTIN_DEF.slug}`),
    ).toBeTruthy();
    expect(
      within(inspector).getByTestId(`definition-precision-${BUILTIN_DEF.slug}`).textContent,
    ).toContain('2/8 (25%)');
    expect(within(inspector).getByTestId(`definition-noisy-${BUILTIN_DEF.slug}`).textContent).toBe(
      'noisy',
    );

    fireEvent.click(within(inspector).getByTestId(`definition-move-shadow-${BUILTIN_DEF.slug}`));
    await waitFor(() => {
      expect(mocks.updateDefinition).toHaveBeenCalledWith(BUILTIN_DEF.slug, { shadow: true });
    });
  });

  it('updates Family, Where operator, and Subject/Object normalizers via styled Radix dropdowns', async () => {
    renderTab();
    await screen.findAllByTestId('baseline-definition-row');

    fireEvent.click(screen.getByTestId('new-baseline-definition-btn'));
    const sheet = await screen.findByTestId('baseline-definition-form-sheet');

    fireEvent.click(within(sheet).getByTestId('definition-preset-process_domain'));

    await selectRadixOption(within(sheet).getByLabelText('Family'), 'Identity');
    fireEvent.click(within(sheet).getByTestId('definition-advanced-toggle'));

    // Subject kind uses themed SuggestionInput (NAN-6258) instead of native <datalist>.
    const subjectKindInput = within(sheet).getByLabelText(/Subject kind/i) as HTMLInputElement;
    fireEvent.change(subjectKindInput, { target: { value: 'iam' } });
    fireEvent.click(await screen.findByRole('option', { name: 'iam_role' }));
    expect(subjectKindInput.value).toBe('iam_role');

    await selectRadixOption(within(sheet).getByLabelText('Subject normalizer'), 'lower');
    await selectRadixOption(within(sheet).getByLabelText('Object normalizer'), 'trim');

    fireEvent.click(within(sheet).getByTestId('add-where-clause-btn'));
    fireEvent.change(within(sheet).getByLabelText('Where clause 1 field'), {
      target: { value: 'api.operation' },
    });
    await selectRadixOption(within(sheet).getByLabelText('Where clause 1 operator'), 'in (list)');
    fireEvent.change(within(sheet).getByLabelText('Where clause 1 value'), {
      target: { value: 'CreateUser, AttachRolePolicy' },
    });

    fireEvent.click(within(sheet).getByRole('button', { name: 'Create baseline' }));

    await waitFor(() => {
      expect(mocks.createDefinition).toHaveBeenCalledWith(
        expect.objectContaining({
          family: 'identity',
          spec: expect.objectContaining({
            match: expect.objectContaining({
              where: [
                {
                  field: 'api.operation',
                  op: 'in',
                  values: ['CreateUser', 'AttachRolePolicy'],
                },
              ],
            }),
            subject: expect.objectContaining({
              normalizer: 'lower',
            }),
            object: expect.objectContaining({
              normalizer: 'trim',
            }),
          }),
        }),
      );
    });
  });
});

describe('BaselinesApi definitions endpoints', () => {
  it('calls exact REST paths, methods, and query parameters', async () => {
    const req = vi.fn().mockResolvedValue({});
    const client = new BaselinesApi(req);

    await client.listDefinitions({
      origin: 'custom',
      family: 'network',
      enabled: true,
      search: 'dns',
    });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/definitions?origin=custom&family=network&enabled=true&search=dns',
      { signal: undefined },
    );

    await client.createDefinition({
      slug: 'my_custom',
      name: 'My Custom',
      family: 'custom',
      mode: 'categorical',
      spec: {
        match: { class_uids: [4003] },
        subject: { fields: ['device.hostname'] },
        object: { fields: ['query.hostname'] },
      },
    });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/definitions',
      expect.objectContaining({ method: 'POST' }),
    );

    await client.updateDefinition('cloud.s3_bucket_fanout', { enabled: false, shadow: true });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/definitions/cloud.s3_bucket_fanout',
      expect.objectContaining({
        method: 'PATCH',
        body: JSON.stringify({ enabled: false, shadow: true }),
      }),
    );

    await client.deleteDefinition('my_custom');
    expect(req).toHaveBeenCalledWith('/api/baselines/definitions/my_custom', {
      method: 'DELETE',
    });

    await client.syncDefinitions();
    expect(req).toHaveBeenCalledWith('/api/baselines/definitions/sync', {
      method: 'POST',
    });

    await client.getHealth(14);
    expect(req).toHaveBeenCalledWith('/api/baselines/health?window_days=14', {
      signal: undefined,
    });

    await client.listEntityTags({ tier: 'tier0', cohort: 'dc', limit: 50, offset: 10 });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/entity-tags?tier=tier0&cohort=dc&limit=50&offset=10',
      {
        signal: undefined,
      },
    );

    await client.upsertEntityTag({
      entityKind: 'host',
      entityValue: 'dc-01',
      tier: 'tier0',
      cohort: 'dc',
    });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/entity-tags',
      expect.objectContaining({ method: 'POST' }),
    );

    await client.deleteEntityTag('tag-1');
    expect(req).toHaveBeenCalledWith('/api/baselines/entity-tags/tag-1', {
      method: 'DELETE',
    });

    await client.listChangeWindows({ include_expired: true });
    expect(req).toHaveBeenCalledWith('/api/baselines/change-windows?include_expired=true', {
      signal: undefined,
    });

    await client.createChangeWindow({
      title: 'Deploy wave',
      windowKind: 'deploy',
      scopeKind: 'tenant',
      scopeValue: '*',
      startsAt: '2026-12-24T00:00:00Z',
      endsAt: '2026-12-24T04:00:00Z',
    });
    expect(req).toHaveBeenCalledWith(
      '/api/baselines/change-windows',
      expect.objectContaining({ method: 'POST' }),
    );

    await client.cancelChangeWindow('win-1');
    expect(req).toHaveBeenCalledWith('/api/baselines/change-windows/win-1', {
      method: 'DELETE',
    });
  });
});
