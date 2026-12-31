// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeAll, beforeEach, expect, test, vi } from 'vitest';
import {
  formatEtchProposalTrigger,
  type EtchAutoHealSettings,
  type EtchChangeProposal,
  type EtchImpactItem,
} from '@/lib/api/parsers-forge';
import { clearPivtPageRegistration, readPivtPage } from '@/contexts/pivt-page';

const getAutoHealSettings = vi.hoisted(() => vi.fn());
const updateAutoHealSettings = vi.hoisted(() => vi.fn());
const listProposals = vi.hoisted(() => vi.fn());
const getProposal = vi.hoisted(() => vi.fn());
const migrateProposal = vi.hoisted(() => vi.fn());
const updateImpactItemQuery = vi.hoisted(() => vi.fn());
const approveProposal = vi.hoisted(() => vi.fn());
const rejectProposal = vi.hoisted(() => vi.fn());
const rollbackProposal = vi.hoisted(() => vi.fn());
const toast = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({
  list: ['settings:system', 'settings:view', 'parsers:edit'] as string[],
  user: undefined as { source_restricted?: boolean } | undefined,
}));
const caps = vi.hoisted(() => ({
  melod: true,
  hunts: true,
}));

vi.mock('@/lib/api', () => ({
  api: {
    parsersForge: {
      getAutoHealSettings,
      updateAutoHealSettings,
      listProposals,
      getProposal,
      migrateProposal,
      updateImpactItemQuery,
      approveProposal,
      rejectProposal,
      rollbackProposal,
    },
  },
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: perms.user, hasPermission: (p: string) => perms.list.includes(p) }),
}));
vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'enterprise',
    version: '2.6.2',
    capabilities: { melod: caps.melod, hunts: caps.hunts },
  }),
}));

import { EtchSettings } from './EtchSettings';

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

function renderPage(initialUrl = '/settings/etch') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialUrl]}>
        <EtchSettings />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const defaultSettings: EtchAutoHealSettings = {
  enabled: true,
  effective_enabled: true,
  env_override: null,
  use_ai_provider: false,
  max_heals_per_day: 20,
  min_quarantine_samples: 10,
  heals_today: 2,
  last_cycle_at: '2026-12-04T00:15:00Z',
  last_action: 'Auto-repaired parser gcp_logging_ocsf (rev 2)',
  impact_policy: 'review_required',
  pivt_auto_migrate: false,
  migrate_surfaces: ['detection_rule', 'hunt', 'dashboard', 'saved_search', 'report'],
  pivt_available: true,
  pivt_unavailable_reason: null,
  pending_review_count: 0,
};

const samplePendingProposal: EtchChangeProposal = {
  id: 'prop_01',
  tenant_id: 'default',
  parser_name: 'okta_system_ocsf',
  source_type: 'okta_system',
  trigger_kind: 'auto_heal_drift',
  status: 'pending_review',
  prior_revision: 3,
  promoted_revision: null,
  change_reason: 'Repaired drift: actor email promoted to OCSF actor.user.email_addr',
  field_diff: {
    added_fields: ['actor.user.email_addr'],
    removed_fields: ['unmapped.actor_email'],
    moved_fields: [
      {
        old_path: 'unmapped.actor_email',
        new_path: 'actor.user.email_addr',
        confidence: 0.98,
        sample_matches: 14,
      },
    ],
    type_changes: [],
    class_uid_changes: [
      {
        old_class_uid: 0,
        new_class_uid: 3002,
        is_base_event_recovery: true,
      },
    ],
    samples_compared: 14,
  },
  breaking_count: 1,
  beneficial_count: 1,
  pivt_summary: '1 detection rule references removed field unmapped.actor_email; safe rewrite ready.',
  reviewed_by: null,
  reviewed_at: null,
  promoted_at: null,
  rolled_back_at: null,
  created_at: '2026-12-14T08:00:00Z',
  updated_at: '2026-12-14T08:05:00Z',
};

const sampleUnvalidatedItem: EtchImpactItem = {
  id: 'item_01',
  proposal_id: 'prop_01',
  object_type: 'detection_rule',
  object_id: 'rule_01',
  sub_object_id: '',
  object_name: 'Okta Admin MFA Bypass',
  owner_id: 'usr_1',
  impact_severity: 'breaking',
  affected_fields: ['unmapped.actor_email'],
  original_query: 'metadata.log_source="okta_system" unmapped.actor_email="admin@corp.io"',
  proposed_query: null,
  rewrite_source: null,
  rewrite_rationale: null,
  validation_status: 'unvalidated',
  validation_report: null,
  apply_status: 'pending',
  applied_at: null,
  apply_error: null,
};

const sampleValidatedItem: EtchImpactItem = {
  ...sampleUnvalidatedItem,
  proposed_query: 'metadata.log_source="okta_system" actor.user.email_addr="admin@corp.io"',
  rewrite_source: 'pivt_ai',
  rewrite_rationale: 'Rewrote unmapped.actor_email to promoted OCSF path actor.user.email_addr.',
  validation_status: 'passed',
  validation_report: {
    parse_ok: true,
    removed_fields_cleared: true,
    live_exec_ok: true,
    live_exec_ms: 14,
    live_row_count: 3,
    sample_check_ok: true,
    realtime_compat_ok: true,
    projection_ok: true,
    errors: [],
    warnings: [],
  },
};

const sampleBeneficialItem: EtchImpactItem = {
  id: 'item_02',
  proposal_id: 'prop_01',
  object_type: 'dashboard',
  object_id: 'dash_01',
  sub_object_id: 'panel_auth',
  object_name: 'Identity Overview',
  owner_id: 'usr_1',
  impact_severity: 'beneficial',
  affected_fields: ['actor.user.email_addr'],
  original_query: 'class_uid=3002 | stats count by actor.user.email_addr',
  proposed_query: null,
  rewrite_source: null,
  rewrite_rationale: null,
  validation_status: 'skipped',
  validation_report: null,
  apply_status: 'pending',
  applied_at: null,
  apply_error: null,
};

beforeEach(() => {
  perms.list = ['settings:system', 'settings:view', 'parsers:edit'];
  perms.user = undefined;
  caps.melod = true;
  caps.hunts = true;
  clearPivtPageRegistration();
  getAutoHealSettings.mockReset();
  updateAutoHealSettings.mockReset();
  listProposals.mockReset();
  getProposal.mockReset();
  migrateProposal.mockReset();
  updateImpactItemQuery.mockReset();
  approveProposal.mockReset();
  rejectProposal.mockReset();
  rollbackProposal.mockReset();
  toast.mockReset();

  listProposals.mockResolvedValue({
    proposals: [],
    total: 0,
    pending_review_count: 0,
  });
});

afterEach(() => {
  cleanup();
});

test('renders active by default and lets admins toggle auto-heal off and save', async () => {
  getAutoHealSettings.mockResolvedValue(defaultSettings);
  updateAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    enabled: false,
    effective_enabled: false,
  });

  renderPage();

  const toggle = await screen.findByTestId('etch-auto-heal-toggle');
  expect(toggle.getAttribute('aria-checked')).toBe('true');
  expect(screen.getByTestId('etch-effective-state').textContent).toBe('Active');

  fireEvent.click(toggle);
  expect(toggle.getAttribute('aria-checked')).toBe('false');

  const save = screen.getByTestId('etch-save-button');
  fireEvent.click(save);

  await waitFor(() => {
    expect(updateAutoHealSettings).toHaveBeenCalledWith({
      enabled: false,
      use_ai_provider: false,
      max_heals_per_day: 20,
      min_quarantine_samples: 10,
      impact_policy: 'review_required',
      pivt_auto_migrate: false,
      migrate_surfaces: ['detection_rule', 'hunt', 'dashboard', 'saved_search', 'report'],
    });
  });
  expect(screen.getByTestId('etch-effective-state').textContent).toBe('Disabled');
});

test('shows env override banner and locks controls when disabled via env', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    enabled: true,
    effective_enabled: false,
    env_override: 'disabled_by_env',
  });

  renderPage();

  expect(await screen.findByTestId('etch-env-override-banner')).toBeTruthy();
  const toggle = screen.getByTestId('etch-auto-heal-toggle') as HTMLButtonElement;
  expect(toggle.disabled).toBe(true);
  expect(toggle.getAttribute('aria-checked')).toBe('false');
});

test('formats last_cycle_at in UTC, uses OCSF metadata.log_source copy, and shows non-nanostore state honestly', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    ingest_configured: false,
  });

  renderPage();

  expect(await screen.findByTestId('etch-no-ingest-banner')).toBeTruthy();
  expect(screen.getByTestId('etch-effective-state').textContent).toBe(
    'Inactive (no nano/spool ingest)',
  );
  expect(screen.getByTestId('etch-last-cycle-at').textContent).toContain('UTC');
  expect(screen.getByText(/metadata\.log_source/i)).toBeTruthy();
  expect(screen.queryByText(/source_type/i)).toBeNull();
});

test('disables pivt_auto_migrate policy when pivt_available is false and shows reason', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pivt_available: false,
    pivt_unavailable_reason: 'No AI provider configured in meloD settings.',
  });

  renderPage();

  const pivtRadio = (await screen.findByTestId(
    'etch-policy-radio-pivt_auto_migrate',
  )) as HTMLInputElement;
  expect(pivtRadio.disabled).toBe(true);
  expect(screen.getByTestId('etch-pivt-policy-status').textContent).toContain('Unavailable');
  expect(screen.getByTestId('etch-pivt-unavailable-reason').textContent).toContain(
    'No AI provider configured in meloD settings.',
  );
  expect(screen.queryByTestId('etch-migrate-surfaces-row')).toBeNull();
});

test('enables pivt_auto_migrate surface checkboxes and hides Hunts when capabilities.hunts is false', async () => {
  caps.hunts = false;
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    impact_policy: 'review_required',
    pivt_auto_migrate: false,
    migrate_surfaces: ['detection_rule', 'dashboard', 'saved_search', 'report'],
    pivt_available: true,
  });
  updateAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    impact_policy: 'pivt_auto_migrate',
    pivt_auto_migrate: true,
    migrate_surfaces: ['detection_rule', 'dashboard', 'saved_search'],
    pivt_available: true,
  });

  renderPage();

  const pivtRadio = (await screen.findByTestId(
    'etch-policy-radio-pivt_auto_migrate',
  )) as HTMLInputElement;
  expect(pivtRadio.disabled).toBe(false);

  fireEvent.click(pivtRadio);

  expect(screen.getByTestId('etch-migrate-surfaces-row')).toBeTruthy();
  expect(screen.getByTestId('etch-surface-checkbox-detection_rule')).toBeTruthy();
  expect(screen.queryByTestId('etch-surface-checkbox-hunt')).toBeNull();

  // Uncheck Reports
  fireEvent.click(screen.getByTestId('etch-surface-checkbox-report'));
  fireEvent.click(screen.getByTestId('etch-save-button'));

  await waitFor(() => {
    expect(updateAutoHealSettings).toHaveBeenCalledWith(
      expect.objectContaining({
        impact_policy: 'pivt_auto_migrate',
        pivt_auto_migrate: true,
        migrate_surfaces: ['detection_rule', 'dashboard', 'saved_search'],
      }),
    );
  });
});

test('lists pending proposals, inspects diff & validation in DetailSheet, and supports migrate + approve + pivt context', async () => {
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pending_review_count: 1,
  });
  listProposals.mockResolvedValue({
    proposals: [samplePendingProposal],
    total: 1,
    pending_review_count: 1,
  });
  getProposal.mockResolvedValue({
    proposal: samplePendingProposal,
    items: [sampleUnvalidatedItem, sampleBeneficialItem],
  });
  migrateProposal.mockResolvedValue({
    proposal: samplePendingProposal,
    items: [sampleValidatedItem, sampleBeneficialItem],
    all_breaking_validated: true,
  });
  approveProposal.mockResolvedValue({
    proposal: {
      ...samplePendingProposal,
      status: 'promoted_after_review',
      promoted_revision: 4,
    },
    items: [{ ...sampleValidatedItem, apply_status: 'applied' }, sampleBeneficialItem],
    promoted: true,
    promoted_revision: 4,
  });

  renderPage();

  expect(await screen.findByTestId('etch-proposal-row-prop_01')).toBeTruthy();
  expect(screen.getByTestId('etch-pending-review-count').textContent).toBe('1');
  expect(screen.getByText('okta_system_ocsf')).toBeTruthy();

  fireEvent.click(screen.getByTestId('etch-inspect-proposal-prop_01'));

  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
  expect(within(sheet).getByTestId('etch-proposal-pivt-summary').textContent).toContain(
    '1 detection rule references removed field',
  );
  expect(within(sheet).getByText('+actor.user.email_addr')).toBeTruthy();
  expect(within(sheet).getByText('-unmapped.actor_email')).toBeTruthy();
  expect(await within(sheet).findByText('Okta Admin MFA Bypass')).toBeTruthy();
  expect(within(sheet).getByText('Identity Overview')).toBeTruthy();

  // Verify pivt page context exposes impact_policy, pending_review_count, and inspected proposal summary
  await waitFor(() => {
    const reg = readPivtPage('home');
    expect(reg).not.toBeNull();
    const ctx = reg!.getContext();
    expect(ctx.data?.impact_policy).toBe('review_required');
    expect(ctx.data?.pending_review_count).toBe(1);
    const inspected = ctx.data?.inspected_proposal as Record<string, unknown>;
    expect(inspected?.parser_name).toBe('okta_system_ocsf');
    expect((inspected?.breaking_and_failed_items as Array<{ object_name: string }>)?.[0]?.object_name).toBe(
      'Okta Admin MFA Bypass',
    );
  });

  // Approve is disabled while breaking item is unvalidated
  const approveBtn = within(sheet).getByTestId('etch-proposal-approve-btn') as HTMLButtonElement;
  expect(approveBtn.disabled).toBe(true);

  // Trigger Generate & Validate
  fireEvent.click(within(sheet).getByTestId('etch-proposal-migrate-btn'));
  await waitFor(() => {
    expect(migrateProposal).toHaveBeenCalledWith(
      'prop_01',
      { use_pivt: true },
      expect.objectContaining({
        signal: expect.any(AbortSignal),
        onProgress: expect.any(Function),
      }),
    );
  });

  // Validation PASS report pills render and Approve becomes enabled
  await waitFor(() => {
    expect(within(sheet).getByText(/Validation: PASS \(14ms\)/)).toBeTruthy();
  });
  expect(within(sheet).getByText('Parse')).toBeTruthy();
  expect(within(sheet).getByText('Fields cleared')).toBeTruthy();
  expect(within(sheet).getByText('Live query')).toBeTruthy();
  expect(within(sheet).getByText('Shape')).toBeTruthy();
  expect(
    (within(sheet).getByTestId('etch-proposal-approve-btn') as HTMLButtonElement).disabled,
  ).toBe(false);

  // Approve & Promote
  fireEvent.click(within(sheet).getByTestId('etch-proposal-approve-btn'));
  await waitFor(() => {
    expect(approveProposal).toHaveBeenCalledWith('prop_01', { apply_migrations: true });
  });
});

test('supports inline query edit, rejectProposal, and rollbackProposal flows', async () => {
  const promotedProposal: EtchChangeProposal = {
    ...samplePendingProposal,
    id: 'prop_02',
    status: 'promoted_pivt_auto',
    promoted_revision: 4,
    promoted_at: '2026-12-14T08:10:00Z',
  };

  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pending_review_count: 1,
  });
  listProposals.mockImplementation(async (params?: { status?: string }) => {
    if (params?.status === 'promoted_pivt_auto') {
      return {
        proposals: [promotedProposal],
        total: 1,
        pending_review_count: 1,
      };
    }
    return {
      proposals: [samplePendingProposal],
      total: 1,
      pending_review_count: 1,
    };
  });
  getProposal.mockImplementation(async (id: string) => {
    if (id === 'prop_02') {
      return {
        proposal: promotedProposal,
        items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'applied' }],
      };
    }
    return {
      proposal: samplePendingProposal,
      items: [sampleUnvalidatedItem],
    };
  });
  updateImpactItemQuery.mockResolvedValue({
    item: {
      ...sampleValidatedItem,
      rewrite_source: 'manual',
      proposed_query: 'metadata.log_source="okta_system" actor.user.email_addr="sec@corp.io"',
    },
  });
  rejectProposal.mockResolvedValue({
    proposal: { ...samplePendingProposal, status: 'rejected' },
  });
  rollbackProposal.mockResolvedValue({
    proposal: { ...promotedProposal, status: 'rolled_back', rolled_back_at: '2026-12-14T08:20:00Z' },
    items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'rolled_back' }],
    rolled_back_items: 1,
    parser_rolled_back: true,
  });

  renderPage();

  // Inspect pending proposal -> inline edit & save query
  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_01'));
  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');

  fireEvent.click(await within(sheet).findByTestId('etch-item-edit-btn-item_01'));
  const editor = within(sheet).getByTestId('etch-item-query-editor-item_01');
  fireEvent.change(editor, {
    target: { value: 'metadata.log_source="okta_system" actor.user.email_addr="sec@corp.io"' },
  });
  fireEvent.click(within(sheet).getByTestId('etch-item-save-btn-item_01'));

  await waitFor(() => {
    expect(updateImpactItemQuery).toHaveBeenCalledWith('prop_01', 'item_01', {
      proposed_query: 'metadata.log_source="okta_system" actor.user.email_addr="sec@corp.io"',
    });
  });

  // Reject proposal with reason
  fireEvent.click(within(sheet).getByTestId('etch-proposal-reject-btn'));
  const rejectReasonInput = await screen.findByTestId('etch-reject-reason-input');
  fireEvent.change(rejectReasonInput, { target: { value: 'Wait for vendor schema freeze' } });
  fireEvent.click(screen.getByRole('button', { name: 'Reject proposal' }));

  await waitFor(() => {
    expect(rejectProposal).toHaveBeenCalledWith('prop_01', {
      reason: 'Wait for vendor schema freeze',
    });
  });

  // Close sheet and switch to Auto-migrated filter to test Rollback
  fireEvent.click(within(sheet).getByRole('button', { name: 'Close' }));
  fireEvent.click(screen.getByTestId('etch-proposals-filter-auto_migrated'));

  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_02'));
  const promotedSheet = await screen.findByTestId('etch-proposal-detail-sheet');

  fireEvent.click(await within(promotedSheet).findByTestId('etch-proposal-rollback-btn'));
  const rollbackReasonInput = await screen.findByTestId('etch-rollback-reason-input');
  fireEvent.change(rollbackReasonInput, { target: { value: 'Unexpected alert drop' } });
  fireEvent.click(screen.getByRole('button', { name: 'Roll back' }));

  await waitFor(() => {
    expect(rollbackProposal).toHaveBeenCalledWith('prop_02', {
      reason: 'Unexpected alert drop',
    });
  });
});

test('gates pivt_auto_migrate off when capabilities.melod is false and allows explicit override approve on unvalidated breaking items', async () => {
  caps.melod = false;
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pivt_available: true,
    pending_review_count: 1,
  });
  listProposals.mockResolvedValue({
    proposals: [samplePendingProposal],
    total: 1,
    pending_review_count: 1,
  });
  getProposal.mockResolvedValue({
    proposal: samplePendingProposal,
    items: [sampleUnvalidatedItem],
  });
  approveProposal.mockResolvedValue({
    proposal: { ...samplePendingProposal, status: 'promoted_after_review', promoted_revision: 4 },
    items: [sampleUnvalidatedItem],
    promoted: true,
    promoted_revision: 4,
  });

  renderPage();

  const pivtRadio = (await screen.findByTestId(
    'etch-policy-radio-pivt_auto_migrate',
  )) as HTMLInputElement;
  expect(pivtRadio.disabled).toBe(true);

  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_01'));
  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
  await within(sheet).findByText('Okta Admin MFA Bypass');

  const approveBtn = within(sheet).getByTestId('etch-proposal-approve-btn') as HTMLButtonElement;
  expect(approveBtn.disabled).toBe(true);

  fireEvent.click(within(sheet).getByTestId('etch-force-promote-checkbox'));
  expect(approveBtn.disabled).toBe(false);

  fireEvent.click(approveBtn);
  await waitFor(() => {
    expect(approveProposal).toHaveBeenCalledWith('prop_01', {
      apply_migrations: false,
      force_promote_without_migrations: true,
    });
  });
});

test('force-promote sends apply_migrations: true when validated migrations exist alongside unvalidated breaking items', async () => {
  const secondUnvalidated: EtchImpactItem = {
    ...sampleUnvalidatedItem,
    id: 'item_03',
    object_id: 'rule_02',
    object_name: 'Okta Legacy Alert',
  };
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pending_review_count: 1,
  });
  listProposals.mockResolvedValue({
    proposals: [samplePendingProposal],
    total: 1,
    pending_review_count: 1,
  });
  getProposal.mockResolvedValue({
    proposal: { ...samplePendingProposal, breaking_count: 2 },
    items: [sampleValidatedItem, secondUnvalidated],
  });
  approveProposal.mockResolvedValue({
    proposal: { ...samplePendingProposal, status: 'promoted_after_review', promoted_revision: 4 },
    items: [{ ...sampleValidatedItem, apply_status: 'applied' }, secondUnvalidated],
    promoted: true,
    promoted_revision: 4,
  });

  renderPage();

  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_01'));
  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
  await within(sheet).findByText('Okta Legacy Alert');

  fireEvent.click(within(sheet).getByTestId('etch-force-promote-checkbox'));
  fireEvent.click(within(sheet).getByTestId('etch-proposal-approve-btn'));

  await waitFor(() => {
    expect(approveProposal).toHaveBeenCalledWith('prop_01', {
      apply_migrations: true,
      force_promote_without_migrations: true,
    });
  });
});

test('gates proposal manage controls strictly on parsers:edit (settings:system alone is read-only for proposals)', async () => {
  perms.list = ['settings:system', 'settings:view'];
  getAutoHealSettings.mockResolvedValue({
    ...defaultSettings,
    pending_review_count: 1,
  });
  listProposals.mockResolvedValue({
    proposals: [samplePendingProposal],
    total: 1,
    pending_review_count: 1,
  });
  getProposal.mockResolvedValue({
    proposal: samplePendingProposal,
    items: [sampleUnvalidatedItem],
  });

  renderPage();

  // Settings save button is still available for settings:system users
  expect(await screen.findByTestId('etch-save-button')).toBeTruthy();

  // Breaking Change Policy copy clarifies automatic nano/etch drift repairs
  expect(screen.getByText(/automatic nano\/etch drift repairs with breaking downstream/i)).toBeTruthy();

  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_01'));
  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
  await within(sheet).findByText('Okta Admin MFA Bypass');

  expect(within(sheet).queryByTestId('etch-proposal-migrate-btn')).toBeNull();
  expect(within(sheet).queryByTestId('etch-proposal-approve-btn')).toBeNull();
  expect(within(sheet).queryByTestId('etch-proposal-reject-btn')).toBeNull();
  expect(within(sheet).queryByTestId('etch-proposal-rollback-btn')).toBeNull();
  expect(within(sheet).queryByTestId('etch-item-edit-btn-item_01')).toBeNull();
});

test('rollback toast warns accurately when parser_rolled_back is false or items_failed > 0', async () => {
  const promotedProposal: EtchChangeProposal = {
    ...samplePendingProposal,
    id: 'prop_02',
    status: 'promoted_after_review',
    promoted_revision: 4,
  };
  getAutoHealSettings.mockResolvedValue(defaultSettings);
  listProposals.mockResolvedValue({
    proposals: [promotedProposal],
    total: 1,
    pending_review_count: 0,
  });
  getProposal.mockResolvedValue({
    proposal: promotedProposal,
    items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'applied' }],
  });
  rollbackProposal.mockResolvedValueOnce({
    proposal: { ...promotedProposal, status: 'rolled_back' },
    items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'rolled_back' }],
    rolled_back_items: 1,
    items_failed: 0,
    parser_rolled_back: false,
  });

  renderPage();
  fireEvent.click(await screen.findByTestId('etch-proposals-filter-all'));
  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_02'));
  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');

  fireEvent.click(await within(sheet).findByTestId('etch-proposal-rollback-btn'));
  fireEvent.click(screen.getByRole('button', { name: 'Roll back' }));

  await waitFor(() => {
    expect(toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Partial rollback: parser not reverted',
        variant: 'destructive',
      }),
    );
  });
  const callDesc = String(toast.mock.calls[0][0].description);
  expect(callDesc).toContain('could not be reverted');

  // Second case: parser reverted, but 1 item failed rollback
  toast.mockReset();
  getProposal.mockResolvedValue({
    proposal: promotedProposal,
    items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'applied' }],
  });
  rollbackProposal.mockResolvedValueOnce({
    proposal: { ...promotedProposal, status: 'rolled_back' },
    items: [{ ...sampleValidatedItem, proposal_id: 'prop_02', apply_status: 'failed' }],
    rolled_back_items: 0,
    items_failed: 1,
    parser_rolled_back: true,
  });

  cleanup();
  renderPage();
  fireEvent.click(await screen.findByTestId('etch-proposals-filter-all'));
  fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_02'));
  const sheet2 = await screen.findByTestId('etch-proposal-detail-sheet');
  fireEvent.click(await within(sheet2).findByTestId('etch-proposal-rollback-btn'));
  fireEvent.click(screen.getByRole('button', { name: 'Roll back' }));

  await waitFor(() => {
    expect(toast).toHaveBeenCalledWith(
      expect.objectContaining({
        title: 'Rollback completed with item failures',
        variant: 'destructive',
      }),
    );
  });
});

test('deep-link ?proposal=<id> auto-opens proposal sheet, switches to All filter for non-pending proposal, and links to parser revisions (NAN-6185)', async () => {
  perms.list = ['settings:system', 'settings:view', 'parsers:view', 'parsers:edit'];
  const promotedProposal: EtchChangeProposal = {
    ...samplePendingProposal,
    id: 'prop_deep',
    status: 'promoted_after_review',
    promoted_revision: 4,
  };
  getAutoHealSettings.mockResolvedValue(defaultSettings);
  listProposals.mockResolvedValue({
    proposals: [promotedProposal],
    total: 1,
    pending_review_count: 0,
  });
  getProposal.mockResolvedValue({
    proposal: promotedProposal,
    items: [sampleValidatedItem],
  });

  renderPage('/settings/etch?proposal=prop_deep');

  const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
  expect(getProposal).toHaveBeenCalledWith('prop_deep');

  // Auto-switched queue filter from pending_review -> all because proposal is promoted
  await waitFor(() => {
    expect(listProposals).toHaveBeenCalledWith({ status: undefined, limit: 50 });
  });

  const revLink = await within(sheet).findByTestId('etch-proposal-view-revisions');
  expect(revLink.getAttribute('href')).toBe(
    '/ingestion/log-sources?etch_parser=okta_system_ocsf&revision=4',
  );
});

test('formatEtchProposalTrigger maps canonical backend trigger kinds', () => {
  expect(formatEtchProposalTrigger('auto_heal_drift')).toBe('Auto-heal drift');
  expect(formatEtchProposalTrigger('auto_heal_quarantine')).toBe('Auto-heal quarantine');
  expect(formatEtchProposalTrigger('manual_repair')).toBe('Manual repair');
  expect(formatEtchProposalTrigger('manual_promote')).toBe('Manual promote');
});

// NAN-6318: hiding a log source stops someone changing hunts, not parsers.
test('a source-restricted user can approve the parser and is told which hunts were skipped', async () => {
  const hunt: EtchImpactItem = { ...sampleUnvalidatedItem, id: 'item_h', object_type: 'hunt', object_id: 'hunt_01', object_name: 'DNS tunneling' };
  getAutoHealSettings.mockResolvedValue({ ...defaultSettings, pending_review_count: 1 });
  listProposals.mockResolvedValue({ proposals: [samplePendingProposal], total: 1, pending_review_count: 1 });
  getProposal.mockResolvedValue({ proposal: samplePendingProposal, items: [hunt] });
  approveProposal.mockResolvedValue({
    proposal: { ...samplePendingProposal, status: 'promoted_after_review', promoted_revision: 4 },
    items: [{ ...hunt, apply_status: 'skipped' }],
    promoted: true,
    promoted_revision: 4,
    hunts_left_unchanged: [{ hunt_id: 'hunt_01', name: 'DNS tunneling', reason: 'r' }],
  });
  const open = async () => {
    fireEvent.click(await screen.findByTestId('etch-inspect-proposal-prop_01'));
    const sheet = await screen.findByTestId('etch-proposal-detail-sheet');
    await within(sheet).findByText('DNS tunneling');
    return sheet;
  };

  // With access to every source the hunt still has to be validated first.
  const page = renderPage();
  expect((within(await open()).getByTestId('etch-proposal-approve-btn') as HTMLButtonElement).disabled).toBe(true);
  page.unmount();

  perms.user = { source_restricted: true };
  renderPage();
  const sheet = await open();
  expect(within(sheet).queryByTestId('etch-item-edit-btn-item_h')).toBeNull();
  within(sheet).getByText(/needs to update this hunt/);
  fireEvent.click(within(sheet).getByTestId('etch-proposal-approve-btn'));
  await waitFor(() => expect(approveProposal).toHaveBeenCalledWith('prop_01', { apply_migrations: true }));
  await waitFor(() =>
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ description: expect.stringContaining('hunt DNS tunneling') })),
  );
});
