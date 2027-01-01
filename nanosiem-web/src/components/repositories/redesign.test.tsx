// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { RepositoryRule, RuleRepository, UpdatedRule } from '@/lib/api/rule-repositories';

const state = vi.hoisted(() => ({
  permissions: new Set<string>([
    'rule_repositories:view',
    'rule_repositories:sync',
    'rule_repositories:manage',
    'rule_repositories:import',
    'detections:view',
    'detections:create',
    'detections:edit',
    'detections:promote',
    'detection_code_targets:view',
  ]),
  airGap: false,
}));

const mocks = vi.hoisted(() => ({
  listRepositories: vi.fn(),
  listRules: vi.fn(),
  getUpstreamUpdates: vi.fn(),
  previewImport: vi.fn(),
  getSourceTypes: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u1' },
    hasPermission: (p: string) => state.permissions.has(p),
  }),
}));
vi.mock('@/hooks/use-air-gap', () => ({ useAirGap: () => state.airGap }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/contexts/pivt-page', () => ({ usePivtPage: () => {} }));
vi.mock('@/lib/api/rule-repositories', () => ({
  ruleRepositoriesApi: {
    listRepositories: mocks.listRepositories,
    listRules: mocks.listRules,
    getUpstreamUpdates: mocks.getUpstreamUpdates,
    previewImport: mocks.previewImport,
    syncRepository: vi.fn(),
    importRule: vi.fn(),
    batchImport: vi.fn(),
    deleteRepository: vi.fn(),
    getUpstreamDiff: vi.fn(),
    dismissUpstreamChanges: vi.fn(),
  },
}));
vi.mock('@/lib/api', () => ({
  api: {
    getSourceTypes: mocks.getSourceTypes,
  },
}));

import { RuleRepositories } from '@/pages/RuleRepositories';

const REPO_1: RuleRepository = {
  id: 'rrepo_1',
  name: 'rules',
  slug: 'nano-rs/rules',
  url: 'https://github.com/nano-rs/rules',
  branch: 'main',
  rule_count: 3,
  last_sync_status: 'success',
  last_synced_at: new Date().toISOString(),
  last_sync_commit: 'abc1234567890',
  auto_sync_enabled: true,
  sync_interval_hours: 1,
} as unknown as RuleRepository;

const REPO_2: RuleRepository = {
  id: 'rrepo_2',
  name: 'custom-rules',
  slug: 'acme/custom-rules',
  url: 'https://github.com/acme/custom-rules',
  branch: 'production',
  rule_count: 1,
  last_sync_status: 'success',
  last_synced_at: new Date().toISOString(),
  last_sync_commit: 'def9876543210',
  auto_sync_enabled: false,
  sync_interval_hours: 0,
} as unknown as RuleRepository;

const RULES: RepositoryRule[] = [
  {
    id: 'rrule_avail',
    repository_id: 'rrepo_1',
    file_path: 'windows/powershell_download.yml',
    file_sha: '1111111111',
    raw_content: 'title: Suspicious PowerShell Download\nlevel: high\n',
    is_imported: false,
    linked_detection_rule_id: null,
    title: 'Suspicious PowerShell Download',
    description: 'Detects encoded PowerShell download cradles.',
    severity: 'high',
    requires_source_types: ['windows_sysmon'],
    mitre_tactics: ['execution'],
    mitre_techniques: ['T1059.001'],
    conversion_status: 'converted',
  } as unknown as RepositoryRule,
  {
    id: 'rrule_upd',
    repository_id: 'rrepo_1',
    file_path: 'linux/ssh_bruteforce.yml',
    file_sha: '2222222222',
    raw_content: 'title: SSH Brute Force\nlevel: critical\n',
    is_imported: true,
    linked_detection_rule_id: 'rule_2',
    title: 'SSH Brute Force',
    description: 'Multiple failed SSH authentications.',
    severity: 'critical',
    requires_source_types: ['linux_auth'],
    mitre_tactics: ['credential_access'],
    mitre_techniques: ['T1110'],
    conversion_status: 'converted',
  } as unknown as RepositoryRule,
  {
    id: 'rrule_drift',
    repository_id: 'rrepo_1',
    file_path: 'cloud/iam_key_create.yml',
    file_sha: '3333333333',
    raw_content: 'title: IAM Key Created\nlevel: medium\n',
    is_imported: true,
    local_drift: true,
    linked_detection_rule_id: 'rule_3',
    title: 'IAM Key Created',
    description: 'Tracks new IAM access key creation.',
    severity: 'medium',
    requires_source_types: ['aws_cloudtrail'],
    mitre_tactics: ['persistence'],
    mitre_techniques: ['T1098'],
    conversion_status: 'converted',
  } as unknown as RepositoryRule,
];

const UPSTREAM: UpdatedRule[] = [
  {
    repository_rule_id: 'rrule_upd',
    detection_rule_id: 'rule_2',
    file_path: 'linux/ssh_bruteforce.yml',
    title: 'SSH Brute Force',
    change_type: 'modified',
    old_sha: '0000000',
    new_sha: '2222222',
  },
];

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

beforeEach(() => {
  state.airGap = false;
  mocks.listRepositories.mockReset().mockResolvedValue({ repositories: [REPO_1, REPO_2] });
  mocks.listRules.mockReset().mockResolvedValue(RULES);
  mocks.getUpstreamUpdates.mockReset().mockResolvedValue({ updates: UPSTREAM, total_count: 1 });
  mocks.previewImport.mockReset().mockResolvedValue({
    proposed_description: 'Detects encoded PowerShell download cradles.',
    proposed_severity: 'high',
    proposed_query: 'metadata.log_source="windows_sysmon" AND class_uid=1007',
    conversion_status: 'converted',
    conversion_warnings: [],
    required_source_types: ['windows_sysmon'],
    source_type_suggestions: [],
    already_imported: false,
  });
  mocks.getSourceTypes.mockReset().mockResolvedValue([['windows_sysmon', 100]]);
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <RuleRepositories />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('NAN-6165 /rules/repositories redesign', () => {
  it('renders a clean 6-column table, 4 borderless stats, upstream callout, and sticky right preview box', async () => {
    const { container } = renderPage();

    // Wait for rows to populate
    const rows = await screen.findAllByTestId('repo-rule-row');
    expect(rows).toHaveLength(3);

    // Header actions & no beta badge (legacy Push targets moved to /settings/git)
    expect(screen.getByRole('heading', { level: 1, name: 'Rule repositories' })).toBeTruthy();
    expect(screen.getByRole('link', { name: 'Detection rules' }).getAttribute('href')).toBe('/rules');
    expect(screen.queryByRole('button', { name: 'Push targets' })).toBeNull();

    // 4 borderless stats & multi-repo tabs
    expect(screen.getByText('In this repository')).toBeTruthy();
    expect(screen.getByText('In your detection library')).toBeTruthy();
    expect(screen.getByText('Upstream changes ready')).toBeTruthy();
    expect(screen.getByText('None removed')).toBeTruthy();
    expect(screen.getByRole('tab', { name: /acme\/custom-rules/ })).toBeTruthy();

    // Upstream updates callout matches E2E regex
    expect(screen.getByText(/imported rules? (has|have) upstream updates/)).toBeTruthy();

    // Real 6-column table preserving E2E attributes and exact action button names
    const table = container.querySelector('table');
    expect(table).not.toBeNull();
    expect(table?.querySelectorAll('thead th')).toHaveLength(6);

    const availRow = rows.find((r) => r.getAttribute('data-path') === 'windows/powershell_download.yml')!;
    expect(availRow.getAttribute('data-status')).toBe('AVAILABLE');
    expect(within(availRow).getByRole('button', { name: 'Import' })).toBeTruthy();

    const updRow = rows.find((r) => r.getAttribute('data-path') === 'linux/ssh_bruteforce.yml')!;
    expect(updRow.getAttribute('data-status')).toBe('UPDATED');
    expect(within(updRow).getByRole('button', { name: 'Update' })).toBeTruthy();

    const driftRow = rows.find((r) => r.getAttribute('data-path') === 'cloud/iam_key_create.yml')!;
    expect(driftRow.getAttribute('data-status')).toBe('DRIFT');
    expect(within(driftRow).getByRole('button', { name: 'Resolve' })).toBeTruthy();

    // Full-width container matching Baselines.tsx (no unused side margins)
    const pageShell = container.firstElementChild as HTMLElement;
    expect(pageShell.className).toContain('w-full px-6 pt-5 pb-6');
    expect(pageShell.className).not.toContain('max-w-');
    expect(screen.queryByTestId('repo-preview-panel')).toBeNull();

    // Clicking a row opens the same-page sticky right preview box
    fireEvent.click(availRow);
    const preview = await screen.findByTestId('repo-preview-panel');
    expect(preview.className).toContain('lg:sticky');
    expect(pageShell.className).toContain('w-full px-6 pt-5 pb-6');

    // Closing preview hides the right preview box
    fireEvent.click(screen.getByRole('button', { name: 'Close preview' }));
    await waitFor(() => expect(screen.queryByTestId('repo-preview-panel')).toBeNull());

    // Bulk bar hidden until a row checkbox is selected
    expect(screen.queryByRole('toolbar', { name: 'Bulk repository rule actions' })).toBeNull();
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select Suspicious PowerShell Download' }));
    const bulkBar = screen.getByRole('toolbar', { name: 'Bulk repository rule actions' });
    expect(within(bulkBar).getByText('1 selected')).toBeTruthy();
    expect(within(bulkBar).getByRole('button', { name: 'Import 1' })).toBeTruthy();
    fireEvent.click(within(bulkBar).getByRole('button', { name: 'Clear selection' }));
    expect(screen.queryByRole('toolbar', { name: 'Bulk repository rule actions' })).toBeNull();

    // Zero em-dashes in rendered UI copy
    expect(container.textContent).not.toContain('—');
  });
});
