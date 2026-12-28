// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TooltipProvider } from '@/components/ui/tooltip';
import type { ImportPreview, RepositoryRule } from '@/lib/api/rule-repositories';
import { buildRuleView } from './helpers';

const mocks = vi.hoisted(() => ({
  previewImport: vi.fn(),
  getRule: vi.fn(),
  toast: vi.fn(),
}));

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mocks.toast }) }));
vi.mock('@/lib/api', () => ({
  api: {
    ruleRepositories: {
      previewImport: mocks.previewImport,
      getRule: mocks.getRule,
      getUpstreamDiff: vi.fn(),
      dismissUpstreamChanges: vi.fn(),
    },
  },
}));

import { RepoPreview } from './RepoPreview';

const ALLOWED = { allowed: true as const, reason: null, missing: [] as string[] };

function makeRule(overrides: Partial<RepositoryRule> = {}): RepositoryRule {
  return {
    id: 'rrule_1',
    repository_id: 'rrepo_1',
    file_path: 'ocsf/process_suspicious.yml',
    file_sha: 'abcdef1234567',
    raw_content: 'title: Schema-matched OCSF Process Rule\nquery: class_uid=1007\n',
    is_imported: false,
    linked_detection_rule_id: null,
    title: 'Schema-matched OCSF Process Rule',
    description: 'Matches any OCSF Process Activity source without a log_source filter.',
    severity: 'high',
    requires_source_types: [],
    mitre_tactics: ['execution'],
    mitre_techniques: ['T1059'],
    conversion_status: 'converted',
    updated_at: new Date().toISOString(),
    ...overrides,
  } as unknown as RepositoryRule;
}

function renderPreview(rule: RepositoryRule, previewResp: Partial<ImportPreview>) {
  mocks.previewImport.mockResolvedValue({
    proposed_description: rule.description,
    proposed_severity: rule.severity,
    proposed_query: 'class_uid=1007',
    conversion_status: 'converted',
    conversion_warnings: [],
    required_source_types: rule.requires_source_types ?? [],
    source_type_suggestions: [],
    already_imported: false,
    ...previewResp,
  });

  const view = buildRuleView(rule, new Map(), 'abcdef1');
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });

  return render(
    <QueryClientProvider client={qc}>
      <TooltipProvider>
        <RepoPreview
          rule={view}
          repositoryId="rrepo_1"
          availableSourceTypes={['windows_sysmon', 'crowdstrike_fdr']}
          onClose={vi.fn()}
          onImport={vi.fn()}
          onAction={vi.fn()}
          previewAccess={ALLOWED}
          diffAccess={ALLOWED}
          dismissAccess={ALLOWED}
          getImportAccess={() => ALLOWED}
          primaryActionAccess={ALLOWED}
          inventoryAccess={ALLOWED}
        />
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('NAN-6248 RepoPreview source display', () => {
  it('renders Any OCSF source (schema-matched) with no "- -> -" row when requires_source_types is empty', async () => {
    const rule = makeRule({ requires_source_types: [] });
    const { container } = renderPreview(rule, {
      required_source_types: [],
      proposed_query: 'class_uid=1007 AND process.name="powershell.exe"',
    });

    const anySourceRow = await screen.findByTestId('repo-preview-any-source');
    expect(anySourceRow.textContent).toContain('Source');
    expect(anySourceRow.textContent).toContain('Any OCSF source (schema-matched)');
    // Confirm no bogus "-" -> "-" source mapping row is rendered in Overview.
    expect(screen.queryAllByText('-')).toHaveLength(0);

    // Source mapping tab also avoids broken "-" placeholder copy.
    fireEvent.click(screen.getByRole('button', { name: 'Source mapping' }));
    expect(
      screen.getByText(
        /Any OCSF source \(schema-matched\)\. No metadata\.log_source filter detected in this rule\./,
      ),
    ).toBeTruthy();
    expect(screen.queryAllByText('-')).toHaveLength(0);
    expect(container.textContent).not.toContain('—');
  });

  it('renders SourceMapRow cleanly for a source-scoped rule', async () => {
    const rule = makeRule({
      id: 'rrule_sysmon',
      file_path: 'windows/sysmon_proc.yml',
      title: 'Sysmon Process Creation',
      requires_source_types: ['windows_sysmon'],
    });
    renderPreview(rule, {
      required_source_types: ['windows_sysmon'],
      proposed_query: 'metadata.log_source="windows_sysmon" AND class_uid=1007',
    });

    await screen.findByText('metadata.log_source="windows_sysmon" AND class_uid=1007');
    expect(screen.queryByTestId('repo-preview-any-source')).toBeNull();
    // SourceMapRow renders both "from" and "to" as `windows_sysmon`.
    expect(screen.getAllByText('windows_sysmon')).toHaveLength(2);
  });
});
