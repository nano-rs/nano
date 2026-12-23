// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import {
  ApiClientError,
  type ConvertMigrationRulesResponse,
  type ConvertedRuleRecordResponse,
  type ImportMigrationRulesResponse,
  type ListMigrationVendorsResponse,
  type PullMigrationRulesResponse,
  type SourceOnboardingOverview,
  type VendorCatalogEntry,
} from '@/lib/api';

const mockApi = vi.hoisted(() => ({
  getVendors: vi.fn(),
  pull: vi.fn(),
  convert: vi.fn(),
  importRules: vi.fn(),
  listOnboarding: vi.fn(),
  updateOnboarding: vi.fn(),
  exportOnboardingCsv: vi.fn(),
}));

const mockAuth = vi.hoisted(() => ({
  permissions: new Set(['log_sources:view', 'log_sources:edit', 'detections:view', 'detections:create']),
}));

const mockToast = vi.hoisted(() => vi.fn());

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    api: {
      siemMigration: {
        getVendors: mockApi.getVendors,
        pull: mockApi.pull,
        convert: mockApi.convert,
        importRules: mockApi.importRules,
      },
      sourceOnboarding: {
        list: mockApi.listOnboarding,
        update: mockApi.updateOnboarding,
        exportCsv: mockApi.exportOnboardingCsv,
      },
    },
  };
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    hasPermission: (p: string) => mockAuth.permissions.has(p),
    hasAnyPermission: (ps: string[]) => ps.some((p) => mockAuth.permissions.has(p)),
  }),
}));

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({
    edition: 'enterprise',
    version: '2.7.2',
    capabilities: { melod: true },
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mockToast }),
}));

import { SiemMigrationHub } from './SiemMigrationHub';

const VENDORS: VendorCatalogEntry[] = [
  {
    vendor: 'splunk',
    displayName: 'Splunk / Splunk Enterprise Security',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /services/saved/searches?output_mode=json&count={N}&offset={M}',
    authModes: ['bearer_token', 'splunk_session_key', 'basic'],
    paginationMode: 'offset_count',
    supportedFormats: ['spl'],
    defaultFormat: 'spl',
    ruleLanguages: ['SPL', 'Splunk ES Correlation Search'],
    requiredFields: ['endpoint_url', 'token or username+password'],
    docsNotes: 'Pulls saved/correlation search definitions only (never dispatches search jobs or pulls logs).',
  },
  {
    vendor: 'sentinel',
    displayName: 'Microsoft Sentinel',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET https://management.azure.com/.../alertRules?api-version=2025-09-01',
    authModes: ['azure_bearer_token', 'azure_client_credentials'],
    paginationMode: 'nextLink',
    supportedFormats: ['kql'],
    defaultFormat: 'kql',
    ruleLanguages: ['KQL (Scheduled)', 'KQL (NRT)'],
    requiredFields: ['subscription_id', 'resource_group', 'workspace_name'],
    docsNotes: 'Uses Azure ARM read-only alertRules list API (2025-09-01).',
  },
  {
    vendor: 'sigma',
    displayName: 'Sigma YAML',
    supportsApiPull: false,
    readOnlyEndpoint: null,
    authModes: ['none'],
    paginationMode: 'offline_document',
    supportedFormats: ['sigma_yaml'],
    defaultFormat: 'sigma_yaml',
    ruleLanguages: ['Sigma YAML v1/v2'],
    requiredFields: ['content'],
    docsNotes: 'Offline paste or file upload supporting single or multi-document Sigma YAML rules.',
  },
];

const VENDORS_RESPONSE: ListMigrationVendorsResponse = {
  skillVersion: '2026.12.1',
  ocsfVersion: '1.10',
  contentChannel: 'migrations.main',
  aiAvailable: true,
  vendors: VENDORS,
};

const ONBOARDING_DATA: SourceOnboardingOverview = {
  backend: 'nano_spool',
  generatedAt: '2026-12-22T22:00:00Z',
  items: [
    {
      sourceKey: 'windows_security',
      displayName: 'Windows Security Event Log',
      vendor: 'Microsoft',
      category: 'endpoint',
      status: 'completed',
      owner: 'secops',
      targetDate: '2026-12-30',
      priority: 1,
      wave: 'Wave 1',
      notes: '',
      requiredOcsfClasses: [3002],
      linkedLogSourceId: 'lsrc_winsec',
      linkedLogSourceName: 'Windows Security',
      telemetry: {
        state: 'flowing',
        eps: 14.2,
        eventsLast24h: 120000,
        lastEventAt: '2026-12-22T21:59:00Z',
        parseSuccessPct: 99.8,
        parseFallbacks24h: 0,
        parseErrors24h: 0,
        backend: 'nano_spool',
      },
      liveRuleCount: 12,
      migratedRuleCount: 1,
      progress: {
        c1: true,
        c2: true,
        c3: true,
        c4: true,
        c5: true,
        issue: false,
        ready: false,
        stage: 'Complete',
        late: false,
        parsingKnown: true,
      },
      updatedAt: '2026-12-22T22:00:00Z',
    },
    {
      sourceKey: 'windows_sysmon',
      displayName: 'Microsoft Sysmon',
      vendor: 'Microsoft',
      category: 'endpoint',
      status: 'planned',
      owner: '',
      targetDate: '2026-12-28',
      priority: 1,
      wave: 'Wave 1',
      notes: '',
      requiredOcsfClasses: [1007],
      linkedLogSourceId: null,
      linkedLogSourceName: null,
      telemetry: {
        state: 'missing',
        eps: null,
        eventsLast24h: null,
        lastEventAt: null,
        parseSuccessPct: null,
        parseFallbacks24h: null,
        parseErrors24h: null,
        backend: 'nano_spool',
      },
      liveRuleCount: 0,
      migratedRuleCount: 2,
      progress: {
        c1: false,
        c2: false,
        c3: false,
        c4: true,
        c5: false,
        issue: false,
        ready: false,
        stage: 'Not connected',
        late: false,
        parsingKnown: false,
      },
      updatedAt: '2026-12-22T22:00:00Z',
    },
  ],
  summary: {
    total: 2,
    flowing: 1,
    receivingUnparsed: 0,
    stale: 0,
    missing: 1,
    completed: 1,
    ready: 0,
    withDetections: 2,
    totalMigratedRules: 3,
  },
};

const CONV_ID_1 = '11111111-1111-1111-1111-111111111111';
const CONV_ID_2 = '22222222-2222-2222-2222-222222222222';
const SESSION_ID = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

const PULL_RESPONSE: PullMigrationRulesResponse = {
  sessionId: SESSION_ID,
  sessionName: 'Splunk Migration (2026-12-22)',
  vendor: 'splunk',
  ingestMethod: 'api_pull',
  skillVersion: '2026.12.1',
  redactedEndpoint: 'https://splunk.corp:8089',
  pulledCount: 2,
  truncated: false,
  warnings: ['1 disabled correlation search included for review'],
  rules: [
    {
      conversionId: CONV_ID_1,
      vendorRuleId: 'spl_1',
      name: 'Encoded PowerShell Execution',
      description: 'Detects encoded PowerShell command lines',
      severity: 'high',
      enabled: true,
      format: 'spl',
      rawRule: 'index=sysmon EventCode=1 Image="*powershell.exe" CommandLine="*-enc*"',
      mitreTactics: ['Execution'],
      mitreTechniques: ['T1059.001'],
    },
    {
      conversionId: CONV_ID_2,
      vendorRuleId: 'spl_2',
      name: 'Suspicious Kerberoasting Burst',
      description: 'Detects RC4 TGS burst',
      severity: 'critical',
      enabled: true,
      format: 'spl',
      rawRule: 'index=winsec EventCode=4769 Ticket_Encryption_Type=0x17 | stats count by Account_Name | where count > 5',
      mitreTactics: ['Credential Access'],
      mitreTechniques: ['T1558.003'],
    },
  ],
};

const CONVERTED_PASS: ConvertedRuleRecordResponse = {
  conversionId: CONV_ID_1,
  outcome: {
    vendor: 'splunk',
    vendorRuleId: 'spl_1',
    vendorRuleName: 'Encoded PowerShell Execution',
    convertedNpl: 'class_uid=1007 process.name="powershell.exe" process.cmd_line="*-enc*"',
    title: 'Encoded PowerShell Execution',
    description: 'Detects encoded PowerShell command lines',
    severity: 'high',
    detectionMode: 'real-time',
    scheduleCron: null,
    lookbackMinutes: null,
    mitreTactics: ['Execution'],
    mitreTechniques: ['T1059.001'],
    classification: 'verified_exact',
    confidence: 0.98,
    adaptationNotes: [],
    requiredOcsfClasses: [1007],
    requiredLogSources: ['windows_sysmon'],
    requiredSourceDefs: [],
    proofBundle: {
      skillVersion: '2026.12.1',
      ocsfVersion: '1.10',
      converterEngine: 'deterministic_translator',
      gate1Compile: {
        passed: true,
        parseOk: true,
        parseError: null,
        detectionMode: 'real-time',
        tier0Eligible: true,
        referencedFields: ['class_uid', 'process.name', 'process.cmd_line'],
        referencedClassUids: [1007],
        unknownFields: [],
        legacyUdmViolations: [],
        invalidClassUids: [],
        semanticErrors: [],
      },
      gate2Positive: {
        passed: true,
        matched: true,
        matchedCount: 1,
        matchedEventIds: ['evt_pos_1'],
        fixtures: [
          {
            label: 'pos_encoded_ps',
            rationale: 'PowerShell launched with -enc base64 payload',
            events: [
              {
                class_uid: 1007,
                process: { name: 'powershell.exe', cmd_line: 'powershell.exe -enc SQBFAFgA' },
                actor: { user: { name: 'jdoe' } },
              },
            ],
            expectedMatch: true,
            actualMatch: true,
            matchedEventIds: ['evt_pos_1'],
          },
        ],
        alertPreview: {
          title: 'Encoded PowerShell Execution',
          severity: 'high',
          primaryEntity: 'jdoe',
          matchedRowCount: 1,
          sampleRow: { class_uid: 1007, 'process.name': 'powershell.exe' },
        },
        failureReason: null,
      },
      gate3Negative: {
        passed: true,
        matched: false,
        falsePositiveCount: 0,
        fixtures: [
          {
            label: 'neg_profile_script',
            rationale: 'Routine PowerShell script without encoded flag',
            events: [
              {
                class_uid: 1007,
                process: { name: 'powershell.exe', cmd_line: 'powershell.exe -File C:\\scripts\\health.ps1' },
              },
            ],
            expectedMatch: false,
            actualMatch: false,
            matchedEventIds: [],
          },
        ],
        failureReason: null,
      },
      gate4Cegis: {
        roundsExecuted: 1,
        maxRounds: 3,
        repaired: false,
        history: [
          {
            round: 1,
            candidateNpl: 'class_uid=1007 process.name="powershell.exe" process.cmd_line="*-enc*"',
            gate1Passed: true,
            gate2Passed: true,
            gate3Passed: true,
            repairSource: 'deterministic_translator',
            errors: [],
          },
        ],
      },
    },
  },
};

const CONVERTED_FAIL: ConvertedRuleRecordResponse = {
  conversionId: CONV_ID_2,
  outcome: {
    vendor: 'splunk',
    vendorRuleId: 'spl_2',
    vendorRuleName: 'Suspicious Kerberoasting Burst',
    convertedNpl: 'class_uid=3002 auth_protocol="Kerberos" Ticket_Encryption_Type="0x17" | stats count by user.name | where count > 5',
    title: 'Suspicious Kerberoasting Burst',
    description: 'Detects RC4 TGS burst',
    severity: 'critical',
    detectionMode: 'scheduled',
    scheduleCron: '*/5 * * * *',
    lookbackMinutes: 15,
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1558.003'],
    classification: 'needs_review',
    confidence: 0.2,
    adaptationNotes: ['Mapped Account_Name to OCSF 1.10 Authentication user.name'],
    requiredOcsfClasses: [3002],
    requiredLogSources: ['windows_security'],
    requiredSourceDefs: [],
    proofBundle: {
      skillVersion: '2026.12.1',
      ocsfVersion: '1.10',
      converterEngine: 'deterministic_translator',
      gate1Compile: {
        passed: false,
        parseOk: true,
        parseError: null,
        detectionMode: 'scheduled',
        tier0Eligible: false,
        referencedFields: ['class_uid', 'auth_protocol', 'Ticket_Encryption_Type', 'user.name'],
        referencedClassUids: [3002],
        unknownFields: [{ field: 'Ticket_Encryption_Type', suggestions: ['unmapped.Ticket_Encryption_Type'] }],
        legacyUdmViolations: [],
        invalidClassUids: [],
        semanticErrors: [],
      },
      gate2Positive: {
        passed: false,
        matched: false,
        matchedCount: 0,
        matchedEventIds: [],
        fixtures: [],
        alertPreview: null,
        failureReason: 'Skipped because Gate 1 compile/schema check failed',
      },
      gate3Negative: {
        passed: false,
        matched: false,
        falsePositiveCount: 0,
        fixtures: [],
        failureReason: 'Skipped because Gate 1 compile/schema check failed',
      },
      gate4Cegis: {
        roundsExecuted: 3,
        maxRounds: 3,
        repaired: false,
        history: [
          {
            round: 1,
            candidateNpl: '...',
            gate1Passed: false,
            gate2Passed: false,
            gate3Passed: false,
            repairSource: 'deterministic_translator',
            errors: ['Unknown field Ticket_Encryption_Type'],
          },
        ],
      },
    },
  },
};

const CONVERT_RESPONSE: ConvertMigrationRulesResponse = {
  sessionId: SESSION_ID,
  skillVersion: '2026.12.1',
  aiUsed: false,
  summary: {
    total: 2,
    verifiedExact: 1,
    adaptedWithNotes: 0,
    needsReview: 1,
    requiredOcsfClasses: [1007, 3002],
    requiredLogSources: ['windows_sysmon', 'windows_security'],
  },
  conversions: [CONVERTED_PASS, CONVERTED_FAIL],
};

const IMPORT_RESPONSE: ImportMigrationRulesResponse = {
  sessionId: SESSION_ID,
  importedCount: 1,
  skippedCount: 0,
  linkedOnboardingSources: ['windows_sysmon'],
  results: [
    {
      conversionId: CONV_ID_1,
      ruleId: '33333333-3333-3333-3333-333333333333',
      ruleName: 'Encoded PowerShell Execution',
      status: 'imported',
      fixturesPersisted: 2,
      linkedSources: ['windows_sysmon'],
      error: null,
    },
  ],
};

function renderHub(initialEntry = '/ingestion/migration') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <Routes>
          <Route path="/ingestion/migration" element={<SiemMigrationHub />} />
          <Route path="/ingestion/log-sources/new" element={<div data-testid="add-source-page">Add Source</div>} />
          <Route path="/rules" element={<div data-testid="rules-page">Rules</div>} />
          <Route path="/settings/ai" element={<div data-testid="settings-ai-page">AI Settings</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeAll(() => {
  if (typeof globalThis.ResizeObserver === 'undefined') {
    globalThis.ResizeObserver = class ResizeObserver {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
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
  localStorage.clear();
  sessionStorage.clear();
  mockAuth.permissions = new Set([
    'log_sources:view',
    'log_sources:edit',
    'detections:view',
    'detections:create',
  ]);
  mockToast.mockReset();
  mockApi.getVendors.mockReset().mockResolvedValue(VENDORS_RESPONSE);
  mockApi.listOnboarding.mockReset().mockResolvedValue(ONBOARDING_DATA);
  mockApi.pull.mockReset().mockResolvedValue(PULL_RESPONSE);
  mockApi.convert.mockReset().mockResolvedValue(CONVERT_RESPONSE);
  mockApi.importRules.mockReset().mockResolvedValue(IMPORT_RESPONSE);
});

afterEach(cleanup);

describe('SiemMigrationHub', () => {
  it('supports vendor selection, API pull vs paste mode with exact PR #11030 camelCase payloads, masks secrets, and never persists credentials', async () => {
    const lsSetSpy = vi.spyOn(Storage.prototype, 'setItem');
    renderHub();

    await waitFor(() => {
      expect(screen.getByTestId('vendor-card-splunk')).toBeTruthy();
    });

    expect(screen.getByTestId('readonly-scope-badge').textContent).toContain(
      'Read-only: pulls rules only, never logs',
    );

    const tokenInput = screen.getByLabelText(/Read-only Bearer Token/i, { selector: 'input' }) as HTMLInputElement;
    expect(tokenInput.type).toBe('password');
    const urlInput = screen.getByLabelText(/Management URL/i, { selector: 'input' }) as HTMLInputElement;

    fireEvent.change(urlInput, { target: { value: 'https://splunk.corp:8089' } });
    fireEvent.change(tokenInput, { target: { value: 'super-secret-ro-token-999' } });

    // Switch to Sigma YAML — paste-only mode clears credentials
    fireEvent.click(screen.getByTestId('vendor-card-sigma'));
    expect(screen.getByTestId('vendor-paste-form')).toBeTruthy();
    expect(screen.queryByTestId('vendor-api-form')).toBeNull();

    fireEvent.change(screen.getByLabelText(/Exported Sigma YAML rules/i), {
      target: { value: 'title: Test Sigma\nlogsource:\n  product: windows' },
    });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));

    await waitFor(() => {
      expect(mockApi.pull).toHaveBeenCalledWith({
        vendor: 'sigma',
        mode: 'manual_paste',
        format: 'sigma_yaml',
        content: 'title: Test Sigma\nlogsource:\n  product: windows',
      });
    });

    // Go back and test Splunk API pull with camelCase endpointUrl + credentials + options
    fireEvent.click(screen.getByRole('button', { name: /Change vendor/i }));
    fireEvent.click(screen.getByTestId('vendor-card-splunk'));

    const freshToken = screen.getByLabelText(/Read-only Bearer Token/i, { selector: 'input' }) as HTMLInputElement;
    expect(freshToken.value).toBe('');
    fireEvent.change(screen.getByLabelText(/Management URL/i, { selector: 'input' }), {
      target: { value: 'https://splunk.corp:8089' },
    });
    fireEvent.change(freshToken, { target: { value: 'splunk_ro_token_ephemeral' } });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));

    await waitFor(() => {
      expect(mockApi.pull).toHaveBeenLastCalledWith({
        vendor: 'splunk',
        mode: 'api_pull',
        endpointUrl: 'https://splunk.corp:8089',
        credentials: {
          token: 'splunk_ro_token_ephemeral',
          tokenScheme: 'bearer',
        },
        options: {},
      });
    });

    expect(lsSetSpy).not.toHaveBeenCalled();
    expect(JSON.stringify(localStorage)).not.toContain('splunk_ro_token_ephemeral');
    expect(JSON.stringify(sessionStorage)).not.toContain('splunk_ro_token_ephemeral');
    lsSetSpy.mockRestore();
  });

  it('handles byo_ai_required cleanly with 1-click fallback to deterministic OCSF 1.10 conversion', async () => {
    mockApi.convert
      .mockRejectedValueOnce(new ApiClientError('BYO AI provider required', 'byo_ai_required', undefined, 403))
      .mockResolvedValueOnce(CONVERT_RESPONSE);

    renderHub();
    await waitFor(() => expect(screen.getByTestId('vendor-card-sigma')).toBeTruthy());
    fireEvent.click(screen.getByTestId('vendor-card-sigma'));
    fireEvent.change(screen.getByLabelText(/Exported Sigma YAML rules/i), {
      target: { value: 'title: Bundle' },
    });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));

    await waitFor(() => expect(screen.getByTestId('pulled-rules-panel')).toBeTruthy());
    fireEvent.click(screen.getByTestId('convert-prove-selected-btn'));

    const banner = await screen.findByTestId('byo-ai-required-banner');
    expect(banner.textContent).toContain('Included pivt (AI)');
    expect(banner.textContent).toContain('BYO AI provider');
    // Without settings:ai / settings:ai_providers / settings:agent_models, Settings link is hidden.
    expect(within(banner).queryByRole('link', { name: /Settings → AI & pivt/i })).toBeNull();

    fireEvent.click(screen.getByTestId('fallback-deterministic-convert-btn'));
    await waitFor(() => {
      expect(mockApi.convert).toHaveBeenLastCalledWith({
        sessionId: SESSION_ID,
        conversionIds: [CONV_ID_1, CONV_ID_2],
        useAi: false,
      });
    });
    await waitFor(() => expect(screen.getByTestId('conversion-results-panel')).toBeTruthy());

    // With settings:ai_providers, the Settings → AI & pivt link renders cleanly.
    cleanup();
    mockAuth.permissions.add('settings:ai_providers');
    mockApi.convert.mockRejectedValueOnce(new ApiClientError('BYO AI provider required', 'byo_ai_required', undefined, 403));
    renderHub();
    await waitFor(() => expect(screen.getByTestId('vendor-card-sigma')).toBeTruthy());
    fireEvent.click(screen.getByTestId('vendor-card-sigma'));
    fireEvent.change(screen.getByLabelText(/Exported Sigma YAML rules/i), {
      target: { value: 'title: Bundle' },
    });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));
    await waitFor(() => expect(screen.getByTestId('pulled-rules-panel')).toBeTruthy());
    fireEvent.click(screen.getByTestId('convert-prove-selected-btn'));
    const bannerWithLink = await screen.findByTestId('byo-ai-required-banner');
    const link = within(bannerWithLink).getByRole('link', { name: 'Settings → AI & pivt' });
    expect(link.getAttribute('href')).toBe('/settings/ai');
  });

  it('renders 4-gate Proof Inspector Drawer with expandable fixtures, alert preview, and nPL override', async () => {
    renderHub();
    await waitFor(() => expect(screen.getByTestId('vendor-card-sigma')).toBeTruthy());
    fireEvent.click(screen.getByTestId('vendor-card-sigma'));
    fireEvent.change(screen.getByLabelText(/Exported Sigma YAML rules/i), {
      target: { value: 'title: Bundle' },
    });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));
    await waitFor(() => expect(screen.getByTestId('pulled-rules-panel')).toBeTruthy());
    fireEvent.click(screen.getByTestId('convert-prove-selected-btn'));
    await waitFor(() => expect(screen.getByTestId('conversion-results-panel')).toBeTruthy());

    expect(screen.getByTestId('fidelity-badge-spl_1').textContent).toBe('Verified Exact');
    expect(screen.getByTestId('fidelity-badge-spl_2').textContent).toBe('Needs Review');

    // Inspect passing rule
    fireEvent.click(screen.getByTestId('inspect-proof-btn-spl_1'));
    const drawer = await screen.findByTestId('proof-inspector-drawer');

    expect(within(drawer).getByTestId('drawer-fidelity-badge').textContent).toBe('Verified Exact');
    expect(within(drawer).getByTestId('proof-gate-1').textContent).toContain('PASS ✓');
    expect(within(drawer).getByTestId('proof-gate-2').textContent).toContain(
      '1/1 synthetic attack fixtures FIRED ✓',
    );
    expect(within(drawer).getByTestId('proof-alert-preview').textContent).toContain('entity jdoe');
    expect(within(drawer).getByTestId('proof-gate-3').textContent).toContain(
      '1/1 near-miss benign fixtures 0 FP ✓',
    );
    expect(within(drawer).getByTestId('proof-gate-4').textContent).toContain('1 / 3 CEGIS round');

    // Expand positive & negative fixtures
    fireEvent.click(within(drawer).getByRole('button', { name: /pos_encoded_ps/i }));
    expect(within(drawer).getByTestId('synthetic-case-payload-attack_1').textContent).toContain('SQBFAFgA');

    fireEvent.click(within(drawer).getByRole('button', { name: /neg_profile_script/i }));
    expect(within(drawer).getByTestId('synthetic-case-payload-benign_1').textContent).toContain('health.ps1');

    // Close and open failing rule
    fireEvent.click(within(drawer).getByRole('button', { name: 'Done' }));
    fireEvent.click(screen.getByTestId('inspect-proof-btn-spl_2'));
    const failDrawer = await screen.findByTestId('proof-inspector-drawer');

    expect(within(failDrawer).getByTestId('proof-gate-1').textContent).toContain('FAIL ✗');
    expect(within(failDrawer).getByTestId('proof-gate-1').textContent).toContain(
      'Unknown OCSF 1.10 field `Ticket_Encryption_Type`',
    );
    expect(failDrawer.textContent).toContain('Mapped Account_Name to OCSF 1.10 Authentication user.name');

    // Edit nPL and save override for import
    fireEvent.change(within(failDrawer).getByTestId('drawer-converted-npl'), {
      target: { value: 'class_uid=3002 auth_protocol="Kerberos" | stats count by user.name | where count > 5' },
    });
    fireEvent.click(within(failDrawer).getByTestId('apply-npl-override-btn'));
    expect(failDrawer.textContent).toContain('Custom nPL override saved');
  });

  it('imports verified/acknowledged rules with PR #11030 payload and links to Source Onboarding Tracker', async () => {
    renderHub();
    await waitFor(() => expect(screen.getByTestId('vendor-card-sigma')).toBeTruthy());
    fireEvent.click(screen.getByTestId('vendor-card-sigma'));
    fireEvent.change(screen.getByLabelText(/Exported Sigma YAML rules/i), {
      target: { value: 'title: Bundle' },
    });
    fireEvent.click(screen.getByTestId('migration-pull-submit'));
    await waitFor(() => expect(screen.getByTestId('pulled-rules-panel')).toBeTruthy());
    fireEvent.click(screen.getByTestId('convert-prove-selected-btn'));
    await waitFor(() => expect(screen.getByTestId('conversion-results-panel')).toBeTruthy());

    const importBtn = screen.getByTestId('import-verified-rules-btn');
    expect(importBtn.textContent).toContain('Import Verified Rules (1)');

    // Acknowledge needs_review rule then uncheck
    const ackCheckbox = screen.getByLabelText(/Acknowledge review for Suspicious Kerberoasting Burst/i);
    fireEvent.click(ackCheckbox);
    expect(importBtn.textContent).toContain('Import Verified Rules (2)');
    fireEvent.click(ackCheckbox);
    expect(importBtn.textContent).toContain('Import Verified Rules (1)');

    fireEvent.click(importBtn);
    await waitFor(() => {
      expect(mockApi.importRules).toHaveBeenCalledWith({
        sessionId: SESSION_ID,
        items: [{ conversionId: CONV_ID_1 }],
        mode: 'staging',
        allowNeedsReview: false,
      });
    });

    const banner = await screen.findByTestId('import-summary-banner');
    expect(banner.textContent).toContain('Imported 1 detection rule into nano (staging)');
    expect(banner.textContent).toContain('2 permanent synthetic fixtures persisted');
    expect(banner.textContent).toContain('windows_sysmon');

    fireEvent.click(screen.getByTestId('import-summary-onboarding-btn'));
    await waitFor(() => expect(screen.getByTestId('source-onboarding-tracker')).toBeTruthy());
    expect(screen.getByTestId('tab-onboarding').getAttribute('aria-selected')).toBe('true');
  });

  it('opens directly on the Source Onboarding Tracker tab when ?tab=onboarding is set', async () => {
    renderHub('/ingestion/migration?tab=onboarding');
    await waitFor(() => expect(screen.getByTestId('source-onboarding-tracker')).toBeTruthy());
    expect(screen.getByTestId('tab-onboarding').getAttribute('aria-selected')).toBe('true');
  });
});
