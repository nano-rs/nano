// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import {
  ApiClientError,
  type ConvertMigrationRulesResponse,
  type ConvertedRuleRecordResponse,
  type DetectionRule,
  type ImportMigrationRulesResponse,
  type ListMigrationSessionsResponse,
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
  listSessions: vi.fn(),
  listDetections: vi.fn(),
  promoteDetection: vi.fn(),
  demoteDetection: vi.fn(),
  resumeDetection: vi.fn(),
  deleteDetection: vi.fn(),
  listOnboarding: vi.fn(),
  updateOnboarding: vi.fn(),
  exportOnboardingCsv: vi.fn(),
}));

const mockAuth = vi.hoisted(() => ({
  permissions: new Set([
    'log_sources:view',
    'log_sources:edit',
    'detections:view',
    'detections:create',
    'detections:promote',
    'detections:delete',
  ]),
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
        listSessions: mockApi.listSessions,
      },
      sourceOnboarding: {
        list: mockApi.listOnboarding,
        update: mockApi.updateOnboarding,
        exportCsv: mockApi.exportOnboardingCsv,
      },
      listDetections: mockApi.listDetections,
      promoteDetection: mockApi.promoteDetection,
      demoteDetection: mockApi.demoteDetection,
      resumeDetection: mockApi.resumeDetection,
      deleteDetection: mockApi.deleteDetection,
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
    version: '2.7.3',
    capabilities: { melod: true },
  }),
}));

vi.mock('@/hooks/use-toast', () => ({
  useToast: () => ({ toast: mockToast }),
}));

import { SiemMigrationHub } from './SiemMigrationHub';

const ALL_VENDORS: VendorCatalogEntry[] = [
  {
    vendor: 'splunk',
    displayName: 'Splunk / Splunk Enterprise Security',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /services/saved/searches',
    authModes: ['bearer_token', 'splunk_session_key', 'basic'],
    paginationMode: 'offset_count',
    supportedFormats: ['spl'],
    defaultFormat: 'spl',
    ruleLanguages: ['SPL'],
    requiredFields: ['endpoint_url', 'token'],
    docsNotes: 'Pulls saved searches only.',
  },
  {
    vendor: 'sentinel',
    displayName: 'Microsoft Sentinel',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET https://management.azure.com/.../alertRules',
    authModes: ['azure_bearer_token', 'azure_client_credentials'],
    paginationMode: 'nextLink',
    supportedFormats: ['kql'],
    defaultFormat: 'kql',
    ruleLanguages: ['KQL'],
    requiredFields: ['subscription_id', 'resource_group', 'workspace_name'],
    docsNotes: 'Azure ARM read-only alertRules.',
  },
  {
    vendor: 'chronicle',
    displayName: 'Google SecOps (Chronicle)',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /v1alpha/.../rules',
    authModes: ['gcp_oauth2_bearer'],
    paginationMode: 'pageToken',
    supportedFormats: ['yaral'],
    defaultFormat: 'yaral',
    ruleLanguages: ['YARA-L 2.0'],
    requiredFields: ['project_id', 'location', 'instance_id', 'token'],
    docsNotes: 'Google SecOps rules API.',
  },
  {
    vendor: 'elastic',
    displayName: 'Elastic Security',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /api/detection_engine/rules/_find',
    authModes: ['api_key', 'basic'],
    paginationMode: 'page',
    supportedFormats: ['elastic_json'],
    defaultFormat: 'elastic_json',
    ruleLanguages: ['KQL', 'EQL'],
    requiredFields: ['endpoint_url', 'api_key'],
    docsNotes: 'Elastic detection rules.',
  },
  {
    vendor: 'wazuh',
    displayName: 'Wazuh',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /rules',
    authModes: ['basic_to_jwt', 'wazuh_jwt'],
    paginationMode: 'offset',
    supportedFormats: ['wazuh_xml'],
    defaultFormat: 'wazuh_xml',
    ruleLanguages: ['Wazuh XML'],
    requiredFields: ['endpoint_url', 'username', 'password'],
    docsNotes: 'Wazuh Manager API.',
  },
  {
    vendor: 'datadog',
    displayName: 'Datadog Cloud SIEM',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /api/v2/security_monitoring/rules',
    authModes: ['dd_api_and_app_key'],
    paginationMode: 'page',
    supportedFormats: ['datadog_json'],
    defaultFormat: 'datadog_json',
    ruleLanguages: ['Datadog'],
    requiredFields: ['datadog_site', 'api_key', 'app_key'],
    docsNotes: 'Datadog Security Monitoring rules.',
  },
  {
    vendor: 'sumo_logic',
    displayName: 'Sumo Logic',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /api/sec/v1/rules',
    authModes: ['basic_access_key'],
    paginationMode: 'offset',
    supportedFormats: ['sumo_json'],
    defaultFormat: 'sumo_json',
    ruleLanguages: ['Sumo CSE'],
    requiredFields: ['sumo_region', 'username', 'password'],
    docsNotes: 'Sumo Logic Cloud SIEM.',
  },
  {
    vendor: 'qradar',
    displayName: 'IBM QRadar',
    supportsApiPull: true,
    readOnlyEndpoint: 'GET /api/analytics/rules',
    authModes: ['sec_token'],
    paginationMode: 'range',
    supportedFormats: ['qradar_aql'],
    defaultFormat: 'qradar_aql',
    ruleLanguages: ['AQL'],
    requiredFields: ['endpoint_url', 'sec_token'],
    docsNotes: 'QRadar Analytics rules.',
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
    docsNotes: 'Offline paste or upload.',
  },
];

const VENDORS_RESPONSE: ListMigrationVendorsResponse = {
  skillVersion: '2026.12.1',
  ocsfVersion: '1.10',
  contentChannel: 'migrations.main',
  aiAvailable: true,
  hostedEnclave: false,
  allowInsecureTlsPermitted: true,
  privateNetworksPermitted: true,
  vendors: ALL_VENDORS,
};

const ONBOARDING_DATA: SourceOnboardingOverview = {
  backend: 'nano_spool',
  generatedAt: '2026-12-22T22:00:00Z',
  items: [
    {
      sourceKey: 'okta',
      displayName: 'Okta',
      vendor: 'Okta',
      category: 'identity',
      status: 'completed',
      owner: 'iam',
      targetDate: '2026-12-30',
      priority: 1,
      wave: 'Wave 1',
      notes: '',
      requiredOcsfClasses: [3002],
      linkedLogSourceId: 'lsrc_okta',
      linkedLogSourceName: 'Okta',
      telemetry: {
        state: 'flowing',
        eps: 8.5,
        eventsLast24h: 85000,
        lastEventAt: '2026-12-22T21:59:00Z',
        parseSuccessPct: 99.9,
        parseFallbacks24h: 0,
        parseErrors24h: 0,
        backend: 'nano_spool',
      },
      liveRuleCount: 3,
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
      displayName: 'Windows Sysmon',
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
    {
      sourceKey: 'windows_security',
      displayName: 'Windows Security',
      vendor: 'Microsoft',
      category: 'endpoint',
      status: 'planned',
      owner: '',
      targetDate: '2026-12-29',
      priority: 1,
      wave: 'Wave 1',
      notes: '',
      requiredOcsfClasses: [3002],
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
      migratedRuleCount: 1,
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
    total: 3,
    flowing: 1,
    receivingUnparsed: 0,
    stale: 0,
    missing: 2,
    completed: 1,
    ready: 0,
    withDetections: 3,
    totalMigratedRules: 4,
  },
};

const SESSION_ID = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
const CONV_ID_1 = '11111111-1111-1111-1111-111111111111';
const CONV_ID_2 = '22222222-2222-2222-2222-222222222222';
const CONV_ID_3 = '33333333-3333-3333-3333-333333333333';
const CONV_ID_4 = '44444444-4444-4444-4444-444444444444';

const PULL_RESPONSE: PullMigrationRulesResponse = {
  sessionId: SESSION_ID,
  sessionName: 'Splunk Migration',
  vendor: 'splunk',
  ingestMethod: 'api_pull',
  skillVersion: '2026.12.1',
  redactedEndpoint: 'https://splunk.corp:8089',
  pulledCount: 4,
  truncated: false,
  warnings: [],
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
      name: 'Repeated Failed Okta Logins',
      description: 'Threshold failures',
      severity: 'high',
      enabled: true,
      format: 'spl',
      rawRule: 'index=* sourcetype=okta outcome="FAILURE" | stats count by user | where count > 10',
      mitreTactics: ['Credential Access'],
      mitreTechniques: ['T1110'],
    },
    {
      conversionId: CONV_ID_3,
      vendorRuleId: 'spl_3',
      name: 'Impossible Travel',
      description: 'Lookup rule',
      severity: 'medium',
      enabled: true,
      format: 'spl',
      rawRule: 'index=* sourcetype=okta | lookup geo_distance',
      mitreTactics: [],
      mitreTechniques: [],
    },
    {
      conversionId: CONV_ID_4,
      vendorRuleId: 'spl_4',
      name: 'Legacy Disabled Rule',
      description: 'Turned off in Splunk',
      severity: 'low',
      enabled: false,
      format: 'spl',
      rawRule: 'index=winsec EventCode=4625',
      mitreTactics: [],
      mitreTechniques: [],
    },
  ],
};

const CONVERTED_EXACT: ConvertedRuleRecordResponse = {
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
        matchedEventIds: ['evt_1'],
        fixtures: [
          {
            label: 'pos_1',
            rationale: 'Encoded PowerShell command',
            events: [{ class_uid: 1007, process: { name: 'powershell.exe' } }],
            expectedMatch: true,
            actualMatch: true,
            matchedEventIds: ['evt_1'],
          },
        ],
        alertPreview: {
          title: 'Encoded PowerShell Execution',
          severity: 'high',
          primaryEntity: 'jdoe',
          matchedRowCount: 1,
          sampleRow: { class_uid: 1007 },
        },
        failureReason: null,
      },
      gate3Negative: {
        passed: true,
        matched: false,
        falsePositiveCount: 0,
        fixtures: [
          {
            label: 'neg_1',
            rationale: 'Benign PowerShell script',
            events: [{ class_uid: 1007, process: { name: 'powershell.exe' } }],
            expectedMatch: false,
            actualMatch: false,
            matchedEventIds: [],
          },
          {
            label: 'neg_2',
            rationale: 'Benign cmd.exe',
            events: [{ class_uid: 1007, process: { name: 'cmd.exe' } }],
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
        history: [],
      },
    },
  },
};

const CONVERTED_ADAPTED: ConvertedRuleRecordResponse = {
  conversionId: CONV_ID_2,
  outcome: {
    vendor: 'splunk',
    vendorRuleId: 'spl_2',
    vendorRuleName: 'Repeated Failed Okta Logins',
    convertedNpl: 'class_uid=3002 status_id=2 | stats count by user.name | where count > 10',
    title: 'Repeated Failed Okta Logins',
    description: 'Threshold failures',
    severity: 'high',
    detectionMode: 'scheduled',
    scheduleCron: '*/5 * * * *',
    lookbackMinutes: 15,
    mitreTactics: ['Credential Access'],
    mitreTechniques: ['T1110'],
    classification: 'adapted_with_notes',
    confidence: 0.91,
    adaptationNotes: [
      'The original counted failures in 15-minute batches. Check that 10 is still the right threshold.',
    ],
    requiredOcsfClasses: [3002],
    requiredLogSources: ['okta'],
    requiredSourceDefs: [],
    proofBundle: {
      ...CONVERTED_EXACT.outcome.proofBundle,
    },
  },
};

const CONVERTED_FAILED: ConvertedRuleRecordResponse = {
  conversionId: CONV_ID_3,
  outcome: {
    vendor: 'splunk',
    vendorRuleId: 'spl_3',
    vendorRuleName: 'Impossible Travel',
    convertedNpl: '',
    title: 'Impossible Travel',
    description: 'Lookup rule',
    severity: 'medium',
    detectionMode: 'scheduled',
    scheduleCron: null,
    lookbackMinutes: null,
    mitreTactics: [],
    mitreTechniques: [],
    classification: 'needs_review',
    confidence: 0.1,
    adaptationNotes: ['This rule depends on a lookup called geo_distance that did not come across.'],
    requiredOcsfClasses: [],
    requiredLogSources: ['okta'],
    requiredSourceDefs: [],
    proofBundle: {
      skillVersion: '2026.12.1',
      ocsfVersion: '1.10',
      converterEngine: 'deterministic_translator',
      gate1Compile: {
        passed: false,
        parseOk: false,
        parseError: 'Missing external lookup geo_distance',
        detectionMode: 'scheduled',
        tier0Eligible: false,
        referencedFields: [],
        referencedClassUids: [],
        unknownFields: [],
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
        failureReason: 'Skipped because Gate 1 failed',
      },
      gate3Negative: {
        passed: false,
        matched: false,
        falsePositiveCount: 0,
        fixtures: [],
        failureReason: 'Skipped because Gate 1 failed',
      },
      gate4Cegis: {
        roundsExecuted: 3,
        maxRounds: 3,
        repaired: false,
        history: [],
      },
    },
  },
};

const CONVERT_RESPONSE: ConvertMigrationRulesResponse = {
  sessionId: SESSION_ID,
  skillVersion: '2026.12.1',
  aiUsed: false,
  summary: {
    total: 3,
    verifiedExact: 1,
    adaptedWithNotes: 1,
    needsReview: 1,
    requiredOcsfClasses: [1007, 3002],
    requiredLogSources: ['windows_sysmon', 'okta'],
  },
  conversions: [CONVERTED_EXACT, CONVERTED_ADAPTED, CONVERTED_FAILED],
};

const IMPORT_RESPONSE: ImportMigrationRulesResponse = {
  sessionId: SESSION_ID,
  importedCount: 2,
  skippedCount: 0,
  linkedOnboardingSources: ['windows_sysmon', 'okta'],
  results: [
    {
      conversionId: CONV_ID_1,
      ruleId: 'rule-live-1',
      ruleName: 'Encoded PowerShell Execution',
      status: 'imported',
      fixturesPersisted: 3,
      linkedSources: ['windows_sysmon'],
      error: null,
    },
    {
      conversionId: CONV_ID_2,
      ruleId: 'rule-live-2',
      ruleName: 'Repeated Failed Okta Logins',
      status: 'imported',
      fixturesPersisted: 3,
      linkedSources: ['okta'],
      error: null,
    },
  ],
};

const EMPTY_SESSIONS: ListMigrationSessionsResponse = {
  skillVersion: '2026.12.1',
  sessions: [],
};

const EXISTING_SESSIONS: ListMigrationSessionsResponse = {
  skillVersion: '2026.12.1',
  sessions: [
    {
      session: {
        id: SESSION_ID,
        name: 'Splunk Migration',
        vendor: 'splunk',
        ingestMethod: 'api_pull',
        sourceEndpointRedacted: 'https://splunk.corp:8089',
        skillVersion: '2026.12.1',
        status: 'imported',
        totalRules: 3,
        verifiedExactCount: 2,
        adaptedCount: 1,
        needsReviewCount: 0,
        importedCount: 3,
        createdBy: 'u1',
        createdAt: '2026-12-22T20:00:00Z',
        updatedAt: '2026-12-22T20:05:00Z',
      },
      conversions: [
        {
          id: CONV_ID_1,
          sessionId: SESSION_ID,
          vendor: 'splunk',
          vendorRuleId: 'spl_1',
          vendorRuleName: 'Encoded PowerShell Execution',
          vendorRuleRaw: 'index=sysmon',
          vendorMetadata: {},
          convertedNpl: 'class_uid=1007',
          convertedTitle: 'Encoded PowerShell Execution',
          convertedDescription: null,
          convertedSeverity: 'high',
          convertedDetectionMode: 'real-time',
          convertedScheduleCron: null,
          convertedLookbackMinutes: null,
          convertedMitreTactics: [],
          convertedMitreTechniques: [],
          classification: 'verified_exact',
          confidence: 0.98,
          adaptationNotes: [],
          requiredOcsfClasses: [1007],
          requiredLogSources: ['windows_sysmon'],
          proofBundle: {},
          importedRuleId: 'rule-waiting-sysmon-1',
          importedAt: '2026-12-22T20:05:00Z',
          createdAt: '2026-12-22T20:00:00Z',
          updatedAt: '2026-12-22T20:05:00Z',
        },
        {
          id: CONV_ID_2,
          sessionId: SESSION_ID,
          vendor: 'splunk',
          vendorRuleId: 'spl_2',
          vendorRuleName: 'Repeated Failed Okta Logins',
          vendorRuleRaw: 'index=okta',
          vendorMetadata: {},
          convertedNpl: 'class_uid=3002',
          convertedTitle: 'Repeated Failed Okta Logins',
          convertedDescription: null,
          convertedSeverity: 'high',
          convertedDetectionMode: 'scheduled',
          convertedScheduleCron: '*/5 * * * *',
          convertedLookbackMinutes: 15,
          convertedMitreTactics: [],
          convertedMitreTechniques: [],
          classification: 'adapted_with_notes',
          confidence: 0.92,
          adaptationNotes: [],
          requiredOcsfClasses: [3002],
          requiredLogSources: ['okta'],
          proofBundle: {},
          importedRuleId: 'rule-ready-okta',
          importedAt: '2026-12-22T20:05:00Z',
          createdAt: '2026-12-22T20:00:00Z',
          updatedAt: '2026-12-22T20:05:00Z',
        },
        {
          id: CONV_ID_3,
          sessionId: SESSION_ID,
          vendor: 'splunk',
          vendorRuleId: 'spl_3',
          vendorRuleName: 'Okta MFA Reset',
          vendorRuleRaw: 'index=okta',
          vendorMetadata: {},
          convertedNpl: 'class_uid=3002',
          convertedTitle: 'Okta MFA Reset',
          convertedDescription: null,
          convertedSeverity: 'medium',
          convertedDetectionMode: 'real-time',
          convertedScheduleCron: null,
          convertedLookbackMinutes: null,
          convertedMitreTactics: [],
          convertedMitreTechniques: [],
          classification: 'verified_exact',
          confidence: 0.99,
          adaptationNotes: [],
          requiredOcsfClasses: [3002],
          requiredLogSources: ['okta'],
          proofBundle: {},
          importedRuleId: 'rule-live-okta',
          importedAt: '2026-12-22T20:05:00Z',
          createdAt: '2026-12-22T20:00:00Z',
          updatedAt: '2026-12-22T20:05:00Z',
        },
        {
          id: CONV_ID_4,
          sessionId: SESSION_ID,
          vendor: 'splunk',
          vendorRuleId: 'spl_5',
          vendorRuleName: 'Shadow Copies Deleted',
          vendorRuleRaw: 'index=sysmon',
          vendorMetadata: {},
          convertedNpl: 'class_uid=1007',
          convertedTitle: 'Shadow Copies Deleted',
          convertedDescription: null,
          convertedSeverity: 'critical',
          convertedDetectionMode: 'real-time',
          convertedScheduleCron: null,
          convertedLookbackMinutes: null,
          convertedMitreTactics: [],
          convertedMitreTechniques: [],
          classification: 'verified_exact',
          confidence: 0.99,
          adaptationNotes: [],
          requiredOcsfClasses: [1007],
          requiredLogSources: ['windows_sysmon'],
          proofBundle: {},
          importedRuleId: 'rule-waiting-sysmon-2',
          importedAt: '2026-12-22T20:05:00Z',
          createdAt: '2026-12-22T20:00:00Z',
          updatedAt: '2026-12-22T20:05:00Z',
        },
      ],
    },
  ],
};

const EXISTING_DETECTIONS: DetectionRule[] = [
  {
    id: 'rule-waiting-sysmon-1',
    name: 'Encoded PowerShell Execution',
    query: 'class_uid=1007',
    severity: 'high',
    mode: 'staging',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-12-22T20:05:00Z',
    updated_at: '2026-12-22T20:05:00Z',
    match_count: 0,
  },
  {
    id: 'rule-waiting-sysmon-2',
    name: 'Shadow Copies Deleted',
    query: 'class_uid=1007',
    severity: 'critical',
    mode: 'staging',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-12-22T20:05:00Z',
    updated_at: '2026-12-22T20:05:00Z',
    match_count: 0,
  },
  {
    id: 'rule-ready-okta',
    name: 'Repeated Failed Okta Logins',
    query: 'class_uid=3002',
    severity: 'high',
    mode: 'staging',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-12-22T20:05:00Z',
    updated_at: '2026-12-22T20:05:00Z',
    match_count: 0,
  },
  {
    id: 'rule-live-okta',
    name: 'Okta MFA Reset',
    query: 'class_uid=3002',
    severity: 'medium',
    mode: 'live',
    mitre_tactics: [],
    mitre_techniques: [],
    tags: [],
    created_at: '2026-12-22T20:05:00Z',
    updated_at: '2026-12-22T20:05:00Z',
    match_count: 4,
  },
];

function HubLocationProbe() {
  const { search } = useLocation();
  return <div data-testid="hub-location-search">{search}</div>;
}

function renderHub(initialEntry = '/ingestion/migration') {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <HubLocationProbe />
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
  window.scrollTo = vi.fn();
});

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  mockAuth.permissions = new Set([
    'log_sources:view',
    'log_sources:edit',
    'detections:view',
    'detections:create',
    'detections:promote',
    'detections:delete',
  ]);
  mockToast.mockReset();
  mockApi.getVendors.mockReset().mockResolvedValue(VENDORS_RESPONSE);
  mockApi.listSessions.mockReset().mockResolvedValue(EMPTY_SESSIONS);
  mockApi.listDetections.mockReset().mockResolvedValue([]);
  mockApi.listOnboarding.mockReset().mockResolvedValue(ONBOARDING_DATA);
  mockApi.pull.mockReset().mockResolvedValue(PULL_RESPONSE);
  mockApi.convert.mockReset().mockResolvedValue(CONVERT_RESPONSE);
  mockApi.importRules.mockReset().mockResolvedValue(IMPORT_RESPONSE);
  mockApi.promoteDetection.mockReset().mockResolvedValue({ ...EXISTING_DETECTIONS[2], mode: 'live' });
  mockApi.demoteDetection.mockReset().mockResolvedValue({ ...EXISTING_DETECTIONS[3], mode: 'staging' });
  mockApi.resumeDetection.mockReset().mockResolvedValue({ ...EXISTING_DETECTIONS[2], mode: 'live' });
  mockApi.deleteDetection.mockReset().mockResolvedValue(undefined);
});

afterEach(cleanup);

describe('SiemMigrationHub Wizard & Tracker', () => {
  it('opens on Step 1 (Your SIEM) when tenant has no migrated rules and renders all 9 vendor tiles with logos', async () => {
    renderHub('/ingestion/migration');

    const heading = await screen.findByRole('heading', { name: 'Where are your rules today?' });
    expect(heading).toBeTruthy();

    for (const v of ALL_VENDORS) {
      expect(screen.getByTestId(`vendor-tile-${v.vendor}`)).toBeTruthy();
      expect(screen.getByTestId(`vendor-logo-${v.vendor}`)).toBeTruthy();
    }
    expect(screen.queryByTestId('wizard-sticky-footer')).toBeNull();
  });

  it('enforces autofill protection, rejects email/non-HTTPS URLs, supports on-prem TLS options, and never persists credentials', async () => {
    const lsSetSpy = vi.spyOn(localStorage, 'setItem');
    renderHub('/ingestion/migration');

    const splunkTile = await screen.findByTestId('vendor-tile-splunk');
    fireEvent.click(splunkTile);

    await screen.findByRole('heading', { name: 'Connect to Splunk' });
    expect(screen.getByTestId('vendor-logo-splunk')).toBeTruthy();

    const urlInput = screen.getByLabelText('Management URL') as HTMLInputElement;
    const tokenInput = screen.getByLabelText('Bearer token') as HTMLInputElement;

    // Autofill protection assertions (Bug 2 fix)
    expect(urlInput.getAttribute('autocomplete')).toBe('off');
    expect(urlInput.getAttribute('autocorrect')).toBe('off');
    expect(urlInput.getAttribute('autocapitalize')).toBe('none');
    expect(urlInput.getAttribute('spellcheck')).toBe('false');
    expect(urlInput.name).not.toMatch(/^(email|username|login|url)$/i);

    expect(tokenInput.type).toBe('password');
    expect(tokenInput.getAttribute('autocomplete')).toBe('new-password');
    expect(tokenInput.name).not.toMatch(/^password$/i);

    // Email in URL field gets specific error message
    fireEvent.change(urlInput, { target: { value: 'dan@nano.rs' } });
    fireEvent.change(tokenInput, { target: { value: 'ephemeral-token-secret-xyz' } });
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    expect(
      await screen.findByText("That's an email address. We need the address of your Splunk server."),
    ).toBeTruthy();
    expect(urlInput.getAttribute('aria-invalid')).toBe('true');

    // Typing clears the error immediately
    fireEvent.change(urlInput, { target: { value: 'http://splunk.corp:8089' } });
    expect(urlInput.getAttribute('aria-invalid')).toBe('false');

    // Non-HTTPS URL rejected
    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    expect(await screen.findByText('Use the full address, starting with https://')).toBeTruthy();

    // Valid HTTPS URL + More options (app namespace + correlationOnly + on-prem CA PEM + insecure TLS)
    fireEvent.change(urlInput, { target: { value: 'https://10.10.20.5:8089' } });
    fireEvent.click(screen.getByTestId('more-options-toggle'));
    expect(screen.getByTestId('more-options-panel')).toBeTruthy();
    fireEvent.change(screen.getByLabelText('App namespace'), {
      target: { value: 'SplunkEnterpriseSecuritySuite' },
    });
    fireEvent.click(screen.getByTestId('splunk-correlation-only-checkbox'));

    const sampleCaPem = '-----BEGIN CERTIFICATE-----\nCORP_CA_SECRET\n-----END CERTIFICATE-----';
    fireEvent.change(screen.getByTestId('migration-ca-pem-input'), {
      target: { value: sampleCaPem },
    });
    fireEvent.click(screen.getByTestId('migration-allow-insecure-tls-checkbox'));

    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    await waitFor(() => {
      expect(mockApi.pull).toHaveBeenCalledWith(
        {
          vendor: 'splunk',
          mode: 'api_pull',
          endpointUrl: 'https://10.10.20.5:8089',
          credentials: {
            token: 'ephemeral-token-secret-xyz',
            tokenScheme: 'bearer',
          },
          options: {
            app: 'SplunkEnterpriseSecuritySuite',
            correlationOnly: true,
          },
          caPem: sampleCaPem,
          allowInsecureTls: true,
        },
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      );
    });

    // Credentials and CA PEM MUST NEVER touch localStorage or sessionStorage!
    expect(lsSetSpy).not.toHaveBeenCalled();
    expect(JSON.stringify(localStorage)).not.toContain('ephemeral-token-secret-xyz');
    expect(JSON.stringify(sessionStorage)).not.toContain('ephemeral-token-secret-xyz');
    expect(JSON.stringify(sessionStorage)).not.toContain('CORP_CA_SECRET');
    lsSetSpy.mockRestore();

    // Hosted enclave hides self-signed TLS bypass checkbox
    cleanup();
    sessionStorage.clear();
    mockApi.getVendors.mockResolvedValueOnce({
      ...VENDORS_RESPONSE,
      hostedEnclave: true,
      allowInsecureTlsPermitted: false,
      privateNetworksPermitted: false,
    });
    renderHub('/ingestion/migration');
    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    fireEvent.click(await screen.findByTestId('more-options-toggle'));
    expect(screen.queryByTestId('migration-allow-insecure-tls-checkbox')).toBeNull();
    expect(screen.getByTestId('migration-hosted-tls-notice').textContent).toContain(
      'Self-signed TLS bypass is disabled on hosted enclaves',
    );
  });

  it('tells a user without settings:system that an admin has to pull from a private address', async () => {
    const refusal =
      'nano cannot pull from this address. The name does not resolve, or it is inside a private network. Check the spelling, or ask an admin with settings:system to start the migration.';
    mockApi.getVendors.mockResolvedValue({ ...VENDORS_RESPONSE, privateNetworksPermitted: true });
    mockApi.pull.mockRejectedValue(new Error(refusal));

    renderHub('/ingestion/migration');
    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    fireEvent.click(await screen.findByTestId('more-options-toggle'));
    const hint = /an admin with settings:system has to start the migration/;
    expect(screen.getByText(hint)).toBeTruthy();

    fireEvent.change(screen.getByLabelText('Management URL'), {
      target: { value: 'https://10.0.0.5:8089' },
    });
    fireEvent.change(screen.getByLabelText('Bearer token'), { target: { value: 'tok' } });
    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    expect(await screen.findByText(refusal)).toBeTruthy();

    // An admin reads the same hint as before.
    cleanup();
    sessionStorage.clear();
    mockAuth.permissions.add('settings:system');
    renderHub('/ingestion/migration');
    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    fireEvent.click(await screen.findByTestId('more-options-toggle'));
    expect(screen.queryByText(hint)).toBeNull();
    expect(screen.getByText(/RFC 1918 private networks permitted/)).toBeTruthy();
  });

  it('rejects invalid Sigma paste input like csdddsd and allows sample paste submission', async () => {
    renderHub('/ingestion/migration');

    fireEvent.click(await screen.findByTestId('vendor-tile-sigma'));
    await screen.findByRole('heading', { name: 'Add your Sigma rules' });

    // Sigma has paste-only mode (no API toggle)
    expect(screen.queryByTestId('mode-api-btn')).toBeNull();
    expect(screen.getByTestId('vendor-paste-form')).toBeTruthy();

    const textarea = screen.getByTestId('migration-paste-textarea') as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: 'csdddsd' } });
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    expect(await screen.findByTestId('migration-paste-help')).toHaveProperty(
      'textContent',
      "This isn't a Sigma rule yet. Each one needs a title: line and a detection: block.",
    );
    expect(mockApi.pull).not.toHaveBeenCalled();

    // Use a sample populates valid Sigma YAML and submits cleanly
    fireEvent.click(screen.getByTestId('use-sample-btn'));
    expect(textarea.value).toContain('title:');
    expect(textarea.value).toContain('detection:');

    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    await waitFor(() => {
      expect(mockApi.pull).toHaveBeenCalledWith(
        expect.objectContaining({
          vendor: 'sigma',
          mode: 'manual_paste',
          format: 'sigma_yaml',
        }),
        expect.anything(),
      );
    });
  });

  it('walks Step 3 (Choose rules) filtering & select-all, Step 4 (Review grouping, Looks right, ProofInspectorDrawer), and imports into Step 5 (Tracker)', async () => {
    renderHub('/ingestion/migration');

    // Step 1 -> Step 2 (Paste mode for Splunk) -> Step 3
    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    fireEvent.click(await screen.findByTestId('mode-paste-btn'));
    fireEvent.click(screen.getByTestId('use-sample-btn'));
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    // Step 3: Choose rules
    await screen.findByRole('heading', { name: 'We found 4 rules' });

    // Enabled rules start ticked (3); disabled rule starts unticked and labelled
    expect(screen.getByTestId('wizard-footer-note').textContent).toBe('3 of 4 selected');
    expect(screen.getByTestId('choose-rule-row-spl_4').textContent).toContain('Turned off in Splunk');

    // Filter by Medium severity and test Select all shown applies ONLY to filtered rows
    fireEvent.click(screen.getByTestId('sev-filter-medium'));
    expect(screen.getByTestId('choose-rule-row-spl_3')).toBeTruthy();
    expect(screen.queryByTestId('choose-rule-row-spl_1')).toBeNull();

    // Untick all shown (spl_3)
    fireEvent.click(screen.getByTestId('select-all-shown-checkbox'));
    expect(screen.getByTestId('wizard-footer-note').textContent).toBe('2 of 4 selected');

    // Re-tick spl_3 and reset filter to All
    fireEvent.click(screen.getByTestId('select-all-shown-checkbox'));
    fireEvent.click(screen.getByTestId('sev-filter-all'));
    expect(screen.getByTestId('wizard-footer-note').textContent).toBe('3 of 4 selected');

    // Step 3 -> Step 4 (auto-converts on arrival)
    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    await waitFor(() => {
      expect(mockApi.convert).toHaveBeenCalledWith({
        sessionId: SESSION_ID,
        conversionIds: [CONV_ID_1, CONV_ID_2, CONV_ID_3],
        useAi: true,
      });
    });

    // Review grouping in exact order: Check -> Ready -> Failed
    await screen.findByRole('heading', { name: 'One rule needs your eye' });
    expect(screen.getByTestId('review-group-check')).toBeTruthy();
    expect(screen.getByTestId('review-group-ready')).toBeTruthy();
    expect(screen.getByTestId('review-group-failed')).toBeTruthy();

    // First "Check" rule starts expanded with note, side-by-side queries, and proof summary
    const checkGroup = screen.getByTestId('review-group-check');
    expect(checkGroup.textContent).toContain('The original counted failures in 15-minute batches');
    expect(checkGroup.textContent).toContain(
      'It compiles, caught the test attack, and ignored 2 harmless samples.',
    );

    // Initially only 1 rule is ready to import
    expect(screen.getByTestId('wizard-next-btn').textContent).toBe('Import 1 rule');

    // Open ProofInspectorDrawer via "Inspect proof & edit nPL"
    fireEvent.click(screen.getByTestId('inspect-proof-btn-spl_2'));
    const drawer = await screen.findByTestId('proof-inspector-drawer');
    expect(within(drawer).getByTestId('proof-gate-1').textContent).toMatch(/Passed/i);
    fireEvent.click(within(drawer).getByRole('button', { name: 'Done' }));

    // Click "Looks right, include it" -> moves spl_2 into Ready to import!
    fireEvent.click(screen.getByTestId('accept-rule-btn-spl_2'));
    await waitFor(() => {
      expect(screen.queryByTestId('review-group-check')).toBeNull();
    });
    expect(screen.getByRole('heading', { name: 'Ready to import' })).toBeTruthy();
    expect(screen.getByTestId('wizard-next-btn').textContent).toBe('Import 2 rules');

    // Mock post-import server state so Tracker renders cleanly after import
    mockApi.listSessions.mockResolvedValue(EXISTING_SESSIONS);
    mockApi.listDetections.mockResolvedValue(EXISTING_DETECTIONS);

    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    await waitFor(() => {
      expect(mockApi.importRules).toHaveBeenCalledWith({
        sessionId: SESSION_ID,
        items: [{ conversionId: CONV_ID_1 }, { conversionId: CONV_ID_2 }],
        mode: 'staging',
        allowNeedsReview: false,
      });
    });

    await screen.findByTestId('migration-tracker');
  });

  it('handles byo_ai_required cleanly with 1-click deterministic fallback on Step 4', async () => {
    mockApi.convert
      .mockRejectedValueOnce(new ApiClientError('BYO AI provider required', 'byo_ai_required', undefined, 403))
      .mockResolvedValueOnce(CONVERT_RESPONSE);

    renderHub('/ingestion/migration');
    fireEvent.click(await screen.findByTestId('vendor-tile-sigma'));
    fireEvent.click(screen.getByTestId('use-sample-btn'));
    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    await screen.findByTestId('wizard-step-rules');
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    const banner = await screen.findByTestId('byo-ai-required-banner');
    expect(banner.textContent).toContain('BYO AI provider');
    expect(within(banner).queryByRole('link', { name: /Settings → AI & pivt/i })).toBeNull();

    fireEvent.click(screen.getByTestId('fallback-deterministic-convert-btn'));
    await waitFor(() => {
      expect(mockApi.convert).toHaveBeenLastCalledWith({
        sessionId: SESSION_ID,
        conversionIds: [CONV_ID_1, CONV_ID_2, CONV_ID_3],
        useAi: false,
      });
    });
    await screen.findByTestId('review-groups');
  });

  it('opens on Tracker by default when tenant has migrated rules, supports live/staging actions, Source onboarding view, and inline delete', async () => {
    mockApi.listSessions.mockResolvedValue(EXISTING_SESSIONS);
    mockApi.listDetections.mockResolvedValue(EXISTING_DETECTIONS);

    renderHub('/ingestion/migration');

    // Lands directly on Tracker: 1 live, 1 ready, 2 waiting (both waiting on windows_sysmon)
    await screen.findByTestId('migration-tracker');
    expect(screen.getByRole('heading', { name: '1 of 4 rules live' })).toBeTruthy();

    const progressBar = screen.getByTestId('tracker-progress-bar');
    expect(progressBar.getAttribute('aria-label')).toBe('1 live, 1 ready, 2 waiting for logs');

    // Missing source card shows unlock count & links to /ingestion/log-sources/new
    const missingCard = screen.getByTestId('missing-source-card-windows_sysmon');
    expect(missingCard.textContent).toContain('Windows Sysmon');
    expect(missingCard.textContent).toContain('Unlocks 2 rules');
    const connectLink = screen.getByTestId('connect-source-btn-windows_sysmon');
    expect(connectLink.getAttribute('href')).toBe('/ingestion/log-sources/new?source=windows_sysmon');

    // Rules table sorted: ready (spl_2) -> wait (spl_1, spl_5) -> live (spl_3)
    const rows = screen.getAllByTestId(/^tracker-rule-row-/);
    expect(rows[0].getAttribute('data-testid')).toBe('tracker-rule-row-spl_2');
    expect(rows[rows.length - 1].getAttribute('data-testid')).toBe('tracker-rule-row-spl_3');

    // Click Go live on ready rule
    fireEvent.click(screen.getByTestId('go-live-btn-spl_2'));
    await waitFor(() => {
      expect(mockApi.promoteDetection).toHaveBeenCalledWith('rule-ready-okta', 'staging');
    });

    // Click Back to staging on live rule
    fireEvent.click(screen.getByTestId('back-to-staging-btn-spl_3'));
    await waitFor(() => {
      expect(mockApi.demoteDetection).toHaveBeenCalledWith('rule-live-okta', 'live');
    });

    // Open embedded Source Onboarding view and navigate back
    fireEvent.click(screen.getByTestId('open-source-onboarding-btn'));
    await screen.findByTestId('source-onboarding-tracker');
    fireEvent.click(screen.getByTestId('back-from-onboarding-btn'));
    await screen.findByTestId('migration-tracker');

    // "Migrate more rules" enters wizard with "Your migration" link in header
    fireEvent.click(screen.getByTestId('migrate-more-rules-btn'));
    await screen.findByTestId('wizard-step-vendor');
    expect(screen.getByTestId('your-migration-btn')).toBeTruthy();

    // Check "Already in nano" locking on Step 3 for already imported rules
    fireEvent.click(screen.getByTestId('vendor-tile-splunk'));
    fireEvent.click(screen.getByTestId('mode-paste-btn'));
    fireEvent.click(screen.getByTestId('use-sample-btn'));
    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    await screen.findByTestId('wizard-step-rules');
    expect(screen.getByTestId('choose-rule-row-spl_1').textContent).toContain('Already in nano');

    // Jump back to Tracker via header button
    fireEvent.click(screen.getByTestId('your-migration-btn'));
    await screen.findByTestId('migration-tracker');

    // Inline delete confirmation: cancel keeps tracker, confirm deletes all imported rules & returns to Step 1
    fireEvent.click(screen.getByTestId('ask-delete-migration-btn'));
    const confirmBox = screen.getByTestId('delete-migration-confirm');
    expect(confirmBox.textContent).toContain('Delete all 4 imported rules from nano (including 1 live)?');
    fireEvent.click(screen.getByTestId('cancel-delete-migration-btn'));
    expect(screen.queryByTestId('delete-migration-confirm')).toBeNull();

    mockApi.listDetections.mockResolvedValue([]);
    fireEvent.click(screen.getByTestId('ask-delete-migration-btn'));
    fireEvent.click(screen.getByTestId('confirm-delete-migration-btn'));

    await waitFor(() => {
      expect(mockApi.deleteDetection).toHaveBeenCalledTimes(4);
    });
    await screen.findByTestId('wizard-step-vendor');
  });

  it('shows Migration complete when all rules are live, supports bulk Go live with all ready, and resumes non-credential step on reload', async () => {
    // 1. Bulk "Go live with all N ready"
    const twoReadyDetections: DetectionRule[] = [
      { ...EXISTING_DETECTIONS[2], id: 'rule-ready-okta', mode: 'staging' },
      { ...EXISTING_DETECTIONS[3], id: 'rule-live-okta', mode: 'staging' },
    ];
    mockApi.listSessions.mockResolvedValue(EXISTING_SESSIONS);
    mockApi.listDetections.mockResolvedValue(twoReadyDetections);

    renderHub('/ingestion/migration');
    await screen.findByTestId('migration-tracker');
    const bulkBtn = screen.getByTestId('go-live-all-ready-btn');
    expect(bulkBtn.textContent).toBe('Go live with all 2 ready');
    fireEvent.click(bulkBtn);
    await waitFor(() => {
      expect(mockApi.promoteDetection).toHaveBeenCalledTimes(2);
    });

    // 2. "Migration complete" heading when all active migrated rules are live
    cleanup();
    sessionStorage.clear();
    const allLiveDetections: DetectionRule[] = [
      { ...EXISTING_DETECTIONS[2], id: 'rule-ready-okta', mode: 'live' },
      { ...EXISTING_DETECTIONS[3], id: 'rule-live-okta', mode: 'alerting' },
    ];
    mockApi.listDetections.mockResolvedValue(allLiveDetections);
    renderHub('/ingestion/migration');
    expect(await screen.findByRole('heading', { name: 'Migration complete' })).toBeTruthy();

    // 3. Reload resumes Connect step from sessionStorage without credentials
    cleanup();
    sessionStorage.clear();
    mockApi.listSessions.mockResolvedValue(EMPTY_SESSIONS);
    mockApi.listDetections.mockResolvedValue([]);
    renderHub('/ingestion/migration');
    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    await screen.findByRole('heading', { name: 'Connect to Splunk' });
    fireEvent.change(screen.getByLabelText('Bearer token'), {
      target: { value: 'never-persisted-secret' },
    });

    // Simulate reload
    cleanup();
    renderHub('/ingestion/migration');
    await screen.findByRole('heading', { name: 'Connect to Splunk' });
    expect((screen.getByLabelText('Bearer token') as HTMLInputElement).value).toBe('');
    expect(JSON.stringify(sessionStorage)).not.toContain('never-persisted-secret');
  });

  it('stays on Step 2 with an explicit inline message when pull returns 0 rules', async () => {
    mockApi.pull.mockResolvedValueOnce({
      ...PULL_RESPONSE,
      pulledCount: 0,
      rules: [],
    });

    renderHub('/ingestion/migration');

    fireEvent.click(await screen.findByTestId('vendor-tile-splunk'));
    await screen.findByRole('heading', { name: 'Connect to Splunk' });

    fireEvent.change(screen.getByLabelText('Management URL'), {
      target: { value: 'https://splunk.corp:8089' },
    });
    fireEvent.change(screen.getByLabelText('Bearer token'), {
      target: { value: 'ephemeral-readonly-token' },
    });
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    const errBanner = await screen.findByTestId('connect-server-error');
    expect(errBanner.textContent).toBe(
      'No rules were found matching those settings. Check your filters, permissions, or try pasting rules instead.',
    );
    // Must stay on Step 2 (Connect), never silently bouncing or showing Step 3 with 0 rules
    expect(screen.getByTestId('wizard-step-connect')).toBeTruthy();
    expect(screen.queryByTestId('wizard-step-rules')).toBeNull();

    // Editing a field clears the inline empty-pull message
    fireEvent.change(screen.getByLabelText('Management URL'), {
      target: { value: 'https://splunk-prod.corp:8089' },
    });
    expect(screen.queryByTestId('connect-server-error')).toBeNull();
  });

  it('clarifies multi-session & live delete scope and stays on Tracker with destructive toast on partial delete failure', async () => {
    const SECOND_SESSION_ID = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const baseConversions = EXISTING_SESSIONS.sessions[0].conversions ?? [];
    const MULTI_SESSION_RESPONSE: ListMigrationSessionsResponse = {
      skillVersion: '2026.12.1',
      sessions: [
        {
          ...EXISTING_SESSIONS.sessions[0],
          conversions: baseConversions.slice(0, 2),
        },
        {
          session: {
            ...EXISTING_SESSIONS.sessions[0].session,
            id: SECOND_SESSION_ID,
            name: 'Second Splunk Wave',
          },
          conversions: baseConversions.slice(2).map((c) => ({
            ...c,
            sessionId: SECOND_SESSION_ID,
          })),
        },
      ],
    };

    mockApi.listSessions.mockResolvedValue(MULTI_SESSION_RESPONSE);
    mockApi.listDetections.mockResolvedValue(EXISTING_DETECTIONS);

    // 2 deletions succeed, 2 fail (partial failure)
    mockApi.deleteDetection.mockImplementation((id: string) => {
      if (id === 'rule-ready-okta' || id === 'rule-waiting-sysmon-1') {
        return Promise.resolve(undefined);
      }
      return Promise.reject(new Error('Rule is protected by active policy'));
    });

    renderHub('/ingestion/migration');
    await screen.findByTestId('migration-tracker');

    // Trigger copy explicitly reflects multi-session scope
    const askBtn = screen.getByTestId('ask-delete-migration-btn');
    expect(askBtn.textContent).toBe('Delete all migrated rules');
    fireEvent.click(askBtn);

    const confirmBox = screen.getByTestId('delete-migration-confirm');
    expect(confirmBox.textContent).toContain(
      'Delete all 4 imported rules from nano (across 2 migrations, including 1 live)?',
    );

    // After partial deletion, server returns only the 2 rules that failed to delete
    const survivingDetections = EXISTING_DETECTIONS.filter(
      (r) => r.id === 'rule-waiting-sysmon-2' || r.id === 'rule-live-okta',
    );
    mockApi.listDetections.mockResolvedValue(survivingDetections);

    fireEvent.click(screen.getByTestId('confirm-delete-migration-btn'));

    await waitFor(() => {
      expect(mockApi.deleteDetection).toHaveBeenCalledTimes(4);
      expect(mockToast).toHaveBeenCalledWith({
        title: 'Deleted 2 rules, but 2 could not be removed',
        description: 'Rule is protected by active policy',
        variant: 'destructive',
      });
    });

    // Must stay on Tracker (NEVER bounce to Step 1 on partial failure)
    expect(screen.getByTestId('migration-tracker')).toBeTruthy();
    expect(screen.queryByTestId('wizard-step-vendor')).toBeNull();

    // Queries were invalidated so successfully deleted rules disappeared from the Tracker
    await waitFor(() => {
      expect(screen.queryByTestId('tracker-rule-row-spl_1')).toBeNull();
      expect(screen.queryByTestId('tracker-rule-row-spl_2')).toBeNull();
      expect(screen.getByTestId('tracker-rule-row-spl_3')).toBeTruthy();
      expect(screen.getByTestId('tracker-rule-row-spl_5')).toBeTruthy();
    });
    expect(screen.queryByTestId('delete-migration-confirm')).toBeNull();
  });

  it('wires live MITRE Coverage Planner into Tracker, StepReview, and Coverage impact view', async () => {
    mockAuth.permissions.add('log_sources:create');
    mockApi.listSessions.mockResolvedValue(EXISTING_SESSIONS);
    mockApi.listDetections.mockResolvedValue([
      {
        ...EXISTING_DETECTIONS[0],
        mitre_tactics: ['Execution'],
        mitre_techniques: ['T1059.001'],
      },
      {
        ...EXISTING_DETECTIONS[1],
        mitre_tactics: ['Credential Access'],
        mitre_techniques: ['T1110'],
      },
      ...EXISTING_DETECTIONS.slice(2),
    ]);

    renderHub('/ingestion/migration');
    await screen.findByTestId('migration-tracker');

    // Tracker renders live coverage summary strip with real migrated rule counts.
    const strip = screen.getByTestId('migration-coverage-strip');
    expect(strip.textContent).toContain('Live migration coverage');
    expect(screen.getByTestId('migration-coverage-rules').textContent).toContain('2');

    // 1-click jump from strip opens interactive Coverage impact planner.
    fireEvent.click(screen.getByTestId('open-coverage-planner-btn'));
    const coveragePanel = await screen.findByTestId('migration-coverage-panel');
    expect(coveragePanel).toBeTruthy();
    expect(screen.getByTestId('coverage-planner')).toBeTruthy();

    // Flowing Okta from onboarding is marked Onboarded (checked); planned Windows Sysmon is Onboarding (unchecked).
    const oktaFeed = screen.getByTestId('planner-feed-onboarding:okta');
    const sysmonFeed = screen.getByTestId('planner-feed-onboarding:windows_sysmon');
    expect(oktaFeed.getAttribute('data-origin')).toBe('onboarded');
    expect(oktaFeed.getAttribute('data-checked')).toBe('true');
    expect(sysmonFeed.getAttribute('data-origin')).toBe('onboarding');
    expect(sysmonFeed.getAttribute('data-checked')).toBe('false');

    // No generic un-onboarded recommendations appear.
    expect(coveragePanel.textContent).not.toContain('Start with:');
    expect(coveragePanel.textContent).not.toContain('Next best:');

    // Toggling Windows Sysmon increases visible technique count live.
    const beforeHeadline = screen.getByTestId('planner-visible-headline').textContent;
    fireEvent.click(within(sysmonFeed).getByRole('checkbox'));
    expect(screen.getByTestId('planner-visible-headline').textContent).not.toBe(beforeHeadline);

    // Migrated rules mark T1059.001 and T1110 as rule-covered squares.
    const execCol = screen.getByTestId('planner-tactic-TA0002');
    expect(execCol.querySelector('[data-technique="T1059.001"]')?.getAttribute('data-status')).toBe(
      'covered',
    );
    const credCol = screen.getByTestId('planner-tactic-TA0006');
    expect(credCol.querySelector('[data-technique="T1110"]')?.getAttribute('data-status')).toBe(
      'covered',
    );

    // Clicking Connect on the onboarding feed jumps straight to onboarding that source.
    fireEvent.click(screen.getByTestId('planner-connect-windows_sysmon'));
    expect(await screen.findByTestId('add-source-page')).toBeTruthy();
    expect(screen.getByTestId('hub-location-search').textContent).toBe('?source=windows_sysmon');
  });

  it('shows live converted rule techniques in StepReview coverage strip and Coverage impact view', async () => {
    renderHub('/ingestion/migration');

    // Step 1 -> Step 2 (Sigma paste) -> Step 3 -> Step 4 Review.
    fireEvent.click(await screen.findByTestId('vendor-tile-sigma'));
    fireEvent.click(await screen.findByTestId('use-sample-btn'));
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    await screen.findByTestId('wizard-step-rules');
    fireEvent.click(screen.getByTestId('wizard-next-btn'));

    // Wait for conversion to finish on Step 4 Review.
    await screen.findByTestId('review-groups');
    expect(screen.getByTestId('migration-coverage-strip')).toBeTruthy();
    // CONVERT_RESPONSE includes T1059.001 and T1110 across converted rules.
    expect(screen.getByTestId('migration-coverage-rules').textContent).toContain('2');

    // Jump to Coverage impact and verify live converted rules show as covered squares,
    // then return cleanly to Step 4 Review without losing wizard state.
    fireEvent.click(screen.getByTestId('open-coverage-planner-btn'));
    await screen.findByTestId('migration-coverage-panel');
    expect(screen.getByTestId('hub-location-search').textContent).toContain('tab=coverage');
    expect(
      screen
        .getByTestId('planner-tactic-TA0002')
        .querySelector('[data-technique="T1059.001"]')
        ?.getAttribute('data-status'),
    ).toBe('covered');

    fireEvent.click(screen.getByTestId('back-from-coverage-btn'));
    expect(await screen.findByTestId('wizard-step-review')).toBeTruthy();
  });
});
