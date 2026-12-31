// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * SIEM Migration Hub API client.
 *
 * Wire contract aligned 1:1 with `nanosiem-api/src/handlers/siem_migration.rs`
 * and `nanosiem-core/src/siem_migration/{mod,pullers,proof_engine,skill}.rs`
 * (`camelCase` structs, `snake_case` enums):
 * - `GET  /api/siem-migration/vendors`  (`detections:view`)
 * - `POST /api/siem-migration/pull`     (`detections:create`, + `settings:system` for a private address)
 * - `POST /api/siem-migration/convert`  (`detections:create`)
 * - `POST /api/siem-migration/import`   (`detections:create`, + `detections:promote` for non-staging)
 * - `GET  /api/siem-migration/sessions` (`detections:view`)
 *
 * Security contract: vendor API credentials are passed only in ephemeral
 * POST request bodies for `/api/siem-migration/pull` and are never persisted
 * to browser storage or query cache.
 */

export type VendorKind =
  | 'splunk'
  | 'sentinel'
  | 'chronicle'
  | 'elastic'
  | 'wazuh'
  | 'datadog'
  | 'sumo_logic'
  | 'qradar'
  | 'sigma';

export type RuleFormat =
  | 'spl'
  | 'kql'
  | 'yaral'
  | 'elastic_json'
  | 'wazuh_xml'
  | 'datadog_json'
  | 'sumo_json'
  | 'qradar_aql'
  | 'sigma_yaml';

export type IngestMethod = 'api_pull' | 'manual_paste' | 'file_upload';

export type ConversionClassification =
  | 'pending'
  | 'verified_exact'
  | 'adapted_with_notes'
  | 'needs_review';

export type ImportRuleMode = 'staging' | 'live' | 'alerting';

export interface VendorCatalogEntry {
  vendor: VendorKind;
  displayName: string;
  supportsApiPull: boolean;
  readOnlyEndpoint: string | null;
  authModes: string[];
  paginationMode: string;
  supportedFormats: RuleFormat[];
  defaultFormat: RuleFormat;
  ruleLanguages: string[];
  requiredFields: string[];
  docsNotes: string;
}

export interface ListMigrationVendorsResponse {
  skillVersion: string;
  ocsfVersion: string;
  contentChannel: string;
  aiAvailable: boolean;
  /** True on hosted enclaves / managed deployments where insecure TLS & private networks are disabled. */
  hostedEnclave?: boolean;
  /** Whether server policy permits opt-in `allowInsecureTls` for self-managed vendors. */
  allowInsecureTlsPermitted?: boolean;
  /** Whether server policy permits RFC 1918 / IPv6-ULA private-network pulls for self-managed vendors. */
  privateNetworksPermitted?: boolean;
  vendors: VendorCatalogEntry[];
}

export interface PullCredentials {
  token?: string;
  tokenScheme?: string;
  username?: string;
  password?: string;
  apiKey?: string;
  appKey?: string;
  secToken?: string;
  tenantId?: string;
  clientId?: string;
  clientSecret?: string;
}

export interface VendorPullOptions {
  app?: string;
  correlationOnly?: boolean;
  subscriptionId?: string;
  resourceGroup?: string;
  workspaceName?: string;
  apiVersion?: string;
  projectId?: string;
  location?: string;
  instanceId?: string;
  spaceId?: string;
  datadogSite?: string;
  sumoRegion?: string;
}

export interface PullMigrationRulesRequest {
  vendor: VendorKind;
  mode: IngestMethod;
  sessionName?: string;
  endpointUrl?: string;
  credentials?: PullCredentials;
  options?: VendorPullOptions;
  format?: RuleFormat;
  content?: string;
  maxRules?: number;
  /** Optional X.509 CA certificate PEM bundle (<= 64 KiB) for internal corporate CAs. */
  caPem?: string;
  /** Opt-in self-signed TLS bypass for self-managed/on-prem vendors only (refused on hosted enclaves & cloud SaaS). */
  allowInsecureTls?: boolean;
}

export interface PulledRuleItem {
  conversionId: string;
  vendorRuleId: string;
  name: string;
  description: string | null;
  severity: string | null;
  enabled: boolean;
  format: RuleFormat;
  rawRule: string;
  mitreTactics: string[];
  mitreTechniques: string[];
}

export interface PullMigrationRulesResponse {
  sessionId: string;
  sessionName: string;
  vendor: VendorKind;
  ingestMethod: IngestMethod;
  skillVersion: string;
  redactedEndpoint: string | null;
  pulledCount: number;
  truncated: boolean;
  warnings: string[];
  rules: PulledRuleItem[];
}

export interface InlineRuleInput {
  vendorRuleId?: string;
  name: string;
  description?: string;
  severity?: string;
  format?: RuleFormat;
  rawRule: string;
  metadata?: Record<string, unknown>;
  mitreTactics?: string[];
  mitreTechniques?: string[];
}

export interface ConvertMigrationRulesRequest {
  sessionId?: string;
  conversionIds?: string[];
  vendor?: VendorKind;
  sessionName?: string;
  rules?: InlineRuleInput[];
  useAi?: boolean;
}

export interface UnknownFieldDiagnostic {
  field: string;
  suggestions: string[];
}

export interface Gate1CompileProof {
  passed: boolean;
  parseOk: boolean;
  parseError: string | null;
  detectionMode: string;
  tier0Eligible: boolean;
  referencedFields: string[];
  referencedClassUids: number[];
  unknownFields: UnknownFieldDiagnostic[];
  legacyUdmViolations: string[];
  invalidClassUids: number[];
  semanticErrors: string[];
}

export interface SyntheticFixtureCase {
  label: string;
  rationale: string;
  events: Record<string, unknown>[];
  expectedMatch: boolean;
  actualMatch: boolean;
  matchedEventIds: string[];
}

export interface AlertPreview {
  title: string;
  severity: string;
  primaryEntity: string | null;
  matchedRowCount: number;
  sampleRow: Record<string, unknown>;
}

export interface Gate2PositiveProof {
  passed: boolean;
  matched: boolean;
  matchedCount: number;
  matchedEventIds: string[];
  fixtures: SyntheticFixtureCase[];
  alertPreview: AlertPreview | null;
  failureReason: string | null;
}

export interface Gate3NegativeProof {
  passed: boolean;
  matched: boolean;
  falsePositiveCount: number;
  fixtures: SyntheticFixtureCase[];
  failureReason: string | null;
}

export interface CegisRoundTrace {
  round: number;
  candidateNpl: string;
  gate1Passed: boolean;
  gate2Passed: boolean;
  gate3Passed: boolean;
  repairSource: string;
  errors: string[];
}

export interface Gate4CegisSummary {
  roundsExecuted: number;
  maxRounds: number;
  repaired: boolean;
  history: CegisRoundTrace[];
}

export interface RuleProofBundle {
  skillVersion: string;
  ocsfVersion: string;
  converterEngine: string;
  gate1Compile: Gate1CompileProof;
  gate2Positive: Gate2PositiveProof;
  gate3Negative: Gate3NegativeProof;
  gate4Cegis: Gate4CegisSummary;
}

export interface CanonicalLogSourceDef {
  sourceKey: string;
  displayName: string;
  vendor: string;
  category: string;
  ocsfClasses: number[];
}

export interface ConvertedRuleOutcome {
  vendor: VendorKind;
  vendorRuleId: string;
  vendorRuleName: string;
  convertedNpl: string;
  title: string;
  description: string | null;
  severity: string;
  detectionMode: string;
  scheduleCron: string | null;
  lookbackMinutes: number | null;
  mitreTactics: string[];
  mitreTechniques: string[];
  classification: ConversionClassification;
  confidence: number;
  adaptationNotes: string[];
  requiredOcsfClasses: number[];
  requiredLogSources: string[];
  requiredSourceDefs: CanonicalLogSourceDef[];
  proofBundle: RuleProofBundle;
}

export interface ConvertedRuleRecordResponse {
  conversionId: string;
  outcome: ConvertedRuleOutcome;
}

export interface ConvertMigrationSummary {
  total: number;
  verifiedExact: number;
  adaptedWithNotes: number;
  needsReview: number;
  requiredOcsfClasses: number[];
  requiredLogSources: string[];
}

export interface ConvertMigrationRulesResponse {
  sessionId: string;
  skillVersion: string;
  aiUsed: boolean;
  summary: ConvertMigrationSummary;
  conversions: ConvertedRuleRecordResponse[];
}

export interface ImportRuleOverride {
  conversionId: string;
  nplOverride?: string;
  titleOverride?: string;
  severityOverride?: string;
}

export interface ImportMigrationRulesRequest {
  sessionId: string;
  items?: ImportRuleOverride[];
  mode?: ImportRuleMode;
  folder?: string;
  tags?: string[];
  allowNeedsReview?: boolean;
}

export interface ImportedRuleEntry {
  conversionId: string;
  ruleId: string | null;
  ruleName: string;
  status: string;
  fixturesPersisted: number;
  linkedSources: string[];
  error: string | null;
}

export interface ImportMigrationRulesResponse {
  sessionId: string;
  importedCount: number;
  skippedCount: number;
  linkedOnboardingSources: string[];
  results: ImportedRuleEntry[];
}

export interface MigrationSession {
  id: string;
  name: string;
  vendor: VendorKind;
  ingestMethod: IngestMethod;
  sourceEndpointRedacted: string | null;
  skillVersion: string;
  status: string;
  totalRules: number;
  verifiedExactCount: number;
  adaptedCount: number;
  needsReviewCount: number;
  importedCount: number;
  createdBy: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface StoredRuleConversion {
  id: string;
  sessionId: string;
  vendor: VendorKind;
  vendorRuleId: string;
  vendorRuleName: string;
  vendorRuleRaw: string;
  vendorMetadata: Record<string, unknown>;
  convertedNpl: string | null;
  convertedTitle: string | null;
  convertedDescription: string | null;
  convertedSeverity: string | null;
  convertedDetectionMode: string | null;
  convertedScheduleCron: string | null;
  convertedLookbackMinutes: number | null;
  convertedMitreTactics: string[];
  convertedMitreTechniques: string[];
  classification: ConversionClassification;
  confidence: number;
  adaptationNotes: string[];
  requiredOcsfClasses: number[];
  requiredLogSources: string[];
  proofBundle: Record<string, unknown>;
  importedRuleId: string | null;
  importedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface MigrationSessionWithConversions {
  session: MigrationSession;
  conversions?: StoredRuleConversion[];
}

export interface ListMigrationSessionsResponse {
  skillVersion: string;
  sessions: MigrationSessionWithConversions[];
}

export interface ListMigrationSessionsParams {
  limit?: number;
  sessionId?: string;
  includeConversions?: boolean;
}

export const SIEM_MIGRATION_VENDORS_QUERY_KEY = ['siem-migration', 'vendors'] as const;
export const SIEM_MIGRATION_SESSIONS_QUERY_KEY = ['siem-migration', 'sessions'] as const;

/** Self-managed / on-prem SIEM vendors that may live on RFC 1918 networks or use custom/self-signed TLS. */
export const SELF_MANAGED_VENDORS: readonly VendorKind[] = [
  'splunk',
  'elastic',
  'wazuh',
  'qradar',
] as const;

export function isSelfManagedVendor(vendor: VendorKind): boolean {
  return SELF_MANAGED_VENDORS.includes(vendor);
}

export const ALLOWED_DATADOG_SITES = [
  'datadoghq.com',
  'us3.datadoghq.com',
  'us5.datadoghq.com',
  'datadoghq.eu',
  'ap1.datadoghq.com',
  'ddog-gov.com',
] as const;

export const ALLOWED_SUMO_REGIONS = [
  'us1',
  'us2',
  'eu',
  'au',
  'ca',
  'de',
  'fed',
  'in',
  'jp',
  'kr',
] as const;

/** Canonical OCSF 1.10 class names for compact mono badges. */
export const OCSF_CLASS_LABELS: Readonly<Record<number, string>> = {
  1001: 'File System',
  1005: 'Module',
  1006: 'Scheduled Job',
  1007: 'Process',
  1008: 'Kernel',
  2001: 'Security Finding',
  2004: 'Detection Finding',
  3001: 'Account Change',
  3002: 'Authentication',
  3003: 'Authorize Session',
  3004: 'Entity Management',
  3005: 'User Access',
  3006: 'Group Management',
  4001: 'Network',
  4002: 'HTTP',
  4003: 'DNS',
  4004: 'DHCP',
  4006: 'SMB',
  4007: 'SSH',
  4009: 'Email',
  6001: 'Web Resources',
  6002: 'Application Lifecycle',
  6003: 'API Activity',
  6005: 'Datastore',
  201001: 'Registry Key',
  201002: 'Registry Value',
};

export function formatOcsfClass(classUid: number): string {
  const name = OCSF_CLASS_LABELS[classUid];
  return name ? `${classUid} ${name}` : String(classUid);
}

/** True when an API error indicates Hosted Included AI cannot run detection migration without BYO AI. */
export function isByoAiRequiredError(error: unknown): boolean {
  if (!error || typeof error !== 'object') return false;
  const code = 'code' in error ? String((error as { code?: unknown }).code ?? '') : '';
  return code === 'byo_ai_required' || code === 'hosted_ai_agent_not_included';
}

type RequestFn = <T>(endpoint: string, options?: RequestInit) => Promise<T>;
type LongRequestFn = <T>(endpoint: string, options: RequestInit, timeoutMs: number) => Promise<T>;

export class SiemMigrationApi {
  constructor(
    private request: RequestFn,
    private longRequest?: LongRequestFn,
  ) {}

  private postWithTimeout<T>(
    endpoint: string,
    body: unknown,
    timeoutMs: number,
    signal?: AbortSignal,
  ): Promise<T> {
    const options: RequestInit = signal
      ? { method: 'POST', body: JSON.stringify(body), signal }
      : { method: 'POST', body: JSON.stringify(body) };
    if (this.longRequest) {
      return this.longRequest<T>(endpoint, options, timeoutMs);
    }
    return this.request<T>(endpoint, options);
  }

  async getVendors(): Promise<ListMigrationVendorsResponse> {
    return this.request<ListMigrationVendorsResponse>('/api/siem-migration/vendors');
  }

  async pull(
    req: PullMigrationRulesRequest,
    options?: { signal?: AbortSignal },
  ): Promise<PullMigrationRulesResponse> {
    return this.postWithTimeout<PullMigrationRulesResponse>(
      '/api/siem-migration/pull',
      req,
      90_000,
      options?.signal,
    );
  }

  async convert(req: ConvertMigrationRulesRequest): Promise<ConvertMigrationRulesResponse> {
    return this.postWithTimeout<ConvertMigrationRulesResponse>('/api/siem-migration/convert', req, 180_000);
  }

  async importRules(req: ImportMigrationRulesRequest): Promise<ImportMigrationRulesResponse> {
    return this.postWithTimeout<ImportMigrationRulesResponse>('/api/siem-migration/import', req, 90_000);
  }

  async listSessions(params?: ListMigrationSessionsParams): Promise<ListMigrationSessionsResponse> {
    const query = new URLSearchParams();
    if (params?.limit != null) query.set('limit', String(params.limit));
    if (params?.sessionId) query.set('sessionId', params.sessionId);
    if (params?.includeConversions != null) {
      query.set('includeConversions', String(params.includeConversions));
    }
    const qs = query.toString();
    return this.request<ListMigrationSessionsResponse>(
      `/api/siem-migration/sessions${qs ? `?${qs}` : ''}`,
    );
  }
}
