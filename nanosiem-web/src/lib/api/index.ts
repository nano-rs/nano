// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NanoSIEM API Client
 * Handles all communication with the backend API
 *
 * In microservices mode, routes requests to different services:
 * - Main API (port 3000): detections, alerts, log sources, auth, settings, etc.
 * - Ingest Service (port 3001): /api/ingest/*
 * - Search Service (port 3002): /api/search, /api/search/sql, /api/search/explain, /api/search/saved/*
 */

import { ORIGIN_HEADER, takeRequestOrigin } from './request-origin';
import { getServiceUrl, API_BASE_URL } from './utils';
import { resolveEnclaveUrl } from '../enclave-isolation';
import { getAccessToken as getInMemoryToken } from '../auth-token';
import { sessionCredentials } from '../session-credentials';
import { authenticatedFetch } from '../authenticated-fetch';
import { AuthApi } from './auth';
import { SearchApi } from './search';
import { ObservabilityApi } from './observability';
import { DetectionsApi, type AlertListPage } from './detections';
import { CredentialsApi } from './credentials';
import { ConnectorFeedsApi } from './connector-feeds';
import { MelodApi } from '@/enterprise/api/melod';
import { CoreApi } from './core';
import { TuningAPI } from '@/enterprise/api/tuning';
import { CasesApi } from '@/enterprise/api/cases';
import { QueuesApi } from '@/enterprise/api/queues';
import { IncidentsApi } from '@/enterprise/api/incidents';
import { NotebooksApi } from '@/enterprise/api/notebooks';
import { LogSourcesApi } from './log-sources';
import { SourceConfigsApi } from './source-configs';
import { SourceScopesApi } from './source-scopes';
import { AccessControlApi } from './access-control';
import { DashboardsApi } from './dashboards';
import { StorageApi } from './storage';
import { RiskApi } from '@/enterprise/api/risk';
import { IocListsApi } from '@/enterprise/api/ioc-lists';
import { ThreatIntelApi } from '@/enterprise/api/threat-intel';
import { ScimApi } from '@/enterprise/api/scim';
import { AgentLaneApi } from '@/enterprise/api/agentlane';
import { SoarApi } from '@/enterprise/api/soar';
import { EvidencePackApi } from '@/enterprise/api/evidence-pack';
import { HuntsApi } from '@/enterprise/api/hunts';
import { InternalDomainsApi } from './internal-domains';
import { LookupUrlAllowlistApi } from './lookup-url-allowlist';
import { RiskWatchlistsApi } from '@/enterprise/api/risk-watchlists';
import { NotificationsApi } from './notifications';
import { FeedbackApi } from '@/enterprise/api/feedback';
import { EnrichmentApi } from './enrichment';
import { IdentityApi } from './identity';
import { CustomEnrichmentApi } from '@/enterprise/api/custom-enrichment';
import { PrevalenceApi } from './prevalence';
import { BaselinesApi } from './baselines';
import { UploadApi } from './upload';
import { LookupTablesApi } from './lookup-tables';
import { AuditApi } from './audit';
import { AiTuningApi } from './ai-tuning';
import { ContextApi } from './context';
import { DetectionCodeTargetsApi } from './detection-code-targets';
import { ParserRepositoriesApi } from './parser-repositories';
import { LogSourceBackparseApi, ParsersForgeApi } from './parsers-forge';
import { WebhooksApi } from './webhooks';
import { IntegrationsApi } from './integrations';
import { GdprApi } from './gdpr';
import { TierApi } from './tier';
import { IpAllowlistApi } from './ip-allowlist';
import { IngestTokensApi } from './ingest-tokens';
import { VectorMtlsApi } from './vector-mtls';
import { LogSourceConnectApi } from './log-source-connect';
import { AddFeedSessionsApi } from './add-feed-sessions';
import { OnboardingApi } from './onboarding';
import { DemoApi } from './demo';
import { SiemHealthApi } from './siem-health';
import { SystemHealthApi } from './system-health';
import { PlaybooksApi } from '@/enterprise/api/playbooks';
import { ReportsApi } from './reports';
import { PipelinesApi } from './pipelines';
import { SourceOnboardingApi } from './source-onboarding';
import { SiemMigrationApi } from './siem-migration';

// Re-export types
export * from './types';
export { BaselinesApi } from './baselines';
export type {
  BaselineCoverage,
  BaselineTriageStatus,
  BenignCheckOutcome,
  BenignCheckType,
  BaselineBenignCheck,
  BaselineMeasurementSummary,
  BaselineEpisodeSummary,
  BaselineEpisodesListResponse,
  BaselineEpisodesQuery,
  BaselineHydratedExemplar,
  BaselineEpisodeDetailResponse,
  PromoteBaselineEpisodeRequest,
  PromoteBaselineEpisodeResponse,
  DraftBaselineRuleRequest,
  DraftBaselineRuleResponse,
  RecordBaselineRulingRequest,
  RecordBaselineRulingResponse,
  MergedBehaviorEdge,
  EntityBaselineSummary,
  SpaCatchAllView,
  RouteBaselineView,
  HostRoutesBaselineSummary,
} from './baselines';

/** NAN-5170: one completed UTC day of total ingest, decimal GB rounded to 0.1. */
export interface UsageDay {
  day: string;
  gb: number;
}

/** NAN-5170: one transmission of daily totals to nano. */
export interface UsageReportRecord {
  sent_at: string;
  days: UsageDay[];
  outcome: 'accepted' | 'not_supported' | 'rejected' | 'failed';
  http_status?: number;
}

/** NAN-5170: `GET /api/license/usage` (enterprise, `settings:system`). */
export interface LicenseUsageResponse {
  mode: 'online' | 'offline' | 'airgap';
  reporting_enabled: boolean;
  explanation: string;
  last_reported_day: string | null;
  reports: UsageReportRecord[];
  pending: UsageDay[];
  local_days: UsageDay[];
  capacity_gb_per_day: number | null;
}

export interface LicenseStatusResponse {
  state: 'active' | 'grace_period' | 'locked';
  valid: boolean;
  tier?: string;
  locked_reason?: string;
  grace_ends_at?: string;
  expires_at?: string;
  enforcement_enabled: boolean;
  /** Air-gapped deployment (AIRGAP_MODE on); recovery uses a signed C05 file. */
  airgap?: boolean;
  /** How the license is verified (not who operates the install: see
   * entitlement.operator). `online` = online check-in; `hosted` is the same,
   * from an API before v2.0.14 (NAN-5285). */
  mode: 'online' | 'hosted' | 'offline' | 'unconfigured';
  runtime_state?: 'running' | 'renewal_due' | 'grace' | 'shut_off' | 'refused' | 'legacy_upgrade_grace';
  /** NAN-5253: app.nano.rs deployment ID (`deploy_…`) when configured. */
  deployment_id?: string;
  installation_id?: string;
  organization_id?: string;
  installation_fingerprint?: string;
  license_id?: string;
  license_type?: 'production' | 'evaluation' | 'legacy_offline';
  revision?: number;
  valid_from?: string;
  recovery_epoch: number;
  recovery_required: boolean;
  components: string[];
  notice?: string;
  entitlement?: {
    license_id: string;
    edition: 'licensed';
    operator: 'self-run' | 'hosted';
    offering: 'self-run' | 'hosted';
    kind: 'trial' | 'paid';
    capacity_gb_per_day: number | null;
    starts_at: string;
    expires_at: string;
    grace_ends_at: string;
    revision: number;
    days_remaining: number;
    warning_days?: 14 | 7 | 1 | 0 | null;
  };
  /** NAN-5194: the license server refused the token at the last check-in. */
  token_rejected?: {
    http_status: number;
    first_rejected_at: string;
    last_rejected_at: string;
    /** 14 days after the last successful check-in; absent if there never was one. */
    locks_at?: string;
    message: string;
  };
}

export interface ClockRecoveryRequest {
  schema_version: number;
  installation_id: string;
  organization_id: string;
  installation_fingerprint: string;
  request_nonce: string;
  stuck_floor_unix_seconds: number;
  host_now_unix_seconds: number;
  license_sha256: string;
  recovery_epoch: number;
  /** NAN-6017: present only when the license state is behind its clock witness. */
  generation_lock?: {
    state_generation: number;
    witness_generation: number;
    license_revision: number;
    witness_recovery_epoch: number;
  };
}
export type {
  MarketplaceCatalogEntry, EnrichmentMarketplaceRepo, CatalogStats,
  CatalogFilter, InstallRequest, ConfigureRequest, EnrichmentStatus as MarketplaceEnrichmentStatus,
  CreateMarketplaceRepoRequest, UpdateMarketplaceRepoRequest, RepoBrowseEntry,
  CatalogListResponse, CredentialFieldDef,
} from './marketplace';
export type {
  IntegrationInstance, StreamStatus, CreateInstanceRequest as CreateIntegrationInstanceRequest,
  UpdateInstanceRequest as UpdateIntegrationInstanceRequest, ListInstancesResponse,
  TriggerRunResponse, CollectorStreamDef, CollectorConfigFieldDef, StreamProvisionReport,
  CollectorManifestAuth, CollectorAuthType, CustomCollectorDefinitionRequest,
  CustomCollectorDefinition, CustomCollectorValidationResponse,
  CustomCollectorPreviewRequest, CustomCollectorPreviewEvent, CustomCollectorPreviewResponse,
  GenerateCustomCollectorCodeRequest, GenerateCustomCollectorCodeResponse,
} from './integrations';
export { collectorManifest, streamNeedsAttention } from './integrations';
export type { BackparseJobSnapshot, ForgeBackparseSummary } from './parsers-forge';
export type {
  DependentItem,
  LogSourceDependentsResponse,
  LogSourceHealthAlertConfig,
  UpdateLogSourceHealthAlertRequest,
} from './log-sources';
export type {
  ConnectorTestCheck,
  FieldMappingPreview,
  ConnectorTestSampleEvent,
  ConnectorTestDiagnosis,
  TestConnectorFeedRequest,
  TestConnectorFeedResponse,
} from './connector-feeds';
export type {
  OnboardingStatus,
  TelemetryFlowState,
  SourceLiveTelemetry,
  SourceOnboardingProgress,
  SourceOnboardingItem,
  SourceOnboardingSummary,
  SourceOnboardingOverview,
  UpdateSourceOnboardingInput,
} from './source-onboarding';
export { SourceOnboardingApi, SOURCE_ONBOARDING_QUERY_KEY } from './source-onboarding';
export type {
  VendorKind,
  RuleFormat,
  IngestMethod,
  ConversionClassification,
  ImportRuleMode,
  VendorCatalogEntry,
  ListMigrationVendorsResponse,
  PullCredentials,
  VendorPullOptions,
  PullMigrationRulesRequest,
  PulledRuleItem,
  PullMigrationRulesResponse,
  InlineRuleInput,
  ConvertMigrationRulesRequest,
  UnknownFieldDiagnostic,
  Gate1CompileProof,
  SyntheticFixtureCase,
  AlertPreview,
  Gate2PositiveProof,
  Gate3NegativeProof,
  CegisRoundTrace,
  Gate4CegisSummary,
  RuleProofBundle,
  CanonicalLogSourceDef,
  ConvertedRuleOutcome,
  ConvertedRuleRecordResponse,
  ConvertMigrationSummary,
  ConvertMigrationRulesResponse,
  ImportRuleOverride,
  ImportMigrationRulesRequest,
  ImportedRuleEntry,
  ImportMigrationRulesResponse,
  MigrationSession,
  StoredRuleConversion,
  MigrationSessionWithConversions,
  ListMigrationSessionsResponse,
  ListMigrationSessionsParams,
} from './siem-migration';
export {
  SiemMigrationApi,
  SIEM_MIGRATION_VENDORS_QUERY_KEY,
  SELF_MANAGED_VENDORS,
  isSelfManagedVendor,
  ALLOWED_DATADOG_SITES,
  ALLOWED_SUMO_REGIONS,
  OCSF_CLASS_LABELS,
  formatOcsfClass,
  isByoAiRequiredError,
} from './siem-migration';

/**
 * Cache transparency (NAN-1595). Parsed from the `x-nano-cache` / `x-nano-cache-age`
 * response headers the search service stamps on every cacheable endpoint, so any
 * view (including a shared-link follower whose client cache is cold) can show
 * "cached Ns ago · refresh".
 */
export interface CacheMeta {
  /** True when the body was served from the server cache. */
  hit: boolean;
  /** Age in seconds of the cache hit (null on a miss or when unknown). */
  ageSecs: number | null;
}

/** Per-call cache controls threaded down to the low-level request. */
export interface CacheRequestOpts {
  /** Aborts the request (e.g. a superseded search run's companions). */
  signal?: AbortSignal;
  /** Invoked with the server cache status parsed from response headers. */
  onMeta?: (meta: CacheMeta) => void;
  /** When true, send `x-nano-cache-bypass: 1` so the server recomputes live (refresh). */
  bypass?: boolean;
  /** Client timeout override in ms (default 60 s), for requests that block longer by design. */
  timeoutMs?: number;
}

/** Parse the cache-status headers off a fetch Response. */
function parseCacheMeta(response: Response): CacheMeta {
  const status = response.headers.get('x-nano-cache');
  const ageRaw = response.headers.get('x-nano-cache-age');
  const age = ageRaw != null ? Number(ageRaw) : NaN;
  return { hit: status === 'hit', ageSecs: Number.isFinite(age) ? age : null };
}

function filenameFromDisposition(response: Response, fallback: string): string {
  const disposition = response.headers.get('content-disposition');
  const encoded = disposition?.match(/filename\*=UTF-8''([^;]+)/i)?.[1];
  if (encoded) {
    try {
      return decodeURIComponent(encoded);
    } catch {
      return fallback;
    }
  }
  return disposition?.match(/filename="([^"]+)"/i)?.[1] ?? fallback;
}

// Re-export error class
export class ApiClientError extends Error {
  constructor(
    message: string,
    public code: string,
    public details?: unknown,
    /** HTTP status code, when the error originated from an HTTP response. */
    public status?: number,
    /** Seconds from a 429/503 `Retry-After` header, when the server sent one. */
    public retryAfter?: number
  ) {
    super(message);
    this.name = 'ApiClientError';
  }
}

/**
 * Main API client that provides access to all API endpoints
 */
class ApiClient {
  private baseUrl: string;
  private authFailureCallback: (() => void) | null = null;
  private refreshCallback: (() => Promise<boolean>) | null = null;

  // Route modules (internal)
  private _auth: AuthApi;
  private _search: SearchApi;
  private _observability: ObservabilityApi;
  private _detections: DetectionsApi;
  private _credentials: CredentialsApi;
  private _connectorFeeds: ConnectorFeedsApi;
  private _melod: MelodApi;
  private _core: CoreApi;
  private _tuning: TuningAPI;
  private _cases: CasesApi;
  private _queues: QueuesApi;
  private _incidents: IncidentsApi;
  private _notebooks: NotebooksApi;
  private _logSources: LogSourcesApi;
  private _sourceConfigs: SourceConfigsApi;
  private _sourceScopes: SourceScopesApi;
  private _accessControl: AccessControlApi;
  private _dashboards: DashboardsApi;
  private _storage: StorageApi;
  private _risk: RiskApi;
  private _iocLists: IocListsApi;
  private _threatIntel: ThreatIntelApi;
  private _scim: ScimApi;
  private _agentLane: AgentLaneApi;
  private _soar: SoarApi;
  private _evidencePack: EvidencePackApi;
  private _hunts: HuntsApi;
  private _internalDomains: InternalDomainsApi;
  private _lookupUrlAllowlist: LookupUrlAllowlistApi;
  private _riskWatchlists: RiskWatchlistsApi;
  private _notifications: NotificationsApi;
  private _feedback: FeedbackApi;
  private _enrichment: EnrichmentApi;
  private _identity: IdentityApi;
  private _customEnrichment: CustomEnrichmentApi;
  private _prevalence: PrevalenceApi;
  private _baselines: BaselinesApi;
  private _upload: UploadApi;
  private _lookupTables: LookupTablesApi;
  private _audit: AuditApi;
  private _aiTuning: AiTuningApi;
  private _context: ContextApi;
  private _detectionCodeTargets: DetectionCodeTargetsApi;
  private _parserRepositories: ParserRepositoriesApi;
  private _parsersForge: ParsersForgeApi;
  private _logSourceBackparse: LogSourceBackparseApi;
  private _webhooks: WebhooksApi;
  private _integrations: IntegrationsApi;
  private _gdpr: GdprApi;
  private _tier: TierApi;
  private _ipAllowlist: IpAllowlistApi;
  private _ingestTokens: IngestTokensApi;
  private _vectorMtls: VectorMtlsApi;
  private _logSourceConnect: LogSourceConnectApi;
  private _addFeedSessions: AddFeedSessionsApi;
  private _onboarding: OnboardingApi;
  private _demo: DemoApi;
  private _siemHealth: SiemHealthApi;
  private _systemHealth: SystemHealthApi;
  private _playbooks: PlaybooksApi;
  private _reports: ReportsApi;
  private _pipelines: PipelinesApi;
  private _sourceOnboarding: SourceOnboardingApi;
  private _siemMigration: SiemMigrationApi;

  constructor(baseUrl: string = API_BASE_URL) {
    this.baseUrl = baseUrl;

    // Initialize route modules with the request function
    this._auth = new AuthApi(this.request.bind(this));
    this._search = new SearchApi(
      this.request.bind(this),
      this.getAccessToken.bind(this),
      baseUrl === API_BASE_URL ? getServiceUrl('/api/search/stream') : this.baseUrl
    );
    this._observability = new ObservabilityApi(
      this.request.bind(this),
      // Traces/Metrics passthroughs delegate to the SearchApi instance so the
      // console consumes a single `api.observability` facade (NAN-1536).
      (req, cacheOpts) => this._search.listTraces(req, cacheOpts),
      (service) => this._search.listMetricNames(service),
      (req) => this._search.queryMetrics(req),
      // NAN-1540: multi-series metrics + tag discovery.
      (req, cacheOpts) => this._search.queryMetricsV2(req, cacheOpts),
      (metricName, key, timeRange) => this._search.listMetricTags(metricName, key, timeRange)
    );
    this._detections = new DetectionsApi(this.request.bind(this), this.requestRaw.bind(this));
    this._credentials = new CredentialsApi(this.request.bind(this));
    this._melod = new MelodApi(
      this.request.bind(this),
      this.getAccessToken.bind(this),
      baseUrl === API_BASE_URL ? getServiceUrl('/api/melod') : this.baseUrl
    );
    this._core = new CoreApi(this.request.bind(this));
    this._tuning = new TuningAPI();
    this._cases = new CasesApi(this.request.bind(this));
    this._queues = new QueuesApi(this.request.bind(this));
    this._incidents = new IncidentsApi(this.request.bind(this));
    this._notebooks = new NotebooksApi(
      this.request.bind(this),
      this.getAccessToken.bind(this),
      baseUrl === API_BASE_URL ? getServiceUrl('/api/notebooks') : this.baseUrl
    );
    // NAN-5131: deploys outlast the default 60 s client timeout.
    const longRequest = <T,>(endpoint: string, options: RequestInit, timeoutMs: number) =>
      this.request<T>(endpoint, options, { timeoutMs });
    // NAN-5132: a failed deploy job throws the ApiClientError the synchronous call would have.
    this._logSources = new LogSourcesApi(
      this.request.bind(this),
      longRequest,
      (message, code, status) => new ApiClientError(message, code, undefined, status),
    );
    this._sourceConfigs = new SourceConfigsApi(this.request.bind(this), longRequest);
    // NAN-5903: a pull feed start that sets up log sources deploys them first.
    this._connectorFeeds = new ConnectorFeedsApi(this.request.bind(this), longRequest);
    this._sourceScopes = new SourceScopesApi(this.request.bind(this));
    this._accessControl = new AccessControlApi(this.request.bind(this));
    this._dashboards = new DashboardsApi(this.request.bind(this));
    this._storage = new StorageApi(this.request.bind(this));
    this._risk = new RiskApi(this.request.bind(this));
    this._iocLists = new IocListsApi(this.request.bind(this));
    this._threatIntel = new ThreatIntelApi(this.request.bind(this));
    this._scim = new ScimApi(this.request.bind(this));
    this._agentLane = new AgentLaneApi(this.request.bind(this));
    this._soar = new SoarApi(this.request.bind(this));
    this._evidencePack = new EvidencePackApi(this.request.bind(this), this.requestRaw.bind(this));
    this._hunts = new HuntsApi(this.request.bind(this));
    this._internalDomains = new InternalDomainsApi(this.request.bind(this));
    this._lookupUrlAllowlist = new LookupUrlAllowlistApi(this.request.bind(this));
    this._riskWatchlists = new RiskWatchlistsApi(this.request.bind(this));
    this._notifications = new NotificationsApi(this.request.bind(this));
    this._feedback = new FeedbackApi(this.request.bind(this));
    this._enrichment = new EnrichmentApi(this.request.bind(this));
    this._identity = new IdentityApi(this.request.bind(this));
    this._customEnrichment = new CustomEnrichmentApi(this.request.bind(this));
    this._prevalence = new PrevalenceApi(this.request.bind(this));
    this._baselines = new BaselinesApi(this.request.bind(this));
    this._upload = new UploadApi(this.request.bind(this), this.getAccessToken.bind(this));
    this._lookupTables = new LookupTablesApi(this.request.bind(this), this.getAccessToken.bind(this));
    this._audit = new AuditApi(this.request.bind(this), this.requestRaw.bind(this));
    this._aiTuning = new AiTuningApi(this.request.bind(this));
    this._context = new ContextApi(this.request.bind(this));
    this._detectionCodeTargets = new DetectionCodeTargetsApi(this.request.bind(this));
    this._parserRepositories = new ParserRepositoriesApi(this.request.bind(this));
    this._parsersForge = new ParsersForgeApi(this.request.bind(this));
    this._logSourceBackparse = new LogSourceBackparseApi(this.request.bind(this));
    this._webhooks = new WebhooksApi(this.request.bind(this));
    this._integrations = new IntegrationsApi(this.request.bind(this));
    this._gdpr = new GdprApi(this.request.bind(this));
    this._tier = new TierApi(this.request.bind(this));
    this._ipAllowlist = new IpAllowlistApi(this.request.bind(this));
    this._ingestTokens = new IngestTokensApi(this.request.bind(this));
    this._vectorMtls = new VectorMtlsApi(this.request.bind(this));
    this._logSourceConnect = new LogSourceConnectApi(this.request.bind(this));
    this._addFeedSessions = new AddFeedSessionsApi(this.request.bind(this));
    this._onboarding = new OnboardingApi(this.request.bind(this));
    this._demo = new DemoApi(this.request.bind(this));
    this._siemHealth = new SiemHealthApi(this.request.bind(this));
    this._systemHealth = new SystemHealthApi(this.request.bind(this));
    this._playbooks = new PlaybooksApi(this.request.bind(this));
    this._reports = new ReportsApi(this.request.bind(this), this.getAccessToken.bind(this));
    this._pipelines = new PipelinesApi(
      this.request.bind(this),
      // NAN-4919: a live tap blocks for its capture window (up to 60 s), past
      // the default 60 s client timeout.
      (endpoint, options, timeoutMs) => this.request(endpoint, options, { timeoutMs }),
    );
    this._sourceOnboarding = new SourceOnboardingApi(
      this.request.bind(this),
      this.requestRaw.bind(this),
    );
    this._siemMigration = new SiemMigrationApi(
      this.request.bind(this),
      longRequest,
    );
  }

  // Expose modules for direct access when needed
  /** NAN-3228: weighted risk watchlists. */
  get riskWatchlists(): RiskWatchlistsApi {
    return this._riskWatchlists;
  }

  /** NAN-3226: internal DNS suffixes (internal hosts, not domains). */
  get internalDomains(): InternalDomainsApi {
    return this._internalDomains;
  }

  get lookupUrlAllowlist(): LookupUrlAllowlistApi {
    return this._lookupUrlAllowlist;
  }

  /** NAN-3219: deployment-wide AI tuning mode (on / manual / off). */
  get aiTuning(): AiTuningApi {
    return this._aiTuning;
  }

  get auth(): AuthApi {
    return this._auth;
  }

  /** NAN-4914: connector pull feeds. */
  get connectorFeeds(): ConnectorFeedsApi {
    return this._connectorFeeds;
  }

  /** Code-free IOC lists (enterprise; the open build carries a rejecting stub). */
  get iocLists(): IocListsApi {
    return this._iocLists;
  }

  /** Threat-intel lookups + Enrich flyout (enterprise; the open build carries a rejecting stub). */
  get threatIntel(): ThreatIntelApi {
    return this._threatIntel;
  }

  /** SCIM provisioning settings (enterprise; NAN-5274). */
  get scim(): ScimApi {
    return this._scim;
  }

  /** Agent Lane switch and tokens (enterprise; NAN-5360). */
  get agentLane(): AgentLaneApi {
    return this._agentLane;
  }

  /** SOAR automation (enterprise; the open build carries a rejecting stub). */
  get soar(): SoarApi {
    return this._soar;
  }

  /** Evidence Pack compliance export (enterprise; the open build carries a rejecting stub). */
  get evidencePack(): EvidencePackApi {
    return this._evidencePack;
  }

  /** Hunts workspace (enterprise; the open build carries a rejecting stub). */
  get hunts(): HuntsApi {
    return this._hunts;
  }

  get dashboards(): DashboardsApi {
    return this._dashboards;
  }

  get cases(): CasesApi {
    return this._cases;
  }

  get queues(): QueuesApi {
    return this._queues;
  }

  get notebooks(): NotebooksApi {
    return this._notebooks;
  }

  get detectionCodeTargets(): DetectionCodeTargetsApi {
    return this._detectionCodeTargets;
  }

  get parserRepositories(): ParserRepositoriesApi {
    return this._parserRepositories;
  }

  /** Autonomous OCSF 1.10.0 Parser Forge control plane (NAN-6021 / NAN-6028). */
  get parsersForge(): ParsersForgeApi {
    return this._parsersForge;
  }

  /** Historical slow-lane back-parse jobs for a log source (NAN-6107). */
  get logSourceBackparse(): LogSourceBackparseApi {
    return this._logSourceBackparse;
  }

  get webhooks(): WebhooksApi {
    return this._webhooks;
  }

  /** Integration collectors (NAN-2189) — instances of collector-category
   *  marketplace entries. Enterprise only; the routes 404 on open builds. */
  get integrations(): IntegrationsApi {
    return this._integrations;
  }

  get tier(): TierApi {
    return this._tier;
  }

  get ingestTokens(): IngestTokensApi {
    return this._ingestTokens;
  }

  get vectorMtls(): VectorMtlsApi {
    return this._vectorMtls;
  }

  get logSourceConnect(): LogSourceConnectApi {
    return this._logSourceConnect;
  }

  /** NAN-6112: saved Add Feed progress. */
  get addFeedSessions(): AddFeedSessionsApi {
    return this._addFeedSessions;
  }

  get ipAllowlist(): IpAllowlistApi {
    return this._ipAllowlist;
  }

  get onboarding(): OnboardingApi {
    return this._onboarding;
  }

  get demo(): DemoApi {
    return this._demo;
  }

  get siemHealth(): SiemHealthApi {
    return this._siemHealth;
  }

  get systemHealth(): SystemHealthApi {
    return this._systemHealth;
  }

  get playbooks(): PlaybooksApi {
    return this._playbooks;
  }

  get observability(): ObservabilityApi {
    return this._observability;
  }

  get reports(): ReportsApi {
    return this._reports;
  }

  /** NAN-4919: Nano Pipe authoring (capabilities, preview, samples, live tap). */
  get pipelines(): PipelinesApi {
    return this._pipelines;
  }

  get sourceScopes(): SourceScopesApi {
    return this._sourceScopes;
  }

  /** Source Onboarding Tracker tied to live telemetry, OCSF classes, and rule dependencies. */
  get sourceOnboarding(): SourceOnboardingApi {
    return this._sourceOnboarding;
  }

  /** SIEM Migration Hub: read-only vendor rule pull, 4-gate synthetic proof conversion, and import. */
  get siemMigration(): SiemMigrationApi {
    return this._siemMigration;
  }

  /** Continuous OCSF baselines & deviation episodes (`nano/spool` only). */
  get baselines(): BaselinesApi {
    return this._baselines;
  }

  private getAccessToken(): string | null {
    return getInMemoryToken();
  }

  setAuthFailureCallback(callback: (() => void) | null): void {
    this.authFailureCallback = callback;
    sessionCredentials.configure(this.refreshCallback, this.authFailureCallback);
  }

  setRefreshCallback(callback: (() => Promise<boolean>) | null): void {
    this.refreshCallback = callback;
    sessionCredentials.configure(this.refreshCallback, this.authFailureCallback);
  }

  /** Internal JSON transport hook for lazy-only sub-API modules kept out of first-load JS. */
  callJson<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
    return this.request<T>(endpoint, options);
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit = {},
    cacheOpts?: CacheRequestOpts
  ): Promise<T> {
    // Use service-aware routing for microservices architecture
    const serviceUrl = getServiceUrl(endpoint);
    const url = `${serviceUrl}${endpoint}`;
    // NAN-5571: taken synchronously, before the first await (request-origin.ts).
    const origin = takeRequestOrigin();
    const headers: HeadersInit = {
      'Content-Type': 'application/json',
      // NAN-1595: refresh forces a live server recompute (bypasses Valkey).
      ...(cacheOpts?.bypass ? { 'x-nano-cache-bypass': '1' } : {}),
      ...(origin ? { [ORIGIN_HEADER]: origin } : {}),
      ...options.headers,
    };

    // Set up timeout using AbortController (60s — AI ops are async jobs now)
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), cacheOpts?.timeoutMs ?? 60000);
    // NAN-3299: a caller-supplied signal (RequestInit or cacheOpts) also aborts
    // the request, so a superseded run's companions stop holding server
    // admission permits.
    const callerSignal = cacheOpts?.signal ?? options.signal ?? undefined;
    const onCallerAbort = () => controller.abort();
    if (callerSignal) {
      if (callerSignal.aborted) controller.abort();
      else callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }

    try {
      // NAN-2453: waits for an in-flight refresh, never sends a protected
      // request without a bearer, replays a 401 once with the replacement
      // and expires the session once per tab on a second 401.
      const response = await authenticatedFetch(endpoint, url, {
        ...options,
        headers,
        signal: controller.signal,
      });

      if (!response.ok) {
        const rawText = await response.text().catch(() => '');
        let errorBody: Record<string, unknown> | null = null;
        if (rawText) {
          try {
            const parsed = JSON.parse(rawText);
            if (parsed && typeof parsed === 'object') {
              errorBody = parsed as Record<string, unknown>;
            }
          } catch {
            // Non-JSON proxy/edge response (e.g. nginx HTTP/2 502/504)
          }
        }
        const fallbackMsg =
          (rawText && !rawText.trimStart().startsWith('<') ? rawText.trim().slice(0, 300) : '') ||
          response.statusText ||
          `Request failed (HTTP ${response.status})`;
        // Carbon-19 P1-1: preserve `{error: {code, message, details}}`, `{error: "<code>", message}`,
        // bare `{error: "<human message>"}` (e.g. 502 fan-out), AND structured HTTP 422 Forge
        // rejection payloads (`rejection_reason`, `diagnostics`, `regressions`) on `details`.
        const rawErr = errorBody?.error;
        const error: { code?: string; message?: string; details?: unknown } =
          typeof rawErr === 'string'
            ? {
                code: errorBody?.code ? String(errorBody.code) : rawErr,
                message:
                  typeof errorBody?.message === 'string' && errorBody.message
                    ? errorBody.message
                    : rawErr,
                details: errorBody?.details ?? errorBody,
              }
            : rawErr && typeof rawErr === 'object'
              ? (rawErr as { code?: string; message?: string; details?: unknown })
              : {
                  code: typeof errorBody?.code === 'string' ? errorBody.code : 'UNKNOWN_ERROR',
                  message:
                    (typeof errorBody?.message === 'string' && errorBody.message) ||
                    (typeof errorBody?.rejection_reason === 'string' && errorBody.rejection_reason) ||
                    (typeof errorBody?.reason === 'string' && errorBody.reason) ||
                    fallbackMsg,
                  details: errorBody?.details ?? errorBody ?? undefined,
                };

        // Handle IP_DENIED — redirect to deny page instead of login
        if (error.code === 'IP_DENIED' && typeof window !== 'undefined') {
          window.location.href = resolveEnclaveUrl('/denied');
          // Throw to halt further execution
          throw new ApiClientError(error.message || fallbackMsg, 'IP_DENIED');
        }

        const retryHeader = response.headers?.get?.('Retry-After');
        const retryAfter = retryHeader ? Number(retryHeader) : NaN;
        throw new ApiClientError(
          error.message || fallbackMsg, error.code || 'UNKNOWN_ERROR', error.details, response.status,
          Number.isFinite(retryAfter) ? retryAfter : undefined,
        );
      }

      // NAN-1595: surface server cache status to the caller (badge driver).
      cacheOpts?.onMeta?.(parseCacheMeta(response));

      // Handle 204 No Content responses (e.g., DELETE operations)
      if (response.status === 204) {
        return undefined as T;
      }

      return response.json();
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        if (callerSignal?.aborted) throw new ApiClientError('Request aborted', 'ABORTED');
        throw new ApiClientError('Request timeout', 'TIMEOUT');
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
      callerSignal?.removeEventListener('abort', onCallerAbort);
    }
  }

  /** Fetch a non-JSON response (file downloads) with the same auth, 401
   * refresh-and-retry, and error contract as request(). */
  private async requestRaw(endpoint: string, options: RequestInit = {}): Promise<Response> {
    const url = `${getServiceUrl(endpoint)}${endpoint}`;
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 60000);
    try {
      const response = await authenticatedFetch(endpoint, url, {
        ...options,
        signal: controller.signal,
      });
      if (!response.ok) {
        const errorBody = await response.json().catch(() => ({
          error: { code: 'UNKNOWN_ERROR', message: response.statusText },
        }));
        // Handlers answer `{error: {code, message}}` or `{error: "<code>", message}`
        // (e.g. credentials' 409 credential_in_use); keep the message either way.
        const error = typeof errorBody.error === 'string'
          ? { code: errorBody.error, message: errorBody.message, details: errorBody.details }
          : errorBody.error || errorBody;
        throw new ApiClientError(error.message || 'Request failed', error.code, error.details, response.status);
      }
      return response;
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        throw new ApiClientError('Request timeout', 'TIMEOUT');
      }
      throw error;
    } finally {
      clearTimeout(timeoutId);
    }
  }

  // Legacy compatibility methods (direct access to frequently used endpoints)
  // These delegate to the route modules for backward compatibility

  // Health check
  async healthCheck(): Promise<{ status: string }> {
    return this._core.healthCheck();
  }

  // Version info
  async getVersion(): Promise<{ version: string; status: string }> {
    return this._core.getVersion();
  }

  // Search
  async search(request: import('./types').SearchRequest, opts?: { signal?: AbortSignal }): Promise<import('./types').SearchResponse> {
    return this._search.search(request, opts);
  }

  async searchSql(request: import('./types').RawSqlRequest): Promise<import('./types').SearchResponse> {
    return this._search.searchSql(request);
  }

  // NAN-5575: agent SQL → nPL.
  async sqlToNpl(request: import('./types').SqlToNplRequest): Promise<import('./types').SqlToNplResponse> {
    return this._search.sqlToNpl(request);
  }

  async sqlToNplBatch(items: import('./types').SqlToNplRequest[]): Promise<{ results: import('./types').SqlToNplResponse[] }> {
    return this._search.sqlToNplBatch(items);
  }

  /** NAN-5575: the AI fallback (enterprise; an explicit click only). */
  async sqlToNplAi(request: import('./types').SqlToNplRequest): Promise<import('./types').SqlToNplResponse> {
    return this._melod.sqlToNplAi(request);
  }

  async explainQuery(query: string, timeRange: import('./types').TimeRange, dataset?: import('./types').SearchDataset): Promise<{ sql: string }> {
    return this._search.explainQuery(query, timeRange, true, dataset);
  }

  // Fetch single log by ID (for table_view mode row expansion).
  // NAN-1032: sourceType lets ClickHouse use the (source_type, timestamp, ...) PK
  // for a tight range read — without it, S3-backed historical lookups take 12–60s.
  async fetchLog(id: string, timeRange?: import('./types').TimeRange, sourceType?: string, signal?: AbortSignal, dataset?: import('./types').SearchDataset): Promise<{ event: Record<string, unknown> | null }> {
    return this._search.fetchLog(id, timeRange, sourceType, signal, dataset);
  }

  async getFieldStats(
    request: import('./types').FieldStatsRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').FieldStatsResponse> {
    return this._search.getFieldStats(request, cacheOpts);
  }

  // On-demand field values (Kibana-style)
  async getFieldInventory(request: Parameters<SearchApi['getFieldInventory']>[0], signal?: AbortSignal) {
    return this._search.getFieldInventory(request, signal);
  }

  async getSearchFieldValues(
    request: import('./types').FieldValuesRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').FieldValuesResponse> {
    return this._search.getSearchFieldValues(request, cacheOpts);
  }

  // OpenTelemetry observability (NAN-1528)
  async getTrace(traceId: string): Promise<import('./types').TraceResponse> {
    return this._search.getTrace(traceId);
  }

  async queryMetrics(request: import('./types').MetricsQueryRequest): Promise<import('./types').MetricsQueryResponse> {
    return this._search.queryMetrics(request);
  }

  // Observability explorers (NAN-1534)
  async listTraces(request: import('./types').ListTracesRequest): Promise<import('./types').ListTracesResponse> {
    return this._search.listTraces(request);
  }

  async listMetricNames(service?: string): Promise<import('./types').MetricNamesResponse> {
    return this._search.listMetricNames(service);
  }

  // Saved searches
  async listSavedSearches(): Promise<import('./types').SavedSearchWithContext[]> {
    return this._search.listSavedSearches();
  }

  async listSharedSearches(): Promise<import('./types').SavedSearchWithContext[]> {
    return this._search.listSharedSearches();
  }

  async listMySavedSearches(): Promise<import('./types').SavedSearchWithContext[]> {
    return this._search.listMySavedSearches();
  }

  async createSavedSearch(request: import('./types').CreateSavedSearchRequest): Promise<import('./types').SavedSearch> {
    return this._search.createSavedSearch(request);
  }

  async getSavedSearch(id: string): Promise<import('./types').SavedSearchWithContext> {
    return this._search.getSavedSearch(id);
  }

  async updateSavedSearch(id: string, request: import('./types').UpdateSavedSearchRequest): Promise<import('./types').SavedSearch> {
    return this._search.updateSavedSearch(id, request);
  }

  async deleteSavedSearch(id: string): Promise<void> {
    return this._search.deleteSavedSearch(id);
  }

  async shareSavedSearch(id: string, request: import('./types').ShareSavedSearchRequest): Promise<import('./types').SavedSearchWithContext> {
    return this._search.shareSavedSearch(id, request);
  }

  // Shared searches (short URLs)
  async createSharedSearch(request: import('./types').CreateSharedSearchRequest): Promise<import('./types').CreateSharedSearchResponse> {
    return this._search.createSharedSearch(request);
  }

  async getSharedSearch(id: string): Promise<import('./types').SharedSearchResponse> {
    return this._search.getSharedSearch(id);
  }

  // Query explanations
  async storeQueryExplanation(request: import('./types').StoreQueryExplanationRequest): Promise<import('./types').QueryExplanationResponse> {
    return this._search.storeQueryExplanation(request);
  }

  async getQueryExplanation(query: string): Promise<import('./types').QueryExplanationResponse> {
    return this._search.getQueryExplanation(query);
  }

  // Query cancellation (server-side)
  async cancelSearch(requestId: string): Promise<{ cancelled: boolean }> {
    return this._search.cancelSearch(requestId);
  }

  // Async search methods
  async searchAsync(request: Omit<import('./types').SearchRequest, 'async_mode'>, signal?: AbortSignal): Promise<import('./types').AsyncSearchResponse> {
    return this._search.searchAsync(request, signal);
  }

  /** NAN-3077: progressive-view opt-in for the Search page (see SearchApi.searchInteractive). */
  async searchInteractive(
    request: Omit<import('./types').SearchRequest, 'async_mode'>,
    opts?: { acceptAsync?: boolean; signal?: AbortSignal },
  ): Promise<import('./types').SearchResponse | import('./types').AsyncSearchResponse> {
    return this._search.searchInteractive(request, opts);
  }

  async getTreePage(request: import('./types').TreePageRequest, signal?: AbortSignal): Promise<import('./types').TreePageResponse> {
    return this._search.getTreePage(request, signal);
  }

  searchStreamSSE(
    request: Omit<import('./types').SearchRequest, 'async_mode'>,
    callbacks: import('./types').SearchStreamCallbacks,
    opts?: { bypass?: boolean; acceptAsync?: boolean; progressive?: boolean }
  ): AbortController {
    return this._search.searchStreamSSE(request, callbacks, opts);
  }

  async getSearchJob(jobId: string, signal?: AbortSignal): Promise<import('./types').SearchJobStatus> {
    return this._search.getSearchJob(jobId, signal);
  }

  async cancelSearchJob(jobId: string): Promise<{ cancelled: boolean }> {
    return this._search.cancelSearchJob(jobId);
  }

  // NAN-4915: continuation pages of a completed background search job.
  async getSearchJobResults(jobId: string, offset: number, limit: number): Promise<import('./types').JobResultsPage> {
    return this._search.getSearchJobResults(jobId, offset, limit);
  }

  // Paginated asset events (for infinite scroll and server-side filtering)
  async getAssetEvents(
    request: import('./types').AssetEventsRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').AssetEventsResponse> {
    return this._search.getAssetEvents(request, cacheOpts);
  }

  // Lazy-loaded true time range (first/last seen) for asset view
  async getAssetTrueTimeRange(
    request: import('./types').AssetTrueTimeRangeRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').AssetTrueTimeRangeResponse> {
    return this._search.getAssetTrueTimeRange(request, cacheOpts);
  }

  // Lazy-loaded artifact summaries (hashes/domains) for asset prevalence scatter
  async getAssetArtifacts(
    request: import('./types').AssetArtifactsRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').AssetArtifactsResponse> {
    return this._search.getAssetArtifacts(request, cacheOpts);
  }

  // Asset dossier aggregates for the redesigned Asset view (NAN-393)
  async getAssetDossier(
    request: import('./types').AssetDossierRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').AssetDossierResponse> {
    return this._search.getAssetDossier(request, cacheOpts);
  }

  // Cloud overview aggregates for the redesigned `| cloud` landing view (NAN-394)
  async getCloudOverview(
    request: import('./types').CloudOverviewRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').CloudOverviewResponse> {
    return this._search.getCloudOverview(request, cacheOpts);
  }

  // IOC retro-hunt summary / campaign-list / pivot rollup (NAN-1580)
  async getRetro(
    request: import('./types').RetroRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').RetroResponse> {
    return this._search.getRetro(request, cacheOpts);
  }

  // Cloud principal dossier aggregates for `| cloud principal=X` (NAN-395)
  async getCloudDossier(
    request: import('./types').CloudDossierRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').CloudDossierResponse> {
    return this._search.getCloudDossier(request, cacheOpts);
  }

  // Paginated cloud events (for infinite scroll and server-side filtering)
  async getCloudEvents(
    request: import('./types').CloudEventsRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').CloudEventsResponse> {
    return this._search.getCloudEvents(request, cacheOpts);
  }

  // Cloud user timeline (for user investigation sheet)
  async getCloudUserTimeline(
    request: import('./types').CloudUserTimelineRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').CloudUserTimelineResponse> {
    return this._search.getCloudUserTimeline(request, cacheOpts);
  }

  // Cloud entity pivot (for entity correlation sheet)
  async getCloudEntityPivot(
    request: import('./types').CloudEntityPivotRequest,
    cacheOpts?: CacheRequestOpts
  ): Promise<import('./types').CloudEntityPivotResponse> {
    return this._search.getCloudEntityPivot(request, cacheOpts);
  }

  // Authentication
  async login(email: string, password: string): Promise<import('./types').AuthResponse> {
    return this._auth.login(email, password);
  }

  async logout(refreshToken: string): Promise<void> {
    return this._auth.logout(refreshToken);
  }

  async refreshToken(refreshToken: string): Promise<import('./types').TokenPairResponse> {
    return this._auth.refreshToken(refreshToken);
  }

  async getCurrentUser(): Promise<import('./types').CurrentUser> {
    return this._auth.getCurrentUser();
  }

  // Detections
  async listDetections(params?: Parameters<DetectionsApi['listDetections']>[0]): Promise<import('./types').DetectionRule[]> {
    return this._detections.listDetections(params);
  }

  async getDetection(id: string): Promise<import('./types').DetectionRule> {
    return this._detections.getDetection(id);
  }

  async createDetection(request: import('./types').CreateDetectionRequest): Promise<import('./types').DetectionResponse> {
    return this._detections.createDetection(request);
  }

  async updateDetection(id: string, request: import('./types').UpdateDetectionRequest): Promise<import('./types').DetectionResponse> {
    return this._detections.updateDetection(id, request);
  }

  async deleteDetection(id: string): Promise<void> {
    return this._detections.deleteDetection(id);
  }

  // Auto retro-hunt rules (NAN-1791)
  async listRetroHuntFeeds(): Promise<string[]> {
    return this._detections.listRetroHuntFeeds();
  }

  async createRetroHunt(request: import('./types').CreateRetroHuntRequest): Promise<import('./types').DetectionResponse> {
    return this._detections.createRetroHunt(request);
  }

  async getRetroHunt(id: string): Promise<import('./types').RetroHuntRuleView> {
    return this._detections.getRetroHunt(id);
  }

  async updateRetroHunt(id: string, request: import('./types').UpdateRetroHuntConfigRequest): Promise<import('./types').RetroHuntConfig> {
    return this._detections.updateRetroHunt(id, request);
  }

  async listRetroHuntRuns(id: string): Promise<import('./types').RetroHuntRun[]> {
    return this._detections.listRetroHuntRuns(id);
  }

  async pauseDetection(
    id: string,
    expectedMode: import('./types').DetectionRule['mode'],
  ): Promise<import('./types').DetectionRule> {
    return this._detections.pauseDetection(id, expectedMode);
  }

  async resumeDetection(
    id: string,
    expectedMode: import('./types').DetectionRule['mode'],
  ): Promise<import('./types').DetectionRule> {
    return this._detections.resumeDetection(id, expectedMode);
  }

  async testDetection(
    id: string,
    options?: Parameters<DetectionsApi['testDetection']>[1],
  ): Promise<import('./types').TestDetectionResult> {
    return this._detections.testDetection(id, options);
  }

  async testRuleCanaries(
    id: string,
    options?: Parameters<DetectionsApi['testRuleCanaries']>[1],
  ): Promise<import('./types').CanaryReplaySummary> {
    return this._detections.testRuleCanaries(id, options);
  }

  async testQuery(query: string, options?: Parameters<DetectionsApi['testQuery']>[1]): Promise<import('./types').TestDetectionResult> {
    return this._detections.testQuery(query, options);
  }

  async formatQuery(query: string): Promise<{ formatted_query: string }> {
    return this._detections.formatQuery(query);
  }

  async validateDetection(
    query: string,
    detectionMode?: string,
    dataset?: string,
  ): Promise<import('./types').ValidateDetectionResult> {
    return this._detections.validateDetection(query, detectionMode, dataset);
  }

  async promoteDetection(
    id: string,
    expectedMode: import('./types').DetectionRule['mode'],
  ): Promise<import('./types').DetectionRule> {
    return this._detections.promoteDetection(id, expectedMode);
  }

  async demoteDetection(
    id: string,
    expectedMode: import('./types').DetectionRule['mode'],
  ): Promise<import('./types').DetectionRule> {
    return this._detections.demoteDetection(id, expectedMode);
  }

  async listRuleVersions(id: string): Promise<import('./types').RuleVersionResponse[]> {
    return this._detections.listRuleVersions(id);
  }

  async revertRuleVersion(
    id: string,
    versionId: number,
  ): Promise<{
    success: boolean;
    message?: string;
    new_version_id?: number;
    changed?: boolean;
    replayed?: boolean;
  }> {
    return this._detections.revertRuleVersion(id, versionId);
  }

  async getDetectionStats(days?: number): Promise<Record<string, import('./types').DailyStat[]>> {
    return this._detections.getDetectionStats(days);
  }

  async getTodayCounts(): Promise<Record<string, number>> {
    return this._detections.getTodayCounts();
  }

  async getDetectionHealthSummary(): Promise<import('./types').DetectionHealthSummary> {
    return this._detections.getHealthSummary();
  }

  /** NAN-612 — fleet-health rollup for the /rules overview strip Fleet health cell. */
  async getFleetHealth(): Promise<import('./types').FleetHealthSummary> {
    return this._detections.getFleetHealth();
  }

  /** NAN-3064 — detection scheduling lag. */
  async getSchedulingLag(): Promise<import('./types').ScheduleLagSummary> {
    return this._detections.getSchedulingLag();
  }

  async getNoisyRules(limit?: number): Promise<import('./types').NoisyRulesResponse> {
    return this._detections.getNoisyRules(limit);
  }

  async getDetectionMatches(id: string, params?: { limit?: number; offset?: number; start_time?: string; end_time?: string }): Promise<import('./types').DetectionMatchesResponse> {
    return this._detections.getDetectionMatches(id, params);
  }

  /** NAN-498 — disposition rollup for the Matches hero FP tile. */
  async getRuleDispositionStats(
    ruleId: string,
    days?: number,
  ): Promise<import('./types').DispositionStatsResponse> {
    return this._detections.getRuleDispositionStats(ruleId, days);
  }

  /** NAN-494 — mark a detection match reviewed. */
  async markMatchReviewed(
    id: string,
    options?: { reviewed?: boolean; note?: string },
  ): Promise<import('./types').MatchReviewResponse> {
    return this._detections.markMatchReviewed(id, options);
  }

  /** NAN-494 — clear a detection match's reviewed flag. */
  async unmarkMatchReviewed(id: string): Promise<import('./types').MatchReviewResponse> {
    return this._detections.unmarkMatchReviewed(id);
  }

  /** NAN-498 — classify a detection match. */
  async setMatchDisposition(
    id: string,
    disposition: import('./types').MatchDisposition,
  ): Promise<import('./types').MatchDispositionResponse> {
    return this._detections.setMatchDisposition(id, disposition);
  }

  /** NAN-501 — parsed nPL predicates for the Matches detail Rule conditions card. */
  async getRulePredicates(ruleId: string): Promise<import('./types').RulePredicatesResponse> {
    return this._detections.getRulePredicates(ruleId);
  }

  async importDetections(
    data: string,
    format: 'yaml' | 'json',
  ): Promise<{ imported: number; failed: number; errors: string[] }> {
    return this._detections.importDetections(data, format);
  }

  /** Export all rules as a downloadable JSON or YAML file. The body is not
   * JSON for `yaml`, so this goes through requestRaw rather than request(). */
  async exportDetections(format: 'yaml' | 'json'): Promise<{ blob: Blob; filename: string }> {
    const response = await this.requestRaw(`/api/rules/export?format=${format}`);
    return {
      blob: await response.blob(),
      filename: filenameFromDisposition(response, `detection-rules.${format}`),
    };
  }

  // Alerts
  async listAlerts(params?: Parameters<DetectionsApi['listAlerts']>[0]): Promise<import('./types').Alert[]> {
    return this._detections.listAlerts(params);
  }

  async listAlertsPage(params?: Parameters<DetectionsApi['listAlertsPage']>[0]): Promise<AlertListPage> {
    return this._detections.listAlertsPage(params);
  }

  async getAlert(id: string): Promise<import('./types').Alert> {
    return this._detections.getAlert(id);
  }

  async getAlertCounts(kinds?: string[]): Promise<import('./types').AlertCounts> {
    return this._detections.getAlertCounts(kinds);
  }

  async getAlertVelocity(hours?: number, kinds?: string[]): Promise<import('./types').AlertVelocityBucket[]> {
    return this._detections.getAlertVelocity(hours, kinds);
  }

  async acknowledgeAlert(id: string): Promise<import('./types').Alert> {
    return this._detections.acknowledgeAlert(id);
  }

  async closeAlert(id: string, request: import('./types').CloseAlertRequest): Promise<import('./types').Alert> {
    return this._detections.closeAlert(id, request);
  }

  async assignAlert(id: string, assignedTo: string): Promise<import('./types').Alert> {
    return this._detections.assignAlert(id, assignedTo);
  }

  async bulkAlerts(request: import('./types').BulkAlertRequest): Promise<import('./types').BulkAlertResponse> {
    return this._detections.bulkAlerts(request);
  }

  async listAlertAssignees(): Promise<import('./types').AlertAssignee[]> {
    return this._detections.listAlertAssignees();
  }

  async bulkUpdateRules(request: import('./types').BulkUpdateRulesRequest): Promise<import('./types').BulkUpdateRulesResponse> {
    return this._detections.bulkUpdateRules(request);
  }

  // Folder settings (NAN-730)
  async getFolderSettings(): Promise<{ icons: Record<string, string> }> {
    return this._detections.getFolderSettings();
  }
  async setFolderIcon(name: string, icon: string): Promise<{ name: string; icon: string }> {
    return this._detections.setFolderIcon(name, icon);
  }
  async clearFolderIcon(name: string): Promise<void> {
    return this._detections.clearFolderIcon(name);
  }

  // Fields
  async getFieldValues(name: string, limit: number = 10): Promise<[string, number][]> {
    return this._core.getFieldValues(name, limit);
  }

  async getExtFieldNames(query?: string, start?: string, end?: string, signal?: AbortSignal): Promise<string[]> {
    return this._core.getExtFieldNames(query, start, end, signal);
  }

  async getExtendedFieldNames(query?: string, start?: string, end?: string, signal?: AbortSignal): Promise<string[]> {
    return this._core.getExtendedFieldNames(query, start, end, signal);
  }

  async getSourceTypes(timeRange?: { start: string; end: string }): Promise<[string, number][]> {
    return this._core.getSourceTypes(timeRange);
  }

  async getSchemaFields(): ReturnType<CoreApi['getSchemaFields']> {
    return this._core.getSchemaFields();
  }

  // Credentials
  async listCredentials(): Promise<import('./types').CredentialListResponse> {
    return this._credentials.listCredentials();
  }

  async getCredential(id: string): Promise<import('./types').CloudCredential> {
    return this._credentials.getCredential(id);
  }

  async createCredential(request: import('./types').CreateCloudCredentialRequest): Promise<import('./types').CloudCredential> {
    return this._credentials.createCredential(request);
  }

  async updateCredential(id: string, request: import('./types').UpdateCloudCredentialRequest): Promise<import('./types').CloudCredential> {
    return this._credentials.updateCredential(id, request);
  }

  async deleteCredential(id: string): Promise<{ deleted: boolean; id: string }> {
    return this._credentials.deleteCredential(id);
  }

  async listCredentialsByProvider(provider: 'aws_s3' | 'azure_blob'): Promise<import('./types').CredentialListResponse> {
    return this._credentials.listCredentialsByProvider(provider);
  }

  async rotateCredential(
    id: string,
    request: import('./types').RotateCredentialRequest,
  ): Promise<import('./types').CredentialRotationResponse> {
    return this._credentials.rotateCredential(id, request);
  }

  async listCredentialVersions(
    id: string,
  ): Promise<import('./types').CredentialVersionListResponse> {
    return this._credentials.listCredentialVersions(id);
  }

  async rollbackCredential(
    id: string,
    request: import('./types').RollbackCredentialRequest,
  ): Promise<import('./types').CredentialRotationResponse> {
    return this._credentials.rollbackCredential(id, request);
  }

  // meloD
  async melodChat(request: import('./types').MelodChatRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodChat(request);
  }

  async melodCreateParser(request: import('./types').MelodCreateParserRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodCreateParser(request);
  }

  /** Start a parser-draft job (`Prefer: respond-async`, NAN-4912 P3). */
  async melodCreateParserJob(request: import('./types').MelodCreateParserRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodCreateParserJob(request);
  }

  melodCreateParserStreaming(
    request: import('./types').MelodCreateParserRequest,
    onProgress: (event: import('./types').ParserProgressEvent) => void,
    onComplete: (parser: import('./types').GeneratedParser | null, error?: string) => void
  ): AbortController {
    return this._melod.melodCreateParserStreaming(request, onProgress, onComplete);
  }

  async melodBuildQuery(request: import('./types').MelodBuildQueryRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodBuildQuery(request);
  }

  async correctQuery(request: import('./types').CorrectQueryRequest): Promise<import('./types').CorrectQueryResponse> {
    return this._melod.correctQuery(request);
  }

  async reviewQuery(request: import('./types').ReviewQueryRequest): Promise<import('./types').ReviewQueryResponse> {
    return this._melod.reviewQuery(request);
  }

  async melodCreateDetection(request: import('./types').MelodCreateDetectionRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodCreateDetection(request);
  }

  async melodSummarize(request: import('./types').MelodSummarizeRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodSummarize(request);
  }

  async melodTuneDetection(request: import('./types').MelodTuneDetectionRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodTuneDetection(request);
  }

  async melodEditParser(request: import('./types').MelodEditParserRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodEditParser(request);
  }

  async fetchUrlForDetection(url: string): Promise<import('./types').FetchUrlForDetectionResponse> {
    return this._melod.fetchUrlForDetection(url);
  }

  async generateDetectionHints(request: import('./types').GenerateDetectionHintsRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.generateDetectionHints(request);
  }

  // AI Providers (LiteLLM multi-provider support)
  async getAiAvailability(): Promise<import('./types').AiAvailability> {
    return this._melod.getAiAvailability();
  }

  async listAiProviders(): Promise<import('./types').ProviderCredentials[]> {
    return this._melod.listAiProviders();
  }

  async getAiProvider(provider: string): Promise<import('./types').ProviderCredentials> {
    return this._melod.getAiProvider(provider);
  }

  async updateAiProvider(provider: string, request: import('./types').UpdateProviderCredentialsRequest): Promise<import('./types').ProviderCredentials> {
    return this._melod.updateAiProvider(provider, request);
  }

  async validateAiProvider(provider: string): Promise<{ success: boolean; message: string }> {
    return this._melod.validateAiProvider(provider);
  }

  async discoverProviderModels(
    provider: string,
    request?: import('./types').DiscoverModelsRequest,
  ): Promise<import('./types').DiscoverModelsResponse> {
    return this._melod.discoverProviderModels(provider, request);
  }

  // Tier-1 Decision AI settings (NAN-6284)
  async getDecisionAiSettings(): Promise<import('./types').DecisionAiSettings> {
    return this._melod.getDecisionAiSettings();
  }

  async updateDecisionAiSettings(
    request: import('./types').UpdateDecisionAiSettingsRequest,
  ): Promise<import('./types').DecisionAiSettings> {
    return this._melod.updateDecisionAiSettings(request);
  }

  async testDecisionAiConnection(
    request?: import('./types').TestDecisionAiRequest,
  ): Promise<import('./types').TestDecisionAiResponse> {
    return this._melod.testDecisionAiConnection(request);
  }

  async getDecisionAiAuditPrecision(
    windowDays = 30,
  ): Promise<import('./types').DecisionAiAuditPrecision> {
    return this._melod.getDecisionAiAuditPrecision(windowDays);
  }

  // Agent Model Configuration
  async listAgentModelConfigs(): Promise<import('./types').AgentModelConfig[]> {
    return this._melod.listAgentModelConfigs();
  }

  async getAgentModelConfig(agentId: string): Promise<import('./types').AgentModelConfig> {
    return this._melod.getAgentModelConfig(agentId);
  }

  async updateAgentModelConfig(agentId: string, request: import('./types').UpdateAgentModelConfigRequest): Promise<import('./types').AgentModelConfig> {
    return this._melod.updateAgentModelConfig(agentId, request);
  }

  async getRecommendedAgentModels(): Promise<import('./types').RecommendedAgentModels> {
    return this._melod.getRecommendedAgentModels();
  }

  async resetAgentModelsToRecommended(): Promise<import('./types').ResetAgentModelsResult> {
    return this._melod.resetAgentModelsToRecommended();
  }

  // Available Models
  async listAvailableModels(): Promise<import('./types').AvailableModel[]> {
    return this._melod.listAvailableModels();
  }

  async listAllAvailableModels(): Promise<import('./types').AvailableModel[]> {
    return this._melod.listAllAvailableModels();
  }

  async createAvailableModel(request: import('./types').CreateAvailableModelRequest): Promise<import('./types').AvailableModel> {
    return this._melod.createAvailableModel(request);
  }

  async updateAvailableModel(modelId: string, request: import('./types').UpdateAvailableModelRequest): Promise<import('./types').AvailableModel> {
    return this._melod.updateAvailableModel(modelId, request);
  }

  async deleteAvailableModel(modelId: string): Promise<{ deleted: boolean }> {
    return this._melod.deleteAvailableModel(modelId);
  }

  // Model Catalog Sync
  async syncModelCatalog(): Promise<import('./types').ModelCatalogSyncResult> {
    return this._melod.syncModelCatalog();
  }

  async getModelCatalogStatus(): Promise<import('./types').ModelCatalogStatus> {
    return this._melod.getModelCatalogStatus();
  }

  // Core / Ingestion
  async ingestEvent(event: Record<string, unknown>): Promise<{ success: boolean; count: number; alerts_generated?: number }> {
    return this._core.ingestEvent(event);
  }

  // System
  async getSystemOverview(hours?: number): Promise<import('./types').SystemOverview> {
    return this._core.getSystemOverview(hours);
  }

  async getSystemConfig(): Promise<import('./types').SystemConfig> {
    return this._core.getSystemConfig();
  }

  async getDeploymentFlags(): Promise<import('./types').DeploymentFlags> {
    return this._core.getDeploymentFlags();
  }

  // Developer Settings (Scheduler Control)
  async getDeveloperSettings(): Promise<import('./types').DeveloperSettings> {
    return this._core.getDeveloperSettings();
  }

  async updateDeveloperSettings(request: import('./types').UpdateDeveloperSettingsRequest): Promise<import('./types').DeveloperSettings> {
    return this._core.updateDeveloperSettings(request);
  }

  // Tuning
  async getTuningSettings(ruleId: string): Promise<import('./types').TuningSettings> {
    return this._tuning.getTuningSettings(ruleId);
  }

  async updateTuningSettings(ruleId: string, settings: import('./types').TuningSettings): Promise<import('./types').TuningSettings> {
    return this._tuning.updateTuningSettings(ruleId, settings);
  }

  async listTuningProposals(
    params?: import('@/enterprise/api/tuning').ListProposalsParams,
  ): Promise<import('@/enterprise/api/tuning').TuningProposal[]> {
    return this._tuning.listProposals(params);
  }

  async listTuningLogs(): Promise<import('@/enterprise/api/tuning').TuningLogEntry[]> {
    return this._tuning.listLogs();
  }

  async getTuningProposal(id: string): Promise<import('@/enterprise/api/tuning').TuningProposal> {
    return this._tuning.getProposal(id);
  }

  async approveTuningProposal(
    id: string,
    opts?: import('@/enterprise/api/tuning').ApproveProposalOptions,
  ): Promise<import('@/enterprise/api/tuning').ApprovalResponse> {
    return this._tuning.approveProposal(id, opts);
  }

  async rejectTuningProposal(
    id: string,
    reason: string,
  ): Promise<import('@/enterprise/api/tuning').RejectionResponse> {
    return this._tuning.rejectProposal(id, reason);
  }

  async getTuningScorecard(
    windowDays: 30 | 90 = 30,
  ): Promise<import('@/enterprise/api/tuning').CrystallizationScorecard> {
    return this._tuning.getScorecard(windowDays);
  }

  // Cases
  async listCases(params?: import('./types').CaseFilter): Promise<import('./types').CaseListResponse> {
    return this._cases.listCases(params);
  }

  // NAN-1093: Signal Inbox aggregation endpoints — see CasesApi.
  async getInboxCounts(params?: {
    queue_group?: string;
    groups?: string[];
  }): Promise<import('./types').InboxCountsResponse> {
    return this._cases.getInboxCounts(params);
  }

  async getInboxIncidents(params?: {
    queue_group?: string;
  }): Promise<import('./types').InboxIncidentsResponse> {
    return this._cases.getInboxIncidents(params);
  }

  async getMyCases(limit?: number): Promise<import('./types').CaseSummary[]> {
    return this._cases.getMyCases(limit);
  }

  async getCaseStats(): Promise<import('./types').CaseStats> {
    return this._cases.getCaseStats();
  }

  async createCase(request: import('./types').CreateCaseRequest): Promise<{ case: import('./types').Case; message: string }> {
    return this._cases.createCase(request);
  }

  async getCase(id: string): Promise<import('./types').CaseFullResponse> {
    return this._cases.getCase(id);
  }

  async updateCase(id: string, request: import('./types').UpdateCaseRequest): Promise<import('./types').Case> {
    return this._cases.updateCase(id, request);
  }

  async deleteCase(id: string): Promise<{ message: string }> {
    return this._cases.deleteCase(id);
  }

  async addAlertToCase(caseId: string, request: import('./types').AddAlertToCaseRequest): Promise<{ message: string }> {
    return this._cases.addAlertToCase(caseId, request);
  }

  async removeAlertFromCase(caseId: string, alertId: string): Promise<{ message: string }> {
    return this._cases.removeAlertFromCase(caseId, alertId);
  }

  async getCaseWall(caseId: string, limit?: number, offset?: number): Promise<import('./types').CaseWallEntry[]> {
    return this._cases.getCaseWall(caseId, limit, offset);
  }

  async addCaseWallEntry(caseId: string, request: import('./types').AddWallEntryRequest): Promise<import('./types').CaseWallEntry> {
    return this._cases.addCaseWallEntry(caseId, request);
  }

  async assignCase(caseId: string, assignedTo: string | null, assignedGroup?: string | null): Promise<import('./types').Case> {
    return this._cases.assignCase(caseId, assignedTo, assignedGroup);
  }

  async listCaseTags(caseId: string): Promise<import('./types').CaseTag[]> {
    return this._cases.listCaseTags(caseId);
  }

  async addCaseTag(caseId: string, tag: string): Promise<import('./types').CaseTagsResponse> {
    return this._cases.addCaseTag(caseId, tag);
  }

  async removeCaseTag(caseId: string, tag: string): Promise<import('./types').CaseTagsResponse> {
    return this._cases.removeCaseTag(caseId, tag);
  }

  async escalateCase(caseId: string, request: import('./types').EscalateCaseRequest): Promise<import('./types').Case> {
    return this._cases.escalateCase(caseId, request);
  }

  async changeCaseStatus(caseId: string, request: import('./types').ChangeCaseStatusRequest): Promise<import('./types').CaseStatusChangeResponse> {
    return this._cases.changeCaseStatus(caseId, request);
  }

  async createHandoff(caseId: string, request: import('./types').CreateHandoffRequest): Promise<import('./types').CaseHandoff> {
    return this._cases.createHandoff(caseId, request);
  }

  async acceptHandoff(caseId: string, handoffId: string): Promise<import('./types').CaseHandoff> {
    return this._cases.acceptHandoff(caseId, handoffId);
  }

  async bounceHandoff(caseId: string, handoffId: string, request: import('./types').BounceHandoffRequest): Promise<import('./types').CaseHandoff> {
    return this._cases.bounceHandoff(caseId, handoffId, request);
  }

  async cancelHandoff(caseId: string, handoffId: string): Promise<import('./types').CaseHandoff> {
    return this._cases.cancelHandoff(caseId, handoffId);
  }

  // NAN-420: collab-presence heartbeat for the case detail page
  async postCasePresenceHeartbeat(
    caseId: string,
  ): Promise<import('./types').PresenceHeartbeatResponse> {
    return this._cases.postCasePresenceHeartbeat(caseId);
  }

  // NAN-417: Incidents
  async createIncident(request: import('./types').CreateIncidentRequest): Promise<import('./types').Incident> {
    return this._incidents.createIncident(request);
  }

  async listIncidents(params?: { status?: string; limit?: number; offset?: number }): Promise<import('./types').IncidentListResponse> {
    return this._incidents.listIncidents(params);
  }

  async getIncident(id: string): Promise<import('./types').IncidentWithCases> {
    return this._incidents.getIncident(id);
  }

  async addCaseToIncident(incidentId: string, request: import('./types').AddCaseToIncidentRequest): Promise<void> {
    return this._incidents.addCaseToIncident(incidentId, request);
  }

  async removeCaseFromIncident(incidentId: string, caseId: string): Promise<void> {
    return this._incidents.removeCaseFromIncident(incidentId, caseId);
  }

  async bulkChangeCaseStatus(request: import('./types').BulkChangeCaseStatusRequest): Promise<import('./types').BulkChangeCaseStatusResponse> {
    return this._cases.bulkChangeCaseStatus(request);
  }

  // NAN-421: single-call bulk assign for the Cases list page.
  async bulkAssignCases(request: import('./types').BulkAssignRequest): Promise<import('./types').BulkAssignResponse> {
    return this._cases.bulkAssignCases(request);
  }

  async mergeCases(targetCaseId: string, sourceCaseIds: string[]): Promise<import('./types').MergeCasesResponse> {
    return this._cases.mergeCases(targetCaseId, sourceCaseIds);
  }

  async getRelatedCases(caseId: string): Promise<import('./types').RelatedCaseSummary[]> {
    return this._cases.getRelatedCases(caseId);
  }

  // NAN-431: manual relation linking — analyst escape hatch for auto-detector misses.
  async linkRelatedCase(
    caseId: string,
    target: { targetCaseId?: string; targetCaseNumber?: number },
    reason?: string,
  ): Promise<void> {
    return this._cases.linkRelatedCase(caseId, target, reason);
  }

  async unlinkRelatedCase(caseId: string, targetCaseId: string): Promise<void> {
    return this._cases.unlinkRelatedCase(caseId, targetCaseId);
  }

  // NAN-421: duplicate-candidate detector (row-level hint on Cases list).
  async getDuplicateCandidates(caseId: string): Promise<import('./types').DuplicateCandidate[]> {
    return this._cases.getDuplicateCandidates(caseId);
  }

  async shareCase(caseId: string, request: import('./types').ShareCaseRequest): Promise<import('./types').CaseShareResult> {
    return this._cases.shareCase(caseId, request);
  }

  async listGroupingRules(): Promise<import('./types').CaseGroupingRule[]> {
    return this._cases.listGroupingRules();
  }

  async createGroupingRule(request: import('./types').CreateGroupingRuleRequest): Promise<import('./types').CaseGroupingRule> {
    return this._cases.createGroupingRule(request);
  }

  async updateGroupingRule(id: string, request: import('./types').UpdateGroupingRuleRequest): Promise<import('./types').CaseGroupingRule> {
    return this._cases.updateGroupingRule(id, request);
  }

  async deleteGroupingRule(id: string): Promise<{ message: string }> {
    return this._cases.deleteGroupingRule(id);
  }

  async getCaseSettings(): Promise<import('./types').CaseSettings> {
    return this._cases.getCaseSettings();
  }

  async getCaseSlaSettings(): Promise<import('./types').SlaSettings> {
    return this._cases.getCaseSlaSettings();
  }

  async updateCaseSettings(request: import('./types').UpdateCaseSettingsRequest): Promise<import('./types').CaseSettings> {
    return this._cases.updateCaseSettings(request);
  }

  async getCaseShadowGauntlet(caseId: string): Promise<import('./types').ShadowGauntletReport> {
    return this._cases.getCaseShadowGauntlet(caseId);
  }

  async getShadowCalibration(
    params?: import('./types').ShadowCalibrationQuery,
  ): Promise<import('./types').ShadowCalibrationReport> {
    return this._cases.getShadowCalibration(params);
  }

  async submitCaseAiRuling(
    caseId: string,
    request: import('./types').RecordShadowAiRulingRequest,
  ): Promise<import('./types').RecordShadowAiRulingResponse> {
    return this._cases.submitCaseAiRuling(caseId, request);
  }

  async getCaseFusionTimeline(caseId: string): Promise<import('./types').CaseFusionTimelineResponse> {
    return this._cases.getCaseFusionTimeline(caseId);
  }

  // NAN-426 / NAN-427 — Queues + routing rules. Read methods (listQueues /
  // listMyQueues / getQueue / listQueueRoutingRules) are open to cases:view;
  // write methods (create/update/delete/preview) require settings:system.
  async listQueues(): Promise<import('./types').QueueWithMembership[]> {
    return this._queues.listQueues();
  }

  async listMyQueues(): Promise<import('./types').QueueWithMembership[]> {
    return this._queues.listMyQueues();
  }

  async getQueue(id: string): Promise<import('./types').QueueWithMembership> {
    return this._queues.getQueue(id);
  }

  async createQueue(input: import('./types').NewQueue): Promise<import('./types').Queue> {
    return this._queues.createQueue(input);
  }

  async updateQueue(id: string, input: import('./types').QueueUpdate): Promise<import('./types').Queue> {
    return this._queues.updateQueue(id, input);
  }

  async deleteQueue(id: string): Promise<void> {
    return this._queues.deleteQueue(id);
  }

  async listQueueRoutingRules(): Promise<import('./types').QueueRoutingRule[]> {
    return this._queues.listQueueRoutingRules();
  }

  async createQueueRoutingRule(
    input: import('./types').NewQueueRoutingRule,
  ): Promise<import('./types').QueueRoutingRule> {
    return this._queues.createQueueRoutingRule(input);
  }

  async updateQueueRoutingRule(
    id: string,
    input: import('./types').QueueRoutingRuleUpdate,
  ): Promise<import('./types').QueueRoutingRule> {
    return this._queues.updateQueueRoutingRule(id, input);
  }

  async deleteQueueRoutingRule(id: string): Promise<void> {
    return this._queues.deleteQueueRoutingRule(id);
  }

  async previewQueueRouting(
    input: import('./types').QueueRoutingPreviewRequest,
  ): Promise<import('./types').QueueRoutingPreviewResponse> {
    return this._queues.previewQueueRouting(input);
  }

  async getGroupMembers(groupId: string): Promise<import('./types').GroupMembersResponse> {
    return this._queues.getGroupMembers(groupId);
  }

  // Notebooks
  async listNotebooks(filter?: 'my' | 'shared' | 'all', status?: string): Promise<import('./types').NotebookSummary[]> {
    return this._notebooks.listNotebooks(filter, status);
  }

  async getNotebook(id: string): Promise<import('./types').NotebookResponse> {
    return this._notebooks.getNotebook(id);
  }

  async getActiveNotebook(): Promise<import('./types').NotebookWithOwner | null> {
    return this._notebooks.getActiveNotebook();
  }

  async createNotebook(request: import('./types').CreateNotebookRequest): Promise<import('./types').Notebook> {
    return this._notebooks.createNotebook(request);
  }

  async updateNotebook(id: string, request: import('./types').UpdateNotebookRequest): Promise<import('./types').Notebook> {
    return this._notebooks.updateNotebook(id, request);
  }

  async deleteNotebook(id: string): Promise<{ success: boolean }> {
    return this._notebooks.deleteNotebook(id);
  }

  async getNotebookEntries(notebookId: string, limit?: number, offset?: number): Promise<import('./types').NotebookEntryWithCreator[]> {
    return this._notebooks.getNotebookEntries(notebookId, limit, offset);
  }

  async addNotebookEntry(notebookId: string, request: import('./types').AddEntryRequest): Promise<import('./types').NotebookEntry> {
    return this._notebooks.addNotebookEntry(notebookId, request);
  }

  async deleteNotebookEntry(notebookId: string, entryId: string): Promise<{ success: boolean }> {
    return this._notebooks.deleteNotebookEntry(notebookId, entryId);
  }

  async getNotebookShares(notebookId: string): Promise<import('./types').NotebookShareWithNames[]> {
    return this._notebooks.getNotebookShares(notebookId);
  }

  async addNotebookShare(notebookId: string, request: import('./types').AddShareRequest): Promise<import('./types').NotebookShareWithNames> {
    return this._notebooks.addNotebookShare(notebookId, request);
  }

  async deleteNotebookShare(notebookId: string, shareId: string): Promise<{ success: boolean }> {
    return this._notebooks.deleteNotebookShare(notebookId, shareId);
  }

  async getCaseNotebook(caseId: string): Promise<import('./types').NotebookWithOwner | null> {
    return this._notebooks.getCaseNotebook(caseId);
  }

  async ensureCaseNotebook(caseId: string): Promise<import('./types').NotebookWithOwner> {
    return this._notebooks.ensureCaseNotebook(caseId);
  }

  async linkNotebookToCase(caseId: string, notebookId: string): Promise<import('./types').Notebook> {
    return this._notebooks.linkNotebookToCase(caseId, notebookId);
  }

  async unlinkNotebookFromCase(caseId: string): Promise<{ success: boolean }> {
    return this._notebooks.unlinkNotebookFromCase(caseId);
  }

  async getRelatedNotebooksForCase(caseId: string): Promise<import('./types').RelatedNotebook[]> {
    return this._notebooks.getRelatedNotebooksForCase(caseId);
  }

  async mergeNotebookIntoCase(caseId: string, sourceNotebookId: string): Promise<{ message: string; entries_merged: number }> {
    return this._notebooks.mergeNotebookIntoCase(caseId, sourceNotebookId);
  }

  async getNotebookReferences(notebookId: string): Promise<import('./types').NotebookReference[]> {
    return this._notebooks.getNotebookReferences(notebookId);
  }

  async addNotebookReference(notebookId: string, request: import('./types').AddReferenceRequest): Promise<import('./types').NotebookReference> {
    return this._notebooks.addNotebookReference(notebookId, request);
  }

  async deleteNotebookReference(notebookId: string, referenceId: string): Promise<{ success: boolean }> {
    return this._notebooks.deleteNotebookReference(notebookId, referenceId);
  }

  async findNotebooksByReference(referenceType: string, referenceId: string): Promise<import('./types').NotebookSummary[]> {
    return this._notebooks.findNotebooksByReference(referenceType, referenceId);
  }

  async summarizeNotebook(notebookId: string, entries: Array<{ entry_type: string; content: Record<string, unknown>; created_at: string }>): Promise<import('./types').MelodJobStartResponse> {
    return this._notebooks.summarizeNotebook(notebookId, entries);
  }

  async generateQuerySuggestions(request: import('./types').GenerateQuerySuggestionsRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._notebooks.generateQuerySuggestions(request);
  }

  async analyzeNoteForQueries(request: import('./types').AnalyzeNoteRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._notebooks.analyzeNoteForQueries(request);
  }

  async generateInvestigationTimeline(
    request: import('./types').GenerateInvestigationTimelineRequest
  ): Promise<import('./types').MelodJobStartResponse> {
    return this._notebooks.generateInvestigationTimeline(request);
  }

  // Notebook Tabs
  async listTabs(): Promise<import('./types').NotebookTabWithDetails[]> {
    return this._notebooks.listTabs();
  }

  async openTab(notebookId: string): Promise<import('./types').NotebookTab> {
    return this._notebooks.openTab(notebookId);
  }

  async closeTab(tabId: string): Promise<{ success: boolean }> {
    return this._notebooks.closeTab(tabId);
  }

  async updateTab(tabId: string, request: import('./types').UpdateTabRequest): Promise<import('./types').NotebookTab> {
    return this._notebooks.updateTab(tabId, request);
  }

  async reorderTabs(tabIds: string[]): Promise<{ success: boolean }> {
    return this._notebooks.reorderTabs(tabIds);
  }

  async setActiveTab(notebookId: string): Promise<import('./types').NotebookTab> {
    return this._notebooks.setActiveTab(notebookId);
  }

  // Notebook Merge & Link
  async mergeNotebooks(targetId: string, sourceIds: string[]): Promise<import('./types').MergeNotebooksResponse> {
    return this._notebooks.mergeNotebooks(targetId, sourceIds);
  }

  async unlinkFromCase(notebookId: string): Promise<import('./types').Notebook> {
    return this._notebooks.unlinkFromCase(notebookId);
  }

  async linkToCase(caseId: string, notebookId: string): Promise<import('./types').Notebook> {
    return this._notebooks.linkToCase(caseId, notebookId);
  }

  async notebookChat(notebookId: string, request: import('./types').NotebookChatRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._notebooks.notebookChat(notebookId, request);
  }

  notebookChatStream(notebookId: string, request: import('./types').NotebookChatRequest, callbacks: import('./types').NotebookChatStreamCallbacks): AbortController {
    return this._notebooks.notebookChatStream(notebookId, request, callbacks);
  }

  // Log Sources
  async listLogSources(): Promise<import('./types').LogSource[]> {
    return this._logSources.listLogSources();
  }

  async getLogSource(id: string): Promise<import('./types').LogSource> {
    return this._logSources.getLogSource(id);
  }

  async createLogSource(request: import('./types').NewLogSource): Promise<import('./types').LogSource> {
    return this._logSources.createLogSource(request);
  }

  async updateLogSource(id: string, request: import('./types').UpdateLogSource): Promise<import('./types').LogSource> {
    return this._logSources.updateLogSource(id, request);
  }

  async deleteLogSource(id: string): Promise<{ deleted: boolean }> {
    return this._logSources.deleteLogSource(id);
  }

  async bulkDeleteLogSources(ids: string[]): Promise<import('./log-sources').BulkDeleteLogSourcesResponse> {
    return this._logSources.bulkDeleteLogSources(ids);
  }

  async toggleLogSource(id: string, enabled: boolean): Promise<import('./types').LogSource> {
    return this._logSources.toggleLogSource(id, enabled);
  }

  async deployLogSource(id: string, options?: import('./log-sources').DeployCallOptions): Promise<import('./types').EnhancedDeploymentResponse> {
    return this._logSources.deployLogSource(id, options);
  }

  async undeployLogSource(id: string, options?: import('./log-sources').DeployCallOptions): Promise<import('./types').EnhancedDeploymentResponse> {
    return this._logSources.undeployLogSource(id, options);
  }

  /** NAN-5132: one log-source deploy job. */
  async getLogSourceDeployJob(id: string): Promise<import('./types').DeployJob> {
    return this._logSources.getDeployJob(id);
  }

  /** NAN-5132: recent deploy jobs for a log source. */
  async listLogSourceDeployJobs(id: string, limit?: number): Promise<import('./types').DeployJob[]> {
    return this._logSources.listLogSourceDeployJobs(id, limit);
  }

  async getDeliveryStatus(generation: number): Promise<import('./types').GenerationDeliveryStatus> {
    return this._logSources.getDeliveryStatus(generation);
  }

  async getLogSourceHealth(id: string): Promise<import('./types').LogSourceHealth> {
    return this._logSources.getLogSourceHealth(id);
  }

  async getIngestEndpoint(): Promise<import('./types').IngestEndpoint> {
    return this._logSources.getIngestEndpoint();
  }

  async getHealthSeries(hours?: number): Promise<import('./types').LogSourceHealthSeries[]> {
    return this._logSources.getHealthSeries(hours);
  }

  async getLogSourceHealthSeries(id: string, hours?: number): Promise<import('./types').LogSourceHealthSeries[]> {
    return this._logSources.getLogSourceHealthSeries(id, hours);
  }

  async getIngestionHistory(hours?: number): Promise<import('./types').IngestionHistoryPoint[]> {
    return this._logSources.getIngestionHistory(hours);
  }

  async validateLogSource(id: string): Promise<import('./types').LogSourceVrlValidationResult> {
    return this._logSources.validateLogSource(id);
  }

  async validateLogSourceVrl(vrlCode: string): Promise<import('./types').LogSourceVrlValidationResult> {
    return this._logSources.validateLogSourceVrl(vrlCode);
  }

  async testLogSourceVrl(
    vrlCode: string,
    sampleLog: string,
    extensionVrl?: string,
    logSourceId?: string,
    ocsfAutoNormalize?: boolean,
  ): Promise<import('./types').LogSourceTestResult> {
    return this._logSources.testLogSourceVrl(
      vrlCode,
      sampleLog,
      extensionVrl,
      logSourceId,
      ocsfAutoNormalize,
    );
  }

  async testLogSourceVrlBatch(
    vrlCode: string,
    samples: string[],
    extensionVrl?: string,
    ocsfAutoNormalize?: boolean,
  ): Promise<import('./log-sources').TestVrlBatchResponse> {
    return this._logSources.testLogSourceVrlBatch(
      vrlCode,
      samples,
      extensionVrl,
      ocsfAutoNormalize,
    );
  }

  async testLogSourceVrlLive(
    vrlCode: string,
    sourceType: string,
    currentVrl?: string,
    limit?: number,
    unmatchedOnly?: boolean,
  ): Promise<import('./types').LiveTestResult[]> {
    return this._logSources.testLogSourceVrlLive(vrlCode, sourceType, currentVrl, limit, unmatchedOnly);
  }

  async deployAllLogSources(options?: import('./log-sources').DeployCallOptions): Promise<{ deployed: boolean }> {
    return this._logSources.deployAllLogSources(options);
  }

  async getLogSourceDeployments(id: string): Promise<import('./types').LogSourceDeployment[]> {
    return this._logSources.getLogSourceDeployments(id);
  }

  async getLogSourceVersions(id: string): Promise<import('./types').LogSourceVersion[]> {
    return this._logSources.getLogSourceVersions(id);
  }

  async publishLogSource(id: string, expectedUpdatedAt?: string, options?: import('./log-sources').DeployCallOptions): Promise<import('./types').EnhancedDeploymentResponse> {
    return this._logSources.publishLogSource(id, expectedUpdatedAt, options);
  }

  async revertLogSourceVersion(id: string, versionId: number): Promise<import('./types').LogSourceVersion> {
    return this._logSources.revertLogSourceVersion(id, versionId);
  }

  async validateNamespace(namespace: string): Promise<import('./types').NamespaceValidationResult> {
    return this._logSources.validateNamespace(namespace);
  }

  async discardLogSourceDraft(id: string, expectedUpdatedAt?: string): Promise<import('./types').LogSource> {
    return this._logSources.discardLogSourceDraft(id, expectedUpdatedAt);
  }

  async getLogSourceDraftStatus(id: string): Promise<import('./types').LogSourceWithDraftStatus> {
    return this._logSources.getLogSourceDraftStatus(id);
  }

  async getLogSourceDependents(id: string): Promise<import('./log-sources').LogSourceDependentsResponse> {
    return this._logSources.getLogSourceDependents(id);
  }

  async previewLogSourceDependents(
    sourceTypes: string | string[],
  ): Promise<import('./log-sources').LogSourceDependentsResponse> {
    return this._logSources.previewLogSourceDependents(sourceTypes);
  }

  async getLogSourceHealthAlerts(id: string): Promise<import('./log-sources').LogSourceHealthAlertConfig> {
    return this._logSources.getLogSourceHealthAlerts(id);
  }

  async updateLogSourceHealthAlerts(
    id: string,
    payload: import('./log-sources').UpdateLogSourceHealthAlertRequest,
  ): Promise<import('./log-sources').LogSourceHealthAlertConfig> {
    return this._logSources.updateLogSourceHealthAlerts(id, payload);
  }

  // Source Configurations
  /**
   * NAN-649: per-driver source-config type metadata. Used by the routing-rule
   * UI to switch between push (HTTP/Vector) and pull (Pub/Sub/Kafka/S3/HEC)
   * shapes and to populate the `match_field` preset dropdown.
   */
  async listSourceConfigTypes(): Promise<import('./types').SourceConfigTypeInfo[]> {
    return this._sourceConfigs.listSourceConfigTypes();
  }

  async testPullSource(
    request: import('./types').TestPullSourceRequest,
  ): Promise<import('./types').TestPullSourceResponse> {
    return this._sourceConfigs.testPullSource(request);
  }

  async listSourceConfigs(params?: {
    config_type?: string;
    enabled?: boolean;
    deployed?: boolean;
    search?: string;
    limit?: number;
    offset?: number;
  }): Promise<import('./types').SourceConfiguration[]> {
    return this._sourceConfigs.listSourceConfigs(params);
  }

  async getSourceConfig(id: string): Promise<import('./types').SourceConfiguration> {
    return this._sourceConfigs.getSourceConfig(id);
  }

  async getSourceConfigWithRules(id: string): Promise<import('./types').SourceConfigurationWithRules> {
    return this._sourceConfigs.getSourceConfigWithRules(id);
  }

  async createSourceConfig(request: import('./types').NewSourceConfiguration): Promise<import('./types').SourceConfiguration> {
    return this._sourceConfigs.createSourceConfig(request);
  }

  async updateSourceConfig(id: string, request: import('./types').UpdateSourceConfiguration): Promise<import('./types').SourceConfiguration> {
    return this._sourceConfigs.updateSourceConfig(id, request);
  }

  async deleteSourceConfig(id: string): Promise<{ deleted: boolean }> {
    return this._sourceConfigs.deleteSourceConfig(id);
  }

  async toggleSourceConfig(id: string, enabled: boolean): Promise<import('./types').SourceConfiguration> {
    return this._sourceConfigs.toggleSourceConfig(id, enabled);
  }

  async deploySourceConfig(id: string): Promise<import('./types').SourceConfigDeploymentResult> {
    return this._sourceConfigs.deploySourceConfig(id);
  }

  async undeploySourceConfig(id: string): Promise<import('./types').SourceConfigDeploymentResult> {
    return this._sourceConfigs.undeploySourceConfig(id);
  }

  async deployAllSourceConfigs(): Promise<import('./types').SourceConfigDeploymentResult[]> {
    return this._sourceConfigs.deployAllSourceConfigs();
  }

  async getSourceConfigDeployments(id: string): Promise<import('./types').SourceConfigDeployment[]> {
    return this._sourceConfigs.getSourceConfigDeployments(id);
  }

  async listRoutingRules(sourceConfigId: string): Promise<import('./types').RoutingRule[]> {
    return this._sourceConfigs.listRoutingRules(sourceConfigId);
  }

  async createRoutingRule(sourceConfigId: string, request: import('./types').NewRoutingRule): Promise<import('./types').RoutingRule> {
    return this._sourceConfigs.createRoutingRule(sourceConfigId, request);
  }

  async updateRoutingRule(sourceConfigId: string, ruleId: string, request: import('./types').UpdateRoutingRule): Promise<import('./types').RoutingRule> {
    return this._sourceConfigs.updateRoutingRule(sourceConfigId, ruleId, request);
  }

  async deleteRoutingRule(sourceConfigId: string, ruleId: string): Promise<{ deleted: boolean }> {
    return this._sourceConfigs.deleteRoutingRule(sourceConfigId, ruleId);
  }

  async reorderRoutingRules(sourceConfigId: string, ruleOrder: string[]): Promise<import('./types').RoutingRule[]> {
    return this._sourceConfigs.reorderRoutingRules(sourceConfigId, ruleOrder);
  }

  async checkRoutingRuleReachability(
    sourceConfigId: string,
    request: import('./types').RoutingRuleReachabilityRequest,
  ): Promise<import('./types').RoutingRuleReachability> {
    return this._sourceConfigs.checkRoutingRuleReachability(sourceConfigId, request);
  }

  // Access Control - Users
  async listUsers(params?: { limit?: number; offset?: number }): Promise<import('./types').UserListResponse> {
    return this._accessControl.listUsers(params);
  }

  async getUser(id: string): Promise<import('./types').UserDetail> {
    return this._accessControl.getUser(id);
  }

  async createUser(request: import('./types').CreateUserRequest): Promise<import('./types').UserDetail> {
    return this._accessControl.createUser(request);
  }

  async inviteUser(request: import('./types').InviteUserRequest): Promise<import('./types').InviteUserResponse> {
    return this._accessControl.inviteUser(request);
  }

  async regenerateUserInvite(
    id: string,
    expiresInHours?: number,
  ): Promise<import('./types').InviteUserResponse> {
    return this._accessControl.regenerateUserInvite(id, expiresInHours);
  }

  async updateUser(id: string, request: import('./types').UpdateUserRequest): Promise<import('./types').UserDetail> {
    return this._accessControl.updateUser(id, request);
  }

  async deleteUser(id: string): Promise<void> {
    return this._accessControl.deleteUser(id);
  }

  async unlockUser(id: string): Promise<import('./types').UserDetail> {
    return this._accessControl.unlockUser(id);
  }

  async disableUser(id: string): Promise<import('./types').UserDetail> {
    return this._accessControl.disableUser(id);
  }

  async enableUser(id: string): Promise<import('./types').UserDetail> {
    return this._accessControl.enableUser(id);
  }

  // Access Control - Groups
  async listGroups(): Promise<import('./types').GroupListResponse> {
    return this._accessControl.listGroups();
  }

  async getGroup(id: string): Promise<import('./types').GroupDetail> {
    return this._accessControl.getGroup(id);
  }

  async createGroup(request: import('./types').CreateGroupRequest): Promise<import('./types').GroupDetail> {
    return this._accessControl.createGroup(request);
  }

  async updateGroup(id: string, request: import('./types').UpdateGroupRequest): Promise<import('./types').GroupDetail> {
    return this._accessControl.updateGroup(id, request);
  }

  async deleteGroup(id: string): Promise<void> {
    return this._accessControl.deleteGroup(id);
  }

  // Access Control - Roles
  async listRoles(): Promise<import('./types').RoleListResponse> {
    return this._accessControl.listRoles();
  }

  async getRole(id: string): Promise<import('./types').RoleDetail> {
    return this._accessControl.getRole(id);
  }

  async createRole(request: import('./types').CreateRoleRequest): Promise<import('./types').RoleDetail> {
    return this._accessControl.createRole(request);
  }

  async updateRole(id: string, request: import('./types').UpdateRoleRequest): Promise<import('./types').RoleDetail> {
    return this._accessControl.updateRole(id, request);
  }

  async deleteRole(id: string): Promise<void> {
    return this._accessControl.deleteRole(id);
  }

  async listPermissions(): Promise<import('./types').PermissionInfo[]> {
    return this._accessControl.listPermissions();
  }

  // Access Control - API Keys
  async listApiKeys(): Promise<import('./types').ApiKeyListResponse> {
    return this._accessControl.listApiKeys();
  }

  async createApiKey(request: import('./types').CreateApiKeyRequest): Promise<import('./types').ApiKeyCreatedResponse> {
    return this._accessControl.createApiKey(request);
  }

  async getApiKey(id: string): Promise<import('./types').ApiKeySummary> {
    return this._accessControl.getApiKey(id);
  }

  async getApiKeyUsage(id: string, days = 14): Promise<import('./types').ApiKeyUsageResponse> {
    return this._accessControl.getApiKeyUsage(id, days);
  }

  async updateApiKey(id: string, request: import('./types').UpdateApiKeyRequest): Promise<import('./types').ApiKeySummary> {
    return this._accessControl.updateApiKey(id, request);
  }

  async getApiKeyOwnerClamp(): Promise<import('./types').ApiKeyOwnerClampSettings> {
    return this._accessControl.getApiKeyOwnerClamp();
  }

  async setApiKeyOwnerClamp(mode: import('./types').ApiKeyOwnerClampMode): Promise<import('./types').ApiKeyOwnerClampSettings> {
    return this._accessControl.setApiKeyOwnerClamp(mode);
  }

  async resetApiKey(id: string): Promise<import('./types').ApiKeyCreatedResponse> {
    return this._accessControl.resetApiKey(id);
  }

  async deleteApiKey(id: string): Promise<void> {
    return this._accessControl.deleteApiKey(id);
  }

  async enableApiKey(id: string): Promise<import('./types').ApiKeySummary> {
    return this._accessControl.enableApiKey(id);
  }

  async disableApiKey(id: string): Promise<import('./types').ApiKeySummary> {
    return this._accessControl.disableApiKey(id);
  }

  // Access Control - Sessions
  async listAllSessions(params?: { limit?: number; offset?: number }): Promise<import('./types').SessionListResponse> {
    return this._accessControl.listAllSessions(params);
  }

  async listMySessions(): Promise<import('./types').SessionListResponse> {
    return this._accessControl.listMySessions();
  }

  async terminateSession(id: string): Promise<void> {
    return this._accessControl.terminateSession(id);
  }

  // Access Control - OIDC Providers
  async getAuthMethodsSettings(): Promise<import('./types').AuthMethodsSettings> {
    return this._accessControl.getAuthMethodsSettings();
  }

  async updateAuthMethodsSettings(
    localPasswordEnabled: boolean,
  ): Promise<import('./types').AuthMethodsSettings> {
    return this._accessControl.updateAuthMethodsSettings(localPasswordEnabled);
  }

  async listOidcProviders(): Promise<import('./types').OidcProviderListResponse> {
    return this._accessControl.listOidcProviders();
  }

  async getOidcProvider(id: string): Promise<import('./types').OidcProviderSummary> {
    return this._accessControl.getOidcProvider(id);
  }

  async createOidcProvider(request: import('./types').CreateOidcProviderRequest): Promise<import('./types').OidcProviderSummary> {
    return this._accessControl.createOidcProvider(request);
  }

  async updateOidcProvider(id: string, request: import('./types').UpdateOidcProviderRequest): Promise<import('./types').OidcProviderSummary> {
    return this._accessControl.updateOidcProvider(id, request);
  }

  async deleteOidcProvider(id: string): Promise<void> {
    return this._accessControl.deleteOidcProvider(id);
  }

  async enableOidcProvider(id: string): Promise<import('./types').OidcProviderSummary> {
    return this._accessControl.enableOidcProvider(id);
  }

  async disableOidcProvider(id: string): Promise<import('./types').OidcProviderSummary> {
    return this._accessControl.disableOidcProvider(id);
  }

  async getOidcGroupMappings(providerId: string): Promise<import('./types').OidcGroupMappingsResponse> {
    return this._accessControl.getOidcGroupMappings(providerId);
  }

  async updateOidcGroupMappings(providerId: string, request: import('./types').UpdateOidcGroupMappingsRequest): Promise<import('./types').OidcGroupMappingsResponse> {
    return this._accessControl.updateOidcGroupMappings(providerId, request);
  }

  async getOidcTokenGroups(providerId: string): Promise<import('./types').OidcTokenGroupsResponse> {
    return this._accessControl.getOidcTokenGroups(providerId);
  }

  // Dashboards
  async listDashboards(filter?: 'my' | 'all'): Promise<import('./types').DashboardSummary[]> {
    return this._dashboards.listDashboards(filter);
  }

  async getDashboard(id: string): Promise<import('./types').Dashboard> {
    return this._dashboards.getDashboard(id);
  }

  async createDashboard(request: import('./types').CreateDashboardRequest): Promise<import('./types').Dashboard> {
    return this._dashboards.createDashboard(request);
  }

  async updateDashboard(id: string, request: import('./types').UpdateDashboardRequest): Promise<import('./types').Dashboard> {
    return this._dashboards.updateDashboard(id, request);
  }

  async deleteDashboard(id: string): Promise<{ success: boolean }> {
    return this._dashboards.deleteDashboard(id);
  }

  async panelQuery(request: import('./types').PanelQueryRequest): Promise<import('./types').PanelQueryResponse> {
    return this._dashboards.panelQuery(request);
  }

  async batchPanelQuery(request: import('./types').BatchPanelQueryRequest): Promise<import('./types').BatchPanelQueryResponse> {
    return this._dashboards.batchPanelQuery(request);
  }

  async exportDashboard(id: string): Promise<import('./types').DashboardExport> {
    return this._dashboards.exportDashboard(id);
  }

  async importDashboard(request: import('./types').ImportDashboardRequest): Promise<import('./types').Dashboard> {
    return this._dashboards.importDashboard(request);
  }

  // Storage
  async getStorageOverview(): Promise<import('./types').StorageOverview> {
    return this._storage.getStorageOverview();
  }

  async updateClickHouseRetention(
    retentionDays: number,
  ): Promise<import('./types').UpdateClickHouseRetentionResponse> {
    return this._storage.updateClickHouseRetention(retentionDays);
  }

  async getTieringStatus(): Promise<import('./types').TieringConfig> {
    return this._storage.getTieringStatus();
  }

  async getTierStats(): Promise<import('./types').TierStats> {
    return this._storage.getTierStats();
  }

  async testColdTier(): Promise<import('./types').TieringConnectionTestResult> {
    return this._storage.testColdTier();
  }

  async pauseIngestion(reason?: string): Promise<import('./types').IngestionPauseStatus> {
    return this._storage.pauseIngestion(reason);
  }

  async resumeIngestion(): Promise<import('./types').IngestionPauseStatus> {
    return this._storage.resumeIngestion();
  }

  // Risk
  async getRiskConfig(): Promise<import('./types').RiskConfig> {
    return this._risk.getRiskConfig();
  }

  async updateRiskConfig(request: import('./types').UpdateRiskConfigRequest): Promise<import('./types').RiskConfig> {
    return this._risk.updateRiskConfig(request);
  }

  async getRiskDecayConfig(): Promise<import('./types').RiskDecayConfig> {
    return this._risk.getRiskDecayConfig();
  }

  async updateRiskDecayConfig(request: import('./types').UpdateRiskDecayConfigRequest): Promise<import('./types').RiskDecayConfig> {
    return this._risk.updateRiskDecayConfig(request);
  }

  async getRiskNotableConfig(): Promise<import('./types').RiskNotableConfig> {
    return this._risk.getRiskNotableConfig();
  }

  async updateRiskNotableConfig(request: import('./types').RiskNotableConfig): Promise<import('./types').RiskNotableConfig> {
    return this._risk.updateRiskNotableConfig(request);
  }

  async getRiskyEntities(params?: import('./types').RiskEntitiesQuery): Promise<import('./types').RiskEntitiesResponse> {
    return this._risk.getRiskyEntities(params);
  }

  async getRiskOverview(refresh = false): Promise<import('./types').RiskOverviewResponse> {
    return this._risk.getRiskOverview(refresh);
  }

  async getTimeWindowedRiskScores(params?: import('./types').TimeWindowedRiskQuery): Promise<import('./types').TimeWindowedRiskResponse> {
    return this._risk.getTimeWindowedRiskScores(params);
  }

  async clearEntityRisk(request: import('./types').ClearEntityRiskRequest): Promise<import('./types').ClearRiskResponse> {
    return this._risk.clearEntityRisk(request);
  }

  async clearAllRiskScores(): Promise<import('./types').ClearRiskResponse> {
    return this._risk.clearAllRiskScores();
  }

  async getEntityRiskActivity(entities: { entity: string; entity_type: string }[]): Promise<import('./types').EntityActivityResponse> {
    return this._risk.getEntityRiskActivity(entities);
  }

  async getEntityContext(entityType: string, entityValue: string, identities?: string[], signal?: AbortSignal): Promise<import('./types').EntityContextResponse> {
    return this._risk.getEntityContext(entityType, entityValue, identities, signal);
  }

  async getEntityRiskTimeline(entityType: string, entityValue: string, opts?: { identities?: string[]; at?: string }, signal?: AbortSignal): Promise<import('./types').EntityRiskTimelineResponse> {
    return this._risk.getEntityRiskTimeline(entityType, entityValue, opts, signal);
  }

  // Dashboard Generation (AI)
  async melodGenerateDashboard(request: import('./types').GenerateDashboardRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodGenerateDashboard(request);
  }

  // NAN-3205: pivt playbook drafting (async job → PlaybookDraft)
  async melodDraftPlaybook(request: import('./types').DraftPlaybookRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodDraftPlaybook(request);
  }

  /** @deprecated Use getMelodJobStatus instead */
  async melodGetDashboardJob(jobId: string): Promise<import('./types').MelodJobStatusResponse> {
    return this._melod.melodGetDashboardJob(jobId);
  }

  async melodEditTurn(request: import('./types').EditTurnRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodEditTurn(request);
  }

  async melodRefineDashboard(request: import('./types').RefineDashboardRequest): Promise<import('./types').MelodJobStartResponse> {
    return this._melod.melodRefineDashboard(request);
  }

  // Generic meloD job polling
  async getMelodJobStatus(jobId: string, signal?: AbortSignal): Promise<import('./types').MelodJobStatusResponse> {
    return this._melod.getMelodJobStatus(jobId, signal);
  }

  /** Cancel a running meloD job (NAN-4912 P3). */
  async cancelMelodJob(jobId: string): Promise<import('./types').MelodJobStatusResponse> {
    return this._melod.cancelMelodJob(jobId);
  }

  // Notifications
  async getNotifications(limit?: number, unreadOnly?: boolean): Promise<import('./types').NotificationListResponse> {
    return this._notifications.getNotifications(limit, unreadOnly);
  }

  async getUnreadNotificationCount(): Promise<import('./types').UnreadCountResponse> {
    return this._notifications.getUnreadNotificationCount();
  }

  async markNotificationRead(id: string): Promise<import('./types').Notification> {
    return this._notifications.markNotificationRead(id);
  }

  async markAllNotificationsRead(): Promise<import('./types').MarkAllReadResponse> {
    return this._notifications.markAllNotificationsRead();
  }

  // Feedback
  async createFeedback(request: import('./types').CreateFeedbackRequest): Promise<import('./types').Feedback> {
    return this._feedback.createFeedback(request);
  }

  async listFeedback(options?: { category?: string; status?: string; limit?: number; offset?: number }): Promise<import('./types').FeedbackListResponse> {
    return this._feedback.listFeedback(options);
  }

  async updateFeedback(id: string, request: import('./types').UpdateFeedbackRequest): Promise<import('./types').Feedback> {
    return this._feedback.updateFeedback(id, request);
  }

  async deleteFeedback(id: string): Promise<{ success: boolean }> {
    return this._feedback.deleteFeedback(id);
  }

  // Enrichment
  /** NAN-4948: signed platform feed bundle status / check now. */
  async getPlatformFeeds(): Promise<import('./enrichment').PlatformFeedsStatus> {
    return this._enrichment.getPlatformFeeds();
  }

  async checkPlatformFeeds(): Promise<{ accepted: boolean }> {
    return this._enrichment.checkPlatformFeeds();
  }

  async listEnrichmentSources(): Promise<import('./types').EnrichmentSource[]> {
    return this._enrichment.listEnrichmentSources();
  }

  async enableEnrichmentSource(sourceId: string): Promise<{ success: boolean; message: string }> {
    return this._enrichment.enableEnrichmentSource(sourceId);
  }

  async disableEnrichmentSource(sourceId: string): Promise<{ success: boolean; message: string }> {
    return this._enrichment.disableEnrichmentSource(sourceId);
  }

  async getEnrichmentStats(): Promise<Record<string, { total: number; last_updated?: string }>> {
    return this._enrichment.getEnrichmentStats();
  }

  async lookupIp(ip: string): Promise<import('./types').IpLookupResult> {
    return this._enrichment.lookupIp(ip);
  }

  async listAgentEnrichmentProviders(): Promise<import('./types').ListAgentEnrichmentProvidersResponse> {
    return this._enrichment.listAgentEnrichmentProviders();
  }

  async getAgentEnrichmentProvider(providerId: string): Promise<import('./types').AgentEnrichmentProvider> {
    return this._enrichment.getAgentEnrichmentProvider(providerId);
  }

  async createAgentEnrichmentProvider(request: import('./types').CreateAgentEnrichmentProviderRequest): Promise<import('./types').AgentEnrichmentProvider> {
    return this._enrichment.createAgentEnrichmentProvider(request);
  }

  async updateAgentEnrichmentProvider(providerId: string, request: import('./types').UpdateAgentEnrichmentProviderRequest): Promise<import('./types').AgentEnrichmentProvider> {
    return this._enrichment.updateAgentEnrichmentProvider(providerId, request);
  }

  async deleteAgentEnrichmentProvider(providerId: string): Promise<{ success: boolean; message: string; cache_entries_cleared: number }> {
    return this._enrichment.deleteAgentEnrichmentProvider(providerId);
  }

  async updateAgentEnrichmentCredentials(providerId: string, credentials: Record<string, string>): Promise<{ success: boolean; message: string }> {
    return this._enrichment.updateAgentEnrichmentCredentials(providerId, credentials);
  }

  async testAgentEnrichmentConnection(providerId: string): Promise<{ success: boolean; message: string; response_time_ms?: number; error?: string }> {
    return this._enrichment.testAgentEnrichmentConnection(providerId);
  }

  async getAgentEnrichmentUsage(): Promise<Record<string, { requests_today: number; requests_this_month: number }>> {
    return this._enrichment.getAgentEnrichmentUsage();
  }

  // Identity Providers
  async listIdentityProviders(): Promise<import('./types').ListIdentityProvidersResponse> {
    return this._identity.listProviders();
  }

  async getIdentityProvider(id: string): Promise<import('./types').IdentityProviderSummary> {
    return this._identity.getProvider(id);
  }

  async createIdentityProvider(request: import('./types').CreateIdentityProviderRequest): Promise<import('./types').IdentityProviderSummary> {
    return this._identity.createProvider(request);
  }

  async updateIdentityProvider(id: string, request: import('./types').UpdateIdentityProviderRequest): Promise<import('./types').IdentityProviderSummary> {
    return this._identity.updateProvider(id, request);
  }

  async deleteIdentityProvider(id: string): Promise<{ success: boolean; message: string }> {
    return this._identity.deleteProvider(id);
  }

  async updateIdentityCredentials(id: string, credentials: Record<string, unknown>): Promise<{ success: boolean; message: string }> {
    return this._identity.updateCredentials(id, credentials);
  }

  async testIdentityConnection(id: string): Promise<import('./types').IdentityConnectionTestResponse> {
    return this._identity.testConnection(id);
  }

  async triggerIdentitySync(id: string): Promise<import('./types').IdentitySyncTriggerResponse> {
    return this._identity.triggerSync(id);
  }

  async listIdentityUsers(params?: { provider_id?: string; search?: string; account_status?: string; page?: number; page_size?: number }): Promise<import('./types').IdentityUserListResponse> {
    return this._identity.listUsers(params);
  }

  async getIdentityUser(id: string): Promise<import('./types').IdentityUser> {
    return this._identity.getUser(id);
  }

  async getIdentityStats(): Promise<import('./types').IdentityStats> {
    return this._identity.getStats();
  }

  async lookupIdentityUser(identifier: string): Promise<import('./types').IdentityUser | null> {
    return this._identity.lookupUser(identifier);
  }

  async resolveIpIdentity(ip: string, timestamp?: string): Promise<import('./types').IdentityResolveResponse> {
    return this._identity.resolveIdentity(ip, timestamp);
  }

  // NAN-1111: ThreatFox + TOR Exit Nodes delegate methods and the shared
  // lookupIoc / getIocStats delegates were deleted alongside the legacy
  // backend routes. Both providers moved to the marketplace + sandboxed code
  // (nano-rs/nano-enrichments). IPinfo Lite comes from nano's signed
  // platform feed bundle (NAN-4959).

  // Custom Enrichments
  async listCustomEnrichments(enrichmentType?: 'data' | 'agent'): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentSummary[]> {
    return this._customEnrichment.list(enrichmentType);
  }

  async getCustomEnrichment(id: string): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentDetail> {
    return this._customEnrichment.get(id);
  }

  async createCustomEnrichment(request: import('@/enterprise/api/custom-enrichment').CreateCustomEnrichmentRequest): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentDetail> {
    return this._customEnrichment.create(request);
  }

  async updateCustomEnrichment(id: string, request: import('@/enterprise/api/custom-enrichment').UpdateCustomEnrichmentRequest): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentDetail> {
    return this._customEnrichment.update(id, request);
  }

  async deleteCustomEnrichment(id: string): Promise<{ deleted: boolean }> {
    return this._customEnrichment.delete(id);
  }

  async validateCustomEnrichment(id: string, testArtifact?: string, testArtifactType?: string): Promise<import('@/enterprise/api/custom-enrichment').ValidationResponse> {
    return this._customEnrichment.validate(id, testArtifact, testArtifactType);
  }

  async deployCustomEnrichment(id: string): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentDetail> {
    return this._customEnrichment.deploy(id);
  }

  async disableCustomEnrichment(id: string): Promise<import('@/enterprise/api/custom-enrichment').CustomEnrichmentDetail> {
    return this._customEnrichment.disable(id);
  }

  async getCustomEnrichmentVersions(id: string): Promise<import('@/enterprise/api/custom-enrichment').VersionInfo[]> {
    return this._customEnrichment.getVersions(id);
  }

  async getCustomEnrichmentVersionDiff(id: string, version: number): Promise<import('@/enterprise/api/custom-enrichment').VersionDiff> {
    return this._customEnrichment.getVersionDiff(id, version);
  }

  async triggerCustomEnrichmentRun(id: string): Promise<import('@/enterprise/api/custom-enrichment').RunInfo> {
    return this._customEnrichment.triggerRun(id);
  }

  async getCustomEnrichmentRuns(id: string, limit?: number): Promise<import('@/enterprise/api/custom-enrichment').RunInfo[]> {
    return this._customEnrichment.getRuns(id, limit);
  }

  async generateCustomEnrichmentCode(request: import('@/enterprise/api/custom-enrichment').GenerateCodeRequest, options?: { signal?: AbortSignal; onProgress?: (progress: import('./job-result').JobResultProgress) => void }): Promise<import('@/enterprise/api/custom-enrichment').GenerateCodeResponse> {
    return this._customEnrichment.generateCode(request, options);
  }

  async getCustomEnrichmentTemplates(): Promise<import('@/enterprise/api/custom-enrichment').CodeTemplates> {
    return this._customEnrichment.getTemplates();
  }

  // Prevalence
  async getHashPrevalence(hash: string): Promise<import('./types').PrevalenceResponse> {
    return this._prevalence.getHashPrevalence(hash);
  }

  async getDomainPrevalence(domain: string): Promise<import('./types').PrevalenceResponse> {
    return this._prevalence.getDomainPrevalence(domain);
  }

  async getBulkPrevalence(request: import('./types').BulkPrevalenceRequest): Promise<import('./types').BulkPrevalenceResponse> {
    return this._prevalence.getBulkPrevalence(request);
  }

  async getRareArtifacts(params?: import('./types').RareArtifactsQuery): Promise<import('./types').ArtifactListResponse> {
    return this._prevalence.getRareArtifacts(params);
  }

  async getNewArtifacts(params?: import('./types').NewArtifactsQuery): Promise<import('./types').ArtifactListResponse> {
    return this._prevalence.getNewArtifacts(params);
  }

  async getArtifactExplorer(params?: import('./types').ArtifactExplorerQuery): Promise<import('./types').ArtifactExplorerResponse> {
    return this._prevalence.getArtifactExplorer(params);
  }

  async getArtifactDetail(artifact: string, window?: string, artifactType?: string): Promise<import('./types').ArtifactDetailResponse> {
    return this._prevalence.getArtifactDetail(artifact, window, artifactType);
  }

  async getPrevalenceScatterData(request: import('./types').ScatterPlotRequest): Promise<import('./types').PrevalenceScatterDataResponse> {
    return this._prevalence.getPrevalenceScatterData(request);
  }

  async getPrevalenceSettings(): Promise<import('./types').PrevalenceSettingsResponse> {
    return this._prevalence.getPrevalenceSettings();
  }

  async updatePrevalenceSettings(request: import('./types').UpdatePrevalenceSettingsRequest): Promise<import('./types').PrevalenceSettingsResponse> {
    return this._prevalence.updatePrevalenceSettings(request);
  }

  async getSearchAdmissionConfig(): Promise<import('./types').SearchAdmissionConfig> {
    return this.request('/api/settings/search');
  }

  async updateSearchAdmissionConfig(config: import('./types').SearchAdmissionConfig): Promise<import('./types').SearchAdmissionConfig> {
    return this.request('/api/settings/search', {
      method: 'PUT',
      body: JSON.stringify(config),
    });
  }

  async getSearchQueryLimits(): Promise<import('./types').SearchQueryLimitsConfig> {
    return this.request('/api/settings/search/query-limits');
  }

  async updateSearchQueryLimits(config: import('./types').SearchQueryLimitsConfig): Promise<import('./types').SearchQueryLimitsConfig> {
    return this.request('/api/settings/search/query-limits', {
      method: 'PUT',
      body: JSON.stringify(config),
    });
  }

  async listSearchJobs(): Promise<import('./types').SearchJobSummary[]> {
    return this._search.listSearchJobs();
  }

  async listAdminSearchJobs(): Promise<import('./types').AdminSearchJobsResponse> {
    return this._search.listAdminSearchJobs();
  }

  async getAdminStats(): Promise<import('./types').AdmissionStats> {
    return this._search.getAdminStats();
  }

  async adminCancelSearchJob(jobId: string): Promise<{ cancelled: boolean }> {
    return this._search.adminCancelSearchJob(jobId);
  }

  async getPrevalenceArtifactsForQuery(request: { query: string; time_range: string | { start: string; end: string } }): Promise<import('./types').QueryArtifactsResponse> {
    return this._prevalence.getPrevalenceArtifactsForQuery(request);
  }

  // Upload
  async previewUpload(file: File, format?: import('./types').FileFormat, delimiter?: string, hasHeader?: boolean): Promise<import('./types').PreviewResult> {
    return this._upload.previewUpload(file, format, delimiter, hasHeader);
  }

  async getUploadHistory(filter?: import('./types').UploadHistoryFilter): Promise<import('./types').UploadRecord[]> {
    return this._upload.getUploadHistory(filter);
  }

  // Lookup Table Ingestion
  async getLookupIngestion(name: string): Promise<import('./types').ScheduledJob | null> {
    return this._lookupTables.getIngestion(name);
  }

  async upsertLookupIngestion(name: string, request: import('./types').UpsertLookupIngestionRequest): Promise<import('./types').ScheduledJob> {
    return this._lookupTables.upsertIngestion(name, request);
  }

  async deleteLookupIngestion(name: string): Promise<{ success: boolean }> {
    return this._lookupTables.deleteIngestion(name);
  }

  async triggerLookupIngestion(name: string): Promise<import('./types').JobExecution> {
    return this._lookupTables.triggerIngestion(name);
  }

  async enableLookupIngestion(name: string): Promise<import('./types').ScheduledJob> {
    return this._lookupTables.enableIngestion(name);
  }

  async disableLookupIngestion(name: string): Promise<import('./types').ScheduledJob> {
    return this._lookupTables.disableIngestion(name);
  }

  async validateCron(expression: string, previewCount?: number): Promise<import('./types').ValidateCronResponse> {
    return this._lookupTables.validateCron(expression, previewCount);
  }

  // Lookup Tables
  async listLookupTables(): Promise<import('./types').LookupTable[]> {
    return this._lookupTables.listLookupTables();
  }

  async getLookupTable(id: string): Promise<import('./types').LookupTable> {
    return this._lookupTables.getLookupTable(id);
  }

  async createLookupTable(config: import('./types').CreateLookupTableConfig, file: File): Promise<import('./types').CreateLookupTableResponse> {
    return this._lookupTables.createLookupTable(config, file);
  }

  async deleteLookupTable(id: string): Promise<{ success: boolean }> {
    return this._lookupTables.deleteLookupTable(id);
  }

  async lookupQuery(request: import('./types').LookupQueryRequest): Promise<import('./types').LookupResult | import('./types').BatchLookupResult> {
    return this._lookupTables.lookupQuery(request);
  }

  async sampleLookupRows(name: string, limit?: number): Promise<{ rows: Record<string, unknown>[] }> {
    return this._lookupTables.sampleRows(name, limit);
  }

  async getLookupUsage(name: string): Promise<import('./types').LookupUsage[]> {
    return this._lookupTables.usage(name);
  }

  async getLookupHistory(name: string, limit?: number): Promise<import('./types').LookupHistoryEntry[]> {
    return this._lookupTables.ingestionHistory(name, limit);
  }

  async createLookupTableFromSchema(req: import('./types').CreateLookupTableFromSchemaRequest): Promise<import('./types').LookupTable> {
    return this._lookupTables.createLookupTableFromSchema(req);
  }

  async listLookupRows(name: string, page?: number, pageSize?: number): Promise<import('./types').LookupRowsPage> {
    return this._lookupTables.listRows(name, page, pageSize);
  }

  async addLookupRows(name: string, rows: Record<string, unknown>[]): Promise<import('./types').AddRowsResponse> {
    return this._lookupTables.addRows(name, rows);
  }

  async updateLookupRow(name: string, rowId: import('./types').LookupRowId, fields: Record<string, unknown>): Promise<{ success: boolean }> {
    return this._lookupTables.updateRow(name, rowId, fields);
  }

  async deleteLookupRow(name: string, rowId: import('./types').LookupRowId): Promise<{ success: boolean }> {
    return this._lookupTables.deleteRow(name, rowId);
  }

  async deleteLookupRows(name: string, rowIds: import('./types').LookupRowId[]): Promise<{ deleted: number }> {
    return this._lookupTables.deleteRows(name, rowIds);
  }

  // Audit
  async queryAuditLogs(query: import('./types').AuditLogQuery): Promise<import('./types').AuditLogResponse> {
    return this._audit.queryAuditLogs(query);
  }

  async getAuditActions(): Promise<string[]> {
    return this._audit.getAuditActions();
  }

  async exportAuditLogs(query: import('./types').AuditExportQuery): Promise<{ blob: Blob; filename: string }> {
    return this._audit.exportAuditLogs(query);
  }

  // AI Debug
  async getAiFailures(request?: import('./types').GetAiFailuresRequest): Promise<import('./types').AiFailuresResponse> {
    const params = new URLSearchParams();
    if (request?.agent_type) params.set('agent_type', request.agent_type);
    if (request?.limit) params.set('limit', String(request.limit));
    if (request?.offset) params.set('offset', String(request.offset));
    const query = params.toString();
    return this.request(`/api/ai/failures${query ? `?${query}` : ''}`);
  }

  // Organizational Context
  async getOrganizationalContext(): Promise<import('./types').OrganizationalContext> {
    return this._context.getOrganizationalContext();
  }

  async updateOrganizationalContext(request: import('./types').UpdateOrganizationalContextRequest): Promise<import('./types').OrganizationalContext> {
    return this._context.updateOrganizationalContext(request);
  }

  // User Preferences
  async getUserPreferences(): Promise<import('./types').UserPreferences> {
    return this.request('/api/users/me/preferences');
  }

  async updateUserPreferences(request: import('./types').UpdateUserPreferencesRequest): Promise<import('./types').UserPreferences> {
    return this.request('/api/users/me/preferences', {
      method: 'PATCH',
      body: JSON.stringify(request),
    });
  }

  // Health Monitoring Settings
  async getHealthMonitoringSettings(): Promise<import('./types').HealthMonitoringSettings> {
    return this.request('/api/settings/health-monitoring');
  }

  async updateHealthMonitoringSettings(request: import('./types').UpdateHealthMonitoringSettingsRequest): Promise<import('./types').HealthMonitoringSettings> {
    return this.request('/api/settings/health-monitoring', {
      method: 'PUT',
      body: JSON.stringify(request),
    });
  }

  // Recent Activity (Continue Working)
  async getRecentActivity(params?: { limit?: number; item_type?: import('./types').RecentItemType }): Promise<import('./types').RecentActivityResponse> {
    const searchParams = new URLSearchParams();
    if (params?.limit) searchParams.set('limit', String(params.limit));
    if (params?.item_type) searchParams.set('item_type', params.item_type);
    const query = searchParams.toString();
    return this.request(`/api/me/recent${query ? `?${query}` : ''}`);
  }

  async recordActivity(request: import('./types').RecordActivityRequest): Promise<{ recorded: boolean }> {
    return this.request('/api/me/recent', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async clearRecentActivity(): Promise<{ cleared: number }> {
    return this.request('/api/me/recent', {
      method: 'DELETE',
    });
  }

  // License status
  async getLicenseStatus(): Promise<LicenseStatusResponse> {
    return this.request('/api/license');
  }

  // NAN-5170: what this deployment reported to nano + its local daily record
  async getLicenseUsage(): Promise<LicenseUsageResponse> {
    return this.request('/api/license/usage');
  }

  // NAN-5170: hashed daily usage record for an offline license renewal
  async exportLicenseUsage(): Promise<unknown> {
    return this.request('/api/license/usage/export');
  }

  async importOfflineLicense(file: File, renewal: boolean): Promise<LicenseStatusResponse> {
    return this.request(renewal ? '/api/license/renew' : '/api/license/import', {
      method: 'POST',
      body: await file.arrayBuffer(),
    });
  }

  async createClockRecoveryRequest(): Promise<ClockRecoveryRequest> {
    return this.request('/api/license/clock-recovery/request', { method: 'POST' });
  }

  async applyClockRecovery(file: File): Promise<LicenseStatusResponse> {
    return this.request('/api/license/clock-recovery', {
      method: 'POST',
      body: await file.arrayBuffer(),
    });
  }

  // GDPR Anonymization
  async submitGdprRequest(req: import('./types').GdprSubmitRequest): Promise<import('./types').GdprAnonymizationPreview> {
    return this._gdpr.submitRequest(req);
  }

  async listGdprRequests(params?: { limit?: number; offset?: number }): Promise<import('./types').GdprAnonymizationListResponse> {
    return this._gdpr.listRequests(params);
  }

  async getGdprRequest(id: string): Promise<import('./types').GdprAnonymizationRequest> {
    return this._gdpr.getRequest(id);
  }

  async executeGdprRequest(id: string): Promise<import('./types').GdprAnonymizationRequest> {
    return this._gdpr.executeRequest(id);
  }

  // SIEM Health Check
  async getSiemHealthReports(limit?: number, offset?: number): Promise<import('./siem-health').ListReportsResponse> {
    return this._siemHealth.listReports(limit, offset);
  }

  async getSiemHealthLatest(): Promise<import('./siem-health').SiemHealthReport | null> {
    return this._siemHealth.getLatest();
  }

  async getSiemHealthReport(id: string): Promise<import('./siem-health').SiemHealthReport> {
    return this._siemHealth.getReport(id);
  }

  async triggerSiemHealthCheck(): Promise<import('./siem-health').TriggerResponse> {
    return this._siemHealth.trigger();
  }
}

// Create and export a singleton instance
export const apiClient = new ApiClient();
// Export as 'api' for backwards compatibility with the old api.ts imports
export const api = apiClient;
export default apiClient;
