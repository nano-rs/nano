// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Continuous OCSF Baselines & Deviations API client (`nano/spool` only).
 *
 * All endpoints live under `/api/baselines/*` and are gated by
 * `capabilities.continuousBaselines` on the frontend so legacy ClickHouse
 * deployments never issue requests here.
 */

import type { DecisionAiProvenance } from '@/components/ui/decision-ai-badge';

export type BaselineCoverage = 'none' | 'thin' | 'warming' | 'established';
export type BaselineTriageStatus =
  | 'open'
  | 'triaging'
  | 'annotated'
  | 'escalated'
  | 'dismissed'
  | 'resolved';
export type BenignCheckOutcome = 'confirmed' | 'refuted' | 'not_checkable';
export type BenignCheckType =
  | 'prior_human_ruling'
  | 'tenured_peer_rollout'
  | 'idp_new_account'
  | 'analyst_window'
  | 'deploy_marker'
  | 'agent_suppression';

export interface FusedRuleSignal {
  ruleId: string;
  ruleName: string;
  severity: string;
  eventUid: string;
  sourceType?: string | null;
  matchedAt: string;
}

export interface ActiveVerificationStep {
  kind: string;
  status: string;
  rows?: number | null;
  rows_returned?: number | null;
  rowsReturned?: number | null;
  duration_ms?: number | null;
  durationMs?: number | null;
  summary?: string | null;
  [key: string]: unknown;
}

export type FrontDoorStatus =
  | 'attributed'
  | 'ambiguous'
  | 'no_causal_web_match'
  | 'non_web_origin';
export type FrontDoorTier =
  | 'exact_trace_or_lb'
  | 'timeseries_phase_lock_ip'
  | 'timeseries_phase_lock_route'
  | 'single_shot_causal'
  | 'none';

export interface ProcessChainStep {
  parent: string;
  process: string;
  user: string;
  eventTimeMs: number;
}

export interface FrontDoorCandidate {
  vhost: string;
  method: string;
  route: string;
  clientIp: string;
  lagMs: number;
  score: number;
}

export interface FrontDoorAttribution {
  status: FrontDoorStatus;
  tier: FrontDoorTier;
  confidence: number;
  vhost?: string | null;
  method?: string | null;
  route?: string | null;
  webWorker?: string | null;
  attackerIps: string[];
  triggerEventUids: string[];
  triggerSources: string[];
  processChain: ProcessChainStep[];
  scannersFiltered: number;
  candidateCount: number;
  ambiguousCandidates?: FrontDoorCandidate[];
  evidenceSummary: string;
}

export interface BaselineBenignCheck {
  checkType: BenignCheckType;
  outcome: BenignCheckOutcome;
  summary: string;
  checkedAt: string;
}

export interface BaselineMeasurementSummary {
  deviationUid: string;
  relation: string;
  family: string;
  subject: string;
  object: string;
  observed: number;
  expected: number;
  peerExpected: number;
  surpriseBits: number;
  activeDays: number;
  coverage: BaselineCoverage;
  baselineVersion: number;
  shadow: boolean;
  originSourceType: string;
  parserQuarantined: boolean;
  fastLaneEwma: number;
  lexicalPerplexityBits: number;
  privilegedBudget30d: number;
  eventTime: string;
  exemplarEventUids: string[];
}

export interface BaselineEpisodeSummary {
  id: string;
  fingerprint: string;
  title: string;
  primarySubject: string;
  primarySubjectKind: string;
  families: string[];
  relations: string[];
  deviationCount: number;
  maxSurpriseBits: number;
  priorityScore: number;
  coverage: BaselineCoverage;
  activeDays: number;
  shadow: boolean;
  privileged: boolean;
  status: BaselineTriageStatus;
  originSourceTypes: string[];
  firstSeen: string;
  lastSeen: string;
  triageSummary?: string | null;
  triageVerdict?: string | null;
  caseId?: string | null;
  suggestedRuleId?: string | null;
  benignChecks: BaselineBenignCheck[];
  frontDoorAttribution?: FrontDoorAttribution | null;
  entityTier?: string | null;
  entityCohort?: string | null;
  fusedSignalCount?: number | null;
  autoSuppressedByAi?: boolean | null;
  decisionAiProvenance?: DecisionAiProvenance | null;
}

export interface BaselineEpisodesListResponse {
  items: BaselineEpisodeSummary[];
  total: number;
  shadowCount: number;
  baselineVersion: number;
  supportsDeviations: boolean;
}

export interface BaselineEpisodesQuery {
  limit?: number;
  offset?: number;
  include_shadow?: boolean;
  status?: string;
  family?: string;
  subject?: string;
  subject_exact?: boolean;
  window_hours?: number;
}

export interface BaselineHydratedExemplar {
  eventUid: string;
  timestamp?: string | null;
  classUid?: number | null;
  sourceType?: string | null;
  summary?: string | null;
  fields?: Record<string, unknown>;
}

export interface BaselineProposedSuppression {
  noiseCategory?: string | null;
  reason?: string | null;
  ttlDays?: number | null;
  entityValue?: string | null;
}

export interface BaselineEpisodeDetailResponse {
  episode: BaselineEpisodeSummary;
  measurements: BaselineMeasurementSummary[];
  hydratedExemplars: BaselineHydratedExemplar[];
  recommendedRuleQuery: string;
  recommendedRuleDataset: 'deviations';
  baselineVersion: number;
  suggestedMitreTechniques?: string[];
  proposedSuppression?: BaselineProposedSuppression | null;
  entityTier?: string | null;
  entityCohort?: string | null;
  fusedSignals?: FusedRuleSignal[] | null;
  activeVerificationSteps?: ActiveVerificationStep[] | null;
  calibrationRulingsUsed?: number | null;
  agentSuppressionId?: string | null;
}

export interface PromoteBaselineEpisodeRequest {
  title?: string;
  severity?: 'low' | 'medium' | 'high' | 'critical';
  note?: string;
}

export interface PromoteBaselineEpisodeResponse {
  caseId: string;
  episodeId: string;
  status: BaselineTriageStatus;
}

export interface DraftBaselineRuleRequest {
  name?: string;
  mode?: 'staging' | 'live';
  preferLogsDataset?: boolean;
}

export interface DraftBaselineRuleResponse {
  ruleId: string;
  name: string;
  dataset: 'deviations' | 'logs';
  baselineVersion: number;
  mode: 'staging' | 'live';
  query: string;
  mitreTechniques?: string[];
  mitreTactics?: string[];
}

export interface RecordBaselineRulingRequest {
  verdict: 'true_positive' | 'benign' | 'needs_review';
  reason?: string;
  createSuppression?: boolean;
  suppressionTtlDays?: number;
  suppressionReason?: string;
  noiseCategory?: string;
}

export interface RecordBaselineRulingResponse {
  episodeId: string;
  status: BaselineTriageStatus;
  verdict: string;
  suppressionId?: string | null;
}

export interface MergedBehaviorEdge {
  relation: string;
  subject: string;
  object: string;
  first_seen_day: number;
  last_seen_day: number;
  day_bitmap: number;
  block_bitmap: number;
  active_days: number;
  active_blocks: number;
  count: number;
  unreviewed_days: number;
  flags: number;
  contributing_sources: string[];
}

export interface EntityBaselineSummary {
  tenant: string;
  subject: string;
  coverage: BaselineCoverage | string;
  active_days: number;
  total_events: number;
  first_seen_day?: number | null;
  last_seen_day?: number | null;
  baseline_version: number;
  erasure_generation: number;
  privileged_budget_30d: number;
  privileged_budget_saturated: boolean;
  volume_median_log_q: number;
  volume_mad_log_q: number;
  novelty_rate_28d: number;
  contributing_sources: string[];
  normal_behaviors: MergedBehaviorEdge[];
}

export interface SpaCatchAllView {
  size_log_bucket: number;
  content_type: string;
}

export interface RouteBaselineView {
  route_template: string;
  admitted: boolean;
  request_count: number;
  distinct_clients_est: number;
  discarded_id_cardinality_est: number;
  status_2xx: number;
  status_3xx: number;
  status_4xx: number;
  status_5xx: number;
  catch_all_404s: number;
  waf_blocked: number;
  waf_blocked_ratio: number;
  low_bot_score: number;
  bot_score_observed: number;
  low_bot_score_ratio: number;
  method_mask: number;
  query_param_names: string[];
  fast_lane_ewma_peak: number;
}

export interface HostRoutesBaselineSummary {
  tenant: string;
  host: string;
  route_cap: number;
  overflow_active: boolean;
  erasure_generation: number;
  baseline_version: number;
  spa_catch_all_fingerprint?: SpaCatchAllView | null;
  routes: RouteBaselineView[];
}

export type BaselineDefinitionOrigin = 'builtin' | 'channel' | 'custom';
export type BaselineDefinitionMode = 'categorical' | 'rate_burst' | 'volume' | 'cardinality';
export type BaselineWhereOp =
  | 'eq'
  | 'neq'
  | 'in'
  | 'not_in'
  | 'prefix'
  | 'contains'
  | 'exists'
  | 'not_exists';
export type BaselineNormalizer =
  | 'lower'
  | 'trim'
  | 'basename'
  | 'registered_domain'
  | 'cmdline_skeleton'
  | 'route_template'
  | 'public_ip'
  | 'none';

export interface BaselineWhereClause {
  field: string;
  op: BaselineWhereOp;
  value?: string | null;
  values?: string[];
  case_sensitive?: boolean;
}

export interface BaselineMatchSpec {
  class_uids: number[];
  source_types?: string[];
  where?: BaselineWhereClause[];
}

export interface BaselineSubjectSpec {
  fields: string[];
  kind?: string;
  normalizer?: BaselineNormalizer;
}

export interface BaselineObjectSpec {
  fields: string[];
  join?: string | null;
  normalizer?: BaselineNormalizer;
}

export interface BaselineMetricSpec {
  field: string;
}

export interface BaselineThresholdsSpec {
  min_active_days?: number;
  surprise_floor_bits?: number;
  fanout_threshold?: number;
  burst_multiplier?: number;
  burst_floor?: number;
  fleet_common_damping?: boolean;
}

export interface BaselineLimitsSpec {
  max_edges_per_tenant?: number;
}

export interface BaselineDefinitionSpec {
  match: BaselineMatchSpec;
  subject: BaselineSubjectSpec;
  object?: BaselineObjectSpec | null;
  metric?: BaselineMetricSpec | null;
  thresholds?: BaselineThresholdsSpec;
  limits?: BaselineLimitsSpec;
}

export interface BaselineDefinitionItem {
  slug: string;
  version: number;
  origin: BaselineDefinitionOrigin;
  channelId?: string | null;
  name: string;
  description: string;
  family: string;
  mode: BaselineDefinitionMode;
  privileged: boolean;
  enabled: boolean;
  shadow: boolean;
  defaultEnabled: boolean;
  defaultShadow: boolean;
  spec?: BaselineDefinitionSpec | null;
  updatedBy?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BaselineChannelSyncStatus {
  channelId: string;
  installedSequence?: number | null;
  installedCommit?: string | null;
  lastCheckedAt?: string | null;
  lastAppliedAt?: string | null;
  lastError?: string | null;
}

export interface BaselineDefinitionsListResponse {
  items: BaselineDefinitionItem[];
  total: number;
  enabledCount: number;
  shadowCount: number;
  builtinCount: number;
  channelCount: number;
  customCount: number;
  channelStatus?: BaselineChannelSyncStatus | null;
}

export interface BaselineDefinitionsQuery {
  origin?: BaselineDefinitionOrigin;
  family?: string;
  enabled?: boolean;
  search?: string;
}

export interface CreateBaselineDefinitionRequest {
  slug: string;
  name: string;
  description?: string;
  family: string;
  mode: BaselineDefinitionMode;
  privileged?: boolean;
  enabled?: boolean;
  shadow?: boolean;
  spec: BaselineDefinitionSpec;
}

export interface UpdateBaselineDefinitionRequest {
  enabled?: boolean;
  shadow?: boolean;
  name?: string;
  description?: string;
  family?: string;
  mode?: BaselineDefinitionMode;
  privileged?: boolean;
  spec?: BaselineDefinitionSpec;
}

export interface SyncBaselineDefinitionsResponse {
  channelId: string;
  outcome: string;
  added: number;
  updated: number;
  unchanged: number;
  pushedEndpoints: number;
  pushErrors: string[];
}

export interface BaselineHealthOverall {
  confirmed: number;
  benignFp: number;
  precisionAtEscalation?: number | null;
  wilsonLowerBound?: number | null;
  totalEscalated: number;
  totalTriaged: number;
  totalAutoSuppressed: number;
  escalationRate?: number | null;
  abstainRate?: number | null;
}

export interface RelationPrecisionHealth {
  relation: string;
  definitionName: string;
  origin: string;
  channelId?: string | null;
  family: string;
  shadow: boolean;
  enabled: boolean;
  confirmed: number;
  benignFp: number;
  ruledTotal: number;
  autoSuppressedCount: number;
  precision?: number | null;
  wilsonLowerBound?: number | null;
  wilsonUpperBound?: number | null;
  singleRelationRulings?: number;
  noisy: boolean;
  recommendedShadowDemotion?: boolean;
  recommendedAction: 'move_to_shadow' | 'tune' | 'healthy' | string;
}

export interface PackPrecisionHealth {
  pack: string;
  definitionCount: number;
  noisyCount: number;
  confirmed: number;
  benignFp: number;
  ruledTotal: number;
  autoSuppressedCount: number;
  precision?: number | null;
  wilsonLowerBound?: number | null;
}

export interface NoisyEntityHealth {
  primarySubject: string;
  primarySubjectKind: string;
  tier?: string | null;
  cohort?: string | null;
  confirmed: number;
  benignFp: number;
  autoSuppressedCount: number;
  precision?: number | null;
}

export interface BaselineHealthResponse {
  windowDays: number;
  overall: BaselineHealthOverall;
  byRelation: RelationPrecisionHealth[];
  byPack: PackPrecisionHealth[];
  noisyEntities: NoisyEntityHealth[];
  activeChangeWindowsCount: number;
  activeAgentSuppressionsCount: number;
}

export type BaselineEntityKind =
  | 'host'
  | 'user'
  | 'ip'
  | 'service'
  | 'principal'
  | 'domain'
  | 'app';
export type BaselineEntityTier = 'tier0' | 'tier1' | 'standard';

export interface BaselineEntityTag {
  id: string;
  entityKind: BaselineEntityKind | string;
  entityValue: string;
  tier: BaselineEntityTier | string;
  cohort?: string | null;
  notes?: string | null;
  createdBy?: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface BaselineEntityTagsListResponse {
  items: BaselineEntityTag[];
  total: number;
}

export interface BaselineEntityTagsQuery {
  entity_kind?: BaselineEntityKind | string;
  tier?: BaselineEntityTier | string;
  cohort?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface UpsertBaselineEntityTagRequest {
  entityKind: BaselineEntityKind | string;
  entityValue: string;
  tier?: BaselineEntityTier | string;
  cohort?: string | null;
  clearCohort?: boolean;
  notes?: string | null;
}

export type BaselineChangeWindowKind = 'change' | 'deploy';
export type BaselineChangeWindowScopeKind = 'tenant' | 'cohort' | 'entity' | 'relation';

export interface BaselineChangeWindow {
  id: string;
  title: string;
  windowKind: BaselineChangeWindowKind | string;
  scopeKind: BaselineChangeWindowScopeKind | string;
  scopeValue: string;
  startsAt: string;
  endsAt: string;
  reason?: string | null;
  createdBy: string;
  cancelledAt?: string | null;
  createdAt: string;
  active: boolean;
}

export interface BaselineChangeWindowsListResponse {
  items: BaselineChangeWindow[];
  total: number;
  activeCount: number;
}

export interface BaselineChangeWindowsQuery {
  include_expired?: boolean;
  include_cancelled?: boolean;
}

export interface CreateBaselineChangeWindowRequest {
  title: string;
  windowKind?: BaselineChangeWindowKind | string;
  scopeKind: BaselineChangeWindowScopeKind | string;
  scopeValue?: string;
  startsAt: string;
  endsAt: string;
  reason?: string | null;
}

export class BaselinesApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
  ) {}

  async listEpisodes(
    params?: BaselineEpisodesQuery,
    signal?: AbortSignal,
  ): Promise<BaselineEpisodesListResponse> {
    const searchParams = new URLSearchParams();
    if (params?.limit != null) searchParams.set('limit', String(params.limit));
    if (params?.offset != null) searchParams.set('offset', String(params.offset));
    if (params?.include_shadow !== undefined) {
      searchParams.set('include_shadow', params.include_shadow ? 'true' : 'false');
    }
    if (params?.status) searchParams.set('status', params.status);
    if (params?.family) searchParams.set('family', params.family);
    if (params?.subject) searchParams.set('subject', params.subject);
    if (params?.subject_exact !== undefined) {
      searchParams.set('subject_exact', params.subject_exact ? 'true' : 'false');
    }
    if (params?.window_hours != null) searchParams.set('window_hours', String(params.window_hours));
    const query = searchParams.toString();
    return this.request(`/api/baselines/episodes${query ? `?${query}` : ''}`, { signal });
  }

  async getEpisode(
    id: string,
    signal?: AbortSignal,
  ): Promise<BaselineEpisodeDetailResponse> {
    return this.request(`/api/baselines/episodes/${encodeURIComponent(id)}`, { signal });
  }

  async promoteCase(
    id: string,
    body: PromoteBaselineEpisodeRequest = {},
  ): Promise<PromoteBaselineEpisodeResponse> {
    return this.request(`/api/baselines/episodes/${encodeURIComponent(id)}/promote-case`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async draftRule(
    id: string,
    body: DraftBaselineRuleRequest = {},
  ): Promise<DraftBaselineRuleResponse> {
    return this.request(`/api/baselines/episodes/${encodeURIComponent(id)}/draft-rule`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async recordRuling(
    id: string,
    body: RecordBaselineRulingRequest,
  ): Promise<RecordBaselineRulingResponse> {
    return this.request(`/api/baselines/episodes/${encodeURIComponent(id)}/ruling`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async getEntityBaseline(
    subject: string,
    limit?: number,
    signal?: AbortSignal,
  ): Promise<EntityBaselineSummary> {
    const searchParams = new URLSearchParams();
    searchParams.set('subject', subject);
    if (limit != null) searchParams.set('limit', String(limit));
    return this.request(`/api/baselines/entity?${searchParams.toString()}`, { signal });
  }

  async getHostRoutesBaseline(
    host: string,
    signal?: AbortSignal,
  ): Promise<HostRoutesBaselineSummary> {
    const searchParams = new URLSearchParams();
    searchParams.set('host', host);
    return this.request(`/api/baselines/routes?${searchParams.toString()}`, { signal });
  }

  async listDefinitions(
    params?: BaselineDefinitionsQuery,
    signal?: AbortSignal,
  ): Promise<BaselineDefinitionsListResponse> {
    const searchParams = new URLSearchParams();
    if (params?.origin) searchParams.set('origin', params.origin);
    if (params?.family) searchParams.set('family', params.family);
    if (params?.enabled !== undefined) {
      searchParams.set('enabled', params.enabled ? 'true' : 'false');
    }
    if (params?.search) searchParams.set('search', params.search);
    const query = searchParams.toString();
    return this.request(`/api/baselines/definitions${query ? `?${query}` : ''}`, { signal });
  }

  async createDefinition(
    body: CreateBaselineDefinitionRequest,
  ): Promise<BaselineDefinitionItem> {
    return this.request('/api/baselines/definitions', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async updateDefinition(
    slug: string,
    body: UpdateBaselineDefinitionRequest,
  ): Promise<BaselineDefinitionItem> {
    return this.request(`/api/baselines/definitions/${encodeURIComponent(slug)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    });
  }

  async deleteDefinition(slug: string): Promise<void> {
    await this.request<void>(`/api/baselines/definitions/${encodeURIComponent(slug)}`, {
      method: 'DELETE',
    });
  }

  async syncDefinitions(): Promise<SyncBaselineDefinitionsResponse> {
    return this.request('/api/baselines/definitions/sync', {
      method: 'POST',
    });
  }

  async getHealth(
    windowDays = 30,
    signal?: AbortSignal,
  ): Promise<BaselineHealthResponse> {
    const searchParams = new URLSearchParams();
    if (windowDays != null) searchParams.set('window_days', String(windowDays));
    const query = searchParams.toString();
    return this.request(`/api/baselines/health${query ? `?${query}` : ''}`, { signal });
  }

  async listEntityTags(
    params?: BaselineEntityTagsQuery,
    signal?: AbortSignal,
  ): Promise<BaselineEntityTagsListResponse> {
    const searchParams = new URLSearchParams();
    if (params?.entity_kind) searchParams.set('entity_kind', params.entity_kind);
    if (params?.tier) searchParams.set('tier', params.tier);
    if (params?.cohort) searchParams.set('cohort', params.cohort);
    if (params?.search) searchParams.set('search', params.search);
    if (params?.limit != null) searchParams.set('limit', String(params.limit));
    if (params?.offset != null) searchParams.set('offset', String(params.offset));
    const query = searchParams.toString();
    return this.request(`/api/baselines/entity-tags${query ? `?${query}` : ''}`, { signal });
  }

  async upsertEntityTag(
    body: UpsertBaselineEntityTagRequest,
  ): Promise<BaselineEntityTag> {
    return this.request('/api/baselines/entity-tags', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async deleteEntityTag(id: string): Promise<void> {
    await this.request<void>(`/api/baselines/entity-tags/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }

  async listChangeWindows(
    params?: BaselineChangeWindowsQuery,
    signal?: AbortSignal,
  ): Promise<BaselineChangeWindowsListResponse> {
    const searchParams = new URLSearchParams();
    if (params?.include_expired !== undefined) {
      searchParams.set('include_expired', params.include_expired ? 'true' : 'false');
    }
    if (params?.include_cancelled !== undefined) {
      searchParams.set('include_cancelled', params.include_cancelled ? 'true' : 'false');
    }
    const query = searchParams.toString();
    return this.request(`/api/baselines/change-windows${query ? `?${query}` : ''}`, { signal });
  }

  async createChangeWindow(
    body: CreateBaselineChangeWindowRequest,
  ): Promise<BaselineChangeWindow> {
    return this.request('/api/baselines/change-windows', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async cancelChangeWindow(id: string): Promise<void> {
    await this.request<void>(`/api/baselines/change-windows/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
  }
}
