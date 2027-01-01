// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Detection and Alert API routes
 * Handles detection rules, alerts, and related operations
 */

import { pathSegment } from './path-segment';
import type {
  DetectionRule,
  CreateDetectionRequest,
  UpdateDetectionRequest,
  DetectionResponse,
  TestDetectionResult,
  CanaryEventFixture,
  CanaryReplaySummary,
  ValidateDetectionResult,
  TimeRange,
  DailyStat,
  DetectionMatchesResponse,
  MatchReviewResponse,
  DispositionStatsResponse,
  MatchDisposition,
  MatchDispositionResponse,
  RulePredicatesResponse,
  Alert,
  AlertCounts,
  AlertVelocityBucket,
  CloseAlertRequest,
  BulkAlertRequest,
  BulkAlertResponse,
  AlertAssignee,
  ListAlertsParams,
  BulkUpdateRulesRequest,
  BulkUpdateRulesResponse,
  DetectionHealthSummary,
  FleetHealthSummary,
  ScheduleLagSummary,
  NoisyRulesResponse,
  RuleVersionResponse,
  CreateRetroHuntRequest,
  UpdateRetroHuntConfigRequest,
  RetroHuntConfig,
  RetroHuntRuleView,
  RetroHuntRun,
} from './types';

export interface AlertListPage {
  alerts: Alert[];
  /** True when the server capped the response at its JSON byte budget (`X-Nano-Truncated: true`). */
  truncated: boolean;
}

export class DetectionsApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
    private requestRaw?: (endpoint: string, options?: RequestInit) => Promise<Response>,
  ) {}

  // Detection rules
  async listDetections(params?: {
    severity?: string;
    mode?: string;
    search?: string;
    /** Include archived (deleted) rules, which the API hides by default. */
    includeArchived?: boolean;
  }): Promise<DetectionRule[]> {
    const searchParams = new URLSearchParams();
    if (params?.severity) searchParams.set('severity', params.severity);
    if (params?.mode) searchParams.set('mode', params.mode);
    if (params?.search) searchParams.set('search', params.search);
    if (params?.includeArchived) searchParams.set('include_archived', 'true');

    const query = searchParams.toString();
    return this.request(`/api/rules${query ? `?${query}` : ''}`);
  }

  /**
   * The API 404s a deleted (archived) rule by default (NAN-5672). The console
   * opts in: the editor's Archived tab opens deleted rules to view or
   * unarchive them, and alert/signal links still resolve to their rule.
   */
  async getDetection(id: string): Promise<DetectionRule> {
    return this.request(`/api/rules/${pathSegment(id)}?include_archived=true`);
  }

  async createDetection(request: CreateDetectionRequest): Promise<DetectionResponse> {
    return this.request('/api/rules', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async updateDetection(id: string, request: UpdateDetectionRequest): Promise<DetectionResponse> {
    return this.request(`/api/rules/${pathSegment(id)}`, {
      method: 'PUT',
      body: JSON.stringify(request),
    });
  }

  async deleteDetection(id: string): Promise<void> {
    return this.request(`/api/rules/${pathSegment(id)}`, {
      method: 'DELETE',
    });
  }

  // --- Auto retro-hunt rules (NAN-1791) ---

  /** IOC feed names available to a retro-hunt rule's feed picker. */
  async listRetroHuntFeeds(): Promise<string[]> {
    return this.request('/api/rules/retro-hunt/feeds');
  }

  /** Create an auto retro-hunt rule. */
  async createRetroHunt(request: CreateRetroHuntRequest): Promise<DetectionResponse> {
    return this.request('/api/rules/retro-hunt', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  /** Get a rule's retro-hunt config + current delta state. */
  async getRetroHunt(id: string): Promise<RetroHuntRuleView> {
    return this.request(`/api/rules/${pathSegment(id)}/retro-hunt`);
  }

  /** Update a rule's retro-hunt config. */
  async updateRetroHunt(
    id: string,
    request: UpdateRetroHuntConfigRequest,
  ): Promise<RetroHuntConfig> {
    return this.request(`/api/rules/${pathSegment(id)}/retro-hunt`, {
      method: 'PUT',
      body: JSON.stringify(request),
    });
  }

  /** List a retro-hunt rule's recent run history. */
  async listRetroHuntRuns(id: string): Promise<RetroHuntRun[]> {
    return this.request(`/api/rules/${pathSegment(id)}/retro-hunt/runs`);
  }

  async pauseDetection(id: string, expectedMode: DetectionRule['mode']): Promise<DetectionRule> {
    return this.request(`/api/rules/${pathSegment(id)}/pause`, {
      method: 'POST',
      body: JSON.stringify({ expected_mode: expectedMode }),
    });
  }

  async resumeDetection(id: string, expectedMode: DetectionRule['mode']): Promise<DetectionRule> {
    return this.request(`/api/rules/${pathSegment(id)}/resume`, {
      method: 'POST',
      body: JSON.stringify({ expected_mode: expectedMode }),
    });
  }

  async testDetection(
    id: string,
    options?: {
      days?: number;
      timeRange?: TimeRange;
      canaryEvents?: CanaryEventFixture[];
    },
  ): Promise<TestDetectionResult> {
    const body: Record<string, unknown> = {};
    if (options?.timeRange) {
      // NAN-741: backend now steps the saved rule's schedule + lookback across
      // this window. `days` is left out so the backend uses `time_range` only.
      body.time_range = options.timeRange;
    } else {
      body.days = options?.days ?? 7;
    }
    if (options?.canaryEvents !== undefined) {
      body.canary_events = options.canaryEvents;
    }
    return this.request(`/api/rules/${pathSegment(id)}/test`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** Replay a rule's canary attack fixtures deterministically in memory (NAN-6444). */
  async testRuleCanaries(
    id: string,
    options?: {
      query?: string;
      canaryEvents?: CanaryEventFixture[];
    },
  ): Promise<CanaryReplaySummary> {
    const body: Record<string, unknown> = {};
    if (options?.query !== undefined) {
      body.query = options.query;
    }
    if (options?.canaryEvents !== undefined) {
      body.canary_events = options.canaryEvents;
    }
    return this.request(`/api/rules/${pathSegment(id)}/canaries/test`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async testQuery(
    query: string,
    options?: {
      days?: number;
      timeRange?: TimeRange;
      /** logs (default) / spans / metrics / risk — the dataset the rule queries. */
      dataset?: string;
      /** Cron the stepped test walks; backend default is every 5 minutes. */
      scheduleCron?: string;
      /** Per-tick lookback; backend default 15. */
      lookbackMinutes?: number;
      /** Optional saved rule ID so ad-hoc tests also replay saved canaries (NAN-6444). */
      ruleId?: string;
      /** Optional candidate canary fixtures to replay alongside historical test (NAN-6444). */
      canaryEvents?: CanaryEventFixture[];
    },
  ): Promise<TestDetectionResult> {
    const body: Record<string, unknown> = { query };
    if (options?.timeRange) {
      body.time_range = options.timeRange;
    } else {
      body.days = options?.days ?? 7;
    }
    if (options?.dataset) body.dataset = options.dataset;
    if (options?.scheduleCron && options.scheduleCron.trim()) body.schedule_cron = options.scheduleCron.trim();
    if (
      typeof options?.lookbackMinutes === 'number' &&
      Number.isFinite(options.lookbackMinutes) &&
      options.lookbackMinutes > 0
    ) {
      body.lookback_minutes = Math.floor(options.lookbackMinutes);
    }
    if (options?.ruleId) body.rule_id = options.ruleId;
    if (options?.canaryEvents !== undefined) body.canary_events = options.canaryEvents;
    return this.request('/api/rules/test', {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  async formatQuery(query: string): Promise<{ formatted_query: string }> {
    return this.request('/api/rules/format', {
      method: 'POST',
      body: JSON.stringify({ query }),
    });
  }

  /**
   * Validate a rule query. `dataset` (NAN-5275) makes the field check run
   * against the schema the rule actually queries: a `risk` rule's
   * `score_24h` is valid there and unknown on logs.
   */
  async validateDetection(
    query: string,
    detectionMode?: string,
    dataset?: string,
  ): Promise<ValidateDetectionResult> {
    return this.request('/api/rules/validate', {
      method: 'POST',
      body: JSON.stringify({ query, detection_mode: detectionMode, dataset }),
    });
  }

  async promoteDetection(id: string, expectedMode: DetectionRule['mode']): Promise<DetectionRule> {
    return this.request(`/api/rules/${pathSegment(id)}/promote`, {
      method: 'POST',
      body: JSON.stringify({ expected_mode: expectedMode }),
    });
  }

  async demoteDetection(id: string, expectedMode: DetectionRule['mode']): Promise<DetectionRule> {
    return this.request(`/api/rules/${pathSegment(id)}/demote`, {
      method: 'POST',
      body: JSON.stringify({ expected_mode: expectedMode }),
    });
  }

  async listRuleVersions(id: string): Promise<RuleVersionResponse[]> {
    return this.request(`/api/rules/${pathSegment(id)}/versions`);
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
    return this.request(`/api/rules/${pathSegment(id)}/versions/${pathSegment(versionId)}/revert`, {
      method: 'POST',
    });
  }

  async getDetectionStats(days: number = 28): Promise<Record<string, DailyStat[]>> {
    return this.request(`/api/rules/stats?days=${days}`);
  }

  async getTodayCounts(): Promise<Record<string, number>> {
    return this.request('/api/rules/today-counts');
  }

  /** Detection engine health counts for the Home "Detection health" pulse card (NAN-370). */
  async getHealthSummary(): Promise<DetectionHealthSummary> {
    return this.request('/api/rules/health-summary');
  }

  /** Fleet-health rollup for the /rules overview strip "Fleet health" cell (NAN-612). */
  async getFleetHealth(): Promise<FleetHealthSummary> {
    return this.request('/api/rules/fleet-health');
  }

  /** Detection scheduling lag for the /rules overview strip (NAN-3064). */
  async getSchedulingLag(): Promise<ScheduleLagSummary> {
    return this.request('/api/rules/scheduling-lag');
  }

  /** Top-N noisiest detection rules by 7-day match count (NAN-370). */
  async getNoisyRules(limit?: number): Promise<NoisyRulesResponse> {
    const params = limit ? `?limit=${limit}` : '';
    return this.request(`/api/rules/noisy${params}`);
  }

  async getDetectionMatches(
    id: string,
    params?: {
      limit?: number;
      offset?: number;
      start_time?: string;
      end_time?: string;
    }
  ): Promise<DetectionMatchesResponse> {
    const searchParams = new URLSearchParams();
    if (params?.limit) searchParams.set('limit', String(params.limit));
    if (params?.offset) searchParams.set('offset', String(params.offset));
    if (params?.start_time) searchParams.set('start_time', params.start_time);
    if (params?.end_time) searchParams.set('end_time', params.end_time);

    const query = searchParams.toString();
    return this.request(`/api/rules/${pathSegment(id)}/matches${query ? `?${query}` : ''}`);
  }

  /**
   * NAN-494 — flag a detection match as reviewed (or clear with `reviewed: false`).
   * Permission: detections:edit.
   */
  async markMatchReviewed(
    id: string,
    options?: { reviewed?: boolean; note?: string },
  ): Promise<MatchReviewResponse> {
    const body: Record<string, unknown> = {
      reviewed: options?.reviewed ?? true,
    };
    if (options?.note !== undefined) body.note = options.note;
    return this.request(`/api/matches/${pathSegment(id)}/review`, {
      method: 'POST',
      body: JSON.stringify(body),
    });
  }

  /** NAN-494 — clear the reviewed flag on a match. */
  async unmarkMatchReviewed(id: string): Promise<MatchReviewResponse> {
    return this.request(`/api/matches/${pathSegment(id)}/review`, {
      method: 'DELETE',
    });
  }

  /**
   * NAN-498 — get disposition counts (FP/TP/benign/unclassified) for a rule
   * over a recent window. Used by the Matches hero to show the FP rate.
   */
  async getRuleDispositionStats(
    ruleId: string,
    days: number = 28,
  ): Promise<DispositionStatsResponse> {
    return this.request(`/api/rules/${pathSegment(ruleId)}/disposition-stats?days=${days}`);
  }

  /** NAN-498 — set the disposition on a single match. detections:edit. */
  async setMatchDisposition(
    id: string,
    disposition: MatchDisposition,
  ): Promise<MatchDispositionResponse> {
    return this.request(`/api/matches/${pathSegment(id)}/disposition`, {
      method: 'POST',
      body: JSON.stringify({ disposition }),
    });
  }

  /** NAN-501 — fetch parsed nPL predicates for a rule (detections:view). */
  async getRulePredicates(ruleId: string): Promise<RulePredicatesResponse> {
    return this.request(`/api/rules/${pathSegment(ruleId)}/predicates`);
  }

  /** Import a rule file (an export file, a `rules:` document, or one rule). */
  async importDetections(
    data: string,
    format: 'yaml' | 'json',
  ): Promise<{ imported: number; failed: number; errors: string[] }> {
    return this.request('/api/rules/import', {
      method: 'POST',
      body: JSON.stringify({ data, format }),
    });
  }

  private buildListAlertsEndpoint(params?: ListAlertsParams): string {
    const searchParams = new URLSearchParams();
    if (params?.status) searchParams.set('status', params.status);
    if (params?.severity) searchParams.set('severity', params.severity);
    if (params?.rule_id) searchParams.set('rule_id', params.rule_id);
    if (params?.kinds?.length) searchParams.set('kinds', params.kinds.join(','));
    if (params?.created_after) searchParams.set('created_after', params.created_after);
    if (params?.created_before) searchParams.set('created_before', params.created_before);
    if (params?.q?.trim()) searchParams.set('q', params.q.trim());
    if (params?.sort) searchParams.set('sort', params.sort);
    if (params?.limit) searchParams.set('limit', String(params.limit));
    if (params?.offset) searchParams.set('offset', String(params.offset));

    const query = searchParams.toString();
    return `/api/alerts${query ? `?${query}` : ''}`;
  }

  // Alerts
  async listAlerts(params?: ListAlertsParams): Promise<Alert[]> {
    return this.request(this.buildListAlertsEndpoint(params));
  }

  /**
   * Fetch a page of alerts along with the `X-Nano-Truncated` byte-budget signal
   * so callers can continue paging from `offset + alerts.length` when a page is
   * capped below `limit`.
   */
  async listAlertsPage(params?: ListAlertsParams): Promise<AlertListPage> {
    const endpoint = this.buildListAlertsEndpoint(params);
    if (!this.requestRaw) {
      const data = await this.request<Alert[]>(endpoint);
      return { alerts: Array.isArray(data) ? data : [], truncated: false };
    }
    const response = await this.requestRaw(endpoint);
    const truncated = response.headers.get('x-nano-truncated')?.toLowerCase() === 'true';
    const data: unknown = await response.json();
    return {
      alerts: Array.isArray(data) ? (data as Alert[]) : [],
      truncated,
    };
  }

  async getAlert(id: string): Promise<Alert> {
    return this.request(`/api/alerts/${pathSegment(id)}`);
  }

  async getAlertCounts(kinds?: string[]): Promise<AlertCounts> {
    const q = kinds?.length ? `?kinds=${encodeURIComponent(kinds.join(','))}` : '';
    return this.request(`/api/alerts/counts${q}`);
  }

  /** NAN-1019: hourly velocity histogram over the last N hours
   *  (default 24). Returns one bucket per hour including zero-count
   *  ones, ordered chronologically.
   *  NAN-1541: optional kinds filter (detection vs monitor alerts). */
  async getAlertVelocity(hours?: number, kinds?: string[]): Promise<AlertVelocityBucket[]> {
    const searchParams = new URLSearchParams();
    if (hours) searchParams.set('hours', String(hours));
    if (kinds?.length) searchParams.set('kinds', kinds.join(','));
    const query = searchParams.toString();
    return this.request(`/api/alerts/velocity${query ? `?${query}` : ''}`);
  }

  async acknowledgeAlert(id: string): Promise<Alert> {
    return this.request(`/api/alerts/${pathSegment(id)}/acknowledge`, {
      method: 'POST',
    });
  }

  async closeAlert(id: string, request: CloseAlertRequest): Promise<Alert> {
    return this.request(`/api/alerts/${pathSegment(id)}/close`, {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async assignAlert(id: string, assignedTo: string): Promise<Alert> {
    return this.request(`/api/alerts/${pathSegment(id)}/assign`, {
      method: 'POST',
      body: JSON.stringify({ assigned_to: assignedTo }),
    });
  }

  async bulkAlerts(request: BulkAlertRequest): Promise<BulkAlertResponse> {
    return this.request('/api/alerts/bulk', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  /** Users an alert can be assigned to. Needs `alerts:assign` only. */
  async listAlertAssignees(): Promise<AlertAssignee[]> {
    return this.request('/api/alerts/assignees');
  }

  async bulkUpdateRules(request: BulkUpdateRulesRequest): Promise<BulkUpdateRulesResponse> {
    return this.request('/api/rules/bulk-update', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  // ── Folder settings (NAN-730) ─────────────────────────────────────────
  // Per-folder display metadata — currently just the icon. Folders without
  // a row fall back to the frontend default icon mapping.

  async getFolderSettings(): Promise<{ icons: Record<string, string> }> {
    return this.request('/api/folder-settings');
  }

  async setFolderIcon(name: string, icon: string): Promise<{ name: string; icon: string }> {
    return this.request(`/api/folder-settings/${encodeURIComponent(name)}`, {
      method: 'PUT',
      body: JSON.stringify({ icon }),
    });
  }

  async clearFolderIcon(name: string): Promise<void> {
    await this.request(`/api/folder-settings/${encodeURIComponent(name)}`, {
      method: 'DELETE',
    });
  }
}
