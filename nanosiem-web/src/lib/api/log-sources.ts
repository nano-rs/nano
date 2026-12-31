// SPDX-License-Identifier: AGPL-3.0-or-later

import { pathSegment } from './path-segment';
import type {
  LogSource,
  NewLogSource,
  UpdateLogSource,
  LogSourceVrlValidationResult,
  LogSourceTestResult,
  LiveTestResult,
  LogSourceDeployment,
  LogSourceHealth,
  LogSourceVersion,
  LogSourceWithDraftStatus,
  IngestionHistoryPoint,
  EnhancedDeploymentResponse,
  GenerationDeliveryStatus,
  DeployJob,
  NamespaceValidationResult,
  OcsfGateRequest,
} from './types';
import { followDeployJob, type PollOptions } from '../deploy-job';

/** NAN-5079: the OCSF gate fields of a publish / deploy body. */
export function ocsfGateBody(ocsf?: OcsfGateRequest): Record<string, unknown> {
  const samples = (ocsf?.ocsfSampleLogs ?? []).filter((s) => s.trim() !== '');
  return {
    ...(samples.length > 0 ? { ocsf_sample_logs: samples } : {}),
    ...(ocsf?.acknowledgeUnattested ? { acknowledge_unattested: true } : {}),
    ...(ocsf?.unattestedSystemInstall ? { unattested_system_install: true } : {}),
  };
}

/**
 * NAN-5131: deploy/undeploy/publish rendered the Vector config synchronously
 * and could take 90 s+ on a small host, so these routes got a 300 s edge
 * budget and the client waited a little longer.
 *
 * NAN-5132: they now start a background job (`?wait=false` → 202) and the
 * client polls it, so the request returns at once. The long timeout stays on
 * the start request only for a server that predates deploy jobs and answers
 * synchronously.
 */
export const DEPLOY_REQUEST_TIMEOUT_MS = 310_000;
/** A request with an explicit client timeout. */
export type LongRequest = <T>(endpoint: string, options: RequestInit, timeoutMs: number) => Promise<T>;
/** Builds the error a failed job throws (an ApiClientError in the app). */
export type DeployErrorFactory = (message: string, code: string, status?: number) => Error;

/** Options for a deploy call: progress callback and polling overrides. */
/**
 * Poll options for a deploy job, plus (NAN-5079) the OCSF gate fields sent in
 * the start request's body. The server checks the gate BEFORE creating the
 * job, so a refusal is a 422 on the start request itself.
 */
export type DeployCallOptions = PollOptions & { ocsf?: OcsfGateRequest };

/** JSON `init` fields for a deploy-route body; omitted when empty. */
function jsonBody(body: Record<string, unknown>): { body?: string } {
  return Object.keys(body).length > 0 ? { body: JSON.stringify(body) } : {};
}

function isDeployJob(value: unknown): value is DeployJob {
  return (
    typeof value === 'object' &&
    value !== null &&
    typeof (value as DeployJob).id === 'string' &&
    typeof (value as DeployJob).state === 'string' &&
    typeof (value as DeployJob).status_path === 'string'
  );
}

const defaultErrorFactory: DeployErrorFactory = (message, code, status) =>
  Object.assign(new Error(message), { code, status });

function errorCode(status: number | null | undefined): string {
  switch (status) {
    case 400:
      return 'BAD_REQUEST';
    case 403:
      return 'FORBIDDEN';
    case 404:
      return 'NOT_FOUND';
    case 409:
      return 'CONFLICT';
    case 422:
      return 'VALIDATION_ERROR';
    case 429:
      return 'TOO_MANY_REQUESTS';
    default:
      return 'DEPLOY_JOB_FAILED';
  }
}

/** One source's outcome in `POST /api/log-sources/bulk-delete` (NAN-5678). */
export interface BulkDeleteItem {
  id: string;
  deleted: boolean;
  error?: string;
}

export interface BulkDeleteLogSourcesResponse {
  deleted: number;
  failed: number;
  results: BulkDeleteItem[];
}

export interface TestVrlBatchResponse {
  results: LogSourceTestResult[];
}

/** NAN-6187: A detection rule or saved search referencing a log source's source_type. */
export interface DependentItem {
  id: string;
  name: string;
  kind: 'detection_rule' | 'saved_search';
  status?: string;
  severity?: string;
  enabled?: boolean;
}

/** NAN-6187: `GET /api/log-sources/{id}/dependents` and `GET /api/log-sources/dependents-preview`. */
export interface LogSourceDependentsResponse {
  source_types: string[];
  detections: DependentItem[];
  saved_searches: DependentItem[];
  detection_count: number;
  saved_search_count: number;
}

/** NAN-6187: `GET /api/log-sources/{id}/health-alerts`. */
export interface LogSourceHealthAlertConfig {
  log_source_id: string;
  silent_enabled: boolean;
  silent_minutes: number;
  volume_anomaly_enabled: boolean;
  parse_failure_enabled: boolean;
  parse_failure_pct: number;
  notification_channel_id: string | null;
  notification_channel_name: string | null;
  last_silent_alert_at: string | null;
  last_volume_alert_at: string | null;
  last_parse_alert_at: string | null;
  last_silent_delivered_at?: string | null;
  last_volume_delivered_at?: string | null;
  last_parse_delivered_at?: string | null;
  updated_at: string | null;
}

/** NAN-6187: `PUT /api/log-sources/{id}/health-alerts`. */
export interface UpdateLogSourceHealthAlertRequest {
  silent_enabled: boolean;
  silent_minutes: number;
  volume_anomaly_enabled: boolean;
  parse_failure_enabled: boolean;
  parse_failure_pct: number;
  notification_channel_id: string | null;
}

export class LogSourcesApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>,
    private longRequest?: LongRequest,
    private makeError: DeployErrorFactory = defaultErrorFactory,
  ) {}

  private deployRequest<T>(endpoint: string, options: RequestInit): Promise<T> {
    return this.longRequest
      ? this.longRequest<T>(endpoint, options, DEPLOY_REQUEST_TIMEOUT_MS)
      : this.request<T>(endpoint, options);
  }

  /**
   * Start a deploy job and follow it to the end. Resolves to the job's final
   * body exactly as the synchronous call returned it (`legacy` for deploy-all,
   * which has no per-source result); rejects with the status the synchronous
   * call would have returned when the job failed with an error.
   */
  private async runDeployJob<T>(
    endpoint: string,
    init: RequestInit,
    options: DeployCallOptions | undefined,
    legacy?: T,
  ): Promise<T> {
    const separator = endpoint.includes('?') ? '&' : '?';
    const started = await this.deployRequest<unknown>(`${endpoint}${separator}wait=false`, init);
    // A server without deploy jobs ignores `wait` and answers with the result.
    if (!isDeployJob(started)) return started as T;
    const job = await followDeployJob(started, (id) => this.getDeployJob(id), options);
    if (job.result) return job.result as T;
    if (job.error_status != null || job.state !== 'succeeded') {
      throw this.makeError(
        job.message || 'The deploy did not complete.',
        job.state === 'interrupted' ? 'DEPLOY_INTERRUPTED' : errorCode(job.error_status),
        job.error_status ?? undefined,
      );
    }
    return (legacy ?? ({ deployed: true } as T)) as T;
  }

  /** NAN-5132: one deploy job. */
  async getDeployJob(id: string): Promise<DeployJob> {
    return this.request(`/api/log-sources/deploy-jobs/${encodeURIComponent(id)}`);
  }

  /** NAN-5132: recent deploy jobs for a log source (newest first, includes deploy-all). */
  async listLogSourceDeployJobs(id: string, limit = 5): Promise<DeployJob[]> {
    return this.request(`/api/log-sources/${encodeURIComponent(id)}/deploy-jobs?limit=${limit}`);
  }

  async listLogSources(): Promise<LogSource[]> {
    return this.request('/api/log-sources');
  }

  async getLogSource(id: string): Promise<LogSource> {
    return this.request(`/api/log-sources/${pathSegment(id)}`);
  }

  async createLogSource(request: NewLogSource): Promise<LogSource> {
    return this.request('/api/log-sources', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async updateLogSource(id: string, request: UpdateLogSource): Promise<LogSource> {
    return this.request(`/api/log-sources/${pathSegment(id)}`, {
      method: 'PUT',
      body: JSON.stringify(request),
    });
  }

  // NAN-5678: a delete re-renders and reloads Vector (up to the 180 s ack
  // cap), so it gets the deploy budget, not the 60 s default.
  async deleteLogSource(id: string): Promise<{ deleted: boolean }> {
    return this.deployRequest(`/api/log-sources/${pathSegment(id)}`, {
      method: 'DELETE',
    });
  }

  /**
   * NAN-5678: delete several log sources with ONE Vector config render and
   * reload (each reload recompiles every deployed parser). Per-source results.
   */
  async bulkDeleteLogSources(ids: string[]): Promise<BulkDeleteLogSourcesResponse> {
    return this.deployRequest('/api/log-sources/bulk-delete', {
      method: 'POST',
      body: JSON.stringify({ ids }),
    });
  }

  async toggleLogSource(id: string, enabled: boolean): Promise<LogSource> {
    return this.request(`/api/log-sources/${pathSegment(id)}/toggle`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    });
  }

  async validateLogSource(id: string): Promise<LogSourceVrlValidationResult> {
    return this.request(`/api/log-sources/${pathSegment(id)}/validate`, {
      method: 'POST',
    });
  }

  async validateLogSourceVrl(vrlCode: string): Promise<LogSourceVrlValidationResult> {
    return this.request('/api/log-sources/validate-vrl', {
      method: 'POST',
      body: JSON.stringify({ vrl_code: vrlCode }),
    });
  }

  /**
   * NAN-5079: `validate_ocsf` is always sent; the server applies the OCSF
   * contract only on an OCSF deployment. With `logSourceId`, a passing test
   * of that source's STORED generation becomes its OCSF receipt (needs
   * log_sources:edit); an unsaved buffer is validated but never attested.
   */
  async testLogSourceVrl(
    vrlCode: string,
    sampleLog: string,
    extensionVrl?: string,
    logSourceId?: string,
    ocsfAutoNormalize?: boolean,
  ): Promise<LogSourceTestResult> {
    return this.request('/api/log-sources/test-vrl', {
      method: 'POST',
      body: JSON.stringify({
        vrl_code: vrlCode,
        sample_log: sampleLog,
        validate_ocsf: true,
        ...(extensionVrl && extensionVrl.trim() !== ''
          ? { extension_vrl: extensionVrl }
          : {}),
        ...(logSourceId ? { log_source_id: logSourceId } : {}),
        ...(ocsfAutoNormalize ? { ocsf_auto_normalize: true } : {}),
      }),
    });
  }

  /**
   * Test VRL against a batch of sample logs (up to 20 per call) using a single
   * VRL compilation on the server.
   */
  async testLogSourceVrlBatch(
    vrlCode: string,
    samples: string[],
    extensionVrl?: string,
    ocsfAutoNormalize?: boolean,
  ): Promise<TestVrlBatchResponse> {
    return this.request('/api/log-sources/test-vrl-batch', {
      method: 'POST',
      body: JSON.stringify({
        vrl_code: vrlCode,
        samples,
        validate_ocsf: true,
        ...(extensionVrl && extensionVrl.trim() !== ''
          ? { extension_vrl: extensionVrl }
          : {}),
        ...(ocsfAutoNormalize ? { ocsf_auto_normalize: true } : {}),
      }),
    });
  }

  async testLogSourceVrlLive(
    vrlCode: string,
    sourceType: string,
    currentVrl?: string,
    limit: number = 10,
    unmatchedOnly: boolean = false,
  ): Promise<LiveTestResult[]> {
    return this.request('/api/log-sources/test-live', {
      method: 'POST',
      body: JSON.stringify({
        vrl_code: vrlCode,
        source_type: sourceType,
        current_vrl: currentVrl,
        limit,
        ...(unmatchedOnly ? { unmatched_only: true } : {}),
      }),
    });
  }

  async deployLogSource(id: string, options?: DeployCallOptions): Promise<EnhancedDeploymentResponse> {
    return this.runDeployJob(
      `/api/log-sources/${pathSegment(id)}/deploy`,
      { method: 'POST', ...jsonBody(ocsfGateBody(options?.ocsf)) },
      options,
    );
  }

  async undeployLogSource(id: string, options?: DeployCallOptions): Promise<EnhancedDeploymentResponse> {
    return this.runDeployJob(`/api/log-sources/${pathSegment(id)}/undeploy`, { method: 'POST' }, options);
  }

  async deployAllLogSources(options?: DeployCallOptions): Promise<{ deployed: boolean }> {
    return this.runDeployJob('/api/log-sources/deploy-all', { method: 'POST' }, options, { deployed: true });
  }

  /** NAN-5279: re-check a deploy's generation on the ingest hosts (one poll, no wait). */
  async getDeliveryStatus(generation: number): Promise<GenerationDeliveryStatus> {
    return this.request(`/api/log-sources/delivery-status?generation=${encodeURIComponent(String(generation))}`);
  }

  async getLogSourceDeployments(id: string): Promise<LogSourceDeployment[]> {
    return this.request(`/api/log-sources/${pathSegment(id)}/deployments`);
  }

  async getLogSourceHealth(id: string): Promise<LogSourceHealth> {
    return this.request(`/api/log-sources/${pathSegment(id)}/health`);
  }

  /** NAN-4922: where senders reach this deployment's Vector listeners. */
  async getIngestEndpoint(): Promise<import('./types').IngestEndpoint> {
    return this.request('/api/log-sources/ingest-endpoint');
  }

  /** NAN-3207/NAN-4922: hourly volume vs the expected band, every visible source. */
  async getHealthSeries(hours = 24): Promise<import('./types').LogSourceHealthSeries[]> {
    return this.request(`/api/log-sources/health-series?hours=${hours}`);
  }

  /** One source (a one-element array; 404 when missing or not visible). */
  async getLogSourceHealthSeries(id: string, hours = 24): Promise<import('./types').LogSourceHealthSeries[]> {
    return this.request(`/api/log-sources/${encodeURIComponent(id)}/health-series?hours=${hours}`);
  }

  async getIngestionHistory(hours?: number): Promise<IngestionHistoryPoint[]> {
    const params = hours ? `?hours=${hours}` : '';
    return this.request(`/api/log-sources/ingestion-history${params}`);
  }

  // Version management

  async getLogSourceVersions(id: string): Promise<LogSourceVersion[]> {
    return this.request(`/api/log-sources/${pathSegment(id)}/versions`);
  }

  /**
   * Publish the working copy. `expectedUpdatedAt` (NAN-4919) makes the server
   * refuse with 409 unless the working copy is still the reviewed revision.
   */
  async publishLogSource(
    id: string,
    expectedUpdatedAt?: string,
    options?: DeployCallOptions,
  ): Promise<EnhancedDeploymentResponse> {
    return this.runDeployJob(
      `/api/log-sources/${pathSegment(id)}/publish`,
      {
        method: 'POST',
        ...jsonBody({
          ...(expectedUpdatedAt ? { expected_updated_at: expectedUpdatedAt } : {}),
          ...ocsfGateBody(options?.ocsf),
        }),
      },
      options,
    );
  }

  async revertLogSourceVersion(id: string, versionId: number): Promise<LogSourceVersion> {
    return this.request(`/api/log-sources/${pathSegment(id)}/versions/${pathSegment(versionId)}/revert`, {
      method: 'POST',
    });
  }

  async discardLogSourceDraft(id: string, expectedUpdatedAt?: string): Promise<LogSource> {
    return this.request(`/api/log-sources/${pathSegment(id)}/discard-draft`, {
      method: 'POST',
      ...(expectedUpdatedAt
        ? { body: JSON.stringify({ expected_updated_at: expectedUpdatedAt }) }
        : {}),
    });
  }

  async getLogSourceDraftStatus(id: string): Promise<LogSourceWithDraftStatus> {
    return this.request(`/api/log-sources/${pathSegment(id)}/draft-status`);
  }

  /**
   * NAN-522: validate a feed namespace string against the platform's
   * namespace rules (prefix grammar + length + character set).
   */
  async validateNamespace(namespace: string): Promise<NamespaceValidationResult> {
    return this.request('/api/log-sources/validate-namespace', {
      method: 'POST',
      body: JSON.stringify({ namespace }),
    });
  }

  /** NAN-6187: detections and saved searches referencing this log source. */
  async getLogSourceDependents(id: string): Promise<LogSourceDependentsResponse> {
    return this.request(`/api/log-sources/${encodeURIComponent(id)}/dependents`);
  }

  /** NAN-6187: preview detections and saved searches unlocked by one or more source_types. */
  async previewLogSourceDependents(sourceTypes: string | string[]): Promise<LogSourceDependentsResponse> {
    const joined = (Array.isArray(sourceTypes) ? sourceTypes : [sourceTypes])
      .map((s) => s.trim())
      .filter(Boolean)
      .join(',');
    const query = joined ? `?source_type=${encodeURIComponent(joined)}` : '';
    return this.request(`/api/log-sources/dependents-preview${query}`);
  }

  /** NAN-6187: per-source "Tell me when" health alert configuration. */
  async getLogSourceHealthAlerts(id: string): Promise<LogSourceHealthAlertConfig> {
    return this.request(`/api/log-sources/${encodeURIComponent(id)}/health-alerts`);
  }

  /** NAN-6187: update per-source "Tell me when" health alert configuration. */
  async updateLogSourceHealthAlerts(
    id: string,
    payload: UpdateLogSourceHealthAlertRequest,
  ): Promise<LogSourceHealthAlertConfig> {
    return this.request(`/api/log-sources/${encodeURIComponent(id)}/health-alerts`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    });
  }
}
