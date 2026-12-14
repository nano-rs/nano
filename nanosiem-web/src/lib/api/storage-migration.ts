// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * ClickHouse -> nanostore background storage migration API client (NAN-6095).
 *
 * Talks to `/api/admin/storage-migration/*` on `nanosiem-api` using the
 * standard authenticatedFetch + service URL pipeline so callers (including
 * the Search UX progress banner) work cleanly without modifying `lib/api/index.ts`.
 */

import { authenticatedFetch } from '../authenticated-fetch';
import { getServiceUrl } from './utils';

export type StorageMigrationLifecycleStatus =
  | 'idle'
  | 'running'
  | 'paused'
  | 'completed'
  | 'failed';

export interface DailyParityRecord {
  job_id: string;
  day_utc: string;
  clickhouse_rows: number;
  nanostore_rows: number;
  verified: boolean;
  verified_at?: string | null;
}

export interface StorageMigrationStatusResponse {
  status: StorageMigrationLifecycleStatus;
  active: boolean;
  job_id?: string | null;
  tenant_id: string;
  source_table: string;
  cutover_ts?: string | null;
  retention_floor_ts?: string | null;
  min_ts_migrated?: string | null;
  priority_from_ts?: string | null;
  priority_to_ts?: string | null;
  rows_migrated: number;
  bytes_migrated: number;
  total_estimated_rows: number;
  max_eps: number;
  max_mb_per_sec: number;
  percent_complete: number;
  estimated_remaining_secs?: number | null;
  priority_active: boolean;
  last_error?: string | null;
  decommission_verified: boolean;
  decommission_reclaim_bytes: number;
  /** An admin dismissed the "safe to decommission ClickHouse" banner (server-persisted). */
  decommission_dismissed?: boolean;
  daily_parity: DailyParityRecord[];
  drainer_running: boolean;
  can_admin: boolean;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface StartStorageMigrationRequest {
  source_table?: string;
  cutover_ts?: string;
  retention_floor_ts?: string;
  total_estimated_rows?: number;
  max_eps?: number;
  max_mb_per_sec?: number;
}

export interface PauseStorageMigrationRequest {
  source_table?: string;
}

export interface DismissStorageMigrationRequest {
  /** Omit to dismiss the tenant's most recent migration job. */
  source_table?: string;
}

export interface PrioritizeMigrationRangeRequest {
  source_table?: string;
  priority_from_ts: string;
  priority_to_ts: string;
}

export interface UpdateMigrationThrottleRequest {
  source_table?: string;
  max_eps: number;
  max_mb_per_sec: number;
}

export class StorageMigrationApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code?: string,
  ) {
    super(message);
    this.name = 'StorageMigrationApiError';
  }
}

async function defaultRequest<T>(
  endpoint: string,
  options: RequestInit = {},
): Promise<T> {
  const baseUrl = getServiceUrl(endpoint);
  const url = `${baseUrl}${endpoint}`;
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await authenticatedFetch(endpoint, url, {
    ...options,
    headers,
  });

  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    let code: string | undefined;
    try {
      const body = (await response.json()) as {
        message?: string;
        error?: string | { message?: string; code?: string };
        code?: string;
      };
      if (typeof body.error === 'object' && body.error !== null) {
        message = body.error.message || message;
        code = body.error.code;
      } else {
        message = body.message || (typeof body.error === 'string' ? body.error : message);
        code = body.code;
      }
    } catch {
      // Non-JSON error body
    }
    throw new StorageMigrationApiError(message, response.status, code);
  }

  if (response.status === 204) {
    return {} as T;
  }

  return (await response.json()) as T;
}

export class StorageMigrationApi {
  constructor(
    private readonly request: <T>(endpoint: string, options?: RequestInit) => Promise<T> = defaultRequest,
  ) {}

  async getStatus(sourceTable?: string, signal?: AbortSignal): Promise<StorageMigrationStatusResponse> {
    const query = sourceTable ? `?source_table=${encodeURIComponent(sourceTable)}` : '';
    return this.request<StorageMigrationStatusResponse>(
      `/api/admin/storage-migration/status${query}`,
      signal ? { signal } : undefined,
    );
  }

  async start(req: StartStorageMigrationRequest = {}): Promise<StorageMigrationStatusResponse> {
    return this.request<StorageMigrationStatusResponse>('/api/admin/storage-migration/start', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async pause(req: PauseStorageMigrationRequest = {}): Promise<StorageMigrationStatusResponse> {
    return this.request<StorageMigrationStatusResponse>('/api/admin/storage-migration/pause', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  /** Persist dismissal of the migration-complete decommission banner for all admins. */
  async dismiss(req: DismissStorageMigrationRequest = {}): Promise<StorageMigrationStatusResponse> {
    return this.request<StorageMigrationStatusResponse>('/api/admin/storage-migration/dismiss', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async prioritize(req: PrioritizeMigrationRangeRequest): Promise<StorageMigrationStatusResponse> {
    return this.request<StorageMigrationStatusResponse>('/api/admin/storage-migration/prioritize', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }

  async updateThrottle(req: UpdateMigrationThrottleRequest): Promise<StorageMigrationStatusResponse> {
    return this.request<StorageMigrationStatusResponse>('/api/admin/storage-migration/throttle', {
      method: 'POST',
      body: JSON.stringify(req),
    });
  }
}

export const storageMigrationApi = new StorageMigrationApi();
