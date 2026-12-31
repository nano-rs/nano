// SPDX-License-Identifier: AGPL-3.0-or-later

import { pathSegment } from './path-segment';
import type {
  Dashboard,
  DashboardSummary,
  CreateDashboardRequest,
  UpdateDashboardRequest,
  ShareDashboardRequest,
  DashboardShareResult,
  PanelQueryRequest,
  PanelQueryResponse,
  BatchPanelQueryRequest,
  BatchPanelQueryResponse,
  DashboardExport,
  ImportDashboardRequest,
  ValidateCronRequest,
  ValidateCronResponse,
} from './types';

// Retry panel queries that the search admission controller sheds (HTTP 429
// TOO_MANY_REQUESTS / AdmissionDenied). The backend caps concurrent queries per
// user (per_user_limit), so a burst — e.g. a dashboard's panels loading — can be
// briefly denied. Scoped to panelQuery only: it is read-only and idempotent, so
// this can never retry a mutation.
const PANEL_MAX_ATTEMPTS = 3;
const PANEL_BASE_DELAY_MS = 400;
const PANEL_MAX_DELAY_MS = 4000;

function isAdmissionDenied(err: unknown): boolean {
  const e = err as { status?: number; code?: string } | null;
  return !!e && (e.status === 429 || e.code === 'TOO_MANY_REQUESTS' || e.code === 'ADMISSION_DENIED');
}

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/**
 * CONTRACT 2 (DSH9): detect the 409 the dashboard update returns when its
 * optimistic-concurrency `expected_updated_at` precondition fails, so editors
 * can surface a "dashboard changed on server — reload" message instead of a
 * silent success. Kept here so both the view settings save and the editor save
 * share one predicate.
 */
export function isDashboardConflictError(err: unknown): boolean {
  const e = err as { status?: number; code?: string } | null;
  return !!e && (e.status === 409 || e.code === 'CONFLICT' || e.code === 'CONFLICT_ERROR');
}

async function retryOn429<T>(fn: () => Promise<T>): Promise<T> {
  for (let attempt = 1; ; attempt++) {
    try {
      return await fn();
    } catch (err) {
      if (attempt >= PANEL_MAX_ATTEMPTS || !isAdmissionDenied(err)) throw err;
      // Exponential backoff with full jitter, so panels denied simultaneously
      // don't retry in lockstep and re-collide on the same admission slots.
      const ceil = Math.min(PANEL_BASE_DELAY_MS * 2 ** (attempt - 1), PANEL_MAX_DELAY_MS);
      await sleep(Math.random() * ceil);
    }
  }
}

/** Server maximum page size for `GET /api/dashboards` (`DASHBOARD_LIST_MAX_LIMIT`). */
export const DASHBOARD_LIST_PAGE_SIZE = 1000;
/** Upper bound on pages fetched by {@link DashboardsApi.listDashboards} (10k dashboards). */
export const DASHBOARD_LIST_MAX_PAGES = 10;

export class DashboardsApi {
  constructor(
    private request: <T>(endpoint: string, options?: RequestInit) => Promise<T>
  ) {}

  /**
   * Every dashboard visible under `filter`. The server pages the list
   * (`limit` at most {@link DASHBOARD_LIST_PAGE_SIZE}), so this walks
   * `offset` until a short page, bounded by {@link DASHBOARD_LIST_MAX_PAGES}:
   * a tenant with more dashboards than one page never silently loses the oldest.
   */
  async listDashboards(filter: 'my' | 'all' = 'my'): Promise<DashboardSummary[]> {
    const all: DashboardSummary[] = [];
    for (let page = 0; page < DASHBOARD_LIST_MAX_PAGES; page++) {
      const offset = page * DASHBOARD_LIST_PAGE_SIZE;
      const rows = await this.request<DashboardSummary[]>(
        `/api/dashboards?filter=${filter}&limit=${DASHBOARD_LIST_PAGE_SIZE}&offset=${offset}`
      );
      all.push(...rows);
      if (rows.length < DASHBOARD_LIST_PAGE_SIZE) break;
    }
    return all;
  }

  async getDashboard(id: string): Promise<Dashboard> {
    return this.request(`/api/dashboards/${pathSegment(id)}`);
  }

  async createDashboard(request: CreateDashboardRequest): Promise<Dashboard> {
    return this.request('/api/dashboards', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async updateDashboard(
    id: string,
    request: UpdateDashboardRequest,
    expectedUpdatedAt?: string,
  ): Promise<Dashboard> {
    // CONTRACT 2 (DSH9): optimistic concurrency. When the caller passes the
    // last-seen `updated_at`, forward it as `expected_updated_at`; the backend
    // 409s on a mismatch. Kept optional so existing callers/hooks don't break.
    // (Callers that route through the `useUpdateDashboard` hook — which drops
    // extra args — can instead embed `expected_updated_at` directly in the
    // request body; this method merges whichever is supplied.)
    const body =
      expectedUpdatedAt !== undefined
        ? { ...request, expected_updated_at: expectedUpdatedAt }
        : request;
    return this.request(`/api/dashboards/${pathSegment(id)}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  }

  async deleteDashboard(id: string): Promise<{ success: boolean }> {
    return this.request(`/api/dashboards/${pathSegment(id)}`, {
      method: 'DELETE',
    });
  }

  async shareDashboard(id: string, request: ShareDashboardRequest): Promise<DashboardShareResult> {
    return this.request(`/api/dashboards/${pathSegment(id)}/share`, {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async panelQuery(request: PanelQueryRequest): Promise<PanelQueryResponse> {
    return retryOn429(() =>
      this.request<PanelQueryResponse>('/api/dashboards/panel/query', {
        method: 'POST',
        body: JSON.stringify(request),
      })
    );
  }

  async batchPanelQuery(request: BatchPanelQueryRequest): Promise<BatchPanelQueryResponse> {
    return retryOn429(() =>
      this.request<BatchPanelQueryResponse>('/api/dashboards/panels/batch-query', {
        method: 'POST',
        body: JSON.stringify(request),
      })
    );
  }

  async exportDashboard(id: string): Promise<DashboardExport> {
    return this.request(`/api/dashboards/export/${pathSegment(id)}`, {
      method: 'POST',
    });
  }

  async importDashboard(request: ImportDashboardRequest): Promise<Dashboard> {
    return this.request('/api/dashboards/import', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }

  async validateCron(request: ValidateCronRequest): Promise<ValidateCronResponse> {
    return this.request('/api/lookup-tables/validate-cron', {
      method: 'POST',
      body: JSON.stringify(request),
    });
  }
}
